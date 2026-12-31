#include "anonsession/webhook.hpp"

#include <openssl/crypto.h>
#include <openssl/evp.h>

#include <algorithm>
#include <array>
#include <cctype>
#include <charconv>
#include <chrono>
#include <string>

#include "anonsession/error.hpp"
#include "anonsession/policy.hpp"

namespace anonsession::webhook {

namespace {

std::string_view trim_ascii(std::string_view s) noexcept {
  while (!s.empty() && std::isspace(static_cast<unsigned char>(s.front()))) {
    s.remove_prefix(1);
  }
  while (!s.empty() && std::isspace(static_cast<unsigned char>(s.back()))) {
    s.remove_suffix(1);
  }
  return s;
}

std::string bytes_to_lower_hex(const std::uint8_t* data, std::size_t len) {
  static constexpr char kHex[] = "0123456789abcdef";
  std::string out;
  out.reserve(len * 2);
  for (std::size_t i = 0; i < len; ++i) {
    const std::uint8_t b = data[i];
    out.push_back(kHex[(b >> 4) & 0x0f]);
    out.push_back(kHex[b & 0x0f]);
  }
  return out;
}

std::string to_ascii_lower(std::string_view input) {
  std::string out;
  out.reserve(input.size());
  for (char c : input) {
    out.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(c))));
  }
  return out;
}

std::int64_t current_unix_seconds() noexcept {
  return std::chrono::duration_cast<std::chrono::seconds>(
             std::chrono::system_clock::now().time_since_epoch())
      .count();
}

}  // namespace

bool verify_webhook_signature(const VerifyWebhookSignatureOptions& opts) {
  const std::int64_t tolerance =
      opts.tolerance_sec == 0 ? kDefaultWebhookToleranceSec : opts.tolerance_sec;
  const std::int64_t now = opts.now_sec.value_or(current_unix_seconds());

  std::optional<std::int64_t> timestamp;
  std::string sig_hex;

  std::string_view remaining(opts.header);
  while (!remaining.empty()) {
    const std::size_t comma = remaining.find(',');
    std::string_view part =
        trim_ascii(comma == std::string_view::npos ? remaining : remaining.substr(0, comma));
    if (comma == std::string_view::npos) {
      remaining = {};
    } else {
      remaining.remove_prefix(comma + 1);
    }

    if (part.starts_with("t=")) {
      std::string_view ts_str = part.substr(2);
      std::int64_t parsed = 0;
      auto [ptr, ec] = std::from_chars(ts_str.data(), ts_str.data() + ts_str.size(), parsed);
      if (ec == std::errc{} && ptr == ts_str.data() + ts_str.size()) {
        timestamp = parsed;
      }
    } else if (part.starts_with("v1=")) {
      sig_hex = std::string(part.substr(3));
    }
  }

  if (!timestamp.has_value() || sig_hex.empty()) {
    return false;
  }

  if (!policy::is_webhook_timestamp_valid(*timestamp, now, tolerance)) {
    return false;
  }

  std::string signed_payload = std::to_string(*timestamp);
  signed_payload.push_back('.');
  signed_payload.append(opts.raw_body);

  std::array<std::uint8_t, EVP_MAX_MD_SIZE> mac{};
  std::size_t mac_len = 0;
  unsigned char* res = EVP_Q_mac(
      nullptr,
      "HMAC",
      nullptr,
      "SHA256",
      nullptr,
      opts.secret.data(),
      opts.secret.size(),
      reinterpret_cast<const unsigned char*>(signed_payload.data()),
      signed_payload.size(),
      mac.data(),
      mac.size(),
      &mac_len);
  if (res == nullptr || mac_len == 0) {
    return false;
  }

  const std::string expected_hex = bytes_to_lower_hex(mac.data(), mac_len);
  const std::string actual_hex = to_ascii_lower(sig_hex);
  if (expected_hex.size() != actual_hex.size()) {
    return false;
  }
  return CRYPTO_memcmp(expected_hex.data(), actual_hex.data(), expected_hex.size()) == 0;
}

WebhookEvent verify_webhook_request(
    const HttpHeaders& headers,
    std::string_view raw_body,
    const VerifyWebhookRequestOptions& opts) {
  const std::string sig = get_header(headers, "X-AnonSession-Signature").value_or("");
  const std::string event_type = get_header(headers, "X-AnonSession-Event").value_or("");
  const std::optional<std::string> delivery_id = get_header(headers, "X-AnonSession-Delivery");

  const bool valid = verify_webhook_signature(VerifyWebhookSignatureOptions{
      .secret = opts.secret,
      .header = sig,
      .raw_body = std::string(raw_body),
      .tolerance_sec = opts.tolerance_sec,
      .now_sec = opts.now_sec,
  });

  if (!valid) {
    throw AnonSessionError(
        401, "invalid_webhook_signature", "X-AnonSession-Signature verification failed");
  }

  auto parsed = JsonValue::parse(raw_body.begin(), raw_body.end(), nullptr, false);
  if (parsed.is_discarded() || !parsed.is_object()) {
    throw AnonSessionError(
        400, "invalid_webhook_payload", "Webhook body must be a valid JSON object");
  }

  auto parsed_type = parse_webhook_event_type(event_type);
  if (!parsed_type.has_value()) {
    const std::string label = event_type.empty() ? "(missing)" : event_type;
    throw AnonSessionError(
        400, "unknown_webhook_event", "Unsupported X-AnonSession-Event header: " + label);
  }

  if (*parsed_type == WebhookEventType::PrincipalExpired) {
    PrincipalExpiredWebhookEvent ev;
    ev.delivery_id = delivery_id;
    if (auto it = parsed.find("principal_ids"); it != parsed.end() && it->is_array()) {
      for (const auto& item : *it) {
        if (item.is_string()) {
          ev.principal_ids.push_back(item.get<std::string>());
        }
      }
    }

    WebhookEvent out;
    out.type = WebhookEventType::PrincipalExpired;
    out.delivery_id = delivery_id;
    out.expired = std::move(ev);
    return out;
  }

  auto pid_it = parsed.find("principal_id");
  auto prov_it = parsed.find("provider");
  auto uid_it = parsed.find("provider_user_id");
  if (pid_it == parsed.end() || !pid_it->is_string() || pid_it->get<std::string>().empty() ||
      prov_it == parsed.end() || !prov_it->is_string() || prov_it->get<std::string>().empty() ||
      uid_it == parsed.end() || !uid_it->is_string() || uid_it->get<std::string>().empty()) {
    throw AnonSessionError(
        400, "invalid_webhook_payload", "Malformed " + event_type + " webhook payload");
  }

  const std::string principal_id = pid_it->get<std::string>();
  const std::string provider = prov_it->get<std::string>();
  const std::string provider_user_id = uid_it->get<std::string>();

  std::string context_json = "{}";
  if (auto ctx_it = parsed.find("context_json"); ctx_it != parsed.end() && ctx_it->is_string()) {
    context_json = ctx_it->get<std::string>();
  }

  std::optional<std::string> merged_from;
  if (auto mf_it = parsed.find("merged_from_principal_id");
      mf_it != parsed.end() && mf_it->is_string() && !mf_it->get<std::string>().empty()) {
    merged_from = mf_it->get<std::string>();
  }

  const bool should_write =
      parsed.contains("should_write_external_id") && parsed["should_write_external_id"].is_boolean()
          ? parsed["should_write_external_id"].get<bool>()
          : false;
  const bool idempotent_replay =
      parsed.contains("idempotent_replay") && parsed["idempotent_replay"].is_boolean()
          ? parsed["idempotent_replay"].get<bool>()
          : false;

  ClaimOutcome raw_outcome;
  raw_outcome.outcome = (*parsed_type == WebhookEventType::PrincipalMerged)
                            ? ClaimOutcomeKind::Merged
                            : ClaimOutcomeKind::Promoted;
  raw_outcome.principal_id = principal_id;
  raw_outcome.merged_from_principal_id = merged_from;
  raw_outcome.provider = provider;
  raw_outcome.provider_user_id = provider_user_id;
  raw_outcome.context_json = context_json;
  raw_outcome.should_write_external_id = should_write;
  raw_outcome.idempotent_replay = idempotent_replay;

  if (*parsed_type == WebhookEventType::PrincipalMerged) {
    if (!merged_from.has_value()) {
      throw AnonSessionError(
          400,
          "invalid_webhook_payload",
          "principal.merged payload missing merged_from_principal_id");
    }

    PrincipalMergedWebhookEvent ev;
    ev.delivery_id = delivery_id;
    ev.principal_id = principal_id;
    ev.merged_from_principal_id = *merged_from;
    ev.provider = provider;
    ev.user_id = provider_user_id;
    ev.context = parse_context_json(context_json);
    ev.raw = std::move(raw_outcome);

    WebhookEvent out;
    out.type = WebhookEventType::PrincipalMerged;
    out.delivery_id = delivery_id;
    out.merged = std::move(ev);
    return out;
  }

  PrincipalPromotedWebhookEvent ev;
  ev.delivery_id = delivery_id;
  ev.principal_id = principal_id;
  ev.provider = provider;
  ev.user_id = provider_user_id;
  ev.context = parse_context_json(context_json);
  ev.should_write_external_id = should_write;
  ev.raw = std::move(raw_outcome);

  WebhookEvent out;
  out.type = WebhookEventType::PrincipalPromoted;
  out.delivery_id = delivery_id;
  out.promoted = std::move(ev);
  return out;
}

WebhookEvent handle_webhook(
    const HttpHeaders& headers,
    std::string_view raw_body,
    const VerifyWebhookRequestOptions& opts,
    const WebhookHandlers& handlers) {
  WebhookEvent event = verify_webhook_request(headers, raw_body, opts);

  switch (event.type) {
    case WebhookEventType::PrincipalPromoted:
      if (handlers.on_promoted && event.promoted.has_value()) {
        handlers.on_promoted(*event.promoted);
      }
      break;
    case WebhookEventType::PrincipalMerged:
      if (handlers.on_merged && event.merged.has_value()) {
        handlers.on_merged(*event.merged);
      }
      break;
    case WebhookEventType::PrincipalExpired:
      if (handlers.on_expired && event.expired.has_value()) {
        handlers.on_expired(*event.expired);
      }
      break;
  }

  if (handlers.on_event) {
    handlers.on_event(event);
  }

  return event;
}

}  // namespace anonsession::webhook
