#include "anonsession/client.hpp"

#include <openssl/evp.h>
#include <openssl/rand.h>

#include <array>
#include <chrono>
#include <thread>
#include <utility>

#include "anonsession/error.hpp"
#include "anonsession/policy.hpp"
#include "anonsession/pow.hpp"

namespace anonsession {

namespace {

std::int64_t current_unix_seconds() noexcept {
  return std::chrono::duration_cast<std::chrono::seconds>(
             std::chrono::system_clock::now().time_since_epoch())
      .count();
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

struct PkcePair {
  std::string secret;
  std::string challenge_hex;
};

PkcePair generate_pkce_pair() {
  std::array<std::uint8_t, 32> raw{};
  if (RAND_bytes(raw.data(), static_cast<int>(raw.size())) != 1) {
    throw AnonSessionError(500, "rng_error", "Failed to generate PKCE secret with OpenSSL RAND_bytes");
  }
  std::string secret = bytes_to_lower_hex(raw.data(), raw.size());

  std::array<std::uint8_t, EVP_MAX_MD_SIZE> digest{};
  unsigned int digest_len = 0;
  if (EVP_Digest(secret.data(), secret.size(), digest.data(), &digest_len, EVP_sha256(), nullptr) !=
      1) {
    throw AnonSessionError(500, "crypto_error", "Failed to compute SHA-256 PKCE code challenge");
  }
  return {std::move(secret), bytes_to_lower_hex(digest.data(), digest_len)};
}

AnonSessionError already_claimed_error() {
  return AnonSessionError(
      409,
      "session_already_claimed",
      "Anonymous session has already been claimed; authenticate with your full account provider or call reset()");
}

AnonSessionError stale_operation_error() {
  return AnonSessionError(
      409,
      "stale_session_operation",
      "Session state changed before this operation could complete");
}

}  // namespace

std::optional<std::string> MemoryStorage::get_item(const std::string& key) {
  std::lock_guard<std::mutex> lock(mutex_);
  auto it = values_.find(key);
  if (it == values_.end()) {
    return std::nullopt;
  }
  return it->second;
}

void MemoryStorage::set_item(const std::string& key, const std::string& value) {
  std::lock_guard<std::mutex> lock(mutex_);
  values_[key] = value;
}

void MemoryStorage::remove_item(const std::string& key) {
  std::lock_guard<std::mutex> lock(mutex_);
  values_.erase(key);
}

AnonSessionClient::AnonSessionClient(ClientOptions opts)
    : http_(AnonHttpClientOptions{
          .base_url = std::move(opts.base_url),
          .api_key = std::move(opts.publishable_key),
          .transport = std::move(opts.http_transport),
          .persist_cookies = false,
      }),
      transport_(opts.transport),
      storage_(opts.storage ? std::move(opts.storage) : std::make_shared<MemoryStorage>()),
      storage_key_(opts.storage_key.empty() ? "anonsession.refresh_token"
                                            : std::move(opts.storage_key)),
      refresh_leeway_seconds_(opts.refresh_leeway_seconds == 0 ? 45 : opts.refresh_leeway_seconds),
      get_turnstile_token_(std::move(opts.get_turnstile_token)),
      auto_pow_(opts.auto_pow),
      mint_endpoint_(std::move(opts.mint_endpoint)),
      session_type_(opts.session_type) {}

HttpHeaders AnonSessionClient::build_cookie_headers(
    const std::optional<std::string>& cookie_token) const {
  if (transport_ == SessionTransport::Cookie && cookie_token.has_value() && !cookie_token->empty()) {
    return {{"Cookie", "as_refresh=" + *cookie_token}};
  }
  return {};
}

std::optional<std::string> AnonSessionClient::principal_id() const {
  std::lock_guard<std::mutex> lock(mutex_);
  return principal_id_;
}

bool AnonSessionClient::is_claimed() const {
  std::lock_guard<std::mutex> lock(mutex_);
  return claimed_;
}

std::optional<ClaimOutcome> AnonSessionClient::claim_outcome() const {
  std::lock_guard<std::mutex> lock(mutex_);
  return claim_outcome_;
}

void AnonSessionClient::reset() {
  std::lock_guard<std::mutex> lock(mutex_);
  ++generation_;
  handoff_generations_.clear();
  principal_id_.reset();
  access_token_.reset();
  expires_at_ = 0;
  cookie_refresh_token_.reset();
  claimed_ = false;
  claim_outcome_.reset();
  inflight_.reset();

  if (transport_ == SessionTransport::Bearer) {
    storage_->remove_item(storage_key_);
  }
}

PowChallengeResponse AnonSessionClient::request_pow_challenge() {
  auto res = http_.request_json("POST", "/v1/challenges/pow");
  return parse_pow_challenge_response(res.data);
}

void AnonSessionClient::hydrate(
    std::string principal_id,
    std::string access_token,
    std::optional<std::string> refresh_token,
    std::int64_t expires_at) {
  std::lock_guard<std::mutex> lock(mutex_);
  const bool same_principal =
      principal_id_.has_value() && !principal_id_->empty() && *principal_id_ == principal_id;
  ++generation_;
  handoff_generations_.clear();
  inflight_.reset();
  principal_id_ = std::move(principal_id);
  access_token_ = std::move(access_token);
  expires_at_ = expires_at;
  claimed_ = false;
  claim_outcome_.reset();

  if (transport_ == SessionTransport::Bearer) {
    if (refresh_token.has_value() && !refresh_token->empty()) {
      storage_->set_item(storage_key_, *refresh_token);
    } else if (!same_principal) {
      storage_->remove_item(storage_key_);
    }
  } else if (!same_principal) {
    cookie_refresh_token_.reset();
  }
}

void AnonSessionClient::commit_if_current(
    std::uint64_t start_gen,
    const std::string& principal_id,
    const std::string& access_token,
    const std::optional<std::string>& refresh_token,
    std::int64_t expires_at,
    const SetCookieUpdate& cookie_update) {
  std::lock_guard<std::mutex> lock(mutex_);
  if (claimed_) {
    throw already_claimed_error();
  }
  if (generation_ != start_gen) {
    return;
  }
  const bool principal_changed =
      principal_id_.has_value() && !principal_id_->empty() && *principal_id_ != principal_id;
  if (principal_changed) {
    ++generation_;
    handoff_generations_.clear();
  }
  principal_id_ = principal_id;
  access_token_ = access_token;
  expires_at_ = expires_at;

  if (transport_ == SessionTransport::Bearer) {
    if (refresh_token.has_value() && !refresh_token->empty()) {
      storage_->set_item(storage_key_, *refresh_token);
    } else if (principal_changed) {
      storage_->remove_item(storage_key_);
    }
  } else if (transport_ == SessionTransport::Cookie) {
    if (cookie_update.action == SetCookieUpdate::Action::Set && cookie_update.value.has_value()) {
      cookie_refresh_token_ = *cookie_update.value;
    } else if (cookie_update.action == SetCookieUpdate::Action::Delete) {
      cookie_refresh_token_.reset();
    } else if (principal_changed) {
      cookie_refresh_token_.reset();
    }
  }
}

AnonSessionClient::MintOutcome AnonSessionClient::mint_fresh_session(
    const std::optional<std::string>& cookie_token) {
  const HttpHeaders cookie_headers = build_cookie_headers(cookie_token);

  if (mint_endpoint_.has_value() && !mint_endpoint_->empty()) {
    HttpRequest req;
    req.method = "POST";
    req.url = *mint_endpoint_;
    req.headers = cookie_headers;
    req.headers.emplace_back("Content-Type", "application/json");
    req.headers.emplace_back("Accept", "application/json");
    JsonValue endpoint_body = {{"transport", to_string(transport_)}};
    if (session_type_.has_value()) {
      endpoint_body["session_type"] = to_string(*session_type_);
    }
    req.body = endpoint_body.dump();

    HttpResponse res = http_.send_raw(std::move(req));
    if (res.status < 200 || res.status >= 300) {
      throw AnonSessionError(
          res.status,
          "mint_endpoint_" + std::to_string(res.status),
          res.body.empty() ? ("mintEndpoint failed (" + std::to_string(res.status) + ")")
                           : res.body,
          get_header(res.headers, "x-request-id"));
    }

    auto parsed = JsonValue::parse(res.body, nullptr, false);
    if (parsed.is_discarded()) {
      throw AnonSessionError(502, "invalid_response", "Invalid mintEndpoint JSON");
    }
    SetCookieUpdate cookie_update;
    if (transport_ == SessionTransport::Cookie) {
      cookie_update = extract_set_cookie_from_headers(res.headers, "as_refresh");
    }
    return MintOutcome{
        .session = parse_mint_session_response(parsed),
        .cookie_update = std::move(cookie_update),
    };
  }

  std::optional<std::string> turnstile_token;
  if (get_turnstile_token_) {
    turnstile_token = get_turnstile_token_();
  }

  JsonValue body = {{"transport", to_string(transport_)}};
  const bool has_turnstile = turnstile_token.has_value() && !turnstile_token->empty();
  if (has_turnstile) {
    body["turnstile_token"] = *turnstile_token;
  }
  if (session_type_.has_value()) {
    body["session_type"] = to_string(*session_type_);
  }

  try {
    auto res = http_.request_json("POST", "/v1/sessions", body, cookie_headers);
    SetCookieUpdate cookie_update =
        transport_ == SessionTransport::Cookie ? std::move(res.refresh_cookie) : SetCookieUpdate{};
    return MintOutcome{
        .session = parse_mint_session_response(res.data),
        .cookie_update = std::move(cookie_update),
    };
  } catch (const AnonSessionError& err) {
    if (policy::should_retry_with_pow(policy::AutoPowRetryContext{
            .auto_pow = auto_pow_,
            .has_turnstile_token = has_turnstile,
            .status = err.status(),
            .error_code = err.code(),
        })) {
      const auto challenge = request_pow_challenge();
      const std::string nonce = pow::solve_pow_challenge(challenge.challenge, challenge.difficulty);
      JsonValue retry_body = {
          {"transport", to_string(transport_)},
          {"pow_challenge", challenge.challenge},
          {"pow_nonce", nonce},
      };
      if (session_type_.has_value()) {
        retry_body["session_type"] = to_string(*session_type_);
      }
      auto retry_res = http_.request_json("POST", "/v1/sessions", retry_body, cookie_headers);
      SetCookieUpdate cookie_update = transport_ == SessionTransport::Cookie
                                          ? std::move(retry_res.refresh_cookie)
                                          : SetCookieUpdate{};
      return MintOutcome{
          .session = parse_mint_session_response(retry_res.data),
          .cookie_update = std::move(cookie_update),
      };
    }
    throw;
  }
}

ActiveAnonSession AnonSessionClient::ensure_session() {
  std::shared_ptr<InflightSession> flight;
  std::uint64_t start_gen = 0;
  bool is_leader = false;

  {
    std::lock_guard<std::mutex> lock(mutex_);
    if (claimed_) {
      throw already_claimed_error();
    }

    const bool has_token = access_token_.has_value() && !access_token_->empty() &&
                           principal_id_.has_value() && !principal_id_->empty();
    if (!policy::should_refresh_access_token(
            has_token, expires_at_, current_unix_seconds(), refresh_leeway_seconds_)) {
      return ActiveAnonSession{
          .principal_id = *principal_id_,
          .access_token = *access_token_,
          .expires_at = expires_at_,
      };
    }

    if (inflight_) {
      flight = inflight_;
    } else {
      start_gen = generation_;
      flight = std::make_shared<InflightSession>();
      inflight_ = flight;
      is_leader = true;
    }
  }

  if (!is_leader) {
    std::unique_lock<std::mutex> flight_lock(flight->mutex);
    flight->cv.wait(flight_lock, [&]() { return flight->done; });
    if (flight->error) {
      std::rethrow_exception(flight->error);
    }
    return flight->session;
  }

  ActiveAnonSession acquired;
  std::exception_ptr err;
  try {
    acquired = acquire_session(start_gen);
  } catch (...) {
    err = std::current_exception();
  }

  {
    std::lock_guard<std::mutex> lock(mutex_);
    if (inflight_ == flight) {
      inflight_.reset();
    }
  }

  {
    std::lock_guard<std::mutex> flight_lock(flight->mutex);
    flight->session = acquired;
    flight->error = err;
    flight->done = true;
  }
  flight->cv.notify_all();

  if (err) {
    std::rethrow_exception(err);
  }
  return acquired;
}

AnonSessionClient::GenerationCredentials AnonSessionClient::snapshot_credentials_for_generation(
    std::uint64_t start_gen) {
  GenerationCredentials creds;
  {
    std::lock_guard<std::mutex> lock(mutex_);
    if (claimed_) {
      throw already_claimed_error();
    }
    if (generation_ != start_gen) {
      throw stale_operation_error();
    }
    if (transport_ == SessionTransport::Cookie) {
      creds.cookie_token = cookie_refresh_token_;
      return creds;
    }
  }

  creds.refresh_token = storage_->get_item(storage_key_);

  {
    std::lock_guard<std::mutex> lock(mutex_);
    if (claimed_) {
      throw already_claimed_error();
    }
    if (generation_ != start_gen) {
      throw stale_operation_error();
    }
  }
  return creds;
}

ActiveAnonSession AnonSessionClient::acquire_session(std::uint64_t start_gen) {
  auto creds = snapshot_credentials_for_generation(start_gen);
  std::optional<std::string> cookie_token = std::move(creds.cookie_token);

  if (transport_ == SessionTransport::Cookie ||
      (creds.refresh_token.has_value() && !creds.refresh_token->empty())) {
    try {
      const auto refreshed = refresh_for_generation(start_gen);
      return ActiveAnonSession{
          .principal_id = refreshed.principal_id,
          .access_token = refreshed.access_token,
          .expires_at = refreshed.expires_at,
      };
    } catch (const AnonSessionError& err) {
      if (!policy::is_definitive_refresh_auth_error(err.status(), err.code())) {
        throw;
      }

      {
        std::lock_guard<std::mutex> lock(mutex_);
        if (claimed_) {
          throw already_claimed_error();
        }
        if (generation_ != start_gen) {
          throw stale_operation_error();
        }
        if (transport_ == SessionTransport::Bearer) {
          storage_->remove_item(storage_key_);
        } else {
          cookie_refresh_token_.reset();
        }
      }
      cookie_token.reset();
    }
  }

  {
    std::lock_guard<std::mutex> lock(mutex_);
    if (claimed_) {
      throw already_claimed_error();
    }
    if (generation_ != start_gen) {
      throw stale_operation_error();
    }
  }

  const auto minted = mint_fresh_session(cookie_token);
  commit_if_current(
      start_gen,
      minted.session.principal_id,
      minted.session.access_token,
      minted.session.refresh_token,
      minted.session.expires_at,
      minted.cookie_update);
  return ActiveAnonSession{
      .principal_id = minted.session.principal_id,
      .access_token = minted.session.access_token,
      .expires_at = minted.session.expires_at,
  };
}

std::string AnonSessionClient::get_access_token() {
  return ensure_session().access_token;
}

RefreshSessionResponse AnonSessionClient::refresh() {
  std::uint64_t start_gen = 0;
  {
    std::lock_guard<std::mutex> lock(mutex_);
    if (claimed_) {
      throw already_claimed_error();
    }
    start_gen = generation_;
  }
  return refresh_for_generation(start_gen);
}

RefreshSessionResponse AnonSessionClient::refresh_for_generation(std::uint64_t start_gen) {
  const auto creds = snapshot_credentials_for_generation(start_gen);

  JsonValue body = {{"transport", to_string(transport_)}};
  if (transport_ == SessionTransport::Bearer && creds.refresh_token.has_value() &&
      !creds.refresh_token->empty()) {
    body["refresh_token"] = *creds.refresh_token;
  }

  auto res = http_.request_json(
      "POST", "/v1/sessions/refresh", body, build_cookie_headers(creds.cookie_token));
  auto out = parse_refresh_session_response(res.data);
  SetCookieUpdate cookie_update =
      transport_ == SessionTransport::Cookie ? std::move(res.refresh_cookie) : SetCookieUpdate{};
  commit_if_current(
      start_gen,
      out.principal_id,
      out.access_token,
      out.refresh_token,
      out.expires_at,
      cookie_update);
  return out;
}

void AnonSessionClient::revoke() {
  std::optional<std::string> stored_refresh;
  std::optional<std::string> cookie_token;
  {
    std::lock_guard<std::mutex> lock(mutex_);
    if (transport_ == SessionTransport::Bearer) {
      stored_refresh = storage_->get_item(storage_key_);
    } else {
      cookie_token = cookie_refresh_token_;
    }
    ++generation_;
    handoff_generations_.clear();
    inflight_.reset();
    principal_id_.reset();
    access_token_.reset();
    expires_at_ = 0;
    cookie_refresh_token_.reset();
    if (transport_ == SessionTransport::Bearer) {
      storage_->remove_item(storage_key_);
    }
  }

  JsonValue body = JsonValue::object();
  if (transport_ == SessionTransport::Bearer && stored_refresh.has_value() &&
      !stored_refresh->empty()) {
    body["refresh_token"] = *stored_refresh;
  }

  (void)http_.request_empty(
      "POST", "/v1/sessions/revoke", body, build_cookie_headers(cookie_token));
}

RedirectClaimStarted AnonSessionClient::start_redirect_upgrade() {
  (void)ensure_session();
  std::optional<std::string> stored_refresh;
  std::optional<std::string> cookie_token;
  {
    std::lock_guard<std::mutex> lock(mutex_);
    if (transport_ == SessionTransport::Bearer) {
      stored_refresh = storage_->get_item(storage_key_);
    } else {
      cookie_token = cookie_refresh_token_;
    }
  }

  JsonValue body = JsonValue::object();
  if (transport_ == SessionTransport::Bearer && stored_refresh.has_value() &&
      !stored_refresh->empty()) {
    body["refresh_token"] = *stored_refresh;
  }
  auto res =
      http_.request_json("POST", "/v1/claims/redirect", body, build_cookie_headers(cookie_token));
  return parse_redirect_claim_started(res.data);
}

ActiveHandoff AnonSessionClient::start_handoff() {
  (void)ensure_session();
  std::uint64_t start_gen = 0;
  std::optional<std::string> stored_refresh;
  std::optional<std::string> cookie_token;
  {
    std::lock_guard<std::mutex> lock(mutex_);
    start_gen = generation_;
    if (transport_ == SessionTransport::Bearer) {
      stored_refresh = storage_->get_item(storage_key_);
    } else {
      cookie_token = cookie_refresh_token_;
    }
  }

  auto pkce = generate_pkce_pair();
  JsonValue body = {{"code_challenge", pkce.challenge_hex}};
  if (transport_ == SessionTransport::Bearer && stored_refresh.has_value() &&
      !stored_refresh->empty()) {
    body["refresh_token"] = *stored_refresh;
  }

  auto res =
      http_.request_json("POST", "/v1/claims/handoff", body, build_cookie_headers(cookie_token));
  auto started = parse_handoff_claim_started(res.data);

  {
    std::lock_guard<std::mutex> lock(mutex_);
    if (generation_ == start_gen) {
      handoff_generations_[started.handoff_id] = start_gen;
    }
  }

  return ActiveHandoff{
      .handoff_id = std::move(started.handoff_id),
      .claim_code = std::move(started.claim_code),
      .handoff_secret = std::move(pkce.secret),
      .expires_at = started.expires_at,
  };
}

HandoffPollResponse AnonSessionClient::poll_handoff(const ActiveHandoff& handoff) {
  std::optional<std::uint64_t> expected_gen;
  {
    std::lock_guard<std::mutex> lock(mutex_);
    if (auto it = handoff_generations_.find(handoff.handoff_id);
        it != handoff_generations_.end()) {
      expected_gen = it->second;
    }
  }

  JsonValue body = {
      {"handoff_id", handoff.handoff_id},
      {"handoff_secret", handoff.handoff_secret},
  };
  auto res = http_.request_json("POST", "/v1/claims/handoff/poll", body);
  auto out = parse_handoff_poll_response(res.data);

  if (out.status == HandoffStatus::Redeemed && out.claim.has_value()) {
    std::lock_guard<std::mutex> lock(mutex_);
    if (expected_gen.has_value() && generation_ == *expected_gen) {
      ++generation_;
      handoff_generations_.clear();
      inflight_.reset();
      principal_id_ = out.claim->principal_id;
      access_token_.reset();
      expires_at_ = 0;
      claimed_ = true;
      claim_outcome_ = out.claim;
      cookie_refresh_token_.reset();
      if (transport_ == SessionTransport::Bearer) {
        storage_->remove_item(storage_key_);
      }
    }
  }

  return out;
}

std::optional<ClaimOutcome> AnonSessionClient::wait_for_handoff(
    const ActiveHandoff& handoff,
    const WaitForHandoffOptions& opts) {
  const std::int64_t interval_ms = opts.interval_ms > 0 ? opts.interval_ms : 1500;

  while (true) {
    if (opts.cancel != nullptr && opts.cancel->load(std::memory_order_relaxed)) {
      return std::nullopt;
    }

    const auto res = poll_handoff(handoff);
    if (res.status == HandoffStatus::Redeemed) {
      return res.claim;
    }
    if (res.status == HandoffStatus::Expired) {
      return std::nullopt;
    }

    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(interval_ms);
    while (std::chrono::steady_clock::now() < deadline) {
      if (opts.cancel != nullptr && opts.cancel->load(std::memory_order_relaxed)) {
        return std::nullopt;
      }
      const auto remaining = deadline - std::chrono::steady_clock::now();
      const auto step = std::min<std::chrono::steady_clock::duration>(
          remaining, std::chrono::milliseconds(25));
      if (step > std::chrono::steady_clock::duration::zero()) {
        std::this_thread::sleep_for(step);
      }
    }
  }
}

}  // namespace anonsession
