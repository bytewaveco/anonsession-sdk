#include "test_harness.hpp"

using namespace anonsession;
using namespace anonsession::webhook;
using namespace anonsession::test;

TEST_CASE(verify_webhook_signature_valid_and_invalid) {
  const std::string secret = "whsec_test_secret_123";
  const std::string body = R"({"principal_ids":["prn_1"]})";
  const std::int64_t ts = 1700000000;
  const std::string sig = sign_webhook_header(secret, ts, body);

  REQUIRE(verify_webhook_signature({
      .secret = secret,
      .header = sig,
      .raw_body = body,
      .tolerance_sec = 300,
      .now_sec = ts + 299,
  }));

  // Uppercase hex accepted
  std::string upper_sig = sig;
  for (std::size_t i = upper_sig.find("v1=") + 3; i < upper_sig.size(); ++i) {
    upper_sig[i] = static_cast<char>(std::toupper(static_cast<unsigned char>(upper_sig[i])));
  }
  REQUIRE(verify_webhook_signature({
      .secret = secret,
      .header = upper_sig,
      .raw_body = body,
      .tolerance_sec = 300,
      .now_sec = ts,
  }));

  // Outside replay window
  REQUIRE(!verify_webhook_signature({
      .secret = secret,
      .header = sig,
      .raw_body = body,
      .tolerance_sec = 300,
      .now_sec = ts + 301,
  }));

  // Wrong secret or tampered body
  REQUIRE(!verify_webhook_signature({
      .secret = "whsec_wrong",
      .header = sig,
      .raw_body = body,
      .now_sec = ts,
  }));
  REQUIRE(!verify_webhook_signature({
      .secret = secret,
      .header = sig,
      .raw_body = R"({"principal_ids":["prn_2"]})",
      .now_sec = ts,
  }));
  REQUIRE(!verify_webhook_signature({
      .secret = secret,
      .header = "v1=deadbeef",
      .raw_body = body,
      .now_sec = ts,
  }));
}

TEST_CASE(verify_and_handle_all_webhook_events) {
  const std::string secret = "whsec_dispatch_test";
  const std::int64_t ts = 1700001000;

  // 1. principal.promoted
  {
    const std::string body = JsonValue{
        {"principal_id", "prn_promoted"},
        {"provider", "workos"},
        {"provider_user_id", "user_1"},
        {"context_json", R"({"plan":"trial"})"},
        {"should_write_external_id", true},
    }.dump();
    HttpHeaders headers = {
        {"X-AnonSession-Signature", sign_webhook_header(secret, ts, body)},
        {"X-AnonSession-Event", "principal.promoted"},
        {"X-AnonSession-Delivery", "evt_001"},
    };

    bool promoted_called = false;
    bool catchall_called = false;
    auto ev = handle_webhook(
        headers,
        body,
        {.secret = secret, .now_sec = ts},
        WebhookHandlers{
            .on_promoted = [&](const PrincipalPromotedWebhookEvent& p) {
              promoted_called = true;
              REQUIRE_EQ(p.principal_id, "prn_promoted");
              REQUIRE_EQ(p.provider, "workos");
              REQUIRE_EQ(p.user_id, "user_1");
              REQUIRE(p.should_write_external_id);
              REQUIRE_EQ(p.context["plan"].get<std::string>(), "trial");
              REQUIRE(p.delivery_id.has_value());
              REQUIRE_EQ(*p.delivery_id, "evt_001");
            },
            .on_event = [&](const WebhookEvent& e) {
              REQUIRE(promoted_called);
              catchall_called = true;
              REQUIRE_EQ(e.type, WebhookEventType::PrincipalPromoted);
            },
        });
    REQUIRE(promoted_called);
    REQUIRE(catchall_called);
    REQUIRE(ev.promoted.has_value());
  }

  // 2. principal.merged
  {
    const std::string body = JsonValue{
        {"principal_id", "prn_surviving"},
        {"merged_from_principal_id", "prn_guest"},
        {"provider", "clerk"},
        {"provider_user_id", "usr_42"},
        {"context_json", R"({"cart":3})"},
    }.dump();
    HttpHeaders headers = {
        {"x-anonsession-signature", sign_webhook_header(secret, ts, body)},
        {"x-anonsession-event", "principal.merged"},
    };
    bool merged_called = false;
    auto ev = handle_webhook(
        headers,
        body,
        {.secret = secret, .now_sec = ts},
        WebhookHandlers{
            .on_merged = [&](const PrincipalMergedWebhookEvent& m) {
              merged_called = true;
              REQUIRE_EQ(m.principal_id, "prn_surviving");
              REQUIRE_EQ(m.merged_from_principal_id, "prn_guest");
              REQUIRE_EQ(m.context["cart"].get<int>(), 3);
            },
        });
    REQUIRE(merged_called);
    REQUIRE(ev.merged.has_value());
  }

  // 3. principal.expired
  {
    const std::string body = R"({"principal_ids":["prn_a","prn_b"]})";
    HttpHeaders headers = {
        {"X-AnonSession-Signature", sign_webhook_header(secret, ts, body)},
        {"X-AnonSession-Event", "principal.expired"},
    };
    bool expired_called = false;
    auto ev = handle_webhook(
        headers,
        body,
        {.secret = secret, .now_sec = ts},
        WebhookHandlers{
            .on_expired = [&](const PrincipalExpiredWebhookEvent& ex) {
              expired_called = true;
              REQUIRE_EQ(ex.principal_ids.size(), 2U);
              REQUIRE_EQ(ex.principal_ids[0], "prn_a");
              REQUIRE_EQ(ex.principal_ids[1], "prn_b");
            },
        });
    REQUIRE(expired_called);
    REQUIRE(ev.expired.has_value());
  }

  // 4. Error cases
  {
    const std::string body = R"({"principal_id":"prn_1","provider":"workos","provider_user_id":"u1"})";
    HttpHeaders bad_merged = {
        {"X-AnonSession-Signature", sign_webhook_header(secret, ts, body)},
        {"X-AnonSession-Event", "principal.merged"},
    };
    REQUIRE_ERROR(
        verify_webhook_request(bad_merged, body, {.secret = secret, .now_sec = ts}),
        400,
        "invalid_webhook_payload");

    HttpHeaders unknown_ev = {
        {"X-AnonSession-Signature", sign_webhook_header(secret, ts, body)},
        {"X-AnonSession-Event", "principal.unknown"},
    };
    REQUIRE_ERROR(
        verify_webhook_request(unknown_ev, body, {.secret = secret, .now_sec = ts}),
        400,
        "unknown_webhook_event");

    HttpHeaders bad_sig = {
        {"X-AnonSession-Signature", "t=1700001000,v1=0000"},
        {"X-AnonSession-Event", "principal.promoted"},
    };
    REQUIRE_ERROR(
        verify_webhook_request(bad_sig, body, {.secret = secret, .now_sec = ts}),
        401,
        "invalid_webhook_signature");
  }
}

int main() {
  return anonsession::test::run_all_tests("webhook");
}
