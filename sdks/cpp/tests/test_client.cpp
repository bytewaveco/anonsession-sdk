#include <openssl/evp.h>

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <mutex>
#include <thread>
#include <vector>

#include "test_harness.hpp"

using namespace anonsession;
using namespace anonsession::test;

namespace {

std::string sha256_hex(std::string_view input) {
  std::array<std::uint8_t, EVP_MAX_MD_SIZE> digest{};
  unsigned int len = 0;
  REQUIRE(EVP_Digest(input.data(), input.size(), digest.data(), &len, EVP_sha256(), nullptr) == 1);
  static constexpr char kHex[] = "0123456789abcdef";
  std::string out;
  out.reserve(len * 2);
  for (unsigned int i = 0; i < len; ++i) {
    out.push_back(kHex[(digest[i] >> 4) & 0x0f]);
    out.push_back(kHex[digest[i] & 0x0f]);
  }
  return out;
}

}  // namespace

TEST_CASE(single_flight_ensure_session_coalesces_concurrent_calls) {
  std::atomic<int> mint_calls{0};
  const std::int64_t exp = now_unix_sec() + 900;

  auto transport = std::make_shared<MockHttpTransport>([&](const HttpRequest& req) -> HttpResponse {
    if (req.url.ends_with("/v1/sessions")) {
      mint_calls.fetch_add(1);
      std::this_thread::sleep_for(std::chrono::milliseconds(40));
      return HttpResponse{
          .status = 200,
          .headers = {},
          .body = JsonValue{
              {"principal_id", "prn_single_flight"},
              {"access_token", "jwt_sf_1"},
              {"refresh_token", "asr_sf_1"},
              {"token_type", "Bearer"},
              {"expires_in", 900},
              {"expires_at", exp},
              {"alg", "ES256"},
              {"deduped", false},
          }.dump(),
      };
    }
    return HttpResponse{.status = 404, .headers = {}, .body = "{}"};
  });

  AnonSessionClient client({
      .base_url = "https://api.example.com",
      .publishable_key = "pk_test",
      .http_transport = transport,
  });

  std::vector<std::thread> threads;
  std::vector<std::string> results(8);
  for (int i = 0; i < 8; ++i) {
    threads.emplace_back([&, i]() {
      auto sess = client.ensure_session();
      results[static_cast<std::size_t>(i)] = sess.principal_id + ":" + sess.access_token;
    });
  }
  for (auto& t : threads) t.join();

  REQUIRE_EQ(mint_calls.load(), 1);
  for (const auto& r : results) {
    REQUIRE_EQ(r, "prn_single_flight:jwt_sf_1");
  }
}

TEST_CASE(refresh_identity_preservation_and_definitive_401_fallback) {
  auto storage = std::make_shared<MemoryStorage>();
  storage->set_item("anonsession.refresh_token", "asr_existing");
  const std::int64_t exp = now_unix_sec() + 900;

  // 1. Transient 503 must NOT clear storage or mint a replacement identity
  {
    std::atomic<int> mint_calls{0};
    auto transport = std::make_shared<MockHttpTransport>([&](const HttpRequest& req) -> HttpResponse {
      if (req.url.ends_with("/v1/sessions/refresh")) {
        return HttpResponse{
            .status = 503,
            .headers = {},
            .body = R"({"error":{"code":"service_unavailable","message":"Try again"}})",
        };
      }
      if (req.url.ends_with("/v1/sessions")) {
        mint_calls.fetch_add(1);
      }
      return HttpResponse{.status = 500, .headers = {}, .body = "{}"};
    });

    AnonSessionClient client({
        .base_url = "https://api.example.com",
        .publishable_key = "pk_test",
        .storage = storage,
        .http_transport = transport,
    });

    REQUIRE_ERROR(client.ensure_session(), 503, "service_unavailable");
    REQUIRE_EQ(mint_calls.load(), 0);
    REQUIRE_EQ(*storage->get_item("anonsession.refresh_token"), "asr_existing");
  }

  // 2. Transient 429 must NOT replace identity
  {
    auto transport = std::make_shared<MockHttpTransport>([&](const HttpRequest&) -> HttpResponse {
      return HttpResponse{
          .status = 429,
          .headers = {{"Retry-After", "10"}},
          .body = R"({"error":{"code":"rate_limited","message":"Slow down"}})",
      };
    });
    AnonSessionClient client({
        .base_url = "https://api.example.com",
        .publishable_key = "pk_test",
        .storage = storage,
        .http_transport = transport,
    });
    REQUIRE_ERROR(client.ensure_session(), 429, "rate_limited");
    REQUIRE_EQ(*storage->get_item("anonsession.refresh_token"), "asr_existing");
  }

  // 3. Definitive 401 refresh_token_expired clears old token and falls back to mint
  {
    auto transport = std::make_shared<MockHttpTransport>([&](const HttpRequest& req) -> HttpResponse {
      if (req.url.ends_with("/v1/sessions/refresh")) {
        return HttpResponse{
            .status = 401,
            .headers = {},
            .body = R"({"error":{"code":"refresh_token_expired","message":"Expired"}})",
        };
      }
      if (req.url.ends_with("/v1/sessions")) {
        return HttpResponse{
            .status = 200,
            .headers = {},
            .body = JsonValue{
                {"principal_id", "prn_new_after_401"},
                {"access_token", "jwt_new"},
                {"refresh_token", "asr_new"},
                {"token_type", "Bearer"},
                {"expires_in", 900},
                {"expires_at", exp},
                {"alg", "ES256"},
                {"deduped", false},
            }.dump(),
        };
      }
      return HttpResponse{.status = 404, .headers = {}, .body = "{}"};
    });

    AnonSessionClient client({
        .base_url = "https://api.example.com",
        .publishable_key = "pk_test",
        .storage = storage,
        .http_transport = transport,
    });

    auto sess = client.ensure_session();
    REQUIRE_EQ(sess.principal_id, "prn_new_after_401");
    REQUIRE_EQ(*storage->get_item("anonsession.refresh_token"), "asr_new");
  }
}

TEST_CASE(generation_guards_reset_revoke_and_hydrate_principal_switch) {
  auto storage = std::make_shared<MemoryStorage>();
  const std::int64_t exp = now_unix_sec() + 900;

  std::mutex gate_mu;
  std::condition_variable gate_cv;
  bool started_mint = false;
  bool release_mint = false;

  auto transport = std::make_shared<MockHttpTransport>([&](const HttpRequest& req) -> HttpResponse {
    if (req.url.ends_with("/v1/sessions")) {
      {
        std::lock_guard<std::mutex> lock(gate_mu);
        started_mint = true;
      }
      gate_cv.notify_all();
      {
        std::unique_lock<std::mutex> lock(gate_mu);
        gate_cv.wait(lock, [&]() { return release_mint; });
      }
      return HttpResponse{
          .status = 200,
          .headers = {},
          .body = JsonValue{
              {"principal_id", "prn_stale_inflight"},
              {"access_token", "jwt_stale"},
              {"refresh_token", "asr_stale"},
              {"token_type", "Bearer"},
              {"expires_in", 900},
              {"expires_at", exp},
              {"alg", "ES256"},
              {"deduped", false},
          }.dump(),
      };
    }
    if (req.url.ends_with("/v1/sessions/revoke")) {
      return HttpResponse{.status = 200, .headers = {}, .body = "{}"};
    }
    return HttpResponse{.status = 404, .headers = {}, .body = "{}"};
  });

  AnonSessionClient client({
      .base_url = "https://api.example.com",
      .publishable_key = "pk_test",
      .storage = storage,
      .http_transport = transport,
  });

  // Start ensure_session in background, then call reset() before mint completes
  std::thread t([&]() { (void)client.ensure_session(); });

  {
    std::unique_lock<std::mutex> lock(gate_mu);
    gate_cv.wait(lock, [&]() { return started_mint; });
  }

  client.reset();

  {
    std::lock_guard<std::mutex> lock(gate_mu);
    release_mint = true;
  }
  gate_cv.notify_all();
  t.join();

  // Stale in-flight mint must NOT have overwritten reset state or storage!
  REQUIRE(!client.principal_id().has_value());
  REQUIRE(!storage->get_item("anonsession.refresh_token").has_value());

  // Hydrate principal A with refresh token, then switch to principal B without refresh token -> clears A's refresh token!
  client.hydrate("prn_A", "jwt_A", "asr_A", exp);
  REQUIRE_EQ(*storage->get_item("anonsession.refresh_token"), "asr_A");
  client.hydrate("prn_B", "jwt_B", std::nullopt, exp);
  REQUIRE_EQ(*client.principal_id(), "prn_B");
  REQUIRE(!storage->get_item("anonsession.refresh_token").has_value());

  // Revoke clears local credentials
  client.hydrate("prn_C", "jwt_C", "asr_C", exp);
  client.revoke();
  REQUIRE(!client.principal_id().has_value());
  REQUIRE(!storage->get_item("anonsession.refresh_token").has_value());
}

TEST_CASE(auto_pow_turnstile_and_mint_endpoint) {
  const std::int64_t exp = now_unix_sec() + 900;

  // 1. Auto-PoW solves challenge automatically on 403 pow_required
  {
    int session_attempts = 0;
    auto transport = std::make_shared<MockHttpTransport>([&](const HttpRequest& req) -> HttpResponse {
      if (req.url.ends_with("/v1/sessions")) {
        ++session_attempts;
        if (session_attempts == 1) {
          return HttpResponse{
              .status = 403,
              .headers = {},
              .body = R"({"error":{"code":"pow_required","message":"Solve PoW"}})",
          };
        }
        auto body = JsonValue::parse(req.body);
        REQUIRE_EQ(body["pow_challenge"].get<std::string>(), "auto-pow-ch");
        const std::string nonce = body["pow_nonce"].get<std::string>();
        REQUIRE(!nonce.empty());
        // Verify solution actually satisfies difficulty 8
        const std::string preimage = "auto-pow-ch:" + nonce;
        std::array<std::uint8_t, EVP_MAX_MD_SIZE> digest{};
        unsigned int dlen = 0;
        REQUIRE(EVP_Digest(preimage.data(), preimage.size(), digest.data(), &dlen, EVP_sha256(), nullptr) == 1);
        REQUIRE(pow::count_leading_zero_bits(std::span<const std::uint8_t>(digest.data(), dlen)) >= 8);

        return HttpResponse{
            .status = 200,
            .headers = {},
            .body = JsonValue{
                {"principal_id", "prn_pow_ok"},
                {"access_token", "jwt_pow"},
                {"refresh_token", "asr_pow"},
                {"token_type", "Bearer"},
                {"expires_in", 900},
                {"expires_at", exp},
                {"alg", "ES256"},
                {"deduped", false},
            }.dump(),
        };
      }
      if (req.url.ends_with("/v1/challenges/pow")) {
        return HttpResponse{
            .status = 200,
            .headers = {},
            .body = JsonValue{
                {"challenge", "auto-pow-ch"},
                {"difficulty", 8},
                {"algorithm", "sha256-leading-zero-bits"},
                {"expires_at", exp},
            }.dump(),
        };
      }
      return HttpResponse{.status = 404, .headers = {}, .body = "{}"};
    });

    AnonSessionClient client({
        .base_url = "https://api.example.com",
        .publishable_key = "pk_test",
        .auto_pow = true,
        .http_transport = transport,
    });
    auto sess = client.ensure_session();
    REQUIRE_EQ(sess.principal_id, "prn_pow_ok");
    REQUIRE_EQ(session_attempts, 2);
  }

  // 2. Turnstile token sent and prevents auto-PoW retry
  {
    auto transport = std::make_shared<MockHttpTransport>([&](const HttpRequest& req) -> HttpResponse {
      auto body = JsonValue::parse(req.body);
      REQUIRE_EQ(body["turnstile_token"].get<std::string>(), "cf-turnstile-xyz");
      return HttpResponse{
          .status = 403,
          .headers = {},
          .body = R"({"error":{"code":"challenge_required","message":"Turnstile failed"}})",
      };
    });
    AnonSessionClient client({
        .base_url = "https://api.example.com",
        .publishable_key = "pk_test",
        .get_turnstile_token = []() -> std::optional<std::string> { return "cf-turnstile-xyz"; },
        .auto_pow = true,
        .http_transport = transport,
    });
    REQUIRE_ERROR(client.ensure_session(), 403, "challenge_required");
    REQUIRE_EQ(transport->request_count(), 1U);
  }

  // 3. mint_endpoint proxy posts without pk_ Authorization header
  {
    auto transport = std::make_shared<MockHttpTransport>([&](const HttpRequest& req) -> HttpResponse {
      REQUIRE_EQ(req.url, "https://app.example.com/api/anon/mint");
      REQUIRE(!get_header(req.headers, "Authorization").has_value());
      return HttpResponse{
          .status = 200,
          .headers = {},
          .body = JsonValue{
              {"principal_id", "prn_proxy"},
              {"access_token", "jwt_proxy"},
              {"refresh_token", "asr_proxy"},
              {"token_type", "Bearer"},
              {"expires_in", 900},
              {"expires_at", exp},
              {"alg", "ES256"},
              {"deduped", true},
          }.dump(),
      };
    });
    AnonSessionClient client({
        .base_url = "https://api.example.com",
        .publishable_key = "pk_test",
        .mint_endpoint = "https://app.example.com/api/anon/mint",
        .http_transport = transport,
    });
    auto sess = client.ensure_session();
    REQUIRE_EQ(sess.principal_id, "prn_proxy");
  }
}

TEST_CASE(cookie_transport_persistence_and_pkce_handoff_terminal_claimed_state) {
  const std::int64_t exp = now_unix_sec() + 900;

  // 1. Cookie transport persists as_refresh in isolated jar and never puts refresh_token in JSON
  {
    auto transport = std::make_shared<MockHttpTransport>([&](const HttpRequest& req) -> HttpResponse {
      if (req.url.ends_with("/v1/sessions/refresh")) {
        auto cookie = get_header(req.headers, "Cookie");
        if (!cookie.has_value()) {
          return HttpResponse{
              .status = 401,
              .headers = {},
              .body = R"({"error":{"code":"missing_refresh_token","message":"No cookie"}})",
          };
        }
        auto body = JsonValue::parse(req.body);
        REQUIRE(!body.contains("refresh_token"));
        REQUIRE_EQ(*cookie, "as_refresh=asr_jar_v1");
        return HttpResponse{
            .status = 200,
            .headers = {{"Set-Cookie", "as_refresh=asr_jar_v2; Path=/; HttpOnly"}},
            .body = JsonValue{
                {"principal_id", "prn_cookie"},
                {"access_token", "jwt_cookie_2"},
                {"refresh_token", nullptr},
                {"token_type", "Bearer"},
                {"expires_in", 900},
                {"expires_at", exp},
                {"alg", "ES256"},
            }.dump(),
        };
      }
      if (req.url.ends_with("/v1/sessions")) {
        return HttpResponse{
            .status = 200,
            .headers = {{"Set-Cookie", "as_refresh=asr_jar_v1; Path=/; HttpOnly"}},
            .body = JsonValue{
                {"principal_id", "prn_cookie"},
                {"access_token", "jwt_cookie_1"},
                {"refresh_token", nullptr},
                {"token_type", "Bearer"},
                {"expires_in", 900},
                {"expires_at", exp},
                {"alg", "ES256"},
                {"deduped", false},
            }.dump(),
        };
      }
      return HttpResponse{.status = 404, .headers = {}, .body = "{}"};
    });

    AnonSessionClient client({
        .base_url = "https://api.example.com",
        .publishable_key = "pk_test",
        .transport = SessionTransport::Cookie,
        .http_transport = transport,
    });
    auto s1 = client.ensure_session();
    REQUIRE_EQ(s1.principal_id, "prn_cookie");
    auto s2 = client.refresh();
    REQUIRE_EQ(s2.access_token, "jwt_cookie_2");
  }

  // 2. PKCE handoff + terminal claimed state
  {
    std::string recorded_challenge;
    int poll_count = 0;
    auto storage = std::make_shared<MemoryStorage>();

    auto transport = std::make_shared<MockHttpTransport>([&](const HttpRequest& req) -> HttpResponse {
      if (req.url.ends_with("/v1/sessions")) {
        return HttpResponse{
            .status = 200,
            .headers = {},
            .body = JsonValue{
                {"principal_id", "prn_guest_pkce"},
                {"access_token", "jwt_guest"},
                {"refresh_token", "asr_guest"},
                {"token_type", "Bearer"},
                {"expires_in", 900},
                {"expires_at", exp},
                {"alg", "ES256"},
                {"deduped", false},
            }.dump(),
        };
      }
      if (req.url.ends_with("/v1/claims/handoff")) {
        auto body = JsonValue::parse(req.body);
        recorded_challenge = body["code_challenge"].get<std::string>();
        REQUIRE_EQ(recorded_challenge.size(), 64U);
        REQUIRE_EQ(body["refresh_token"].get<std::string>(), "asr_guest");
        return HttpResponse{
            .status = 200,
            .headers = {},
            .body = JsonValue{
                {"handoff_id", "clm_h1"},
                {"claim_code", "ABCD-1234"},
                {"expires_at", exp},
            }.dump(),
        };
      }
      if (req.url.ends_with("/v1/claims/handoff/poll")) {
        ++poll_count;
        auto body = JsonValue::parse(req.body);
        REQUIRE_EQ(body["handoff_id"].get<std::string>(), "clm_h1");
        REQUIRE_EQ(sha256_hex(body["handoff_secret"].get<std::string>()), recorded_challenge);
        if (poll_count == 1) {
          return HttpResponse{
              .status = 200,
              .headers = {},
              .body = JsonValue{{"status", "pending"}, {"claim", nullptr}}.dump(),
          };
        }
        return HttpResponse{
            .status = 200,
            .headers = {},
            .body = JsonValue{
                {"status", "redeemed"},
                {"claim",
                 {
                     {"outcome", "promoted"},
                     {"principal_id", "prn_guest_pkce"},
                     {"merged_from_principal_id", nullptr},
                     {"provider", "workos"},
                     {"provider_user_id", "usr_1"},
                     {"context_json", "{}"},
                     {"should_write_external_id", true},
                     {"idempotent_replay", false},
                 }},
            }.dump(),
        };
      }
      return HttpResponse{.status = 404, .headers = {}, .body = "{}"};
    });

    AnonSessionClient client({
        .base_url = "https://api.example.com",
        .publishable_key = "pk_test",
        .storage = storage,
        .http_transport = transport,
    });

    auto handoff = client.start_handoff();
    REQUIRE_EQ(handoff.handoff_id, "clm_h1");
    REQUIRE_EQ(handoff.claim_code, "ABCD-1234");
    REQUIRE_EQ(sha256_hex(handoff.handoff_secret), recorded_challenge);

    auto outcome = client.wait_for_handoff(handoff, {.interval_ms = 5});
    REQUIRE(outcome.has_value());
    REQUIRE_EQ(outcome->outcome, ClaimOutcomeKind::Promoted);
    REQUIRE(client.is_claimed());
    REQUIRE(client.claim_outcome().has_value());
    REQUIRE(!storage->get_item("anonsession.refresh_token").has_value());

    // Terminal claimed state blocks ensure_session and refresh until reset()
    REQUIRE_ERROR(client.ensure_session(), 409, "session_already_claimed");
    REQUIRE_ERROR(client.refresh(), 409, "session_already_claimed");

    client.reset();
    REQUIRE(!client.is_claimed());
    REQUIRE(!client.claim_outcome().has_value());
  }
}

int main() {
  return anonsession::test::run_all_tests("client");
}
