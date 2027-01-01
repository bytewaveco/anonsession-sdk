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

TEST_CASE(mint_endpoint_ignores_unrelated_cookies_and_guards_stale_cookie_race) {
  const std::int64_t exp = now_unix_sec() + 900;

  // 1. Custom mint_endpoint sets unrelated app_session/csrf cookies alongside as_refresh;
  //    API requests MUST only ever send as_refresh, and reset() clears it.
  {
    std::vector<std::optional<std::string>> api_cookies;
    auto transport = std::make_shared<MockHttpTransport>([&](const HttpRequest& req) -> HttpResponse {
      if (req.url == "https://app.example.com/api/anon/mint") {
        return HttpResponse{
            .status = 200,
            .headers =
                {
                    {"Set-Cookie", "app_session=secret_host_cookie; Path=/; HttpOnly"},
                    {"Set-Cookie", "csrf=tok_csrf_123; Path=/"},
                    {"Set-Cookie", "as_refresh=asr_from_proxy; Path=/; HttpOnly"},
                },
            .body = JsonValue{
                {"principal_id", "prn_proxy_ck"},
                {"access_token", "jwt_proxy_ck"},
                {"refresh_token", nullptr},
                {"token_type", "Bearer"},
                {"expires_in", 900},
                {"expires_at", exp},
                {"alg", "ES256"},
                {"deduped", false},
            }.dump(),
        };
      }
      if (req.url.ends_with("/v1/sessions/refresh")) {
        auto ck = get_header(req.headers, "Cookie");
        api_cookies.push_back(ck);
        if (!ck.has_value()) {
          return HttpResponse{
              .status = 401,
              .headers = {},
              .body = R"({"error":{"code":"missing_refresh_token","message":"Missing"}})",
          };
        }
        return HttpResponse{
            .status = 200,
            .headers = {{"Set-Cookie", "as_refresh=asr_rot_2; Path=/; HttpOnly"}},
            .body = JsonValue{
                {"principal_id", "prn_proxy_ck"},
                {"access_token", "jwt_ref_2"},
                {"refresh_token", nullptr},
                {"token_type", "Bearer"},
                {"expires_in", 900},
                {"expires_at", exp},
                {"alg", "ES256"},
            }.dump(),
        };
      }
      return HttpResponse{.status = 404, .headers = {}, .body = "{}"};
    });

    AnonSessionClient client({
        .base_url = "https://api.example.com",
        .publishable_key = "pk_test",
        .transport = SessionTransport::Cookie,
        .mint_endpoint = "https://app.example.com/api/anon/mint",
        .http_transport = transport,
    });

    auto s1 = client.ensure_session();
    REQUIRE_EQ(s1.principal_id, "prn_proxy_ck");

    auto ref = client.refresh();
    REQUIRE_EQ(ref.access_token, "jwt_ref_2");
    // api_cookies[0] was initial refresh (empty -> 401), api_cookies[1] was explicit refresh()
    REQUIRE_EQ(api_cookies.size(), 2U);
    REQUIRE(!api_cookies[0].has_value());
    REQUIRE(api_cookies[1].has_value());
    REQUIRE_EQ(*api_cookies[1], "as_refresh=asr_from_proxy");

    // Cookie-mode reset clears as_refresh
    client.reset();
    REQUIRE_ERROR(client.refresh(), 401, "missing_refresh_token");
    REQUIRE_EQ(api_cookies.size(), 3U);
    REQUIRE(!api_cookies[2].has_value());
  }

  // 2. Stale cookie-mode mint completing AFTER reset() MUST NOT populate cookie_refresh_token_
  {
    std::mutex gate_mu;
    std::condition_variable gate_cv;
    bool entered_mint = false;
    bool release_mint = false;
    std::optional<std::string> refresh_cookie_after_reset;

    auto transport = std::make_shared<MockHttpTransport>([&](const HttpRequest& req) -> HttpResponse {
      if (req.url.ends_with("/v1/sessions/refresh")) {
        auto ck = get_header(req.headers, "Cookie");
        refresh_cookie_after_reset = ck;
        return HttpResponse{
            .status = 401,
            .headers = {},
            .body = R"({"error":{"code":"missing_refresh_token","message":"No cookie"}})",
        };
      }
      if (req.url.ends_with("/v1/sessions")) {
        {
          std::lock_guard<std::mutex> lock(gate_mu);
          entered_mint = true;
        }
        gate_cv.notify_all();
        {
          std::unique_lock<std::mutex> lock(gate_mu);
          gate_cv.wait(lock, [&]() { return release_mint; });
        }
        return HttpResponse{
            .status = 200,
            .headers = {{"Set-Cookie", "as_refresh=asr_stale_cookie; Path=/; HttpOnly"}},
            .body = JsonValue{
                {"principal_id", "prn_stale_ck"},
                {"access_token", "jwt_stale_ck"},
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

    std::thread stale_t([&]() { (void)client.ensure_session(); });
    {
      std::unique_lock<std::mutex> lock(gate_mu);
      gate_cv.wait(lock, [&]() { return entered_mint; });
    }

    client.reset();
    {
      std::lock_guard<std::mutex> lock(gate_mu);
      release_mint = true;
    }
    gate_cv.notify_all();
    stale_t.join();

    REQUIRE(!client.principal_id().has_value());
    REQUIRE_ERROR(client.refresh(), 401, "missing_refresh_token");
    REQUIRE(!refresh_cookie_after_reset.has_value());
  }
}

TEST_CASE(cold_hydrate_initial_hydrate_revoke_detach_and_principal_change_handoff) {
  const std::int64_t exp = now_unix_sec() + 900;

  // 1. Cold hydrate without refresh_token clears prior persisted bearer refresh token;
  //    hydrating same principal without refresh_token preserves it.
  {
    auto storage = std::make_shared<MemoryStorage>();
    storage->set_item("anonsession.refresh_token", "asr_prior_cold");

    auto transport = std::make_shared<MockHttpTransport>(
        [](const HttpRequest&) -> HttpResponse { return {.status = 500, .headers = {}, .body = "{}"}; });

    AnonSessionClient client({
        .base_url = "https://api.example.com",
        .publishable_key = "pk_test",
        .storage = storage,
        .http_transport = transport,
    });

    client.hydrate("prn_cold_new", "jwt_cold", std::nullopt, exp);
    REQUIRE_EQ(*client.principal_id(), "prn_cold_new");
    REQUIRE(!storage->get_item("anonsession.refresh_token").has_value());

    client.hydrate("prn_same", "jwt_same_1", "asr_same", exp);
    REQUIRE_EQ(*storage->get_item("anonsession.refresh_token"), "asr_same");
    client.hydrate("prn_same", "jwt_same_2", std::nullopt, exp + 100);
    REQUIRE_EQ(*storage->get_item("anonsession.refresh_token"), "asr_same");
  }

  // 2. Initial hydrate invalidates in-flight mint AND post-revoke ensure_session does not join revoked flight
  {
    auto storage = std::make_shared<MemoryStorage>();
    std::mutex gate_mu;
    std::condition_variable gate_cv;
    int mint_n = 0;
    int entered_n = 0;
    bool gate_enabled = true;
    bool release_gate = false;

    auto transport = std::make_shared<MockHttpTransport>([&](const HttpRequest& req) -> HttpResponse {
      if (req.url.ends_with("/v1/sessions")) {
        int my_n = 0;
        bool should_wait = false;
        {
          std::lock_guard<std::mutex> lock(gate_mu);
          my_n = ++mint_n;
          should_wait = gate_enabled;
          if (should_wait) {
            entered_n = my_n;
          }
        }
        gate_cv.notify_all();
        if (should_wait) {
          std::unique_lock<std::mutex> lock(gate_mu);
          gate_cv.wait(lock, [&]() { return release_gate; });
        }
        return HttpResponse{
            .status = 200,
            .headers = {},
            .body = JsonValue{
                {"principal_id", "prn_m_" + std::to_string(my_n)},
                {"access_token", "jwt_m_" + std::to_string(my_n)},
                {"refresh_token", "asr_m_" + std::to_string(my_n)},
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

    // Initial hydrate invalidates in-flight mint #1
    std::thread t1([&]() { (void)client.ensure_session(); });
    {
      std::unique_lock<std::mutex> lock(gate_mu);
      gate_cv.wait(lock, [&]() { return entered_n == 1; });
    }
    client.hydrate("prn_hydrated", "jwt_hydrated", "asr_hydrated", exp);
    {
      std::lock_guard<std::mutex> lock(gate_mu);
      release_gate = true;
    }
    gate_cv.notify_all();
    t1.join();

    REQUIRE_EQ(*client.principal_id(), "prn_hydrated");
    REQUIRE_EQ(*storage->get_item("anonsession.refresh_token"), "asr_hydrated");

    // Revoke detaches in-flight mint #2 so post-revoke ensure_session starts fresh mint #3
    client.reset();
    {
      std::lock_guard<std::mutex> lock(gate_mu);
      release_gate = false;
      gate_enabled = true;
    }
    std::thread t2([&]() { (void)client.ensure_session(); });
    {
      std::unique_lock<std::mutex> lock(gate_mu);
      gate_cv.wait(lock, [&]() { return entered_n == 2; });
    }

    client.revoke();

    // Disable gate so mint #3 completes immediately while mint #2 is still blocked
    {
      std::lock_guard<std::mutex> lock(gate_mu);
      gate_enabled = false;
    }
    auto fresh = client.ensure_session();
    REQUIRE_EQ(fresh.principal_id, "prn_m_3");

    {
      std::lock_guard<std::mutex> lock(gate_mu);
      release_gate = true;
    }
    gate_cv.notify_all();
    t2.join();

    REQUIRE_EQ(*client.principal_id(), "prn_m_3");
    REQUIRE_EQ(*storage->get_item("anonsession.refresh_token"), "asr_m_3");
  }

  // 3. Internal commit changing principal invalidates old handoff_generations
  {
    std::atomic<int> mint_n{0};
    std::atomic<bool> fail_refresh{false};
    const std::int64_t near_exp = now_unix_sec() + 10;

    auto transport = std::make_shared<MockHttpTransport>([&](const HttpRequest& req) -> HttpResponse {
      if (req.url.ends_with("/v1/sessions")) {
        const int n = ++mint_n;
        return HttpResponse{
            .status = 200,
            .headers = {},
            .body = JsonValue{
                {"principal_id", "prn_p_" + std::to_string(n)},
                {"access_token", "jwt_p_" + std::to_string(n)},
                {"refresh_token", "asr_p_" + std::to_string(n)},
                {"token_type", "Bearer"},
                {"expires_in", 10},
                {"expires_at", near_exp},
                {"alg", "ES256"},
                {"deduped", false},
            }.dump(),
        };
      }
      if (req.url.ends_with("/v1/sessions/refresh")) {
        if (fail_refresh.load()) {
          return HttpResponse{
              .status = 401,
              .headers = {},
              .body = R"({"error":{"code":"refresh_token_expired","message":"Expired"}})",
          };
        }
        return HttpResponse{
            .status = 200,
            .headers = {},
            .body = JsonValue{
                {"principal_id", "prn_p_1"},
                {"access_token", "jwt_ref_1"},
                {"refresh_token", "asr_ref_1"},
                {"token_type", "Bearer"},
                {"expires_in", 10},
                {"expires_at", near_exp},
                {"alg", "ES256"},
            }.dump(),
        };
      }
      if (req.url.ends_with("/v1/claims/handoff")) {
        return HttpResponse{
            .status = 200,
            .headers = {},
            .body = JsonValue{
                {"handoff_id", "clm_old_A"},
                {"claim_code", "AAAA-2222"},
                {"expires_at", exp},
            }.dump(),
        };
      }
      if (req.url.ends_with("/v1/claims/handoff/poll")) {
        return HttpResponse{
            .status = 200,
            .headers = {},
            .body = JsonValue{
                {"status", "redeemed"},
                {"claim",
                 {
                     {"outcome", "promoted"},
                     {"principal_id", "prn_p_1"},
                     {"merged_from_principal_id", nullptr},
                     {"provider", "workos"},
                     {"provider_user_id", "usr_old_A"},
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
        .refresh_leeway_seconds = 60,
        .http_transport = transport,
    });

    auto handoff_a = client.start_handoff();
    REQUIRE_EQ(*client.principal_id(), "prn_p_1");

    // Refresh returns 401 -> fallback mint switches client to prn_p_2
    fail_refresh.store(true);
    auto s2 = client.ensure_session();
    REQUIRE_EQ(s2.principal_id, "prn_p_2");

    // Polling prn_p_1's redeemed handoff MUST NOT claim prn_p_2!
    auto poll = client.poll_handoff(handoff_a);
    REQUIRE_EQ(poll.status, HandoffStatus::Redeemed);
    REQUIRE(!client.is_claimed());
    REQUIRE_EQ(*client.principal_id(), "prn_p_2");
  }
}

TEST_CASE(delayed_revoke_does_not_clear_newer_session_and_stale_refresh_does_not_burn_new_token) {
  const std::int64_t exp = now_unix_sec() + 900;

  // 1. Delayed revoke blocked on /v1/sessions/revoke MUST NOT clear a newer hydrated or minted session
  {
    auto storage = std::make_shared<MemoryStorage>();
    std::mutex gate_mu;
    std::condition_variable gate_cv;
    int revoke_entered = 0;
    int release_up_to = 0;
    std::vector<std::string> revoked_tokens;

    auto transport = std::make_shared<MockHttpTransport>([&](const HttpRequest& req) -> HttpResponse {
      if (req.url.ends_with("/v1/sessions/revoke")) {
        auto body = JsonValue::parse(req.body);
        int my_seq = 0;
        {
          std::lock_guard<std::mutex> lock(gate_mu);
          revoked_tokens.push_back(body["refresh_token"].get<std::string>());
          my_seq = ++revoke_entered;
        }
        gate_cv.notify_all();
        {
          std::unique_lock<std::mutex> lock(gate_mu);
          gate_cv.wait(lock, [&]() { return release_up_to >= my_seq; });
        }
        return HttpResponse{.status = 200, .headers = {}, .body = "{}"};
      }
      if (req.url.ends_with("/v1/sessions")) {
        return HttpResponse{
            .status = 200,
            .headers = {},
            .body = JsonValue{
                {"principal_id", "prn_minted_during_revoke"},
                {"access_token", "jwt_minted_during_revoke"},
                {"refresh_token", "asr_minted_during_revoke"},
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

    // Sub-case A: hydrate newer session while revoke HTTP is in flight
    client.hydrate("prn_old", "jwt_old", "asr_old", exp);
    std::thread revoke_t1([&]() { client.revoke(); });
    {
      std::unique_lock<std::mutex> lock(gate_mu);
      gate_cv.wait(lock, [&]() { return revoke_entered == 1; });
    }

    // Local state is already cleared before /v1/sessions/revoke returns
    REQUIRE(!client.principal_id().has_value());
    REQUIRE(!storage->get_item("anonsession.refresh_token").has_value());

    client.hydrate("prn_newer", "jwt_newer", "asr_newer", exp);
    {
      std::lock_guard<std::mutex> lock(gate_mu);
      release_up_to = 1;
    }
    gate_cv.notify_all();
    revoke_t1.join();

    REQUIRE_EQ(*client.principal_id(), "prn_newer");
    REQUIRE_EQ(*storage->get_item("anonsession.refresh_token"), "asr_newer");
    REQUIRE_EQ(client.ensure_session().principal_id, "prn_newer");

    // Sub-case B: mint newer session via ensure_session while revoke HTTP is in flight
    std::thread revoke_t2([&]() { client.revoke(); });
    {
      std::unique_lock<std::mutex> lock(gate_mu);
      gate_cv.wait(lock, [&]() { return revoke_entered == 2; });
    }

    auto minted = client.ensure_session();
    REQUIRE_EQ(minted.principal_id, "prn_minted_during_revoke");

    {
      std::lock_guard<std::mutex> lock(gate_mu);
      release_up_to = 2;
    }
    gate_cv.notify_all();
    revoke_t2.join();

    REQUIRE_EQ(*client.principal_id(), "prn_minted_during_revoke");
    REQUIRE_EQ(*storage->get_item("anonsession.refresh_token"), "asr_minted_during_revoke");
    REQUIRE_EQ(revoked_tokens.size(), 2U);
    REQUIRE_EQ(revoked_tokens[0], "asr_old");
    REQUIRE_EQ(revoked_tokens[1], "asr_newer");
  }

  // 2. Stale ensure_session whose generation changes before refresh MUST NOT send the new refresh token
  {
    class GatedStorage final : public TokenStorage {
     public:
      void arm_gate_on_read(int read_number) {
        std::lock_guard<std::mutex> lock(mu_);
        reads_ = 0;
        gate_on_read_ = read_number;
        entered_ = false;
        released_ = false;
      }

      void wait_until_entered() {
        std::unique_lock<std::mutex> lock(mu_);
        cv_.wait(lock, [&]() { return entered_; });
      }

      void release() {
        {
          std::lock_guard<std::mutex> lock(mu_);
          released_ = true;
        }
        cv_.notify_all();
      }

      std::optional<std::string> get_item(const std::string& key) override {
        bool should_gate = false;
        {
          std::lock_guard<std::mutex> lock(mu_);
          ++reads_;
          if (gate_on_read_ > 0 && reads_ == gate_on_read_) {
            entered_ = true;
            should_gate = true;
          }
        }
        if (should_gate) {
          cv_.notify_all();
          std::unique_lock<std::mutex> lock(mu_);
          cv_.wait(lock, [&]() { return released_; });
        }
        std::lock_guard<std::mutex> lock(mu_);
        auto it = values_.find(key);
        if (it == values_.end()) {
          return std::nullopt;
        }
        return it->second;
      }

      void set_item(const std::string& key, const std::string& value) override {
        std::lock_guard<std::mutex> lock(mu_);
        values_[key] = value;
      }

      void remove_item(const std::string& key) override {
        std::lock_guard<std::mutex> lock(mu_);
        values_.erase(key);
      }

     private:
      std::mutex mu_;
      std::condition_variable cv_;
      std::map<std::string, std::string> values_;
      int reads_ = 0;
      int gate_on_read_ = 0;
      bool entered_ = false;
      bool released_ = false;
    };

    auto storage = std::make_shared<GatedStorage>();
    std::atomic<int> http_calls{0};
    auto transport = std::make_shared<MockHttpTransport>([&](const HttpRequest&) -> HttpResponse {
      http_calls.fetch_add(1);
      return HttpResponse{.status = 500, .headers = {}, .body = "{}"};
    });

    AnonSessionClient client({
        .base_url = "https://api.example.com",
        .publishable_key = "pk_test",
        .storage = storage,
        .http_transport = transport,
    });

    // Hydrate expired session so ensure_session takes the refresh path, and gate read #2
    // (inside refresh_for_generation after acquire_session decided to refresh)
    client.hydrate("prn_old", "jwt_old_expired", "asr_old", now_unix_sec() - 10);
    storage->arm_gate_on_read(2);

    int caught_status = 0;
    std::string caught_code;
    std::thread stale_t([&]() {
      try {
        (void)client.ensure_session();
      } catch (const AnonSessionError& err) {
        caught_status = err.status();
        caught_code = err.code();
      }
    });

    storage->wait_until_entered();
    client.hydrate("prn_new", "jwt_new", "asr_new", exp);
    storage->release();
    stale_t.join();

    REQUIRE_EQ(caught_status, 409);
    REQUIRE_EQ(caught_code, "stale_session_operation");
    REQUIRE_EQ(http_calls.load(), 0);
    REQUIRE_EQ(*client.principal_id(), "prn_new");
    REQUIRE_EQ(*storage->get_item("anonsession.refresh_token"), "asr_new");
  }
}

TEST_CASE(session_type_sent_on_mint_pow_retry_and_mint_endpoint) {
  const std::int64_t exp = now_unix_sec() + 900;
  std::vector<JsonValue> session_bodies;
  std::vector<JsonValue> proxy_bodies;
  bool require_pow = true;

  auto transport = std::make_shared<MockHttpTransport>([&](const HttpRequest& req) -> HttpResponse {
    if (req.url.ends_with("/v1/challenges/pow")) {
      return HttpResponse{
          .status = 200,
          .headers = {},
          .body = JsonValue{
              {"challenge", "cpp_st_pow"},
              {"difficulty", 4},
              {"algorithm", "sha256-leading-zero-bits"},
              {"expires_at", exp},
          }.dump(),
      };
    }
    if (req.url.ends_with("/v1/sessions")) {
      auto body = JsonValue::parse(req.body);
      session_bodies.push_back(body);
      if (body.contains("session_type") && body["session_type"] == "agent" &&
          !body.contains("pow_nonce") && require_pow) {
        require_pow = false;
        return HttpResponse{
            .status = 403,
            .headers = {},
            .body = R"({"error":{"code":"pow_required","message":"PoW required"}})",
        };
      }
      return HttpResponse{
          .status = 200,
          .headers = {},
          .body = JsonValue{
              {"principal_id", "prn_st_cpp"},
              {"access_token", "jwt_st_cpp"},
              {"refresh_token", "asr_st_cpp"},
              {"token_type", "Bearer"},
              {"expires_in", 900},
              {"expires_at", exp},
              {"alg", "ES256"},
              {"deduped", false},
              {"session_type", body.contains("session_type") ? body["session_type"] : JsonValue(nullptr)},
          }.dump(),
      };
    }
    if (req.url == "https://app.example.com/api/proxy-st") {
      auto body = JsonValue::parse(req.body);
      proxy_bodies.push_back(body);
      return HttpResponse{
          .status = 200,
          .headers = {},
          .body = JsonValue{
              {"principal_id", "prn_proxy_cpp"},
              {"access_token", "jwt_proxy_cpp"},
              {"refresh_token", "asr_proxy_cpp"},
              {"token_type", "Bearer"},
              {"expires_in", 900},
              {"expires_at", exp},
              {"alg", "ES256"},
              {"deduped", false},
              {"session_type", "human"},
          }.dump(),
      };
    }
    return HttpResponse{.status = 404, .headers = {}, .body = "{}"};
  });

  AnonSessionClient agent_client({
      .base_url = "https://api.example.com",
      .publishable_key = "pk_test",
      .http_transport = transport,
      .session_type = SessionType::Agent,
  });
  (void)agent_client.ensure_session();

  AnonSessionClient proxy_client({
      .base_url = "https://api.example.com",
      .publishable_key = "pk_test",
      .mint_endpoint = "https://app.example.com/api/proxy-st",
      .http_transport = transport,
      .session_type = SessionType::Human,
  });
  (void)proxy_client.ensure_session();

  REQUIRE_EQ(session_bodies.size(), 2U);
  REQUIRE_EQ(session_bodies[0]["session_type"].get<std::string>(), "agent");
  REQUIRE_EQ(session_bodies[1]["session_type"].get<std::string>(), "agent");
  REQUIRE(session_bodies[1].contains("pow_nonce"));
  REQUIRE_EQ(proxy_bodies.size(), 1U);
  REQUIRE_EQ(proxy_bodies[0]["session_type"].get<std::string>(), "human");
}

int main() {
  return anonsession::test::run_all_tests("client");
}
