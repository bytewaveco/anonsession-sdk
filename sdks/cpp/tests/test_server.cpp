#include <atomic>

#include "test_harness.hpp"

using namespace anonsession;
using namespace anonsession::test;

TEST_CASE(verify_token_headers_and_resolve_with_cache_and_prn_skip) {
  const std::string base = "https://api.example.com";
  const std::string project_id = "prj_srv";
  const std::string iss = base + "/v1/projects/" + project_id;
  const std::int64_t now = 1700000000;

  auto es_key = generate_es256_key("srv-k1");
  std::atomic<int> resolve_calls{0};
  std::atomic<bool> fail_resolve{false};

  auto transport = std::make_shared<MockHttpTransport>([&](const HttpRequest& req) -> HttpResponse {
    if (req.url == iss + "/.well-known/jwks.json") {
      return HttpResponse{
          .status = 200,
          .headers = {},
          .body = JsonValue{{"keys", {jwk_to_json(es_key.jwk)}}}.dump(),
      };
    }
    if (req.url == base + "/v1/principals/resolve") {
      resolve_calls.fetch_add(1);
      if (fail_resolve.load()) {
        return HttpResponse{.status = 503, .headers = {}, .body = R"({"code":"unavailable"})"};
      }
      auto body = JsonValue::parse(req.body);
      if (body["provider_user_id"] == "usr_linked") {
        return HttpResponse{
            .status = 200,
            .headers = {},
            .body = JsonValue{
                {"found", true},
                {"principal_id", "prn_from_link"},
                {"external_id_synced", false},
            }.dump(),
        };
      }
      return HttpResponse{
          .status = 200,
          .headers = {},
          .body = JsonValue{
              {"found", false},
              {"principal_id", nullptr},
              {"external_id_synced", false},
          }.dump(),
      };
    }
    return HttpResponse{.status = 404, .headers = {}, .body = "{}"};
  });

  AnonSessionServer server({
      .base_url = base,
      .project_id = project_id,
      .secret_key = "sk_test",
      .http_transport = transport,
  });

  const std::string jwt = sign_jwt(
      es_key,
      JsonValue{
          {"iss", iss},
          {"sub", "prn_anon_1"},
          {"aud", project_id},
          {"iat", now - 10},
          {"exp", now + 300},
          {"jti", "tok_1"},
          {"anon", true},
          {"sid", "rfs_1"},
          {"ctx", {{"role", "guest"}}},
      });

  // 1. Standalone verify_token & verify_headers
  auto claims = server.verify_token(jwt, now);
  REQUIRE_EQ(claims.sub, "prn_anon_1");

  auto anon = server.verify_headers({{"Authorization", "Bearer " + jwt}}, now);
  REQUIRE(anon.has_value());
  REQUIRE_EQ(anon->principal_id, "prn_anon_1");
  REQUIRE_EQ(anon->context["role"].get<std::string>(), "guest");

  // 2. resolve_headers for anonymous request
  auto app_anon = server.resolve({{"Authorization", "Bearer " + jwt}}, std::nullopt, now);
  REQUIRE(app_anon.has_value());
  REQUIRE_EQ(app_anon->kind, SessionKind::Anonymous);
  REQUIRE(app_anon->is_anonymous);
  REQUIRE_EQ(app_anon->principal_id, "prn_anon_1");

  // 3. Authenticated user with prn_ external_id SKIPS /v1/principals/resolve completely
  auto app_ext = server.resolve_headers(
      {{"Authorization", "Bearer " + jwt}},
      AuthenticatedUserInput{
          .provider = "workos",
          .user_id = "usr_1",
          .external_id = "prn_fast_path",
      },
      now);
  REQUIRE(app_ext.has_value());
  REQUIRE_EQ(app_ext->kind, SessionKind::Authenticated);
  REQUIRE(!app_ext->is_anonymous);
  REQUIRE_EQ(app_ext->principal_id, "prn_fast_path");
  REQUIRE(app_ext->authenticated->principal_linked);
  REQUIRE_EQ(resolve_calls.load(), 0);

  // 4. Non-prn_ external_id calls /v1/principals/resolve and caches for 60s
  auto app_link1 = server.resolve_headers(
      {},
      AuthenticatedUserInput{
          .provider = "workos",
          .user_id = "usr_linked",
          .external_id = "legacy_customer_id",
      });
  REQUIRE(app_link1.has_value());
  REQUIRE_EQ(app_link1->principal_id, "prn_from_link");
  REQUIRE(app_link1->authenticated->principal_linked);
  REQUIRE_EQ(resolve_calls.load(), 1);

  // Second call hits 60s link cache (still 1 HTTP call!)
  auto app_link2 = server.resolve_headers(
      {},
      AuthenticatedUserInput{
          .provider = "workos",
          .user_id = "usr_linked",
      });
  REQUIRE_EQ(app_link2->principal_id, "prn_from_link");
  REQUIRE_EQ(resolve_calls.load(), 1);

  // 5. Unlinked user falls back to provider user_id with principal_linked == false
  auto app_unlinked = server.resolve_headers(
      {},
      AuthenticatedUserInput{
          .provider = "clerk",
          .user_id = "usr_brand_new",
      });
  REQUIRE_EQ(app_unlinked->principal_id, "usr_brand_new");
  REQUIRE(!app_unlinked->authenticated->principal_linked);
}

TEST_CASE(server_management_endpoints_and_cookie_isolation_on_start_redirect) {
  const std::string base = "https://api.example.com";

  auto transport = std::make_shared<MockHttpTransport>([&](const HttpRequest& req) -> HttpResponse {
    // Server must NEVER send an outgoing Cookie header to AnonSession!
    REQUIRE(!get_header(req.headers, "Cookie").has_value());
    REQUIRE_EQ(*get_header(req.headers, "Authorization"), "Bearer sk_srv");

    if (req.url == base + "/v1/sessions") {
      auto body = JsonValue::parse(req.body);
      REQUIRE_EQ(body["dedupe_key"].get<std::string>(), "twitch:42");
      return HttpResponse{
          .status = 200,
          .headers = {{"Set-Cookie", "as_refresh=asr_srv_cookie; HttpOnly"}},
          .body = JsonValue{
              {"principal_id", "prn_minted"},
              {"access_token", "jwt_m"},
              {"refresh_token", nullptr},
              {"token_type", "Bearer"},
              {"expires_in", 900},
              {"expires_at", 1700001000},
              {"alg", "ES256"},
              {"deduped", true},
          }.dump(),
      };
    }
    if (req.url == base + "/v1/principals/prn_minted/context" && req.method == "PATCH") {
      return HttpResponse{
          .status = 200,
          .headers = {},
          .body = JsonValue{
              {"id", "prn_minted"},
              {"project_id", "prj_1"},
              {"status", "active"},
              {"merged_into_id", nullptr},
              {"context_json", R"({"plan":"pro"})"},
              {"created_at", 1},
              {"last_seen_at", 2},
              {"expires_at", 3},
              {"claimed_at", nullptr},
          }.dump(),
      };
    }
    if (req.url == base + "/v1/principals/prn_minted" && req.method == "GET") {
      return HttpResponse{
          .status = 200,
          .headers = {},
          .body = JsonValue{
              {"id", "prn_minted"},
              {"project_id", "prj_1"},
              {"status", "active"},
              {"merged_into_id", nullptr},
              {"context_json", R"({"plan":"pro"})"},
              {"created_at", 1},
              {"last_seen_at", 2},
              {"expires_at", 3},
              {"claimed_at", nullptr},
          }.dump(),
      };
    }
    if (req.url == base + "/v1/principals/prn_minted/revoke") {
      return HttpResponse{.status = 204, .headers = {}, .body = ""};
    }
    if (req.url == base + "/v1/claims/redirect") {
      auto body = JsonValue::parse(req.body);
      REQUIRE_EQ(body["refresh_token"].get<std::string>(), "asr_only_this");
      return HttpResponse{
          .status = 200,
          .headers = {},
          .body = JsonValue{
              {"ticket_id", "clm_r1"},
              {"state", "st_opaque_1"},
              {"expires_at", 1700002000},
          }.dump(),
      };
    }
    if (req.url == base + "/v1/claims/deferred") {
      auto body = JsonValue::parse(req.body);
      REQUIRE_EQ(body["principal_id"].get<std::string>(), "prn_minted");
      REQUIRE_EQ(body["ttl_seconds"].get<std::int64_t>(), 86400);
      REQUIRE_EQ(body["expected_email"].get<std::string>(), "alice@example.com");
      return HttpResponse{
          .status = 200,
          .headers = {},
          .body = JsonValue{
              {"ticket_id", "clm_d1"},
              {"deferred_token", "dct_secret_1"},
              {"expires_at", 1700086400},
          }.dump(),
      };
    }
    return HttpResponse{.status = 404, .headers = {}, .body = "{}"};
  });

  AnonSessionServer server({
      .base_url = base,
      .project_id = "prj_1",
      .secret_key = "sk_srv",
      .http_transport = transport,
  });

  auto minted = server.mint_session({
      .transport = SessionTransport::Cookie,
      .context = JsonObject{{"tier", "starter"}},
      .dedupe_key = "twitch:42",
  });
  REQUIRE_EQ(minted.session.principal_id, "prn_minted");
  REQUIRE(minted.session.deduped);
  REQUIRE_EQ(*minted.set_cookie, "as_refresh=asr_srv_cookie; HttpOnly");

  auto updated = server.update_context("prn_minted", JsonObject{{"plan", "pro"}});
  REQUIRE_EQ(updated.status, PrincipalStatus::Active);

  auto info = server.get_principal("prn_minted");
  REQUIRE_EQ(info.id, "prn_minted");

  server.revoke_principal("prn_minted");

  // Incoming headers contain sensitive unrelated app cookies — ONLY as_refresh goes into JSON body!
  HttpHeaders visitor_headers = {
      {"Cookie", "app_session=TOP_SECRET; csrf=xyz; as_refresh=asr_only_this"},
  };
  auto redir = server.start_redirect_claim(visitor_headers);
  REQUIRE_EQ(redir.state, "st_opaque_1");

  auto deferred = server.create_deferred_claim(
      "prn_minted", {.ttl_seconds = 86400, .expected_email = "alice@example.com"});
  REQUIRE_EQ(deferred.deferred_token, "dct_secret_1");
}

TEST_CASE(claim_all_four_modes_verified_email_guard_and_hooks) {
  const std::string base = "https://api.example.com";
  std::vector<JsonValue> seen_bodies;
  bool next_is_merge = false;
  bool next_is_replay = false;

  auto transport = std::make_shared<MockHttpTransport>([&](const HttpRequest& req) -> HttpResponse {
    // NEVER forward arbitrary incoming Cookie header!
    REQUIRE(!get_header(req.headers, "Cookie").has_value());
    auto body = JsonValue::parse(req.body);
    seen_bodies.push_back(body);

    JsonValue resp = {
        {"outcome", next_is_merge ? "merged" : "promoted"},
        {"principal_id", next_is_merge ? "prn_existing" : "prn_guest"},
        {"merged_from_principal_id", next_is_merge ? JsonValue("prn_guest") : JsonValue(nullptr)},
        {"provider", body["provider"]},
        {"provider_user_id", body["provider_user_id"]},
        {"context_json", R"({"source":"landing"})"},
        {"should_write_external_id", !next_is_merge},
        {"idempotent_replay", next_is_replay},
    };
    return HttpResponse{
        .status = 200,
        .headers = {{"Set-Cookie", "as_refresh=; Max-Age=0; Path=/"}},
        .body = resp.dump(),
    };
  });

  int promote_hooks = 0;
  int merge_hooks = 0;
  AnonSessionServer server({
      .base_url = base,
      .project_id = "prj_claim",
      .secret_key = "sk_claim",
      .on_promote = [&](const PromoteHookEvent& ev) {
        ++promote_hooks;
        REQUIRE_EQ(ev.principal_id, "prn_guest");
        REQUIRE_EQ(ev.context["source"].get<std::string>(), "landing");
      },
      .on_merge = [&](const MergeHookEvent& ev) {
        ++merge_hooks;
        REQUIRE_EQ(ev.from_principal_id, "prn_guest");
        REQUIRE_EQ(ev.to_principal_id, "prn_existing");
      },
      .run_hooks_on_replay = true,
      .http_transport = transport,
  });

  const HttpHeaders visitor_headers = {{"Cookie", "other=secret; as_refresh=asr_cookie_val"}};

  // Flow A: redirect (promoted)
  {
    auto res = server.claim(
        visitor_headers,
        ClaimOptions{
            .provider = "workos",
            .user_id = "u_a",
            .state = "st_1",
        });
    REQUIRE_EQ(res.outcome, ClaimOutcomeKind::Promoted);
    REQUIRE_EQ(seen_bodies.back()["mode"].get<std::string>(), "redirect");
    REQUIRE_EQ(seen_bodies.back()["state"].get<std::string>(), "st_1");
    REQUIRE_EQ(seen_bodies.back()["refresh_token"].get<std::string>(), "asr_cookie_val");
    REQUIRE(res.clear_cookie_header.has_value());
    REQUIRE_EQ(promote_hooks, 1);
  }

  // Flow B: embedded (merged + idempotent replay runs hook for recovery)
  {
    next_is_merge = true;
    next_is_replay = true;
    auto res = server.claim(
        visitor_headers,
        ClaimOptions{
            .provider = "clerk",
            .user_id = "u_b",
            .external_id = "prn_existing",
        });
    REQUIRE_EQ(res.outcome, ClaimOutcomeKind::Merged);
    REQUIRE_EQ(*res.merged_from_principal_id, "prn_guest");
    REQUIRE(res.idempotent_replay);
    REQUIRE_EQ(seen_bodies.back()["mode"].get<std::string>(), "embedded");
    REQUIRE_EQ(seen_bodies.back()["provider_had_external_id"].get<bool>(), true);
    REQUIRE_EQ(seen_bodies.back()["refresh_token"].get<std::string>(), "asr_cookie_val");
    REQUIRE_EQ(merge_hooks, 1);
    next_is_merge = false;
    next_is_replay = false;
  }

  // Flow C: handoff
  {
    auto res = server.claim(
        {},
        ClaimOptions{
            .provider = "twitch",
            .user_id = "u_c",
            .claim_code = "ABCD-9999",
        });
    REQUIRE_EQ(res.outcome, ClaimOutcomeKind::Promoted);
    REQUIRE_EQ(seen_bodies.back()["mode"].get<std::string>(), "handoff");
    REQUIRE_EQ(seen_bodies.back()["claim_code"].get<std::string>(), "ABCD-9999");
    REQUIRE(!seen_bodies.back().contains("refresh_token"));
  }

  // Flow D: deferred — unverified email MUST NOT be sent; verified email MUST be sent
  {
    (void)server.claim(
        {},
        ClaimOptions{
            .provider = "workos",
            .user_id = "u_d1",
            .email = "unverified@example.com",
            .email_verified = false,
            .deferred_token = "dct_1",
        });
    REQUIRE_EQ(seen_bodies.back()["mode"].get<std::string>(), "deferred");
    REQUIRE(!seen_bodies.back().contains("verified_email"));

    (void)server.claim(
        {},
        ClaimOptions{
            .provider = "workos",
            .user_id = "u_d2",
            .email = "verified@example.com",
            .email_verified = true,
            .deferred_token = "dct_2",
        });
    REQUIRE_EQ(seen_bodies.back()["verified_email"].get<std::string>(), "verified@example.com");
  }

  // Verify run_hooks_on_replay = false suppresses hooks on replay
  {
    int replay_hooks = 0;
    next_is_replay = true;
    AnonSessionServer no_replay_server({
        .base_url = base,
        .project_id = "prj_claim",
        .secret_key = "sk_claim",
        .on_promote = [&](const PromoteHookEvent&) { ++replay_hooks; },
        .run_hooks_on_replay = false,
        .http_transport = transport,
    });
    (void)no_replay_server.claim(
        {},
        ClaimOptions{.provider = "workos", .user_id = "u_r", .claim_code = "XXXX-YYYY"});
    REQUIRE_EQ(replay_hooks, 0);
  }
}

TEST_CASE(server_webhook_verification_and_dispatch) {
  const std::string secret = "whsec_srv_test";
  const std::int64_t ts = 1700005000;
  const std::string body = R"({"principal_ids":["prn_exp_1"]})";
  HttpHeaders headers = {
      {"X-AnonSession-Signature", sign_webhook_header(secret, ts, body)},
      {"X-AnonSession-Event", "principal.expired"},
  };

  // Missing secret throws 500 missing_webhook_secret
  AnonSessionServer no_secret_server({
      .project_id = "prj_w",
      .secret_key = "sk_w",
  });
  REQUIRE_ERROR(no_secret_server.verify_webhook(headers, body, {.now_sec = ts}), 500, "missing_webhook_secret");

  // Configured secret verifies and dispatches
  AnonSessionServer server({
      .project_id = "prj_w",
      .secret_key = "sk_w",
      .webhook_secret = secret,
  });
  auto ev = server.verify_webhook(headers, body, {.now_sec = ts});
  REQUIRE_EQ(ev.type, WebhookEventType::PrincipalExpired);
  REQUIRE_EQ(ev.expired->principal_ids.size(), 1U);

  bool handled = false;
  (void)server.handle_webhook(
      headers,
      body,
      webhook::WebhookHandlers{
          .on_expired = [&](const PrincipalExpiredWebhookEvent& e) {
            handled = (e.principal_ids.size() == 1 && e.principal_ids[0] == "prn_exp_1");
          },
      },
      {.now_sec = ts});
  REQUIRE(handled);
}

TEST_CASE(server_mint_session_and_get_principal_preserve_session_type) {
  std::vector<JsonValue> seen_bodies;
  auto transport = std::make_shared<MockHttpTransport>([&](const HttpRequest& req) -> HttpResponse {
    if (req.url.ends_with("/v1/sessions")) {
      auto body = JsonValue::parse(req.body);
      seen_bodies.push_back(body);
      return HttpResponse{
          .status = 200,
          .headers = {},
          .body = JsonValue{
              {"principal_id", "prn_st_srv"},
              {"access_token", "jwt_st_srv"},
              {"refresh_token", "asr_st_srv"},
              {"token_type", "Bearer"},
              {"expires_in", 900},
              {"expires_at", 1900000000},
              {"alg", "ES256"},
              {"deduped", false},
              {"session_type", body.contains("session_type") ? body["session_type"] : JsonValue(nullptr)},
          }.dump(),
      };
    }
    if (req.url.ends_with("/v1/principals/prn_st_srv")) {
      return HttpResponse{
          .status = 200,
          .headers = {},
          .body = JsonValue{
              {"id", "prn_st_srv"},
              {"project_id", "prj_st"},
              {"status", "active"},
              {"context_json", "{}"},
              {"created_at", 1000},
              {"last_seen_at", 1000},
              {"expires_at", 2000},
              {"session_type", "agent"},
          }.dump(),
      };
    }
    return HttpResponse{.status = 404, .headers = {}, .body = "{}"};
  });

  AnonSessionServer server({
      .base_url = "https://api.example.com",
      .project_id = "prj_st",
      .secret_key = "sk_st",
      .http_transport = transport,
  });

  auto minted = server.mint_session({.session_type = SessionType::Human});
  REQUIRE(minted.session.session_type.has_value());
  REQUIRE_EQ(*minted.session.session_type, SessionType::Human);

  auto minted_unset = server.mint_session();
  REQUIRE(!minted_unset.session.session_type.has_value());

  auto info = server.get_principal("prn_st_srv");
  REQUIRE(info.session_type.has_value());
  REQUIRE_EQ(*info.session_type, SessionType::Agent);

  REQUIRE_EQ(seen_bodies.size(), 2U);
  REQUIRE_EQ(seen_bodies[0]["session_type"].get<std::string>(), "human");
  REQUIRE(!seen_bodies[1].contains("session_type"));
}

int main() {
  return anonsession::test::run_all_tests("server");
}
