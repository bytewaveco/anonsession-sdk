#include "anonsession/server.hpp"

#include <string>
#include <utility>

#include "anonsession/error.hpp"
#include "anonsession/policy.hpp"

namespace anonsession {

namespace {

std::string normalize_base_url(std::string base_url) {
  if (base_url.empty()) {
    base_url = std::string(kDefaultBaseUrl);
  }
  while (!base_url.empty() && base_url.back() == '/') {
    base_url.pop_back();
  }
  return base_url;
}

std::shared_ptr<HttpTransport> resolve_transport(std::shared_ptr<HttpTransport> transport) {
  if (transport) {
    return transport;
  }
  return std::make_shared<CurlHttpTransport>();
}

}  // namespace

AnonSessionServer::AnonSessionServer(ServerOptions opts)
    : http_([&opts]() {
        const std::string base = normalize_base_url(opts.base_url);
        return AnonHttpClientOptions{
            .base_url = base,
            .api_key = opts.secret_key,
            .transport = resolve_transport(opts.http_transport),
            .persist_cookies = false,
        };
      }()),
      jwks_([&opts, this]() {
        const std::string& base = http_.base_url();
        const std::string expected_issuer =
            (opts.expected_issuer.has_value() && !opts.expected_issuer->empty())
                ? *opts.expected_issuer
                : (base + "/v1/projects/" + opts.project_id);
        JwksVerifierOptions jwks_opts;
        jwks_opts.jwks_url = base + "/v1/projects/" + opts.project_id + "/.well-known/jwks.json";
        jwks_opts.expected_issuer = expected_issuer;
        jwks_opts.expected_audience = opts.project_id;
        jwks_opts.transport = http_.transport();
        jwks_opts.verify_algorithm = std::move(opts.verify_algorithm);
        return jwks_opts;
      }()),
      webhook_secret_(std::move(opts.webhook_secret)),
      on_promote_(std::move(opts.on_promote)),
      on_merge_(std::move(opts.on_merge)),
      run_hooks_on_replay_(opts.run_hooks_on_replay) {}

AnonJwtClaims AnonSessionServer::verify_token(
    std::string_view token,
    std::optional<std::int64_t> now_sec) {
  return jwks_.verify_anon_token(token, now_sec);
}

std::optional<AnonymousSession> AnonSessionServer::verify_headers(
    const HttpHeaders& headers,
    std::optional<std::int64_t> now_sec) {
  auto bearer = extract_bearer_from_headers(headers);
  if (!bearer.has_value()) {
    return std::nullopt;
  }

  try {
    AnonJwtClaims claims = verify_token(*bearer, now_sec);
    AnonymousSession sess;
    sess.principal_id = claims.sub;
    sess.context = claims.ctx.is_object() ? claims.ctx : JsonObject::object();
    sess.expires_at = claims.exp;
    sess.claims = std::move(claims);
    return sess;
  } catch (const AnonSessionError&) {
    return std::nullopt;
  }
}

std::optional<AppSession> AnonSessionServer::resolve_headers(
    const HttpHeaders& headers,
    const std::optional<AuthenticatedUserInput>& authenticated_user,
    std::optional<std::int64_t> now_sec) {
  if (authenticated_user.has_value() &&
      policy::select_session_kind({.has_provider_user = true, .has_valid_anon_claims = false}) ==
          SessionKind::Authenticated) {
    std::optional<std::string> canonical_ext;
    if (authenticated_user->external_id.has_value() &&
        policy::is_canonical_principal_id(*authenticated_user->external_id)) {
      canonical_ext = *authenticated_user->external_id;
    }

    std::optional<std::string> resolved_link;
    if (!canonical_ext.has_value()) {
      resolved_link =
          resolve_canonical_principal_id(authenticated_user->provider, authenticated_user->user_id);
    }

    const std::string principal_id = policy::resolve_authenticated_principal_id(
        canonical_ext, resolved_link, authenticated_user->user_id);

    AuthenticatedSession auth_session;
    auth_session.principal_id = principal_id;
    auth_session.principal_linked = canonical_ext.has_value() || resolved_link.has_value();
    auth_session.provider = authenticated_user->provider;
    auth_session.user_id = authenticated_user->user_id;
    auth_session.org_id = authenticated_user->org_id;
    auth_session.email = authenticated_user->email;

    AppSession app_session;
    app_session.kind = SessionKind::Authenticated;
    app_session.principal_id = principal_id;
    app_session.is_anonymous = false;
    app_session.authenticated = std::move(auth_session);
    return app_session;
  }

  auto guest = verify_headers(headers, now_sec);
  if (!guest.has_value()) {
    return std::nullopt;
  }

  AppSession app_session;
  app_session.kind = SessionKind::Anonymous;
  app_session.principal_id = guest->principal_id;
  app_session.is_anonymous = true;
  app_session.anonymous = std::move(guest);
  return app_session;
}

std::optional<AppSession> AnonSessionServer::resolve(
    const HttpHeaders& headers,
    const std::optional<AuthenticatedUserInput>& authenticated_user,
    std::optional<std::int64_t> now_sec) {
  return resolve_headers(headers, authenticated_user, now_sec);
}

MintedSession AnonSessionServer::mint_session(const ServerMintSessionOptions& opts) {
  JsonValue body = {{"transport", to_string(opts.transport)}};
  if (opts.context.has_value()) {
    body["context_json"] = opts.context->dump();
  }
  if (opts.dedupe_key.has_value() && !opts.dedupe_key->empty()) {
    body["dedupe_key"] = *opts.dedupe_key;
  }
  if (opts.session_type.has_value()) {
    body["session_type"] = to_string(*opts.session_type);
  }

  auto res = http_.request_json("POST", "/v1/sessions", body);
  return MintedSession{
      .session = parse_mint_session_response(res.data),
      .set_cookie = get_header(res.headers, "Set-Cookie"),
  };
}

PrincipalInfo AnonSessionServer::update_context(
    std::string_view principal_id,
    const JsonObject& context) {
  JsonValue body = {{"context_json", context.dump()}};
  auto res = http_.request_json(
      "PATCH", "/v1/principals/" + std::string(principal_id) + "/context", body);
  return parse_principal_info(res.data);
}

PrincipalInfo AnonSessionServer::get_principal(std::string_view principal_id) {
  auto res = http_.request_json("GET", "/v1/principals/" + std::string(principal_id));
  return parse_principal_info(res.data);
}

void AnonSessionServer::revoke_principal(std::string_view principal_id) {
  (void)http_.request_empty("POST", "/v1/principals/" + std::string(principal_id) + "/revoke");
}

ResolveProviderResponse AnonSessionServer::resolve_provider_user(
    std::string_view provider,
    std::string_view user_id) {
  JsonValue body = {
      {"provider", std::string(provider)},
      {"provider_user_id", std::string(user_id)},
  };
  auto res = http_.request_json("POST", "/v1/principals/resolve", body);
  return parse_resolve_provider_response(res.data);
}

RedirectClaimStarted AnonSessionServer::start_redirect_claim(
    const HttpHeaders& headers,
    const StartRedirectClaimOptions& opts) {
  // Never forward arbitrary incoming Cookie headers; extract only as_refresh into JSON body.
  std::optional<std::string> refresh_token = opts.refresh_token;
  if (!refresh_token.has_value() || refresh_token->empty()) {
    refresh_token = extract_cookie_from_headers(headers, "as_refresh");
  }

  JsonValue body = JsonValue::object();
  if (refresh_token.has_value() && !refresh_token->empty()) {
    body["refresh_token"] = *refresh_token;
  }

  auto res = http_.request_json("POST", "/v1/claims/redirect", body);
  return parse_redirect_claim_started(res.data);
}

DeferredClaimCreated AnonSessionServer::create_deferred_claim(
    std::string_view principal_id,
    const CreateDeferredClaimOptions& opts) {
  JsonValue body = {{"principal_id", std::string(principal_id)}};
  if (opts.ttl_seconds.has_value() && *opts.ttl_seconds > 0) {
    body["ttl_seconds"] = *opts.ttl_seconds;
  }
  if (opts.expected_email.has_value() && !opts.expected_email->empty()) {
    body["expected_email"] = *opts.expected_email;
  }

  auto res = http_.request_json("POST", "/v1/claims/deferred", body);
  return parse_deferred_claim_created(res.data);
}

ClaimResult AnonSessionServer::claim(const HttpHeaders& headers, const ClaimOptions& opts) {
  // Never forward arbitrary incoming Cookie headers; extract only as_refresh into JSON body.
  std::optional<std::string> refresh_token = opts.refresh_token;
  if (!refresh_token.has_value() || refresh_token->empty()) {
    refresh_token = extract_cookie_from_headers(headers, "as_refresh");
  }
  const bool provider_had_external_id =
      opts.external_id.has_value() && policy::is_canonical_principal_id(*opts.external_id);

  JsonValue body = {
      {"provider", opts.provider},
      {"provider_user_id", opts.user_id},
      {"provider_had_external_id", provider_had_external_id},
  };

  if (opts.state.has_value() && !opts.state->empty()) {
    body["mode"] = to_string(ClaimMode::Redirect);
    body["state"] = *opts.state;
    if (refresh_token.has_value() && !refresh_token->empty()) {
      body["refresh_token"] = *refresh_token;
    }
  } else if (opts.claim_code.has_value() && !opts.claim_code->empty()) {
    body["mode"] = to_string(ClaimMode::Handoff);
    body["claim_code"] = *opts.claim_code;
  } else if (opts.deferred_token.has_value() && !opts.deferred_token->empty()) {
    body["mode"] = to_string(ClaimMode::Deferred);
    body["deferred_token"] = *opts.deferred_token;
    body["skip_email_check"] = opts.skip_email_check;
    if (policy::can_send_verified_email(opts.email, opts.email_verified)) {
      body["verified_email"] = *opts.email;
    }
  } else {
    body["mode"] = to_string(ClaimMode::Embedded);
    if (refresh_token.has_value() && !refresh_token->empty()) {
      body["refresh_token"] = *refresh_token;
    }
  }

  auto res = http_.request_json("POST", "/v1/claims/complete", body);
  auto outcome = parse_claim_outcome(res.data);
  JsonObject parsed_ctx = parse_context_json(outcome.context_json);

  {
    std::lock_guard<std::mutex> lock(cache_mutex_);
    resolved_link_cache_[opts.provider + ":" + opts.user_id] = CachedLink{
        .principal_id = outcome.principal_id,
        .cached_at = std::chrono::steady_clock::now(),
    };
  }

  if (!outcome.idempotent_replay || run_hooks_on_replay_) {
    if (outcome.outcome == ClaimOutcomeKind::Promoted && on_promote_) {
      on_promote_(PromoteHookEvent{
          .principal_id = outcome.principal_id,
          .provider = opts.provider,
          .user_id = opts.user_id,
          .context = parsed_ctx,
          .should_write_external_id = outcome.should_write_external_id,
          .outcome = outcome,
      });
    } else if (outcome.outcome == ClaimOutcomeKind::Merged &&
               outcome.merged_from_principal_id.has_value() && on_merge_) {
      on_merge_(MergeHookEvent{
          .from_principal_id = *outcome.merged_from_principal_id,
          .to_principal_id = outcome.principal_id,
          .provider = opts.provider,
          .user_id = opts.user_id,
          .context = parsed_ctx,
          .outcome = outcome,
      });
    }
  }

  ClaimResult result;
  result.outcome = outcome.outcome;
  result.principal_id = outcome.principal_id;
  result.merged_from_principal_id = outcome.merged_from_principal_id;
  result.provider = outcome.provider;
  result.user_id = outcome.provider_user_id;
  result.context = std::move(parsed_ctx);
  result.should_write_external_id = outcome.should_write_external_id;
  result.idempotent_replay = outcome.idempotent_replay;
  result.clear_cookie_header = get_header(res.headers, "Set-Cookie");
  result.raw = std::move(outcome);
  return result;
}

WebhookEvent AnonSessionServer::verify_webhook(
    const HttpHeaders& headers,
    std::string_view raw_body,
    const ServerWebhookOptions& opts) const {
  std::optional<std::string> secret =
      (opts.secret.has_value() && !opts.secret->empty()) ? opts.secret : webhook_secret_;
  if (!secret.has_value() || secret->empty()) {
    throw AnonSessionError(
        500,
        "missing_webhook_secret",
        "Set webhook_secret in ServerOptions or pass opts.secret");
  }

  return webhook::verify_webhook_request(
      headers,
      raw_body,
      webhook::VerifyWebhookRequestOptions{
          .secret = *secret,
          .tolerance_sec = opts.tolerance_sec,
          .now_sec = opts.now_sec,
      });
}

WebhookEvent AnonSessionServer::handle_webhook(
    const HttpHeaders& headers,
    std::string_view raw_body,
    const webhook::WebhookHandlers& handlers,
    const ServerWebhookOptions& opts) const {
  std::optional<std::string> secret =
      (opts.secret.has_value() && !opts.secret->empty()) ? opts.secret : webhook_secret_;
  if (!secret.has_value() || secret->empty()) {
    throw AnonSessionError(
        500,
        "missing_webhook_secret",
        "Set webhook_secret in ServerOptions or pass opts.secret");
  }

  return webhook::handle_webhook(
      headers,
      raw_body,
      webhook::VerifyWebhookRequestOptions{
          .secret = *secret,
          .tolerance_sec = opts.tolerance_sec,
          .now_sec = opts.now_sec,
      },
      handlers);
}

std::optional<std::string> AnonSessionServer::resolve_canonical_principal_id(
    const std::string& provider,
    const std::string& user_id) {
  const std::string key = provider + ":" + user_id;
  std::optional<CachedLink> hit;
  {
    std::lock_guard<std::mutex> lock(cache_mutex_);
    if (auto it = resolved_link_cache_.find(key); it != resolved_link_cache_.end()) {
      hit = it->second;
    }
  }

  if (hit.has_value() &&
      (std::chrono::steady_clock::now() - hit->cached_at) < std::chrono::seconds(60)) {
    return hit->principal_id;
  }

  try {
    const auto res = resolve_provider_user(provider, user_id);
    if (res.found && res.principal_id.has_value() && !res.principal_id->empty()) {
      std::lock_guard<std::mutex> lock(cache_mutex_);
      resolved_link_cache_[key] = CachedLink{
          .principal_id = *res.principal_id,
          .cached_at = std::chrono::steady_clock::now(),
      };
      return *res.principal_id;
    }
    return std::nullopt;
  } catch (...) {
    if (hit.has_value()) {
      return hit->principal_id;
    }
    throw;
  }
}

}  // namespace anonsession
