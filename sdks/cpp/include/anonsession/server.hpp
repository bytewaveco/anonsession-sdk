/// @file server.hpp
/// @brief Non-invasive, provider-agnostic server SDK for AnonSession.

#pragma once

#include <chrono>
#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>

#include "anonsession/http.hpp"
#include "anonsession/jwks.hpp"
#include "anonsession/types.hpp"
#include "anonsession/webhook.hpp"

namespace anonsession {

/// @brief Event payload passed to `ServerOptions::on_promote` when a new account adopts a guest principal.
struct PromoteHookEvent {
  /// @brief Canonical principal identifier promoted onto the new account (`prn_...`).
  std::string principal_id;
  /// @brief Auth provider slug supplied during the claim.
  std::string provider;
  /// @brief User identifier in your auth system.
  std::string user_id;
  /// @brief Server-controlled JSON context originally attached to the anonymous principal.
  JsonObject context = JsonObject::object();
  /// @brief `true` when the host app may persist `principal_id` to the provider's `external_id`.
  bool should_write_external_id = false;
  /// @brief Full `ClaimOutcome` returned by AnonSession.
  ClaimOutcome outcome;
};

/// @brief Event payload passed to `ServerOptions::on_merge` when a guest merges into an existing account.
struct MergeHookEvent {
  /// @brief Anonymous principal identifier whose application rows should be re-parented (`prn_...`).
  std::string from_principal_id;
  /// @brief Existing account's canonical surviving principal identifier (`prn_...`).
  std::string to_principal_id;
  /// @brief Auth provider slug supplied during the claim.
  std::string provider;
  /// @brief User identifier in your auth system.
  std::string user_id;
  /// @brief Server-controlled JSON context originally attached to the merged guest principal.
  JsonObject context = JsonObject::object();
  /// @brief Full `ClaimOutcome` returned by AnonSession.
  ClaimOutcome outcome;
};

/// @brief Configuration options for `AnonSessionServer`.
struct ServerOptions {
  /// @brief AnonSession API base URL (default: `"https://api.anonsession.com"`).
  std::string base_url = std::string(kDefaultBaseUrl);
  /// @brief Project identifier (`prj_...`) used for JWKS discovery and JWT `aud` validation.
  std::string project_id;
  /// @brief Project secret key (`sk_...`) used for privileged server-side calls.
  std::string secret_key;
  /// @brief Optional expected JWT `iss` claim override (default: `"{base_url}/v1/projects/{project_id}"`).
  std::optional<std::string> expected_issuer;
  /// @brief Optional default webhook signing secret (`whsec_...`) for `verify_webhook` and `handle_webhook`.
  std::optional<std::string> webhook_secret;
  /// @brief Optional hook invoked when a new account promotes an anonymous principal.
  std::function<void(const PromoteHookEvent&)> on_promote;
  /// @brief Optional hook invoked when a guest merges into an existing account.
  std::function<void(const MergeHookEvent&)> on_merge;
  /// @brief Whether to invoke `on_promote`/`on_merge` on idempotent claim replays (default: `true` for replay recovery).
  bool run_hooks_on_replay = true;
  /// @brief Optional custom stateless HTTP transport (defaults to `CurlHttpTransport`).
  std::shared_ptr<HttpTransport> http_transport;
  /// @brief Optional custom signature verifier callback passed through to `JwksVerifier`.
  VerifyAlgorithmFn verify_algorithm;
};

/// @brief Options for server-side anonymous session minting via `AnonSessionServer::mint_session`.
struct ServerMintSessionOptions {
  /// @brief Refresh-token transport mode (default: `SessionTransport::Bearer`).
  SessionTransport transport = SessionTransport::Bearer;
  /// @brief Optional trusted server-controlled JSON context stamped into JWT `ctx` (max 512 bytes serialized).
  std::optional<JsonObject> context;
  /// @brief Optional deterministic deduplication key returning the same active principal across reconnects.
  std::optional<std::string> dedupe_key;
  /// @brief Optional self-reported session type label (`"human"` or `"agent"`).
  /// Display metadata only; not an authorization check.
  std::optional<SessionType> session_type;
};

/// @brief Server-minted anonymous session paired with any `Set-Cookie` header to forward to the browser.
struct MintedSession {
  /// @brief Minted anonymous session credentials.
  MintSessionResponse session;
  /// @brief Optional `Set-Cookie` header returned by AnonSession (e.g., in cookie transport mode).
  std::optional<std::string> set_cookie;
};

/// @brief Options for `AnonSessionServer::start_redirect_claim`.
struct StartRedirectClaimOptions {
  /// @brief Optional explicit opaque refresh token override when not read from the `as_refresh` cookie.
  std::optional<std::string> refresh_token;
};

/// @brief Options for `AnonSessionServer::create_deferred_claim`.
struct CreateDeferredClaimOptions {
  /// @brief Optional custom token lifetime in seconds.
  std::optional<std::int64_t> ttl_seconds;
  /// @brief Optional expected email address enforced when the deferred receipt link is redeemed.
  std::optional<std::string> expected_email;
};

/// @brief Options passed to `AnonSessionServer::claim` across all four claim flows.
struct ClaimOptions {
  /// @brief Auth provider slug (e.g., `"workos"`, `"clerk"`, `"twitch"`).
  std::string provider;
  /// @brief User identifier assigned by your auth system.
  std::string user_id;
  /// @brief Optional canonical `prn_...` ID already stored on your provider's `external_id` field.
  std::optional<std::string> external_id;
  /// @brief Optional user email address.
  std::optional<std::string> email;
  /// @brief Whether your auth provider verified ownership of `email`.
  bool email_verified = false;
  /// @brief Flow A (`redirect`): opaque OAuth `state` parameter.
  std::optional<std::string> state;
  /// @brief Flow C (`handoff`): human-entered claim code (`XXXX-YYYY`).
  std::optional<std::string> claim_code;
  /// @brief Flow D (`deferred`): one-time deferred claim token (`dct_...`).
  std::optional<std::string> deferred_token;
  /// @brief Flow D (`deferred`): bypasses the `expected_email` check when `true`.
  bool skip_email_check = false;
  /// @brief Flows A & B (`redirect`, `embedded`): explicit refresh token override when not read from `as_refresh` cookie.
  std::optional<std::string> refresh_token;
};

/// @brief Normalized result returned by `AnonSessionServer::claim`.
struct ClaimResult {
  /// @brief `ClaimOutcomeKind::Promoted` or `ClaimOutcomeKind::Merged`.
  ClaimOutcomeKind outcome = ClaimOutcomeKind::Promoted;
  /// @brief Canonical surviving principal identifier (`prn_...`).
  std::string principal_id;
  /// @brief Previous anonymous principal identifier whose rows should be re-parented on merge, if any.
  std::optional<std::string> merged_from_principal_id;
  /// @brief Auth provider slug.
  std::string provider;
  /// @brief User identifier in your auth system.
  std::string user_id;
  /// @brief Parsed server-controlled JSON context originally attached to the claimed principal.
  JsonObject context = JsonObject::object();
  /// @brief `true` when the host app may persist `principal_id` to the provider's `external_id`.
  bool should_write_external_id = false;
  /// @brief `true` when this response is an idempotent replay of an already-completed claim.
  bool idempotent_replay = false;
  /// @brief Optional `Set-Cookie` header clearing `as_refresh` on browser claims.
  std::optional<std::string> clear_cookie_header;
  /// @brief Raw underlying API `ClaimOutcome` payload.
  ClaimOutcome raw;
};

/// @brief Optional overrides for `AnonSessionServer::verify_webhook` and `AnonSessionServer::handle_webhook`.
struct ServerWebhookOptions {
  /// @brief Optional webhook secret override (defaults to `ServerOptions::webhook_secret`).
  std::optional<std::string> secret;
  /// @brief Maximum allowed timestamp drift in seconds (default: 300).
  std::int64_t tolerance_sec = webhook::kDefaultWebhookToleranceSec;
  /// @brief Optional Unix timestamp override in seconds (for deterministic tests).
  std::optional<std::int64_t> now_sec;
};

/// @brief Thread-safe, provider-agnostic server SDK for AnonSession.
///
/// Verifies anonymous JWTs locally with zero network hops via cached JWKS, pairs with any auth
/// library via `resolve` / `resolve_headers`, runs all four atomic claim flows via `claim`,
/// and verifies signed webhook deliveries via `verify_webhook` / `handle_webhook`.
class AnonSessionServer {
 public:
  /// @brief Constructs a provider-agnostic `AnonSessionServer` bound to a project.
  /// @param opts Project ID, secret key, API base URL, optional webhook secret, hooks, and transport.
  explicit AnonSessionServer(ServerOptions opts);

  /// @brief Verifies an anonymous Bearer JWT locally against the cached project JWKS,
  /// enforcing `anon == true`, `exp`, `iss`, and `aud`.
  /// @param token Compact anonymous JWT string.
  /// @param now_sec Optional wall-clock override in Unix seconds (for deterministic tests).
  /// @return Verified `AnonJwtClaims`.
  /// @throws AnonSessionError On invalid signatures, expired tokens, or claim policy failures.
  [[nodiscard]] AnonJwtClaims verify_token(
      std::string_view token,
      std::optional<std::int64_t> now_sec = std::nullopt);

  /// @brief Extracts and locally verifies an anonymous `Authorization: Bearer` JWT from incoming headers.
  /// @param headers Incoming HTTP request headers.
  /// @param now_sec Optional wall-clock override in Unix seconds (for deterministic tests).
  /// @return Verified `AnonymousSession`, or std::nullopt when absent or invalid.
  [[nodiscard]] std::optional<AnonymousSession> verify_headers(
      const HttpHeaders& headers,
      std::optional<std::int64_t> now_sec = std::nullopt);

  /// @brief Resolves a single canonical `AppSession` (`Authenticated` or `Anonymous`) from incoming headers
  /// and an optional authenticated provider user.
  ///
  /// Authenticated users always take precedence over anonymous tokens. Uses a 60-second in-memory link cache
  /// with stale fallback during upstream outages, and skips `/v1/principals/resolve` completely when
  /// `authenticated_user->external_id` is prefixed with `"prn_"`.
  ///
  /// @param headers Incoming HTTP request headers.
  /// @param authenticated_user Optional authenticated user supplied by your existing auth system.
  /// @param now_sec Optional wall-clock override in Unix seconds for anonymous JWT verification.
  /// @return Unified `AppSession`, or std::nullopt when neither authenticated nor anonymous session is present.
  /// @throws AnonSessionError If `/v1/principals/resolve` fails and no stale cached link exists.
  [[nodiscard]] std::optional<AppSession> resolve_headers(
      const HttpHeaders& headers,
      const std::optional<AuthenticatedUserInput>& authenticated_user = std::nullopt,
      std::optional<std::int64_t> now_sec = std::nullopt);

  /// @brief Alias for `resolve_headers` resolving a unified `AppSession` from headers and optional authenticated user.
  /// @param headers Incoming HTTP request headers.
  /// @param authenticated_user Optional authenticated user supplied by your existing auth system.
  /// @param now_sec Optional wall-clock override in Unix seconds for anonymous JWT verification.
  /// @return Unified `AppSession`, or std::nullopt when neither authenticated nor anonymous session is present.
  /// @throws AnonSessionError If `/v1/principals/resolve` fails and no stale cached link exists.
  [[nodiscard]] std::optional<AppSession> resolve(
      const HttpHeaders& headers,
      const std::optional<AuthenticatedUserInput>& authenticated_user = std::nullopt,
      std::optional<std::int64_t> now_sec = std::nullopt);

  /// @brief Mints an anonymous session from a trusted backend using `sk_...` (bypasses Turnstile, PoW, and IP rate limits).
  /// @param opts Optional transport mode, server-controlled JWT context, and deduplication key.
  /// @return `MintedSession` containing session credentials and any `Set-Cookie` header.
  /// @throws AnonSessionError On API errors.
  [[nodiscard]] MintedSession mint_session(const ServerMintSessionOptions& opts = {});

  /// @brief Shallow-merges server-controlled `context_json` on an active anonymous principal.
  /// @param principal_id Target principal identifier (`prn_...`).
  /// @param context JSON object patch to merge (max 512 bytes serialized).
  /// @return Updated `PrincipalInfo`.
  /// @throws AnonSessionError On API errors.
  [[nodiscard]] PrincipalInfo update_context(
      std::string_view principal_id,
      const JsonObject& context);

  /// @brief Fetches status, merge pointer, and metadata for a principal (`GET /v1/principals/:id`).
  /// @param principal_id Target principal identifier (`prn_...`).
  /// @return `PrincipalInfo` record.
  /// @throws AnonSessionError On API errors.
  [[nodiscard]] PrincipalInfo get_principal(std::string_view principal_id);

  /// @brief Revokes a principal and all of its active refresh-token families (`POST /v1/principals/:id/revoke`).
  /// @param principal_id Target principal identifier (`prn_...`).
  /// @throws AnonSessionError On API errors.
  void revoke_principal(std::string_view principal_id);

  /// @brief Resolves a `(provider, user_id)` pair to its canonical AnonSession `principal_id` (`POST /v1/principals/resolve`).
  /// @param provider Auth provider slug.
  /// @param user_id User identifier in your auth system.
  /// @return `ResolveProviderResponse` indicating whether a link exists.
  /// @throws AnonSessionError On API errors.
  [[nodiscard]] ResolveProviderResponse resolve_provider_user(
      std::string_view provider,
      std::string_view user_id);

  /// @brief Starts a Flow A redirect claim intent bound to the visitor's anonymous session.
  ///
  /// Extracts ONLY `as_refresh` from `headers` (into JSON body `refresh_token`) and never forwards
  /// unrelated application cookies to AnonSession.
  ///
  /// @param headers Incoming HTTP request headers (may be empty if `opts.refresh_token` is supplied).
  /// @param opts Optional explicit refresh token override.
  /// @return `RedirectClaimStarted` with `ticket_id`, opaque `state`, and `expires_at`.
  /// @throws AnonSessionError On API errors.
  [[nodiscard]] RedirectClaimStarted start_redirect_claim(
      const HttpHeaders& headers = {},
      const StartRedirectClaimOptions& opts = {});

  /// @brief Creates a Flow D long-lived deferred claim token (`dct_...`) suitable for receipt emails or SMS links.
  /// @param principal_id Active anonymous principal identifier (`prn_...`).
  /// @param opts Optional custom TTL and expected email verification guard.
  /// @return `DeferredClaimCreated` with `ticket_id`, `deferred_token`, and `expires_at`.
  /// @throws AnonSessionError On API errors.
  [[nodiscard]] DeferredClaimCreated create_deferred_claim(
      std::string_view principal_id,
      const CreateDeferredClaimOptions& opts = {});

  /// @brief Atomically claims an anonymous principal across any of the four claim flows:
  /// - Set `opts.state` for Flow A (`redirect`).
  /// - Set `opts.claim_code` for Flow C (`handoff`).
  /// - Set `opts.deferred_token` for Flow D (`deferred`).
  /// - Leave all three empty for Flow B (`embedded`), reading `as_refresh` from `headers` or `opts.refresh_token`.
  ///
  /// Never forwards arbitrary incoming `Cookie` headers; extracts only `as_refresh` into JSON body `refresh_token`.
  /// Only sends `verified_email` on Flow D when `policy::can_send_verified_email(opts.email, opts.email_verified)` is true.
  ///
  /// @param headers Incoming HTTP request headers (may be empty for handoff/deferred or explicit `refresh_token`).
  /// @param opts Authenticated user details plus flow-specific claim proof.
  /// @return Normalized `ClaimResult`.
  /// @throws AnonSessionError On API errors or if `on_promote`/`on_merge` hooks throw.
  [[nodiscard]] ClaimResult claim(const HttpHeaders& headers, const ClaimOptions& opts);

  /// @brief Verifies an incoming webhook request using `opts.secret` or `ServerOptions::webhook_secret`.
  /// @param headers Incoming HTTP headers.
  /// @param raw_body Exact raw request body bytes.
  /// @param opts Optional secret, replay tolerance, and clock overrides.
  /// @return Verified `WebhookEvent`.
  /// @throws AnonSessionError With status 500 (`missing_webhook_secret`) if no secret is configured,
  /// status 401 on invalid signature, or status 400 on malformed/unknown payload.
  [[nodiscard]] WebhookEvent verify_webhook(
      const HttpHeaders& headers,
      std::string_view raw_body,
      const ServerWebhookOptions& opts = {}) const;

  /// @brief Verifies an incoming webhook request and dispatches it to typed `WebhookHandlers`.
  /// @param headers Incoming HTTP headers.
  /// @param raw_body Exact raw request body bytes.
  /// @param handlers Event callbacks (`on_promoted`, `on_merged`, `on_expired`, `on_event`).
  /// @param opts Optional secret, replay tolerance, and clock overrides.
  /// @return Verified `WebhookEvent` after all matching handlers complete.
  /// @throws AnonSessionError When no secret is configured, verification fails, or a handler throws.
  WebhookEvent handle_webhook(
      const HttpHeaders& headers,
      std::string_view raw_body,
      const webhook::WebhookHandlers& handlers,
      const ServerWebhookOptions& opts = {}) const;

 private:
  struct CachedLink {
    std::string principal_id;
    std::chrono::steady_clock::time_point cached_at;
  };

  std::optional<std::string> resolve_canonical_principal_id(
      const std::string& provider,
      const std::string& user_id);

  AnonHttpClient http_;
  JwksVerifier jwks_;
  std::optional<std::string> webhook_secret_;
  std::function<void(const PromoteHookEvent&)> on_promote_;
  std::function<void(const MergeHookEvent&)> on_merge_;
  bool run_hooks_on_replay_;

  std::mutex cache_mutex_;
  std::map<std::string, CachedLink> resolved_link_cache_;
};

}  // namespace anonsession
