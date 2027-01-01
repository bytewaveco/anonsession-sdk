/// @file types.hpp
/// @brief Wire protocol enums, data structures, session models, and webhook event types.

#pragma once

#include <cstdint>
#include <nlohmann/json.hpp>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace anonsession {

/// @brief Arbitrary JSON value used inside JWT claims and principal contexts.
using JsonValue = nlohmann::json;

/// @brief JSON object map used for JWT `ctx` claims and server-controlled principal context.
using JsonObject = nlohmann::json;

/// @brief JWT signing algorithm supported by AnonSession JWKS verification and key rotation.
enum class SigningAlg {
  /// @brief ECDSA over P-256 with SHA-256 (`"ES256"`).
  ES256,
  /// @brief Post-Quantum FIPS 204 ML-DSA-44 per RFC 9964 (`"ML-DSA-44"`).
  ML_DSA_44,
  /// @brief Post-Quantum FIPS 204 ML-DSA-65 per RFC 9964 (`"ML-DSA-65"`).
  ML_DSA_65,
  /// @brief RSASSA-PKCS1-v1_5 with SHA-256 (`"RS256"`).
  RS256,
};

/// @brief Converts a SigningAlg enum value to its canonical JWS wire string.
/// @param alg Signing algorithm enum value.
/// @return Canonical JWS algorithm identifier (`"ES256"`, `"ML-DSA-44"`, `"ML-DSA-65"`, or `"RS256"`).
[[nodiscard]] std::string_view to_string(SigningAlg alg) noexcept;

/// @brief Parses a canonical JWS algorithm string into SigningAlg.
/// @param value Wire algorithm string.
/// @return Parsed SigningAlg, or std::nullopt if unrecognized.
[[nodiscard]] std::optional<SigningAlg> parse_signing_alg(std::string_view value) noexcept;

/// @brief Refresh-token transport mode for anonymous sessions.
enum class SessionTransport {
  /// @brief Returns the opaque refresh token in JSON for CLIs, extensions, mobile apps, and agents.
  Bearer,
  /// @brief Stores the 32-byte opaque refresh token exclusively in an HttpOnly `as_refresh` cookie.
  Cookie,
};

/// @brief Converts a SessionTransport enum value to its lowercase wire string.
/// @param transport Refresh-token transport mode.
/// @return `"bearer"` or `"cookie"`.
[[nodiscard]] std::string_view to_string(SessionTransport transport) noexcept;

/// @brief Parses a lowercase transport wire string into SessionTransport.
/// @param value Wire transport string.
/// @return Parsed SessionTransport, or std::nullopt if unrecognized.
[[nodiscard]] std::optional<SessionTransport> parse_session_transport(
    std::string_view value) noexcept;

/// @brief Self-reported or inferred session type label (`"human"` or `"agent"`).
///
/// Display metadata only; must not be used for authorization decisions.
enum class SessionType {
  /// @brief Interactive human session (`"human"`).
  Human,
  /// @brief Autonomous AI agent or script session (`"agent"`).
  Agent,
};

/// @brief Converts a SessionType enum value to its lowercase wire string.
/// @param session_type Session type label.
/// @return `"human"` or `"agent"`.
[[nodiscard]] std::string_view to_string(SessionType session_type) noexcept;

/// @brief Parses a lowercase session-type wire string into SessionType.
/// @param value Wire session type string.
/// @return Parsed SessionType, or std::nullopt if unrecognized.
[[nodiscard]] std::optional<SessionType> parse_session_type(std::string_view value) noexcept;

/// @brief Per-project abuse-protection policy enforced on public (`pk_...`) `POST /v1/sessions` requests.
enum class AbuseMode {
  /// @brief No mint challenge required (`"none"`).
  None,
  /// @brief Adaptive risk-based challenge (`"adaptive"`).
  Adaptive,
  /// @brief Cloudflare Turnstile required (`"turnstile"`).
  Turnstile,
  /// @brief Stateless SHA-256 Proof-of-Work required (`"pow"`).
  Pow,
  /// @brief Accepts either Turnstile or Proof-of-Work (`"challenge"`).
  Challenge,
};

/// @brief Converts an AbuseMode enum value to its lowercase wire string.
/// @param mode Abuse-protection policy mode.
/// @return Wire string representation.
[[nodiscard]] std::string_view to_string(AbuseMode mode) noexcept;

/// @brief Parses a lowercase abuse-mode string into AbuseMode.
/// @param value Wire abuse mode string.
/// @return Parsed AbuseMode, or std::nullopt if unrecognized.
[[nodiscard]] std::optional<AbuseMode> parse_abuse_mode(std::string_view value) noexcept;

/// @brief Account-upgrade claim ceremony mode supported by `POST /v1/claims/complete`.
enum class ClaimMode {
  /// @brief Same-browser OAuth redirect flow (`"redirect"`).
  Redirect,
  /// @brief In-page modal or embedded signup flow (`"embedded"`).
  Embedded,
  /// @brief Cross-context PKCE handoff flow (`"handoff"`).
  Handoff,
  /// @brief Long-lived deferred receipt email/SMS claim flow (`"deferred"`).
  Deferred,
};

/// @brief Converts a ClaimMode enum value to its lowercase wire string.
/// @param mode Claim ceremony mode.
/// @return Wire string representation.
[[nodiscard]] std::string_view to_string(ClaimMode mode) noexcept;

/// @brief Parses a lowercase claim-mode string into ClaimMode.
/// @param value Wire claim mode string.
/// @return Parsed ClaimMode, or std::nullopt if unrecognized.
[[nodiscard]] std::optional<ClaimMode> parse_claim_mode(std::string_view value) noexcept;

/// @brief Lifecycle state of an AnonSession principal (`prn_...`).
enum class PrincipalStatus {
  /// @brief Active unclaimed anonymous principal (`"active"`).
  Active,
  /// @brief Promoted onto a newly registered account (`"claimed"`).
  Claimed,
  /// @brief Merged into an existing canonical account principal (`"merged"`).
  Merged,
  /// @brief Expired after passing TTL without being claimed (`"expired"`).
  Expired,
  /// @brief Explicitly revoked (`"revoked"`).
  Revoked,
};

/// @brief Converts a PrincipalStatus enum value to its lowercase wire string.
/// @param status Principal lifecycle status.
/// @return Wire string representation.
[[nodiscard]] std::string_view to_string(PrincipalStatus status) noexcept;

/// @brief Parses a lowercase principal-status string into PrincipalStatus.
/// @param value Wire status string.
/// @return Parsed PrincipalStatus, or std::nullopt if unrecognized.
[[nodiscard]] std::optional<PrincipalStatus> parse_principal_status(
    std::string_view value) noexcept;

/// @brief Outcome discriminator indicating whether a claim promoted or merged a principal.
enum class ClaimOutcomeKind {
  /// @brief A brand-new account adopted the guest `principal_id` with zero row migration (`"promoted"`).
  Promoted,
  /// @brief A guest session linked into an existing account and rows should be re-parented (`"merged"`).
  Merged,
};

/// @brief Converts a ClaimOutcomeKind enum value to its lowercase wire string.
/// @param kind Claim outcome kind.
/// @return `"promoted"` or `"merged"`.
[[nodiscard]] std::string_view to_string(ClaimOutcomeKind kind) noexcept;

/// @brief Parses a lowercase claim-outcome string into ClaimOutcomeKind.
/// @param value Wire outcome string.
/// @return Parsed ClaimOutcomeKind, or std::nullopt if unrecognized.
[[nodiscard]] std::optional<ClaimOutcomeKind> parse_claim_outcome_kind(
    std::string_view value) noexcept;

/// @brief State of a PKCE cross-context handoff ticket.
enum class HandoffStatus {
  /// @brief Waiting for human browser confirmation (`"pending"`).
  Pending,
  /// @brief Claimed into a full user account (`"redeemed"`).
  Redeemed,
  /// @brief Expired prior to redemption (`"expired"`).
  Expired,
};

/// @brief Converts a HandoffStatus enum value to its lowercase wire string.
/// @param status Handoff ticket status.
/// @return `"pending"`, `"redeemed"`, or `"expired"`.
[[nodiscard]] std::string_view to_string(HandoffStatus status) noexcept;

/// @brief Parses a lowercase handoff-status string into HandoffStatus.
/// @param value Wire handoff status string.
/// @return Parsed HandoffStatus, or std::nullopt if unrecognized.
[[nodiscard]] std::optional<HandoffStatus> parse_handoff_status(std::string_view value) noexcept;

/// @brief Classification of a resolved session returned by policy and server resolution.
enum class SessionKind {
  /// @brief Authenticated provider user session (`"authenticated"`).
  Authenticated,
  /// @brief Locally verified anonymous session (`"anonymous"`).
  Anonymous,
  /// @brief Neither authenticated nor anonymous session present (`"none"`).
  None,
};

/// @brief Converts a SessionKind enum value to its lowercase string representation.
/// @param kind Session kind.
/// @return `"authenticated"`, `"anonymous"`, or `"none"`.
[[nodiscard]] std::string_view to_string(SessionKind kind) noexcept;

/// @brief Event type delivered in the `X-AnonSession-Event` webhook header.
enum class WebhookEventType {
  /// @brief Emitted when a new account adopts a guest principal (`"principal.promoted"`).
  PrincipalPromoted,
  /// @brief Emitted when a guest principal merges into an existing account (`"principal.merged"`).
  PrincipalMerged,
  /// @brief Emitted when unclaimed anonymous principals pass their TTL (`"principal.expired"`).
  PrincipalExpired,
};

/// @brief Converts a WebhookEventType enum value to its header wire string.
/// @param type Webhook event type.
/// @return `"principal.promoted"`, `"principal.merged"`, or `"principal.expired"`.
[[nodiscard]] std::string_view to_string(WebhookEventType type) noexcept;

/// @brief Parses a webhook event header string into WebhookEventType.
/// @param value Value of the `X-AnonSession-Event` header.
/// @return Parsed WebhookEventType, or std::nullopt if unsupported.
[[nodiscard]] std::optional<WebhookEventType> parse_webhook_event_type(
    std::string_view value) noexcept;

/// @brief Stateless SHA-256 Proof-of-Work challenge returned by `POST /v1/challenges/pow`.
struct PowChallengeResponse {
  /// @brief HMAC-signed challenge string bound to project, difficulty, and expiry.
  std::string challenge;
  /// @brief Required number of leading zero bits in `SHA-256("<challenge>:<nonce>")`.
  int difficulty = 0;
  /// @brief Proof-of-Work algorithm identifier (`"sha256-leading-zero-bits"`).
  std::string algorithm;
  /// @brief Unix timestamp (seconds) after which this challenge expires.
  std::int64_t expires_at = 0;
};

/// @brief Signed claims embedded inside an AnonSession anonymous access JWT.
struct AnonJwtClaims {
  /// @brief Project issuer URL (`https://<host>/v1/projects/<project_id>`).
  std::string iss;
  /// @brief Stable canonical principal identifier (`prn_...`).
  std::string sub;
  /// @brief Target project identifier (`prj_...`).
  std::string aud;
  /// @brief Issued-at Unix timestamp in seconds.
  std::int64_t iat = 0;
  /// @brief Expiration Unix timestamp in seconds.
  std::int64_t exp = 0;
  /// @brief Unique JWT identifier (`tok_...`).
  std::string jti;
  /// @brief Discriminator marking this JWT as an anonymous session token (always `true`).
  bool anon = false;
  /// @brief Refresh-token family/session identifier (`rfs_...`).
  std::string sid;
  /// @brief Server-controlled immutable context object stamped into the JWT (max 512 bytes).
  JsonObject ctx = JsonObject::object();
};

/// @brief Response payload returned by `POST /v1/sessions`.
struct MintSessionResponse {
  /// @brief Canonical principal identifier (`prn_...`).
  std::string principal_id;
  /// @brief Short-lived signed Bearer JWT.
  std::string access_token;
  /// @brief Rotating opaque refresh token (`asr_...`), present in bearer mode and absent in cookie mode.
  std::optional<std::string> refresh_token;
  /// @brief Token scheme (always `"Bearer"`).
  std::string token_type;
  /// @brief Access token lifetime in seconds.
  std::int64_t expires_in = 0;
  /// @brief Access token expiry Unix timestamp in seconds.
  std::int64_t expires_at = 0;
  /// @brief Algorithm identifier used to sign `access_token`.
  std::string alg;
  /// @brief `true` when an existing active principal was returned via `dedupe_key`.
  bool deduped = false;
  /// @brief Self-reported or inferred session type label (`"human"` or `"agent"`), or std::nullopt if unset.
  /// Display metadata only; not an authorization check.
  std::optional<SessionType> session_type;
};

/// @brief Response payload returned by `POST /v1/sessions/refresh`.
struct RefreshSessionResponse {
  /// @brief Canonical principal identifier (`prn_...`).
  std::string principal_id;
  /// @brief Newly minted short-lived Bearer JWT.
  std::string access_token;
  /// @brief Newly rotated opaque refresh token (`asr_...`), present in bearer mode and absent in cookie mode.
  std::optional<std::string> refresh_token;
  /// @brief Token scheme (always `"Bearer"`).
  std::string token_type;
  /// @brief Access token lifetime in seconds.
  std::int64_t expires_in = 0;
  /// @brief Access token expiry Unix timestamp in seconds.
  std::int64_t expires_at = 0;
  /// @brief Algorithm identifier used to sign `access_token`.
  std::string alg;
};

/// @brief Response payload returned by `POST /v1/claims/redirect`.
struct RedirectClaimStarted {
  /// @brief Claim ticket identifier (`clm_...`).
  std::string ticket_id;
  /// @brief Opaque OAuth `state` parameter bound to the caller's anonymous refresh session.
  std::string state;
  /// @brief Ticket expiry Unix timestamp in seconds.
  std::int64_t expires_at = 0;
};

/// @brief Response payload returned by `POST /v1/claims/handoff`.
struct HandoffClaimStarted {
  /// @brief Claim ticket identifier (`clm_...`) passed to `/v1/claims/handoff/poll`.
  std::string handoff_id;
  /// @brief Short human-enterable claim code (`XXXX-YYYY`) for browser confirmation.
  std::string claim_code;
  /// @brief Handoff expiry Unix timestamp in seconds.
  std::int64_t expires_at = 0;
};

/// @brief Result of atomically claiming an anonymous principal into a full auth provider account.
struct ClaimOutcome {
  /// @brief Promoted (new account) or Merged (existing account).
  ClaimOutcomeKind outcome = ClaimOutcomeKind::Promoted;
  /// @brief Canonical surviving principal identifier (`prn_...`).
  std::string principal_id;
  /// @brief Previous anonymous principal identifier when merged, or std::nullopt when promoted.
  std::optional<std::string> merged_from_principal_id;
  /// @brief Auth provider slug (e.g., `"workos"`, `"clerk"`, `"twitch"`).
  std::string provider;
  /// @brief User identifier assigned by the upstream auth provider.
  std::string provider_user_id;
  /// @brief Raw JSON string of server-controlled context attached to the claimed principal.
  std::string context_json = "{}";
  /// @brief `true` when the host backend may persist `principal_id` to the provider's `external_id`.
  bool should_write_external_id = false;
  /// @brief `true` when this response is an idempotent replay of an already-completed claim.
  bool idempotent_replay = false;
};

/// @brief Response payload returned by `POST /v1/claims/handoff/poll`.
struct HandoffPollResponse {
  /// @brief Current status of the PKCE handoff ticket.
  HandoffStatus status = HandoffStatus::Pending;
  /// @brief Completed claim outcome once `status == HandoffStatus::Redeemed`.
  std::optional<ClaimOutcome> claim;
};

/// @brief Response payload returned by `POST /v1/claims/deferred`.
struct DeferredClaimCreated {
  /// @brief Claim ticket identifier (`clm_...`).
  std::string ticket_id;
  /// @brief One-time deferred claim token (`dct_...`) suitable for receipt emails or SMS links.
  std::string deferred_token;
  /// @brief Token expiry Unix timestamp in seconds.
  std::int64_t expires_at = 0;
};

/// @brief Server-side principal record returned by `GET /v1/principals/:id` and `PATCH /v1/principals/:id/context`.
struct PrincipalInfo {
  /// @brief Principal identifier (`prn_...`).
  std::string id;
  /// @brief Owning project identifier (`prj_...`).
  std::string project_id;
  /// @brief Current principal lifecycle status.
  PrincipalStatus status = PrincipalStatus::Active;
  /// @brief Target canonical principal identifier if merged, otherwise std::nullopt.
  std::optional<std::string> merged_into_id;
  /// @brief Raw JSON string of server-controlled context.
  std::string context_json = "{}";
  /// @brief Creation Unix timestamp in seconds.
  std::int64_t created_at = 0;
  /// @brief Last-seen Unix timestamp in seconds.
  std::int64_t last_seen_at = 0;
  /// @brief Expiry Unix timestamp in seconds for unclaimed anonymous principals.
  std::int64_t expires_at = 0;
  /// @brief Claim Unix timestamp in seconds, or std::nullopt if unclaimed.
  std::optional<std::int64_t> claimed_at;
  /// @brief Self-reported or inferred session type label (`"human"` or `"agent"`), or std::nullopt if unset.
  /// Display metadata only; not an authorization check.
  std::optional<SessionType> session_type;
};

/// @brief Response payload returned by `POST /v1/principals/resolve`.
struct ResolveProviderResponse {
  /// @brief `true` when a `provider_links` mapping exists for `(provider, provider_user_id)`.
  bool found = false;
  /// @brief Canonical principal identifier (`prn_...`) when found, otherwise std::nullopt.
  std::optional<std::string> principal_id;
  /// @brief Whether `external_id` write-back has been recorded as synced.
  bool external_id_synced = false;
};

/// @brief Authenticated user details supplied by your existing auth library.
struct AuthenticatedUserInput {
  /// @brief Stable provider slug stored in `provider_links` (e.g., `"workos"`, `"clerk"`, `"auth0"`).
  std::string provider;
  /// @brief User identifier assigned by your auth system.
  std::string user_id;
  /// @brief Optional canonical `prn_...` principal ID already stored on your provider's `external_id` field.
  /// When prefixed with `"prn_"`, `resolve()` skips `/v1/principals/resolve` completely.
  std::optional<std::string> external_id;
  /// @brief Optional user email address used for deferred claim verification when `email_verified` is `true`.
  std::optional<std::string> email;
  /// @brief Whether your auth provider has verified ownership of `email`.
  bool email_verified = false;
  /// @brief Optional active organization identifier carried through on the resolved session.
  std::optional<std::string> org_id;
};

/// @brief Verified anonymous session resolved locally from a Bearer JWT via cached JWKS.
struct AnonymousSession {
  /// @brief Stable canonical principal identifier (`prn_...`).
  std::string principal_id;
  /// @brief Server-controlled immutable context object embedded in the JWT (`ctx`).
  JsonObject context = JsonObject::object();
  /// @brief Token expiration Unix timestamp in seconds.
  std::int64_t expires_at = 0;
  /// @brief Full verified anonymous JWT claims.
  AnonJwtClaims claims;
};

/// @brief Authenticated session resolved by pairing your auth user with its canonical AnonSession `principal_id`.
struct AuthenticatedSession {
  /// @brief Canonical surviving principal identifier (`prn_...` when linked, or `user_id` when unlinked).
  std::string principal_id;
  /// @brief `true` when `principal_id` resolved to a linked AnonSession `prn_...` principal.
  bool principal_linked = false;
  /// @brief Provider slug supplied by your auth system.
  std::string provider;
  /// @brief User identifier supplied by your auth system.
  std::string user_id;
  /// @brief Active organization identifier, if supplied.
  std::optional<std::string> org_id;
  /// @brief User email address, if supplied.
  std::optional<std::string> email;
};

/// @brief Unified session returned by `AnonSessionServer::resolve` and `AnonSessionServer::resolve_headers`.
struct AppSession {
  /// @brief Discriminator (`SessionKind::Anonymous` or `SessionKind::Authenticated`).
  SessionKind kind = SessionKind::None;
  /// @brief Canonical surviving principal identifier for either session kind.
  std::string principal_id;
  /// @brief `true` when `kind == SessionKind::Anonymous`.
  bool is_anonymous = false;
  /// @brief Populated when `kind == SessionKind::Anonymous`.
  std::optional<AnonymousSession> anonymous;
  /// @brief Populated when `kind == SessionKind::Authenticated`.
  std::optional<AuthenticatedSession> authenticated;
};

/// @brief Verified `principal.promoted` webhook event emitted when a new account adopts a guest principal.
struct PrincipalPromotedWebhookEvent {
  /// @brief Unique delivery identifier from `X-AnonSession-Delivery`, if present.
  std::optional<std::string> delivery_id;
  /// @brief Canonical promoted principal identifier (`prn_...`).
  std::string principal_id;
  /// @brief Auth provider slug.
  std::string provider;
  /// @brief Upstream provider user identifier.
  std::string user_id;
  /// @brief Parsed server-controlled JSON context attached to the promoted principal.
  JsonObject context = JsonObject::object();
  /// @brief `true` when the host app may persist `principal_id` to the provider's `external_id`.
  bool should_write_external_id = false;
  /// @brief Raw `ClaimOutcome` payload delivered by AnonSession.
  ClaimOutcome raw;
};

/// @brief Verified `principal.merged` webhook event emitted when a guest merges into an existing account.
struct PrincipalMergedWebhookEvent {
  /// @brief Unique delivery identifier from `X-AnonSession-Delivery`, if present.
  std::optional<std::string> delivery_id;
  /// @brief Surviving canonical principal identifier (`prn_...`).
  std::string principal_id;
  /// @brief Guest principal identifier whose rows should be re-parented (`prn_...`).
  std::string merged_from_principal_id;
  /// @brief Auth provider slug.
  std::string provider;
  /// @brief Upstream provider user identifier.
  std::string user_id;
  /// @brief Parsed server-controlled JSON context attached to the merged guest principal.
  JsonObject context = JsonObject::object();
  /// @brief Raw `ClaimOutcome` payload delivered by AnonSession.
  ClaimOutcome raw;
};

/// @brief Verified `principal.expired` webhook event emitted when unclaimed anonymous principals pass their TTL.
struct PrincipalExpiredWebhookEvent {
  /// @brief Unique delivery identifier from `X-AnonSession-Delivery`, if present.
  std::optional<std::string> delivery_id;
  /// @brief Expired anonymous principal identifiers (`prn_...`) eligible for application cleanup.
  std::vector<std::string> principal_ids;
};

/// @brief Unified verified webhook event returned by `verify_webhook_request` and `handle_webhook`.
struct WebhookEvent {
  /// @brief Verified webhook event type discriminator.
  WebhookEventType type = WebhookEventType::PrincipalPromoted;
  /// @brief Unique delivery identifier from `X-AnonSession-Delivery`, if present.
  std::optional<std::string> delivery_id;
  /// @brief Populated when `type == WebhookEventType::PrincipalPromoted`.
  std::optional<PrincipalPromotedWebhookEvent> promoted;
  /// @brief Populated when `type == WebhookEventType::PrincipalMerged`.
  std::optional<PrincipalMergedWebhookEvent> merged;
  /// @brief Populated when `type == WebhookEventType::PrincipalExpired`.
  std::optional<PrincipalExpiredWebhookEvent> expired;
};

/// @brief Parses a JSON object string into a JsonObject, returning an empty object on invalid input.
/// @param raw Raw JSON string.
/// @return Parsed JSON object, or `{}` if input is empty, invalid, or not a JSON object.
[[nodiscard]] JsonObject parse_context_json(std::string_view raw);

/// @brief Deserializes PowChallengeResponse from JSON.
/// @param j JSON object payload.
/// @return Deserialized PowChallengeResponse.
/// @throws AnonSessionError When required fields are missing or invalid.
[[nodiscard]] PowChallengeResponse parse_pow_challenge_response(const JsonValue& j);

/// @brief Deserializes AnonJwtClaims from JSON.
/// @param j JSON object payload.
/// @return Deserialized AnonJwtClaims.
/// @throws AnonSessionError When required fields are missing or invalid.
[[nodiscard]] AnonJwtClaims parse_anon_jwt_claims(const JsonValue& j);

/// @brief Deserializes MintSessionResponse from JSON.
/// @param j JSON object payload.
/// @return Deserialized MintSessionResponse.
/// @throws AnonSessionError When required fields are missing or invalid.
[[nodiscard]] MintSessionResponse parse_mint_session_response(const JsonValue& j);

/// @brief Deserializes RefreshSessionResponse from JSON.
/// @param j JSON object payload.
/// @return Deserialized RefreshSessionResponse.
/// @throws AnonSessionError When required fields are missing or invalid.
[[nodiscard]] RefreshSessionResponse parse_refresh_session_response(const JsonValue& j);

/// @brief Deserializes RedirectClaimStarted from JSON.
/// @param j JSON object payload.
/// @return Deserialized RedirectClaimStarted.
/// @throws AnonSessionError When required fields are missing or invalid.
[[nodiscard]] RedirectClaimStarted parse_redirect_claim_started(const JsonValue& j);

/// @brief Deserializes HandoffClaimStarted from JSON.
/// @param j JSON object payload.
/// @return Deserialized HandoffClaimStarted.
/// @throws AnonSessionError When required fields are missing or invalid.
[[nodiscard]] HandoffClaimStarted parse_handoff_claim_started(const JsonValue& j);

/// @brief Deserializes ClaimOutcome from JSON.
/// @param j JSON object payload.
/// @return Deserialized ClaimOutcome.
/// @throws AnonSessionError When required fields are missing or invalid.
[[nodiscard]] ClaimOutcome parse_claim_outcome(const JsonValue& j);

/// @brief Deserializes HandoffPollResponse from JSON.
/// @param j JSON object payload.
/// @return Deserialized HandoffPollResponse.
/// @throws AnonSessionError When required fields are missing or invalid.
[[nodiscard]] HandoffPollResponse parse_handoff_poll_response(const JsonValue& j);

/// @brief Deserializes DeferredClaimCreated from JSON.
/// @param j JSON object payload.
/// @return Deserialized DeferredClaimCreated.
/// @throws AnonSessionError When required fields are missing or invalid.
[[nodiscard]] DeferredClaimCreated parse_deferred_claim_created(const JsonValue& j);

/// @brief Deserializes PrincipalInfo from JSON.
/// @param j JSON object payload.
/// @return Deserialized PrincipalInfo.
/// @throws AnonSessionError When required fields are missing or invalid.
[[nodiscard]] PrincipalInfo parse_principal_info(const JsonValue& j);

/// @brief Deserializes ResolveProviderResponse from JSON.
/// @param j JSON object payload.
/// @return Deserialized ResolveProviderResponse.
/// @throws AnonSessionError When required fields are missing or invalid.
[[nodiscard]] ResolveProviderResponse parse_resolve_provider_response(const JsonValue& j);

}  // namespace anonsession
