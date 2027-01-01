//! Public wire models, session representations, and webhook event types.

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

/// JSON object map used for JWT claims (`ctx`) and principal context payloads.
pub type JsonObject = Map<String, Value>;

/// Signing algorithm supported by AnonSession JWKS verification and key rotation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum SigningAlg {
    /// ECDSA over P-256 with SHA-256.
    ES256,
    /// Post-quantum FIPS 204 ML-DSA-44 (RFC 9964).
    #[serde(rename = "ML-DSA-44")]
    MlDsa44,
    /// Post-quantum FIPS 204 ML-DSA-65 (RFC 9964).
    #[serde(rename = "ML-DSA-65")]
    MlDsa65,
    /// RSASSA-PKCS1-v1_5 with SHA-256.
    RS256,
}

impl SigningAlg {
    /// Returns the JWS algorithm identifier string.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::ES256 => "ES256",
            Self::MlDsa44 => "ML-DSA-44",
            Self::MlDsa65 => "ML-DSA-65",
            Self::RS256 => "RS256",
        }
    }
}

/// Refresh token transport mode for anonymous sessions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SessionTransport {
    /// Stores the rotating 32-byte opaque refresh token in an `HttpOnly` `as_refresh` cookie.
    Cookie,
    /// Returns the opaque refresh token in JSON for CLIs, extensions, mobile apps, and agents.
    #[default]
    Bearer,
}

impl SessionTransport {
    /// Returns the lowercase wire string (`"cookie"` or `"bearer"`).
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Cookie => "cookie",
            Self::Bearer => "bearer",
        }
    }
}

/// Self-reported or inferred session type label (`"human"` or `"agent"`).
///
/// Treat this as a display/analytics label rather than an authorization signal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SessionType {
    /// Human visitor session.
    Human,
    /// Autonomous AI agent session.
    Agent,
}

impl SessionType {
    /// Returns the lowercase wire string (`"human"` or `"agent"`).
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Human => "human",
            Self::Agent => "agent",
        }
    }
}

fn deserialize_optional_session_type<'de, D>(
    deserializer: D,
) -> Result<Option<SessionType>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let raw = Option::<serde_json::Value>::deserialize(deserializer)?;
    Ok(match raw.as_ref().and_then(serde_json::Value::as_str) {
        Some("human") => Some(SessionType::Human),
        Some("agent") => Some(SessionType::Agent),
        _ => None,
    })
}

/// Per-project abuse-protection policy enforced on public (`pk_...`) `POST /v1/sessions` requests.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AbuseMode {
    /// No challenge required.
    None,
    /// Adaptive challenge mode.
    Adaptive,
    /// Cloudflare Turnstile required.
    Turnstile,
    /// Stateless SHA-256 Proof-of-Work required.
    Pow,
    /// Hybrid Turnstile or Proof-of-Work challenge.
    Challenge,
}

/// Account-upgrade claim ceremony mode supported by `POST /v1/claims/complete`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ClaimMode {
    /// Same-browser OAuth redirect flow.
    Redirect,
    /// In-page modal / embedded signup flow.
    Embedded,
    /// Cross-context PKCE handoff flow (CLIs, extensions, agents, mobile).
    Handoff,
    /// Long-lived deferred receipt email/SMS claim flow.
    Deferred,
}

/// Lifecycle state of an AnonSession principal (`prn_...`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PrincipalStatus {
    /// Active unclaimed anonymous principal.
    Active,
    /// Promoted onto a newly registered account.
    Claimed,
    /// Merged into an existing canonical account principal.
    Merged,
    /// Expired after TTL elapsed without being claimed.
    Expired,
    /// Explicitly revoked.
    Revoked,
}

/// Stateless SHA-256 Proof-of-Work challenge returned by `POST /v1/challenges/pow`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PowChallengeResponse {
    /// HMAC-signed challenge string bound to project, difficulty, and expiry.
    pub challenge: String,
    /// Required number of leading zero bits in `SHA-256("<challenge>:<nonce>")`.
    pub difficulty: u32,
    /// Proof-of-Work algorithm identifier (`"sha256-leading-zero-bits"`).
    pub algorithm: String,
    /// Unix timestamp (seconds) after which this challenge expires.
    pub expires_at: i64,
}

/// Signed claims embedded inside an AnonSession anonymous access JWT.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AnonJwtClaims {
    /// Project issuer URL (`https://<host>/v1/projects/<project_id>`).
    pub iss: String,
    /// Stable canonical principal identifier (`prn_...`).
    pub sub: String,
    /// Target project identifier (`prj_...`).
    pub aud: String,
    /// Issued-at Unix timestamp in seconds.
    pub iat: i64,
    /// Expiration Unix timestamp in seconds.
    pub exp: i64,
    /// Unique JWT identifier (`tok_...`).
    pub jti: String,
    /// Discriminator marking this JWT as an anonymous session token.
    pub anon: bool,
    /// Refresh-token family/session identifier (`rfs_...`).
    pub sid: String,
    /// Server-controlled immutable context object stamped into the JWT.
    #[serde(default)]
    pub ctx: JsonObject,
}

/// Response payload returned by `POST /v1/sessions`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MintSessionResponse {
    /// Canonical principal identifier (`prn_...`).
    pub principal_id: String,
    /// Short-lived signed Bearer JWT.
    pub access_token: String,
    /// Rotating 32-byte opaque refresh token (`asr_...`), present in `bearer` mode and `None` in `cookie` mode.
    #[serde(default)]
    pub refresh_token: Option<String>,
    /// Token scheme (always `"Bearer"`).
    pub token_type: String,
    /// Access token lifetime in seconds.
    pub expires_in: i64,
    /// Access token expiry Unix timestamp in seconds.
    pub expires_at: i64,
    /// Algorithm used to sign `access_token`.
    pub alg: SigningAlg,
    /// `true` when an existing active principal was returned via `dedupe_key`.
    #[serde(default)]
    pub deduped: bool,
    /// Recorded session type (`"human"` or `"agent"`), or `None` when unknown.
    #[serde(default, deserialize_with = "deserialize_optional_session_type")]
    pub session_type: Option<SessionType>,
}

/// Response payload returned by `POST /v1/sessions/refresh`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RefreshSessionResponse {
    /// Canonical principal identifier (`prn_...`).
    pub principal_id: String,
    /// Newly minted short-lived Bearer JWT.
    pub access_token: String,
    /// Newly rotated opaque refresh token (`asr_...`), present in `bearer` mode and `None` in `cookie` mode.
    #[serde(default)]
    pub refresh_token: Option<String>,
    /// Token scheme (always `"Bearer"`).
    pub token_type: String,
    /// Access token lifetime in seconds.
    pub expires_in: i64,
    /// Access token expiry Unix timestamp in seconds.
    pub expires_at: i64,
    /// Algorithm used to sign `access_token`.
    pub alg: SigningAlg,
}

/// Response payload returned by `POST /v1/claims/redirect`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RedirectClaimStarted {
    /// Claim ticket identifier (`clm_...`).
    pub ticket_id: String,
    /// Opaque OAuth `state` parameter bound to the caller's anonymous refresh cookie.
    pub state: String,
    /// Ticket expiry Unix timestamp in seconds.
    pub expires_at: i64,
}

/// Response payload returned by `POST /v1/claims/handoff`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HandoffClaimStarted {
    /// Claim ticket identifier (`clm_...`) passed to `/v1/claims/handoff/poll`.
    pub handoff_id: String,
    /// Short human-enterable claim code (`XXXX-YYYY`).
    pub claim_code: String,
    /// Handoff expiry Unix timestamp in seconds.
    pub expires_at: i64,
}

/// Outcome kind for an atomic claim operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ClaimOutcomeKind {
    /// A brand-new account adopted the guest `principal_id` with zero row migration.
    Promoted,
    /// A guest session linked into an existing account; re-parent rows from `merged_from_principal_id`.
    Merged,
}

/// Result of atomically claiming an anonymous principal into a full auth provider account.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClaimOutcome {
    /// Whether the principal was promoted or merged.
    pub outcome: ClaimOutcomeKind,
    /// Canonical surviving principal identifier (`prn_...`).
    pub principal_id: String,
    /// Previous anonymous principal identifier when `outcome == Merged`, otherwise `None`.
    #[serde(default)]
    pub merged_from_principal_id: Option<String>,
    /// Auth provider slug (e.g., `"workos"`, `"clerk"`, `"twitch"`).
    pub provider: String,
    /// User identifier assigned by the upstream auth provider.
    pub provider_user_id: String,
    /// Raw JSON string of server-controlled context attached to the claimed principal.
    #[serde(default = "default_empty_json_object")]
    pub context_json: String,
    /// `true` when the host backend may persist `principal_id` to the provider's `external_id`.
    #[serde(default)]
    pub should_write_external_id: bool,
    /// `true` when this response is an idempotent replay of an already-completed claim.
    #[serde(default)]
    pub idempotent_replay: bool,
}

fn default_empty_json_object() -> String {
    "{}".to_string()
}

/// Current status of a PKCE handoff ticket.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum HandoffStatus {
    /// Waiting for human confirmation.
    Pending,
    /// Redeemed into an account.
    Redeemed,
    /// Expired before redemption.
    Expired,
}

/// Response payload returned by `POST /v1/claims/handoff/poll`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HandoffPollResponse {
    /// Current status of the PKCE handoff ticket.
    pub status: HandoffStatus,
    /// Completed claim outcome once `status == Redeemed`, otherwise `None`.
    #[serde(default)]
    pub claim: Option<ClaimOutcome>,
}

/// Response payload returned by `POST /v1/claims/handoff/preview`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HandoffPreviewResult {
    /// Claim ticket identifier (`clm_...`).
    pub handoff_id: String,
    /// Guest principal identifier (`prn_...`). Look up the guest's work by this ID.
    pub principal_id: String,
    /// Server-controlled JSON context attached to the guest.
    pub context: JsonObject,
    /// Claim code expiry Unix timestamp in seconds.
    pub expires_at: i64,
    /// Always [`HandoffStatus::Pending`]. Codes in any other state return an error.
    pub status: HandoffStatus,
}

/// Response payload returned by `POST /v1/claims/deferred`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeferredClaimCreated {
    /// Claim ticket identifier (`clm_...`).
    pub ticket_id: String,
    /// One-time deferred claim token (`dct_...`) suitable for receipt emails or SMS links.
    pub deferred_token: String,
    /// Token expiry Unix timestamp in seconds.
    pub expires_at: i64,
}

/// Server-side principal record returned by `GET /v1/principals/:id`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrincipalInfo {
    /// Principal identifier (`prn_...`).
    pub id: String,
    /// Owning project identifier (`prj_...`).
    pub project_id: String,
    /// Current principal lifecycle status.
    pub status: PrincipalStatus,
    /// Target canonical principal identifier if `status == Merged`, otherwise `None`.
    #[serde(default)]
    pub merged_into_id: Option<String>,
    /// Raw JSON string of server-controlled context.
    #[serde(default = "default_empty_json_object")]
    pub context_json: String,
    /// Creation Unix timestamp in seconds.
    pub created_at: i64,
    /// Last-seen Unix timestamp in seconds.
    pub last_seen_at: i64,
    /// Expiry Unix timestamp in seconds for unclaimed anonymous principals.
    pub expires_at: i64,
    /// Claim Unix timestamp in seconds, or `None` if unclaimed.
    #[serde(default)]
    pub claimed_at: Option<i64>,
    /// Recorded session type (`"human"` or `"agent"`), or `None` when unknown.
    #[serde(default, deserialize_with = "deserialize_optional_session_type")]
    pub session_type: Option<SessionType>,
}

/// Filter for [`crate::server::AnonSessionServer::export_principals`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrincipalExportFilter {
    /// Every principal, including merged, expired, and revoked ones.
    All,
    /// Only unclaimed guests.
    Anonymous,
    /// Only principals linked to an account.
    Claimed,
}

impl PrincipalExportFilter {
    /// Returns the `state` query parameter value.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::All => "all",
            Self::Anonymous => "anonymous",
            Self::Claimed => "claimed",
        }
    }
}

/// Lifecycle state of an [`ExportedPrincipal`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ExportedPrincipalState {
    /// Unclaimed guest ([`PrincipalStatus::Active`] in [`PrincipalInfo`]).
    Anonymous,
    /// Linked to an account.
    Claimed,
    /// Merged into another principal. See [`ExportedPrincipal::merged_into_id`].
    Merged,
    /// Passed its expiry without being claimed.
    Expired,
    /// Revoked.
    Revoked,
}

/// Provider user linked to an [`ExportedPrincipal`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExportedIdentity {
    /// Auth provider slug (e.g., `"workos"`, `"clerk"`, `"twitch"`).
    pub provider: String,
    /// The provider's user ID, as passed in `ClaimOptions::user_id`. It is not a `prn_...` ID.
    pub external_id: String,
    /// Link Unix timestamp in seconds.
    pub linked_at: i64,
}

/// One principal in a [`PrincipalExportResult`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExportedPrincipal {
    /// Principal identifier (`prn_...`).
    pub id: String,
    /// Lifecycle state of the principal.
    pub state: ExportedPrincipalState,
    /// Surviving principal identifier when `state == Merged`, otherwise `None`.
    /// The linked identities are listed on that principal.
    pub merged_into_id: Option<String>,
    /// Creation Unix timestamp in seconds.
    pub created_at: i64,
    /// Expiry Unix timestamp in seconds of an unclaimed guest. Ignore it once claimed or merged.
    pub expires_at: i64,
    /// Claim Unix timestamp in seconds, or `None` if never claimed.
    pub claimed_at: Option<i64>,
    /// Provider users linked to this principal.
    pub identities: Vec<ExportedIdentity>,
    /// Server-controlled JSON context attached to the principal.
    #[serde(default)]
    pub context: JsonObject,
    /// Recorded session type (`"human"` or `"agent"`), or `None` when unknown.
    #[serde(default, deserialize_with = "deserialize_optional_session_type")]
    pub session_type: Option<SessionType>,
}

/// One page returned by `GET /v1/principals/export`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrincipalExportResult {
    /// Exported project identifier (`prj_...`).
    pub project_id: String,
    /// Unix timestamp in seconds at which this page was read.
    pub exported_at: i64,
    /// This page's principals in ascending ID order.
    pub principals: Vec<ExportedPrincipal>,
    /// Cursor for the next page, or `None` on the last page.
    pub next_cursor: Option<String>,
    /// `true` when another page exists.
    pub has_more: bool,
}

/// Response payload returned by `POST /v1/principals/resolve`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolveProviderResponse {
    /// `true` when a `provider_links` mapping exists for `(provider, provider_user_id)`.
    pub found: bool,
    /// Canonical principal identifier (`prn_...`) when found, otherwise `None`.
    #[serde(default)]
    pub principal_id: Option<String>,
    /// Whether `external_id` write-back has been recorded as synced.
    #[serde(default)]
    pub external_id_synced: bool,
}

/// Authenticated user details supplied by your existing auth library.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct AuthenticatedUserInput {
    /// Stable provider identifier stored in `provider_links` (e.g., `"workos"`, `"clerk"`).
    pub provider: String,
    /// User identifier assigned by your auth system.
    pub user_id: String,
    /// Optional canonical AnonSession principal ID (`prn_...`) stored on your provider's `external_id`.
    ///
    /// **Warning:** `resolve` trusts this value as the user's identity. Set it only from an
    /// immutable, server-controlled source: your own database, or a verified provider claim that
    /// only your backend can write. Never use a user-editable attribute (such as Clerk
    /// `unsafeMetadata` or Auth0 `user_metadata`) or anything from the request, because a user could
    /// enter another user's `prn_...` ID.
    pub external_id: Option<String>,
    /// Optional user email address (used for deferred claim verification when `email_verified == true`).
    pub email: Option<String>,
    /// Whether your auth provider verified ownership of `email`.
    pub email_verified: bool,
    /// Optional active organization identifier carried through on the resolved session.
    pub org_id: Option<String>,
}

/// Verified anonymous session resolved locally from a Bearer JWT via cached JWKS.
#[derive(Debug, Clone, PartialEq)]
pub struct AnonymousSession {
    /// Stable canonical principal identifier (`prn_...`).
    pub principal_id: String,
    /// Server-controlled immutable context object embedded in the JWT (`ctx`).
    pub context: JsonObject,
    /// Token expiration Unix timestamp in seconds.
    pub expires_at: i64,
    /// Full verified anonymous JWT claims.
    pub claims: AnonJwtClaims,
}

/// Authenticated session resolved by pairing your auth user with its canonical AnonSession `principal_id`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthenticatedSession {
    /// Canonical surviving principal identifier (`prn_...` when linked, or `user_id` when unlinked).
    pub principal_id: String,
    /// `true` when `principal_id` resolved to a linked AnonSession `prn_...` principal.
    pub principal_linked: bool,
    /// Provider slug supplied by your auth system.
    pub provider: String,
    /// User identifier supplied by your auth system.
    pub user_id: String,
    /// Active organization identifier, if supplied.
    pub org_id: Option<String>,
    /// User email address, if supplied.
    pub email: Option<String>,
}

/// Unified session enum returned by [`crate::server::AnonSessionServer::resolve`].
#[derive(Debug, Clone, PartialEq)]
pub enum AppSession {
    /// Locally verified anonymous guest session.
    Anonymous(AnonymousSession),
    /// Authenticated user session paired with its canonical principal ID.
    Authenticated(AuthenticatedSession),
}

impl AppSession {
    /// Returns the canonical `principal_id` regardless of whether the session is anonymous or authenticated.
    pub fn principal_id(&self) -> &str {
        match self {
            Self::Anonymous(s) => &s.principal_id,
            Self::Authenticated(s) => &s.principal_id,
        }
    }

    /// Returns `true` if the session is anonymous.
    ///
    /// This stays `true` for guest tokens issued before a claim, even if `principal_id` now belongs
    /// to an account.
    pub fn is_anonymous(&self) -> bool {
        matches!(self, Self::Anonymous(_))
    }
}

/// Verified `principal.promoted` webhook event.
#[derive(Debug, Clone, PartialEq)]
pub struct PrincipalPromotedWebhookEvent {
    /// Unique delivery identifier from `X-AnonSession-Delivery`, if present.
    pub delivery_id: Option<String>,
    /// Canonical promoted principal identifier (`prn_...`).
    pub principal_id: String,
    /// Auth provider identifier.
    pub provider: String,
    /// Upstream provider user identifier.
    pub user_id: String,
    /// Parsed server-controlled JSON context attached to the promoted principal.
    pub context: JsonObject,
    /// `true` when the host app may persist `principal_id` to the provider's `external_id`.
    pub should_write_external_id: bool,
    /// Raw [`ClaimOutcome`] payload delivered by AnonSession.
    pub raw: ClaimOutcome,
}

/// Verified `principal.merged` webhook event.
#[derive(Debug, Clone, PartialEq)]
pub struct PrincipalMergedWebhookEvent {
    /// Unique delivery identifier from `X-AnonSession-Delivery`, if present.
    pub delivery_id: Option<String>,
    /// Surviving canonical principal identifier (`prn_...`).
    pub principal_id: String,
    /// Guest principal identifier whose rows should be re-parented (`prn_...`).
    pub merged_from_principal_id: String,
    /// Auth provider identifier.
    pub provider: String,
    /// Upstream provider user identifier.
    pub user_id: String,
    /// Parsed server-controlled JSON context attached to the merged guest principal.
    pub context: JsonObject,
    /// Raw [`ClaimOutcome`] payload delivered by AnonSession.
    pub raw: ClaimOutcome,
}

/// Verified `principal.expired` webhook event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrincipalExpiredWebhookEvent {
    /// Unique delivery identifier from `X-AnonSession-Delivery`, if present.
    pub delivery_id: Option<String>,
    /// Expired anonymous principal identifiers (`prn_...`).
    pub principal_ids: Vec<String>,
}

/// Discriminated union of all verified AnonSession webhook events.
#[derive(Debug, Clone, PartialEq)]
pub enum AnonSessionWebhookEvent {
    /// A new account adopted a guest principal.
    Promoted(PrincipalPromotedWebhookEvent),
    /// A guest principal merged into an existing account.
    Merged(PrincipalMergedWebhookEvent),
    /// Unclaimed anonymous principals expired.
    Expired(PrincipalExpiredWebhookEvent),
}

impl AnonSessionWebhookEvent {
    /// Returns the wire event type name (`"principal.promoted"`, `"principal.merged"`, or `"principal.expired"`).
    pub fn event_type(&self) -> &'static str {
        match self {
            Self::Promoted(_) => "principal.promoted",
            Self::Merged(_) => "principal.merged",
            Self::Expired(_) => "principal.expired",
        }
    }

    /// Returns the delivery ID from `X-AnonSession-Delivery`, if present.
    pub fn delivery_id(&self) -> Option<&str> {
        match self {
            Self::Promoted(e) => e.delivery_id.as_deref(),
            Self::Merged(e) => e.delivery_id.as_deref(),
            Self::Expired(e) => e.delivery_id.as_deref(),
        }
    }
}
