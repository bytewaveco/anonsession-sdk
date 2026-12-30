//! Pure policy predicates governing JWT validation, webhooks, PoW, refresh, and resolution.

/// Signing algorithms accepted by AnonSession JWKS verification.
pub const ALLOWED_SIGNING_ALGS: [&str; 4] = ["ES256", "ML-DSA-44", "ML-DSA-65", "RS256"];

/// Checks whether a JWT header `alg` is in AnonSession's allowlist, preventing algorithm-confusion attacks.
///
/// # Arguments
/// - `alg` - Algorithm identifier from the decoded JWT header.
///
/// # Returns
/// `true` if `alg` is one of `"ES256"`, `"ML-DSA-44"`, `"ML-DSA-65"`, or `"RS256"`.
pub fn is_allowed_signing_alg(alg: &str) -> bool {
    matches!(alg, "ES256" | "ML-DSA-44" | "ML-DSA-65" | "RS256")
}

/// Rejection codes returned by [`validate_jwt_header_policy`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JwtHeaderRejectCode {
    /// `alg` or `kid` was missing or empty.
    MissingJwtHeader,
    /// `alg` is not in [`ALLOWED_SIGNING_ALGS`].
    DisallowedAlg,
    /// JWT `alg` disagreed with the matched JWK's declared `alg`.
    AlgMismatch,
}

impl JwtHeaderRejectCode {
    /// Returns the machine-readable error code string.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::MissingJwtHeader => "missing_jwt_header",
            Self::DisallowedAlg => "disallowed_alg",
            Self::AlgMismatch => "alg_mismatch",
        }
    }
}

/// Validates JWT header `alg` and `kid` presence, allowlist membership, and JWK algorithm agreement.
///
/// # Arguments
/// - `header_alg` - `alg` field from the decoded JWT header.
/// - `header_kid` - `kid` field from the decoded JWT header.
/// - `jwk_alg` - Optional `alg` declared on the matched JWK entry.
///
/// # Errors
/// Returns a [`JwtHeaderRejectCode`] identifying the exact header validation failure.
pub fn validate_jwt_header_policy(
    header_alg: Option<&str>,
    header_kid: Option<&str>,
    jwk_alg: Option<&str>,
) -> std::result::Result<(), JwtHeaderRejectCode> {
    let (Some(alg), Some(kid)) = (header_alg, header_kid) else {
        return Err(JwtHeaderRejectCode::MissingJwtHeader);
    };
    if alg.is_empty() || kid.is_empty() {
        return Err(JwtHeaderRejectCode::MissingJwtHeader);
    }
    if !is_allowed_signing_alg(alg) {
        return Err(JwtHeaderRejectCode::DisallowedAlg);
    }
    if let Some(jwk_a) = jwk_alg {
        if !jwk_a.is_empty() && jwk_a != alg {
            return Err(JwtHeaderRejectCode::AlgMismatch);
        }
    }
    Ok(())
}

/// Rejection codes returned by [`validate_jwt_claims_policy`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JwtClaimsRejectCode {
    /// Required `exp` claim was missing.
    MissingExp,
    /// Token expired outside clock skew tolerance.
    TokenExpired,
    /// Token `nbf` is in the future beyond clock skew tolerance.
    TokenNotYetValid,
    /// `iss` did not match expected issuer.
    InvalidIssuer,
    /// `aud` did not contain expected audience.
    InvalidAudience,
    /// `sub` was missing or empty.
    MissingSubject,
    /// `anon` claim was not `true` when required.
    NotAnonymous,
}

impl JwtClaimsRejectCode {
    /// Returns the machine-readable error code string.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::MissingExp => "missing_exp",
            Self::TokenExpired => "token_expired",
            Self::TokenNotYetValid => "token_not_yet_valid",
            Self::InvalidIssuer => "invalid_issuer",
            Self::InvalidAudience => "invalid_audience",
            Self::MissingSubject => "missing_subject",
            Self::NotAnonymous => "not_anonymous",
        }
    }
}

/// Normalized claim fields evaluated by [`validate_jwt_claims_policy`].
#[derive(Debug, Clone, Copy, Default)]
pub struct JwtClaimsPolicyInput<'a> {
    /// Token expiry Unix timestamp in seconds.
    pub exp: Option<i64>,
    /// Optional not-before Unix timestamp in seconds.
    pub nbf: Option<i64>,
    /// Token issuer (`iss`) claim.
    pub iss: Option<&'a str>,
    /// Pre-evaluated audience match result.
    pub aud_match: bool,
    /// Subject (`sub`) claim carrying the principal ID.
    pub sub: Option<&'a str>,
    /// Anonymous session discriminator (`anon`) claim.
    pub anon: Option<bool>,
}

/// Policy parameters controlling JWT claim validation.
#[derive(Debug, Clone, Copy)]
pub struct JwtClaimsPolicyConfig<'a> {
    /// Current wall-clock Unix timestamp in seconds.
    pub now_sec: i64,
    /// Allowed clock-skew leeway in seconds (negative values clamped to `0`).
    pub clock_tolerance_sec: i64,
    /// Optional required issuer string.
    pub expected_issuer: Option<&'a str>,
    /// Whether audience matching (`aud_match`) is required.
    pub require_audience: bool,
    /// Whether `claims.anon == Some(true)` is required.
    pub require_anon: bool,
    /// Whether an `exp` claim is required.
    pub require_exp: bool,
}

/// Evaluates decoded JWT claims against expiry, not-before, issuer, audience, subject, and anonymous-token rules.
///
/// # Arguments
/// - `claims` - Normalized claims extracted from the verified JWT payload.
/// - `cfg` - Current clock and policy expectations.
///
/// # Errors
/// Returns the first failing [`JwtClaimsRejectCode`] if any policy check fails.
pub fn validate_jwt_claims_policy(
    claims: JwtClaimsPolicyInput<'_>,
    cfg: JwtClaimsPolicyConfig<'_>,
) -> std::result::Result<(), JwtClaimsRejectCode> {
    let tolerance = cfg.clock_tolerance_sec.max(0);

    if cfg.require_exp && claims.exp.is_none() {
        return Err(JwtClaimsRejectCode::MissingExp);
    }

    if let Some(exp) = claims.exp {
        if exp.saturating_add(tolerance) < cfg.now_sec {
            return Err(JwtClaimsRejectCode::TokenExpired);
        }
    }

    if let Some(nbf) = claims.nbf {
        if nbf.saturating_sub(tolerance) > cfg.now_sec {
            return Err(JwtClaimsRejectCode::TokenNotYetValid);
        }
    }

    if let Some(expected_iss) = cfg.expected_issuer {
        if claims.iss != Some(expected_iss) {
            return Err(JwtClaimsRejectCode::InvalidIssuer);
        }
    }

    if cfg.require_audience && !claims.aud_match {
        return Err(JwtClaimsRejectCode::InvalidAudience);
    }

    if claims.sub.is_none_or(str::is_empty) {
        return Err(JwtClaimsRejectCode::MissingSubject);
    }

    if cfg.require_anon && claims.anon != Some(true) {
        return Err(JwtClaimsRejectCode::NotAnonymous);
    }

    Ok(())
}

/// Checks whether an `X-AnonSession-Signature` webhook timestamp falls within the allowed replay window.
///
/// # Arguments
/// - `timestamp` - Unix timestamp (seconds) parsed from the `t=` signature parameter.
/// - `now_sec` - Current wall-clock Unix timestamp in seconds.
/// - `tolerance_sec` - Maximum permitted clock drift in seconds (must be non-negative).
///
/// # Returns
/// `true` if `timestamp > 0`, `tolerance_sec >= 0`, and `|now_sec - timestamp| <= tolerance_sec`.
pub fn is_webhook_timestamp_valid(timestamp: i64, now_sec: i64, tolerance_sec: i64) -> bool {
    if timestamp <= 0 || tolerance_sec < 0 {
        return false;
    }
    now_sec.saturating_sub(timestamp) <= tolerance_sec
        && timestamp.saturating_sub(now_sec) <= tolerance_sec
}

/// Counts the exact number of leading zero bits in a single unsigned byte (`0..=8`).
pub fn leading_zero_bits_byte(b: u8) -> u32 {
    b.leading_zeros()
}

/// Counts the exact number of leading zero bits across the first four bytes of a SHA-256 digest.
pub fn leading_zero_bits_4(b0: u8, b1: u8, b2: u8, b3: u8) -> u32 {
    if b0 != 0 {
        return leading_zero_bits_byte(b0);
    }
    if b1 != 0 {
        return 8 + leading_zero_bits_byte(b1);
    }
    if b2 != 0 {
        return 16 + leading_zero_bits_byte(b2);
    }
    24 + leading_zero_bits_byte(b3)
}

/// Determines whether the client must refresh or mint a new Bearer access token before use.
///
/// # Arguments
/// - `has_token` - `true` when an in-memory access token and principal ID are currently cached.
/// - `expires_at` - Cached access token expiration Unix timestamp in seconds.
/// - `now_sec` - Current wall-clock Unix timestamp in seconds.
/// - `leeway_sec` - Early-refresh buffer in seconds (negative values are clamped to `0`).
pub fn should_refresh_access_token(
    has_token: bool,
    expires_at: i64,
    now_sec: i64,
    leeway_sec: i64,
) -> bool {
    if !has_token {
        return true;
    }
    let safe_leeway = leeway_sec.max(0);
    expires_at.saturating_sub(safe_leeway) <= now_sec
}

/// Inputs evaluated by [`should_retry_with_pow`].
#[derive(Debug, Clone, Copy)]
pub struct AutoPowRetryContext<'a> {
    /// Whether automatic Proof-of-Work solving is enabled on the client.
    pub auto_pow: bool,
    /// Whether the caller already supplied a Turnstile token on the failed attempt.
    pub has_turnstile_token: bool,
    /// HTTP status code returned by `POST /v1/sessions`.
    pub status: u16,
    /// Machine-readable AnonSession error code from the rejected mint response.
    pub error_code: &'a str,
}

/// Determines whether the client should automatically fetch and solve a Proof-of-Work challenge.
pub fn should_retry_with_pow(ctx: AutoPowRetryContext<'_>) -> bool {
    ctx.auto_pow
        && !ctx.has_turnstile_token
        && ctx.status == 403
        && matches!(ctx.error_code, "pow_required" | "challenge_required")
}

/// Session precedence classification returned by [`select_session_kind`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionKind {
    /// Upstream auth provider verified an authenticated user.
    Authenticated,
    /// Valid anonymous Bearer JWT verified locally via JWKS.
    Anonymous,
    /// Neither authenticated nor anonymous session present.
    None,
}

/// Resolves unified session precedence so authenticated provider users never downgrade to anonymous.
pub fn select_session_kind(has_provider_user: bool, has_valid_anon_claims: bool) -> SessionKind {
    if has_provider_user {
        SessionKind::Authenticated
    } else if has_valid_anon_claims {
        SessionKind::Anonymous
    } else {
        SessionKind::None
    }
}

/// Determines whether a refresh error definitively means the anonymous session is absent or dead
/// and it is safe to mint a replacement identity (as opposed to transient `5xx`, `429`, or network errors).
///
/// # Arguments
/// - `status` - HTTP status code returned by `POST /v1/sessions/refresh`.
/// - `code` - Machine-readable AnonSession error code.
///
/// # Returns
/// `true` only on definitive `401` refresh-token authentication failures.
pub fn is_definitive_refresh_auth_error(status: u16, code: &str) -> bool {
    status == 401
        && matches!(
            code,
            "missing_refresh_token"
                | "invalid_refresh_token"
                | "refresh_token_expired"
                | "refresh_token_revoked"
                | "refresh_token_reused"
                | "principal_not_active"
        )
}

/// Returns the provider email address for deferred-claim verification only when verified by the provider.
pub fn extract_verified_email(email: Option<&str>, email_verified: bool) -> Option<&str> {
    if !email_verified {
        return None;
    }
    email.filter(|e| !e.is_empty())
}

/// Checks whether an identifier is an AnonSession canonical principal ID (`prn_...`).
pub fn is_canonical_principal_id(value: Option<&str>) -> bool {
    value.is_some_and(|v| v.len() > 4 && v.starts_with("prn_"))
}

/// Resolves the canonical principal ID for an authenticated provider user.
///
/// Only accepts `external_id` when it carries an AnonSession `prn_...` identifier so unrelated
/// pre-existing customer `external_id` values never shadow a linked AnonSession principal.
///
/// # Arguments
/// - `external_id` - Principal ID read from the provider's `external_id` field, if present.
/// - `resolved_link_id` - Principal ID resolved from AnonSession `provider_links`, if found.
/// - `provider_user_id` - Fallback upstream provider user identifier.
///
/// # Returns
/// The highest-precedence canonical identifier (`prn_` `external_id` > `resolved_link_id` > `provider_user_id`).
pub fn resolve_authenticated_principal_id<'a>(
    external_id: Option<&'a str>,
    resolved_link_id: Option<&'a str>,
    provider_user_id: &'a str,
) -> &'a str {
    if is_canonical_principal_id(external_id) {
        return external_id.unwrap();
    }
    if let Some(link) = resolved_link_id {
        if !link.is_empty() {
            return link;
        }
    }
    provider_user_id
}
