package com.anonsession

/**
 * Result of validating a JWT header against allowed algorithms and the resolved JWK.
 */
public sealed interface JwtHeaderPolicyResult {
    /** Validation succeeded. */
    public data object Ok : JwtHeaderPolicyResult

    /**
     * Validation failed with a machine-readable rejection [code]
     * (`"missing_jwt_header"`, `"disallowed_alg"`, or `"alg_mismatch"`).
     *
     * @property code Machine-readable rejection code.
     */
    public data class Rejected(val code: String) : JwtHeaderPolicyResult
}

/**
 * Normalized claim fields evaluated by [AnonSessionPolicy.validateJwtClaimsPolicy].
 *
 * @property exp Token expiry Unix timestamp in seconds, if present.
 * @property nbf Optional not-before Unix timestamp in seconds.
 * @property iss Token issuer (`iss`) claim, if present.
 * @property audMatch Pre-evaluated audience match result (`true` when `aud` contains the expected project ID).
 * @property sub Subject (`sub`) claim carrying the principal ID, if present.
 * @property anon Anonymous session discriminator (`anon`) claim, if present.
 */
public data class JwtClaimsPolicyInput(
    val exp: Long? = null,
    val nbf: Long? = null,
    val iss: String? = null,
    val audMatch: Boolean = true,
    val sub: String? = null,
    val anon: Boolean? = null,
)

/**
 * Policy parameters controlling JWT claim validation in [AnonSessionPolicy.validateJwtClaimsPolicy].
 *
 * @property nowSec Current wall-clock Unix timestamp in seconds.
 * @property clockToleranceSec Allowed clock-skew leeway in seconds (negative values are clamped to `0`).
 * @property expectedIssuer Optional required issuer string.
 * @property requireAudience Whether audience matching ([JwtClaimsPolicyInput.audMatch]) is required.
 * @property requireAnon Whether `claims.anon == true` is required.
 * @property requireExp Whether a finite `exp` claim is required.
 */
public data class JwtClaimsPolicyConfig(
    val nowSec: Long,
    val clockToleranceSec: Long = 30L,
    val expectedIssuer: String? = null,
    val requireAudience: Boolean = false,
    val requireAnon: Boolean = false,
    val requireExp: Boolean = false,
)

/**
 * Result of validating decoded JWT claims against expiry, not-before, issuer, audience, subject, and `anon` rules.
 */
public sealed interface JwtClaimsPolicyResult {
    /** All claim policy checks passed. */
    public data object Ok : JwtClaimsPolicyResult

    /**
     * Claim validation failed on the first violated rule.
     *
     * @property code Machine-readable rejection reason (`"missing_exp"`, `"token_expired"`,
     *   `"token_not_yet_valid"`, `"invalid_issuer"`, `"invalid_audience"`, `"missing_subject"`,
     *   or `"not_anonymous"`).
     */
    public data class Rejected(val code: String) : JwtClaimsPolicyResult
}

/**
 * Inputs evaluated by [AnonSessionPolicy.shouldRetryWithPow].
 *
 * @property autoPow Whether automatic Proof-of-Work solving is enabled on the client.
 * @property hasTurnstileToken Whether the caller already supplied a Cloudflare Turnstile token on the failed attempt.
 * @property status HTTP status code returned by `POST /v1/sessions`.
 * @property errorCode Machine-readable AnonSession error code from the rejected mint response.
 */
public data class AutoPowRetryContext(
    val autoPow: Boolean,
    val hasTurnstileToken: Boolean,
    val status: Int,
    val errorCode: String,
)

/**
 * Classification of unified session precedence returned by [AnonSessionPolicy.selectSessionKind].
 */
public enum class SessionKind {
    /** Authenticated provider user session (always takes precedence over anonymous sessions). */
    AUTHENTICATED,

    /** Locally verified anonymous session. */
    ANONYMOUS,

    /** Neither an authenticated nor an anonymous session is present. */
    NONE,
}

/**
 * Pure protocol and security policy predicates shared across AnonSession SDKs.
 *
 * Every function in this object is deterministic and side-effect free, matching the canonical
 * AnonSession specification in `sdks/typescript/src/policy.ts`.
 */
public object AnonSessionPolicy {
    /**
     * Signing algorithms accepted by AnonSession JWKS verification (`ES256`, `ML-DSA-44`, `ML-DSA-65`, `RS256`).
     */
    public val ALLOWED_SIGNING_ALGS: List<String> = listOf("ES256", "ML-DSA-44", "ML-DSA-65", "RS256")

    /**
     * Checks whether a JWT header `alg` is in AnonSession's allowlist, preventing algorithm-confusion attacks.
     *
     * @param alg Algorithm identifier from the JWT header.
     * @return `true` if [alg] is `"ES256"`, `"ML-DSA-44"`, `"ML-DSA-65"`, or `"RS256"`.
     */
    public fun isAllowedSigningAlg(alg: String): Boolean =
        alg == "ES256" || alg == "ML-DSA-44" || alg == "ML-DSA-65" || alg == "RS256"

    /**
     * Validates JWT header `alg` and `kid` presence, allowlist membership, and JWK algorithm agreement.
     *
     * @param headerAlg `alg` field from the decoded JWT header.
     * @param headerKid `kid` field from the decoded JWT header.
     * @param jwkAlg Optional `alg` declared on the matched JWK entry.
     * @return [JwtHeaderPolicyResult.Ok] when valid, or [JwtHeaderPolicyResult.Rejected] with the exact reason code.
     */
    public fun validateJwtHeaderPolicy(
        headerAlg: String?,
        headerKid: String?,
        jwkAlg: String? = null,
    ): JwtHeaderPolicyResult {
        if (headerAlg.isNullOrEmpty() || headerKid.isNullOrEmpty()) {
            return JwtHeaderPolicyResult.Rejected("missing_jwt_header")
        }
        if (!isAllowedSigningAlg(headerAlg)) {
            return JwtHeaderPolicyResult.Rejected("disallowed_alg")
        }
        if (!jwkAlg.isNullOrEmpty() && jwkAlg != headerAlg) {
            return JwtHeaderPolicyResult.Rejected("alg_mismatch")
        }
        return JwtHeaderPolicyResult.Ok
    }

    /**
     * Evaluates decoded JWT claims against expiry, not-before, issuer, audience, subject, and anonymous-token rules.
     *
     * @param claims Normalized claims extracted from the verified JWT payload.
     * @param config Current clock and policy expectations.
     * @return [JwtClaimsPolicyResult.Ok] when all checks pass, or [JwtClaimsPolicyResult.Rejected] for the first failing check.
     */
    public fun validateJwtClaimsPolicy(
        claims: JwtClaimsPolicyInput,
        config: JwtClaimsPolicyConfig,
    ): JwtClaimsPolicyResult {
        val tolerance = if (config.clockToleranceSec < 0L) 0L else config.clockToleranceSec

        if (config.requireExp && claims.exp == null) {
            return JwtClaimsPolicyResult.Rejected("missing_exp")
        }
        if (claims.exp != null && claims.exp + tolerance < config.nowSec) {
            return JwtClaimsPolicyResult.Rejected("token_expired")
        }
        if (claims.nbf != null && claims.nbf - tolerance > config.nowSec) {
            return JwtClaimsPolicyResult.Rejected("token_not_yet_valid")
        }
        if (config.expectedIssuer != null && claims.iss != config.expectedIssuer) {
            return JwtClaimsPolicyResult.Rejected("invalid_issuer")
        }
        if (config.requireAudience && !claims.audMatch) {
            return JwtClaimsPolicyResult.Rejected("invalid_audience")
        }
        if (claims.sub.isNullOrEmpty()) {
            return JwtClaimsPolicyResult.Rejected("missing_subject")
        }
        if (config.requireAnon && claims.anon != true) {
            return JwtClaimsPolicyResult.Rejected("not_anonymous")
        }
        return JwtClaimsPolicyResult.Ok
    }

    /**
     * Checks whether an `X-AnonSession-Signature` webhook timestamp falls within the allowed replay window.
     *
     * @param timestamp Unix timestamp (seconds) parsed from the `t=` signature parameter.
     * @param nowSec Current wall-clock Unix timestamp in seconds.
     * @param toleranceSec Maximum permitted clock drift in seconds (must be non-negative).
     * @return `true` if `timestamp > 0`, `toleranceSec >= 0`, and `|nowSec - timestamp| <= toleranceSec`.
     */
    public fun isWebhookTimestampValid(timestamp: Long, nowSec: Long, toleranceSec: Long): Boolean {
        if (timestamp <= 0L || toleranceSec < 0L) return false
        return (nowSec - timestamp) <= toleranceSec && (timestamp - nowSec) <= toleranceSec
    }

    /**
     * Counts the exact number of leading zero bits in a single unsigned byte (`0..255`).
     *
     * @param b Unsigned byte value (`0..255`; only the lowest 8 bits are inspected).
     * @return Number of leading zero bits (`0..8`).
     */
    public fun leadingZeroBitsByte(b: Int): Int {
        val unsigned = b and 0xFF
        if (unsigned == 0) return 8
        if (unsigned < 2) return 7
        if (unsigned < 4) return 6
        if (unsigned < 8) return 5
        if (unsigned < 16) return 4
        if (unsigned < 32) return 3
        if (unsigned < 64) return 2
        if (unsigned < 128) return 1
        return 0
    }

    /**
     * Counts the exact number of leading zero bits across the first four unsigned bytes of a SHA-256 digest.
     *
     * @param b0 First digest byte (`0..255`).
     * @param b1 Second digest byte (`0..255`).
     * @param b2 Third digest byte (`0..255`).
     * @param b3 Fourth digest byte (`0..255`).
     * @return Total leading zero bits across the 32-bit prefix (`0..32`).
     */
    public fun leadingZeroBits4(b0: Int, b1: Int, b2: Int, b3: Int): Int {
        val u0 = b0 and 0xFF
        if (u0 != 0) return leadingZeroBitsByte(u0)
        val u1 = b1 and 0xFF
        if (u1 != 0) return 8 + leadingZeroBitsByte(u1)
        val u2 = b2 and 0xFF
        if (u2 != 0) return 16 + leadingZeroBitsByte(u2)
        return 24 + leadingZeroBitsByte(b3 and 0xFF)
    }

    /**
     * Determines whether the client must refresh or mint a new Bearer access token before use.
     *
     * @param hasToken `true` when an in-memory access token and principal ID are currently cached.
     * @param expiresAt Cached access token expiration Unix timestamp in seconds.
     * @param nowSec Current wall-clock Unix timestamp in seconds.
     * @param leewaySec Early-refresh buffer in seconds (negative values are clamped to `0`).
     * @return `true` when the client must refresh or mint a fresh session.
     */
    public fun shouldRefreshAccessToken(
        hasToken: Boolean,
        expiresAt: Long,
        nowSec: Long,
        leewaySec: Long,
    ): Boolean {
        if (!hasToken) return true
        val safeLeeway = if (leewaySec < 0L) 0L else leewaySec
        return expiresAt - safeLeeway <= nowSec
    }

    /**
     * Determines whether [AnonSessionClient] should automatically fetch and solve a Proof-of-Work challenge.
     *
     * @param ctx Client configuration and HTTP failure details from the initial mint attempt.
     * @return `true` only on `403 pow_required` or `403 challenge_required` when `autoPow` is enabled and no Turnstile token was sent.
     */
    public fun shouldRetryWithPow(ctx: AutoPowRetryContext): Boolean =
        ctx.autoPow &&
            !ctx.hasTurnstileToken &&
            ctx.status == 403 &&
            (ctx.errorCode == "pow_required" || ctx.errorCode == "challenge_required")

    /**
     * Resolves unified session precedence so authenticated provider users never downgrade to anonymous sessions.
     *
     * @param hasProviderUser `true` when the upstream auth provider verified an authenticated user session.
     * @param hasValidAnonClaims `true` when a valid anonymous Bearer JWT was verified locally via JWKS.
     * @return [SessionKind.AUTHENTICATED], [SessionKind.ANONYMOUS], or [SessionKind.NONE].
     */
    public fun selectSessionKind(
        hasProviderUser: Boolean,
        hasValidAnonClaims: Boolean,
    ): SessionKind = when {
        hasProviderUser -> SessionKind.AUTHENTICATED
        hasValidAnonClaims -> SessionKind.ANONYMOUS
        else -> SessionKind.NONE
    }

    /**
     * Determines whether a refresh error definitively means the anonymous session is absent or dead
     * and it is safe to mint a replacement identity (as opposed to transient `5xx`, `429`, or network errors).
     *
     * @param status HTTP status code returned by `POST /v1/sessions/refresh`.
     * @param code Machine-readable AnonSession error code.
     * @return `true` only on definitive `401` refresh-token authentication failures.
     */
    public fun isDefinitiveRefreshAuthError(status: Int, code: String): Boolean {
        if (status != 401) return false
        return when (code) {
            "missing_refresh_token",
            "invalid_refresh_token",
            "refresh_token_expired",
            "refresh_token_revoked",
            "refresh_token_reused",
            "principal_not_active",
            -> true
            else -> false
        }
    }

    /**
     * Returns the provider email address for deferred-claim verification only when the provider verified ownership.
     *
     * @param email Email address returned by the upstream auth provider.
     * @param emailVerified Provider's `email_verified` flag.
     * @return The email string only when [emailVerified] is `true` and [email] is non-empty; otherwise `null`.
     */
    public fun extractVerifiedEmail(email: String?, emailVerified: Boolean): String? {
        if (!emailVerified || email.isNullOrEmpty()) return null
        return email
    }

    /**
     * Checks whether an identifier is an AnonSession canonical principal ID (`prn_...`).
     *
     * @param value Candidate identifier string.
     * @return `true` when [value] starts with `"prn_"` and has characters after the prefix.
     */
    public fun isCanonicalPrincipalId(value: String?): Boolean =
        value != null && value.length > 4 && value.startsWith("prn_")

    /**
     * Resolves the canonical principal ID for an authenticated provider user.
     *
     * Only accepts [externalId] when it carries an AnonSession `prn_...` identifier so unrelated
     * pre-existing customer `external_id` values never shadow a linked AnonSession principal.
     *
     * @param externalId Principal ID read directly from the provider's `external_id` claim, if present.
     * @param resolvedLinkId Principal ID resolved from AnonSession `provider_links`, if found.
     * @param providerUserId Fallback upstream provider user identifier.
     * @return The highest-precedence canonical identifier (`prn_` [externalId] > [resolvedLinkId] > [providerUserId]).
     */
    public fun resolveAuthenticatedPrincipalId(
        externalId: String?,
        resolvedLinkId: String?,
        providerUserId: String,
    ): String {
        if (isCanonicalPrincipalId(externalId)) {
            return externalId!!
        }
        if (!resolvedLinkId.isNullOrEmpty()) {
            return resolvedLinkId
        }
        return providerUserId
    }
}
