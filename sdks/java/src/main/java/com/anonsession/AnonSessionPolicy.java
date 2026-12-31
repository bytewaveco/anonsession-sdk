package com.anonsession;

import java.util.List;

/**
 * Pure protocol policy predicates governing JWT validation, webhook replay windows, Proof-of-Work
 * bit counting, token refresh decisions, auto-PoW retries, session precedence, and principal ID
 * resolution.
 */
public final class AnonSessionPolicy {

    /**
     * Signing algorithms accepted by AnonSession JWKS verification ({@code ES256},
     * {@code ML-DSA-44}, {@code ML-DSA-65}, {@code RS256}).
     */
    public static final List<SigningAlg> ALLOWED_SIGNING_ALGS = List.of(
            SigningAlg.ES256,
            SigningAlg.ML_DSA_44,
            SigningAlg.ML_DSA_65,
            SigningAlg.RS256);

    private AnonSessionPolicy() {
    }

    /**
     * Outcome of a JWT header or claims policy validation check.
     *
     * @param ok {@code true} when validation passed.
     * @param code exact machine-readable rejection reason when {@code ok == false}, otherwise {@code null}.
     */
    public record PolicyResult(boolean ok, String code) {

        /**
         * Shared passing policy result.
         */
        public static final PolicyResult PASS = new PolicyResult(true, null);

        /**
         * Creates a failing policy result with a machine-readable rejection code.
         *
         * @param code machine-readable rejection code.
         * @return failing {@link PolicyResult}.
         */
        public static PolicyResult fail(String code) {
            return new PolicyResult(false, code);
        }
    }

    /**
     * Normalized claim fields evaluated by {@link #validateJwtClaimsPolicy}.
     *
     * @param exp token expiry Unix timestamp in seconds, or {@code null}.
     * @param nbf optional not-before Unix timestamp in seconds, or {@code null}.
     * @param iss token issuer ({@code iss}) claim, or {@code null}.
     * @param audMatch pre-evaluated audience match result ({@code true} when {@code aud} contains the expected project ID).
     * @param sub subject ({@code sub}) claim carrying the principal ID, or {@code null}.
     * @param anon anonymous session discriminator ({@code anon}) claim, or {@code null}.
     */
    public record JwtClaimsPolicyInput(
            Long exp,
            Long nbf,
            String iss,
            boolean audMatch,
            String sub,
            Boolean anon) {
    }

    /**
     * Clock and policy expectations for {@link #validateJwtClaimsPolicy}.
     *
     * @param nowSec current wall-clock Unix timestamp in seconds.
     * @param clockToleranceSec allowed clock-skew leeway in seconds (negative values clamp to {@code 0}).
     * @param expectedIssuer optional required issuer string, or {@code null}.
     * @param requireAudience whether {@code audMatch} must be {@code true}.
     * @param requireAnon whether {@code anon} must be {@code Boolean.TRUE}.
     * @param requireExp whether a finite {@code exp} claim is required.
     */
    public record JwtClaimsPolicyConfig(
            long nowSec,
            long clockToleranceSec,
            String expectedIssuer,
            boolean requireAudience,
            boolean requireAnon,
            boolean requireExp) {
    }

    /**
     * Inputs evaluated by {@link #shouldRetryWithPow}.
     *
     * @param autoPow whether automatic Proof-of-Work solving is enabled on the client.
     * @param hasTurnstileToken whether the caller already supplied a Turnstile token on the failed attempt.
     * @param status HTTP status code returned by {@code POST /v1/sessions}.
     * @param errorCode machine-readable AnonSession error code from the rejected mint response.
     */
    public record AutoPowRetryContext(
            boolean autoPow,
            boolean hasTurnstileToken,
            int status,
            String errorCode) {
    }

    /**
     * Checks whether a JWT header {@code alg} is in AnonSession's allowlist, preventing
     * algorithm-confusion attacks.
     *
     * @param alg algorithm identifier from the decoded JWT header.
     * @return {@code true} if {@code alg} is {@code "ES256"}, {@code "ML-DSA-44"}, {@code "ML-DSA-65"}, or {@code "RS256"}.
     */
    public static boolean isAllowedSigningAlg(String alg) {
        return "ES256".equals(alg)
                || "ML-DSA-44".equals(alg)
                || "ML-DSA-65".equals(alg)
                || "RS256".equals(alg);
    }

    /**
     * Validates JWT header {@code alg} and {@code kid} presence, allowlist membership, and JWK
     * algorithm agreement.
     *
     * @param headerAlg {@code alg} field from the decoded JWT header.
     * @param headerKid {@code kid} field from the decoded JWT header.
     * @param jwkAlg optional {@code alg} declared on the matched JWK entry.
     * @return {@link PolicyResult#PASS} when valid, or a failing result with {@code "missing_jwt_header"}, {@code "disallowed_alg"}, or {@code "alg_mismatch"}.
     */
    public static PolicyResult validateJwtHeaderPolicy(String headerAlg, String headerKid, String jwkAlg) {
        if (headerAlg == null || headerAlg.isEmpty() || headerKid == null || headerKid.isEmpty()) {
            return PolicyResult.fail("missing_jwt_header");
        }
        if (!isAllowedSigningAlg(headerAlg)) {
            return PolicyResult.fail("disallowed_alg");
        }
        if (jwkAlg != null && !jwkAlg.isEmpty() && !jwkAlg.equals(headerAlg)) {
            return PolicyResult.fail("alg_mismatch");
        }
        return PolicyResult.PASS;
    }

    /**
     * Evaluates decoded JWT claims against expiry, not-before, issuer, audience, subject, and
     * anonymous-token rules.
     *
     * @param claims normalized claims extracted from the verified JWT payload.
     * @param cfg current clock and policy expectations.
     * @return {@link PolicyResult#PASS} when all checks pass, or a failing result for the first failing check.
     */
    public static PolicyResult validateJwtClaimsPolicy(JwtClaimsPolicyInput claims, JwtClaimsPolicyConfig cfg) {
        long tolerance = Math.max(0L, cfg.clockToleranceSec());

        if (cfg.requireExp() && claims.exp() == null) {
            return PolicyResult.fail("missing_exp");
        }
        if (claims.exp() != null && claims.exp() + tolerance < cfg.nowSec()) {
            return PolicyResult.fail("token_expired");
        }
        if (claims.nbf() != null && claims.nbf() - tolerance > cfg.nowSec()) {
            return PolicyResult.fail("token_not_yet_valid");
        }
        if (cfg.expectedIssuer() != null && !cfg.expectedIssuer().isEmpty()
                && !cfg.expectedIssuer().equals(claims.iss())) {
            return PolicyResult.fail("invalid_issuer");
        }
        if (cfg.requireAudience() && !claims.audMatch()) {
            return PolicyResult.fail("invalid_audience");
        }
        if (claims.sub() == null || claims.sub().isEmpty()) {
            return PolicyResult.fail("missing_subject");
        }
        if (cfg.requireAnon() && !Boolean.TRUE.equals(claims.anon())) {
            return PolicyResult.fail("not_anonymous");
        }
        return PolicyResult.PASS;
    }

    /**
     * Checks whether an {@code X-AnonSession-Signature} webhook timestamp falls within the allowed
     * replay window.
     *
     * @param timestamp Unix timestamp (seconds) parsed from the {@code t=} signature parameter.
     * @param nowSec current wall-clock Unix timestamp in seconds.
     * @param toleranceSec maximum permitted clock drift in seconds (must be non-negative).
     * @return {@code true} if {@code timestamp > 0}, {@code toleranceSec >= 0}, and {@code |nowSec - timestamp| <= toleranceSec}.
     */
    public static boolean isWebhookTimestampValid(long timestamp, long nowSec, long toleranceSec) {
        if (timestamp <= 0L || toleranceSec < 0L) {
            return false;
        }
        return (nowSec - timestamp) <= toleranceSec && (timestamp - nowSec) <= toleranceSec;
    }

    /**
     * Counts the exact number of leading zero bits in a single unsigned byte ({@code 0..255}).
     *
     * @param b byte value (masked to unsigned {@code 0..255}).
     * @return number of leading zero bits ({@code 0..8}).
     */
    public static int leadingZeroBitsByte(int b) {
        int u = b & 0xFF;
        if (u == 0) {
            return 8;
        }
        return Integer.numberOfLeadingZeros(u) - 24;
    }

    /**
     * Counts the exact number of leading zero bits across the first four bytes of a SHA-256 digest.
     *
     * @param b0 first digest byte.
     * @param b1 second digest byte.
     * @param b2 third digest byte.
     * @param b3 fourth digest byte.
     * @return total leading zero bits across the 32-bit prefix ({@code 0..32}).
     */
    public static int leadingZeroBits4(int b0, int b1, int b2, int b3) {
        if ((b0 & 0xFF) != 0) {
            return leadingZeroBitsByte(b0);
        }
        if ((b1 & 0xFF) != 0) {
            return 8 + leadingZeroBitsByte(b1);
        }
        if ((b2 & 0xFF) != 0) {
            return 16 + leadingZeroBitsByte(b2);
        }
        return 24 + leadingZeroBitsByte(b3);
    }

    /**
     * Determines whether the client must refresh or mint a new Bearer access token before use.
     *
     * @param hasToken {@code true} when an in-memory access token and principal ID are currently cached.
     * @param expiresAt cached access token expiration Unix timestamp in seconds.
     * @param nowSec current wall-clock Unix timestamp in seconds.
     * @param leewaySec early-refresh buffer in seconds (negative values clamp to {@code 0}).
     * @return {@code true} when the client must refresh or mint a fresh session.
     */
    public static boolean shouldRefreshAccessToken(
            boolean hasToken,
            long expiresAt,
            long nowSec,
            long leewaySec) {
        if (!hasToken) {
            return true;
        }
        long safeLeeway = Math.max(0L, leewaySec);
        return expiresAt - safeLeeway <= nowSec;
    }

    /**
     * Determines whether {@link AnonSessionClient} should automatically fetch and solve a
     * Proof-of-Work challenge.
     *
     * @param ctx client configuration and HTTP failure details from the initial mint attempt.
     * @return {@code true} only on {@code 403 pow_required} or {@code 403 challenge_required} when {@code autoPow} is enabled and no Turnstile token was sent.
     */
    public static boolean shouldRetryWithPow(AutoPowRetryContext ctx) {
        return ctx.autoPow()
                && !ctx.hasTurnstileToken()
                && ctx.status() == 403
                && ("pow_required".equals(ctx.errorCode()) || "challenge_required".equals(ctx.errorCode()));
    }

    /**
     * Resolves unified session precedence so authenticated provider users never downgrade to
     * anonymous sessions.
     *
     * @param hasProviderUser {@code true} when the upstream auth provider verified an authenticated user session.
     * @param hasValidAnonClaims {@code true} when a valid anonymous Bearer JWT was verified locally via JWKS.
     * @return {@link SessionKind#AUTHENTICATED}, {@link SessionKind#ANONYMOUS}, or {@link SessionKind#NONE}.
     */
    public static SessionKind selectSessionKind(boolean hasProviderUser, boolean hasValidAnonClaims) {
        if (hasProviderUser) {
            return SessionKind.AUTHENTICATED;
        }
        if (hasValidAnonClaims) {
            return SessionKind.ANONYMOUS;
        }
        return SessionKind.NONE;
    }

    /**
     * Determines whether a refresh error definitively means the anonymous session is absent or dead
     * and it is safe to mint a replacement identity (as opposed to transient 5xx, 429, or network
     * errors).
     *
     * @param status HTTP status code returned by {@code POST /v1/sessions/refresh}.
     * @param code machine-readable AnonSession error code.
     * @return {@code true} only on definitive {@code 401} refresh-token authentication failures.
     */
    public static boolean isDefinitiveRefreshAuthError(int status, String code) {
        if (status != 401 || code == null) {
            return false;
        }
        return switch (code) {
            case "missing_refresh_token",
                    "invalid_refresh_token",
                    "refresh_token_expired",
                    "refresh_token_revoked",
                    "refresh_token_reused",
                    "principal_not_active" -> true;
            default -> false;
        };
    }

    /**
     * Checks whether an email address may be sent as {@code verified_email} during deferred claim
     * redemption.
     *
     * @param email email address returned by the upstream auth provider.
     * @param emailVerified provider's {@code email_verified} flag.
     * @return {@code true} only when {@code emailVerified} is {@code true} and {@code email} is non-empty.
     */
    public static boolean canSendVerifiedEmail(String email, boolean emailVerified) {
        return emailVerified && email != null && !email.isEmpty();
    }

    /**
     * Returns the provider email address for deferred-claim verification only when the provider
     * verified ownership.
     *
     * @param email email address returned by the upstream auth provider.
     * @param emailVerified provider's {@code email_verified} flag.
     * @return {@code email} when {@code emailVerified} is {@code true} and {@code email} is non-empty; otherwise {@code null}.
     */
    public static String extractVerifiedEmail(String email, boolean emailVerified) {
        return canSendVerifiedEmail(email, emailVerified) ? email : null;
    }

    /**
     * Checks whether an identifier is an AnonSession canonical principal ID ({@code prn_...}).
     *
     * @param value candidate identifier string.
     * @return {@code true} when {@code value} starts with {@code "prn_"} and has characters after the prefix.
     */
    public static boolean isCanonicalPrincipalId(String value) {
        return value != null && value.length() > 4 && value.startsWith("prn_");
    }

    /**
     * Resolves the highest-precedence canonical principal ID for an authenticated provider user.
     *
     * <p>Only accepts {@code externalId} when it carries an AnonSession {@code prn_...} identifier
     * so unrelated pre-existing customer {@code external_id} values never shadow a linked
     * AnonSession principal.
     *
     * @param externalId principal ID read from the provider's {@code external_id} claim, or {@code null}.
     * @param resolvedLinkId principal ID resolved from AnonSession {@code provider_links}, or {@code null}.
     * @param providerUserId fallback upstream provider user identifier.
     * @return the highest-precedence canonical identifier ({@code prn_} {@code externalId} &gt; {@code resolvedLinkId} &gt; {@code providerUserId}).
     */
    public static String resolveAuthenticatedPrincipalId(
            String externalId,
            String resolvedLinkId,
            String providerUserId) {
        if (isCanonicalPrincipalId(externalId)) {
            return externalId;
        }
        if (resolvedLinkId != null && !resolvedLinkId.isEmpty()) {
            return resolvedLinkId;
        }
        return providerUserId;
    }
}
