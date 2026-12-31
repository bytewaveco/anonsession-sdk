using System.Numerics;

namespace AnonSession;

/// <summary>
/// Outcome of validating a JWT header against allowed algorithms and the resolved JWK.
/// </summary>
public sealed record JwtHeaderPolicyResult
{
    /// <summary>
    /// <c>true</c> when header validation passed.
    /// </summary>
    public required bool Ok { get; init; }

    /// <summary>
    /// Exact machine-readable rejection reason (<c>"missing_jwt_header"</c>, <c>"disallowed_alg"</c>, or <c>"alg_mismatch"</c>), or <c>null</c> when valid.
    /// </summary>
    public string? Code { get; init; }
}

/// <summary>
/// Normalized claim fields evaluated by <see cref="AnonSessionPolicy.ValidateJwtClaimsPolicy"/>.
/// </summary>
public sealed record JwtClaimsPolicyInput
{
    /// <summary>
    /// Token expiry Unix timestamp in seconds, if present.
    /// </summary>
    public long? Exp { get; init; }

    /// <summary>
    /// Optional not-before Unix timestamp in seconds.
    /// </summary>
    public long? Nbf { get; init; }

    /// <summary>
    /// Token issuer (<c>iss</c>) claim.
    /// </summary>
    public string? Iss { get; init; }

    /// <summary>
    /// Pre-evaluated audience match result (<c>true</c> when <c>aud</c> contains the expected project ID).
    /// </summary>
    public bool AudMatch { get; init; }

    /// <summary>
    /// Subject (<c>sub</c>) claim carrying the principal ID.
    /// </summary>
    public string? Sub { get; init; }

    /// <summary>
    /// Anonymous session discriminator (<c>anon</c>) claim, if present.
    /// </summary>
    public bool? Anon { get; init; }
}

/// <summary>
/// Policy parameters controlling JWT claim validation.
/// </summary>
public sealed record JwtClaimsPolicyConfig
{
    /// <summary>
    /// Current wall-clock Unix timestamp in seconds.
    /// </summary>
    public long NowSec { get; init; }

    /// <summary>
    /// Allowed clock-skew leeway in seconds (negative values are clamped to <c>0</c>).
    /// </summary>
    public long ClockToleranceSec { get; init; }

    /// <summary>
    /// Optional required issuer string.
    /// </summary>
    public string? ExpectedIssuer { get; init; }

    /// <summary>
    /// Whether audience matching (<see cref="JwtClaimsPolicyInput.AudMatch"/>) is required.
    /// </summary>
    public bool RequireAudience { get; init; }

    /// <summary>
    /// Whether <c>claims.Anon == true</c> is required.
    /// </summary>
    public bool RequireAnon { get; init; }

    /// <summary>
    /// Whether a numeric <c>exp</c> claim is required.
    /// </summary>
    public bool RequireExp { get; init; }
}

/// <summary>
/// Outcome of <see cref="AnonSessionPolicy.ValidateJwtClaimsPolicy"/>.
/// </summary>
public sealed record JwtClaimsPolicyResult
{
    /// <summary>
    /// <c>true</c> when all policy checks passed.
    /// </summary>
    public required bool Ok { get; init; }

    /// <summary>
    /// Exact machine-readable rejection reason for the first failing check, or <c>null</c> when valid.
    /// </summary>
    public string? Code { get; init; }
}

/// <summary>
/// Inputs evaluated by <see cref="AnonSessionPolicy.ShouldRetryWithPow"/>.
/// </summary>
public sealed record AutoPowRetryContext
{
    /// <summary>
    /// Whether automatic Proof-of-Work solving is enabled on the client.
    /// </summary>
    public bool AutoPow { get; init; }

    /// <summary>
    /// Whether the caller already supplied a Cloudflare Turnstile token on the failed attempt.
    /// </summary>
    public bool HasTurnstileToken { get; init; }

    /// <summary>
    /// HTTP status code returned by <c>POST /v1/sessions</c>.
    /// </summary>
    public int Status { get; init; }

    /// <summary>
    /// Machine-readable AnonSession error code from the rejected mint response.
    /// </summary>
    public string ErrorCode { get; init; } = string.Empty;
}

/// <summary>
/// Pure protocol, security, and lifecycle policy predicates shared across AnonSession SDK components.
/// </summary>
public static class AnonSessionPolicy
{
    /// <summary>
    /// Signing algorithms accepted by AnonSession JWKS verification (<c>ES256</c>, <c>ML-DSA-44</c>, <c>ML-DSA-65</c>, <c>RS256</c>).
    /// </summary>
    public static IReadOnlyList<string> AllowedSigningAlgs { get; } =
    [
        SigningAlgorithm.ES256,
        SigningAlgorithm.MLDsa44,
        SigningAlgorithm.MLDsa65,
        SigningAlgorithm.RS256,
    ];

    /// <summary>
    /// Checks whether a JWT header <c>alg</c> is in AnonSession's allowlist, preventing algorithm-confusion attacks.
    /// </summary>
    /// <param name="alg">Algorithm identifier from the JWT header.</param>
    /// <returns><c>true</c> if <paramref name="alg"/> is one of <c>ES256</c>, <c>ML-DSA-44</c>, <c>ML-DSA-65</c>, or <c>RS256</c>.</returns>
    public static bool IsAllowedSigningAlg(string? alg)
    {
        return alg is SigningAlgorithm.ES256
            or SigningAlgorithm.MLDsa44
            or SigningAlgorithm.MLDsa65
            or SigningAlgorithm.RS256;
    }

    /// <summary>
    /// Validates JWT header <c>alg</c> and <c>kid</c> presence, allowlist membership, and JWK algorithm agreement.
    /// </summary>
    /// <param name="headerAlg"><c>alg</c> field from the decoded JWT header.</param>
    /// <param name="headerKid"><c>kid</c> field from the decoded JWT header.</param>
    /// <param name="jwkAlg">Optional <c>alg</c> declared on the matched JWK entry.</param>
    /// <returns>Validation result with <see cref="JwtHeaderPolicyResult.Ok"/> or exact rejection <see cref="JwtHeaderPolicyResult.Code"/>.</returns>
    public static JwtHeaderPolicyResult ValidateJwtHeaderPolicy(
        string? headerAlg,
        string? headerKid,
        string? jwkAlg)
    {
        if (string.IsNullOrEmpty(headerAlg) || string.IsNullOrEmpty(headerKid))
        {
            return new JwtHeaderPolicyResult { Ok = false, Code = "missing_jwt_header" };
        }

        if (!IsAllowedSigningAlg(headerAlg))
        {
            return new JwtHeaderPolicyResult { Ok = false, Code = "disallowed_alg" };
        }

        if (!string.IsNullOrEmpty(jwkAlg) && !string.Equals(jwkAlg, headerAlg, StringComparison.Ordinal))
        {
            return new JwtHeaderPolicyResult { Ok = false, Code = "alg_mismatch" };
        }

        return new JwtHeaderPolicyResult { Ok = true };
    }

    /// <summary>
    /// Evaluates decoded JWT claims against expiry, not-before, issuer, audience, subject, and anonymous-token rules.
    /// </summary>
    /// <param name="claims">Normalized claims extracted from the verified JWT payload.</param>
    /// <param name="config">Current clock and policy expectations.</param>
    /// <returns>Validation result with <see cref="JwtClaimsPolicyResult.Ok"/> or the first failing <see cref="JwtClaimsPolicyResult.Code"/>.</returns>
    public static JwtClaimsPolicyResult ValidateJwtClaimsPolicy(
        JwtClaimsPolicyInput claims,
        JwtClaimsPolicyConfig config)
    {
        ArgumentNullException.ThrowIfNull(claims);
        ArgumentNullException.ThrowIfNull(config);

        var tolerance = config.ClockToleranceSec < 0 ? 0 : config.ClockToleranceSec;

        if (config.RequireExp && !claims.Exp.HasValue)
        {
            return new JwtClaimsPolicyResult { Ok = false, Code = "missing_exp" };
        }

        if (claims.Exp.HasValue && claims.Exp.Value + tolerance < config.NowSec)
        {
            return new JwtClaimsPolicyResult { Ok = false, Code = "token_expired" };
        }

        if (claims.Nbf.HasValue && claims.Nbf.Value - tolerance > config.NowSec)
        {
            return new JwtClaimsPolicyResult { Ok = false, Code = "token_not_yet_valid" };
        }

        if (config.ExpectedIssuer is not null &&
            !string.Equals(claims.Iss, config.ExpectedIssuer, StringComparison.Ordinal))
        {
            return new JwtClaimsPolicyResult { Ok = false, Code = "invalid_issuer" };
        }

        if (config.RequireAudience && !claims.AudMatch)
        {
            return new JwtClaimsPolicyResult { Ok = false, Code = "invalid_audience" };
        }

        if (string.IsNullOrEmpty(claims.Sub))
        {
            return new JwtClaimsPolicyResult { Ok = false, Code = "missing_subject" };
        }

        if (config.RequireAnon && claims.Anon != true)
        {
            return new JwtClaimsPolicyResult { Ok = false, Code = "not_anonymous" };
        }

        return new JwtClaimsPolicyResult { Ok = true };
    }

    /// <summary>
    /// Checks whether an <c>X-AnonSession-Signature</c> webhook timestamp falls within the allowed replay window.
    /// </summary>
    /// <param name="timestamp">Unix timestamp in seconds parsed from the <c>t=</c> signature parameter.</param>
    /// <param name="nowSec">Current wall-clock Unix timestamp in seconds.</param>
    /// <param name="toleranceSec">Maximum permitted clock drift in seconds (must be non-negative).</param>
    /// <returns><c>true</c> if <paramref name="timestamp"/> is positive, <paramref name="toleranceSec"/> is non-negative, and drift is within tolerance.</returns>
    public static bool IsWebhookTimestampValid(long timestamp, long nowSec, long toleranceSec)
    {
        if (timestamp <= 0 || toleranceSec < 0)
        {
            return false;
        }

        return nowSec - timestamp <= toleranceSec && timestamp - nowSec <= toleranceSec;
    }

    /// <summary>
    /// Counts the exact number of leading zero bits in a single unsigned byte (<c>0..8</c>).
    /// </summary>
    /// <param name="value">Unsigned byte value.</param>
    /// <returns>Number of leading zero bits (<c>0..8</c>).</returns>
    public static int LeadingZeroBitsByte(byte value)
    {
        if (value == 0)
        {
            return 8;
        }

        return BitOperations.LeadingZeroCount((uint)value) - 24;
    }

    /// <summary>
    /// Counts the exact number of leading zero bits across the first four bytes of a SHA-256 digest (<c>0..32</c>).
    /// </summary>
    /// <param name="b0">First digest byte.</param>
    /// <param name="b1">Second digest byte.</param>
    /// <param name="b2">Third digest byte.</param>
    /// <param name="b3">Fourth digest byte.</param>
    /// <returns>Total leading zero bits across the 32-bit prefix (<c>0..32</c>).</returns>
    public static int LeadingZeroBits4(byte b0, byte b1, byte b2, byte b3)
    {
        if (b0 != 0)
        {
            return LeadingZeroBitsByte(b0);
        }

        if (b1 != 0)
        {
            return 8 + LeadingZeroBitsByte(b1);
        }

        if (b2 != 0)
        {
            return 16 + LeadingZeroBitsByte(b2);
        }

        return 24 + LeadingZeroBitsByte(b3);
    }

    /// <summary>
    /// Determines whether the client must refresh or mint a new Bearer access token before use.
    /// </summary>
    /// <param name="hasToken"><c>true</c> when an in-memory access token and principal ID are currently cached.</param>
    /// <param name="expiresAt">Cached access token expiration Unix timestamp in seconds.</param>
    /// <param name="nowSec">Current wall-clock Unix timestamp in seconds.</param>
    /// <param name="leewaySec">Early-refresh buffer in seconds (negative values are clamped to <c>0</c>).</param>
    /// <returns><c>true</c> when the client must refresh or mint a fresh session.</returns>
    public static bool ShouldRefreshAccessToken(bool hasToken, long expiresAt, long nowSec, long leewaySec)
    {
        if (!hasToken)
        {
            return true;
        }

        var safeLeeway = leewaySec < 0 ? 0 : leewaySec;
        return expiresAt - safeLeeway <= nowSec;
    }

    /// <summary>
    /// Determines whether <see cref="AnonSessionClient"/> should automatically fetch and solve a Proof-of-Work challenge.
    /// </summary>
    /// <param name="context">Client configuration and HTTP failure details from the initial mint attempt.</param>
    /// <returns><c>true</c> only on <c>403 pow_required</c> or <c>403 challenge_required</c> when <c>AutoPow</c> is enabled and no Turnstile token was sent.</returns>
    public static bool ShouldRetryWithPow(AutoPowRetryContext context)
    {
        ArgumentNullException.ThrowIfNull(context);

        return context.AutoPow &&
               !context.HasTurnstileToken &&
               context.Status == 403 &&
               (string.Equals(context.ErrorCode, "pow_required", StringComparison.Ordinal) ||
                string.Equals(context.ErrorCode, "challenge_required", StringComparison.Ordinal));
    }

    /// <summary>
    /// Resolves unified session precedence so authenticated provider users never downgrade to anonymous sessions.
    /// </summary>
    /// <param name="hasProviderUser"><c>true</c> when the upstream auth provider verified an authenticated user session.</param>
    /// <param name="hasValidAnonClaims"><c>true</c> when a valid anonymous Bearer JWT was verified locally via JWKS.</param>
    /// <returns><see cref="SessionKind.Authenticated"/>, <see cref="SessionKind.Anonymous"/>, or <see cref="SessionKind.None"/>.</returns>
    public static string SelectSessionKind(bool hasProviderUser, bool hasValidAnonClaims)
    {
        if (hasProviderUser)
        {
            return SessionKind.Authenticated;
        }

        if (hasValidAnonClaims)
        {
            return SessionKind.Anonymous;
        }

        return SessionKind.None;
    }

    /// <summary>
    /// Determines whether a refresh error definitively means the anonymous session is absent or dead
    /// and it is safe to mint a replacement identity (as opposed to transient 5xx, 429, or network errors).
    /// </summary>
    /// <param name="status">HTTP status code returned by <c>POST /v1/sessions/refresh</c>.</param>
    /// <param name="code">Machine-readable AnonSession error code.</param>
    /// <returns><c>true</c> only on definitive <c>401</c> refresh-token authentication failures.</returns>
    public static bool IsDefinitiveRefreshAuthError(int status, string? code)
    {
        if (status != 401)
        {
            return false;
        }

        return code is "missing_refresh_token"
            or "invalid_refresh_token"
            or "refresh_token_expired"
            or "refresh_token_revoked"
            or "refresh_token_reused"
            or "principal_not_active";
    }

    /// <summary>
    /// Reports whether an email address may be sent as <c>verified_email</c> on deferred claims.
    /// </summary>
    /// <param name="email">Email address returned by the upstream auth provider.</param>
    /// <param name="emailVerified">Provider's <c>email_verified</c> flag.</param>
    /// <returns><c>true</c> only when <paramref name="emailVerified"/> is <c>true</c> and <paramref name="email"/> is non-empty.</returns>
    public static bool CanSendVerifiedEmail(string? email, bool emailVerified)
    {
        return emailVerified && !string.IsNullOrEmpty(email);
    }

    /// <summary>
    /// Returns the provider email address for deferred-claim verification only when the provider verified ownership.
    /// </summary>
    /// <param name="email">Email address returned by the upstream auth provider.</param>
    /// <param name="emailVerified">Provider's <c>email_verified</c> flag.</param>
    /// <returns>The email string only when <paramref name="emailVerified"/> is <c>true</c> and <paramref name="email"/> is non-empty; otherwise <c>null</c>.</returns>
    public static string? ExtractVerifiedEmail(string? email, bool emailVerified)
    {
        return CanSendVerifiedEmail(email, emailVerified) ? email : null;
    }

    /// <summary>
    /// Checks whether an identifier is an AnonSession canonical principal ID (<c>prn_...</c>).
    /// </summary>
    /// <param name="value">Candidate identifier string.</param>
    /// <returns><c>true</c> when <paramref name="value"/> starts with <c>"prn_"</c> and has characters after the prefix.</returns>
    public static bool IsCanonicalPrincipalId(string? value)
    {
        return value is not null &&
               value.Length > 4 &&
               value.StartsWith("prn_", StringComparison.Ordinal);
    }

    /// <summary>
    /// Resolves the highest-precedence canonical principal ID for an authenticated provider user
    /// (<c>prn_</c> <paramref name="externalId"/> &gt; <paramref name="resolvedLinkId"/> &gt; <paramref name="providerUserId"/>).
    /// </summary>
    /// <param name="externalId">Principal ID read directly from the provider's <c>external_id</c> claim, if present.</param>
    /// <param name="resolvedLinkId">Principal ID resolved from AnonSession <c>provider_links</c>, if found.</param>
    /// <param name="providerUserId">Fallback upstream provider user identifier.</param>
    /// <returns>The highest-precedence canonical identifier.</returns>
    public static string ResolveAuthenticatedPrincipalId(
        string? externalId,
        string? resolvedLinkId,
        string providerUserId)
    {
        if (IsCanonicalPrincipalId(externalId))
        {
            return externalId!;
        }

        if (!string.IsNullOrEmpty(resolvedLinkId))
        {
            return resolvedLinkId;
        }

        return providerUserId;
    }
}
