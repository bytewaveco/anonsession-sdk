using Xunit;

namespace AnonSession.Tests;

public sealed class PolicyTests
{
    [Fact]
    public void VersionMatchesRelease()
    {
        Assert.Equal("0.3.2", AnonSessionVersion.Version);
    }

    [Theory]
    [InlineData("ES256", true)]
    [InlineData("RS256", true)]
    [InlineData("ML-DSA-44", true)]
    [InlineData("ML-DSA-65", true)]
    [InlineData("HS256", false)]
    [InlineData("EdDSA", false)]
    [InlineData("none", false)]
    [InlineData("", false)]
    [InlineData(null, false)]
    public void IsAllowedSigningAlg_MatchesAllowlist(string? alg, bool expected)
    {
        Assert.Equal(expected, AnonSessionPolicy.IsAllowedSigningAlg(alg));
    }

    [Fact]
    public void ValidateJwtHeaderPolicy_EnforcesPresenceAllowlistAndJwkMatch()
    {
        var missing = AnonSessionPolicy.ValidateJwtHeaderPolicy("", "k1", null);
        Assert.False(missing.Ok);
        Assert.Equal("missing_jwt_header", missing.Code);

        var missingKid = AnonSessionPolicy.ValidateJwtHeaderPolicy("ES256", null, null);
        Assert.False(missingKid.Ok);
        Assert.Equal("missing_jwt_header", missingKid.Code);

        var disallowed = AnonSessionPolicy.ValidateJwtHeaderPolicy("HS256", "k1", "HS256");
        Assert.False(disallowed.Ok);
        Assert.Equal("disallowed_alg", disallowed.Code);

        var mismatch = AnonSessionPolicy.ValidateJwtHeaderPolicy("ES256", "k1", "RS256");
        Assert.False(mismatch.Ok);
        Assert.Equal("alg_mismatch", mismatch.Code);

        var ok = AnonSessionPolicy.ValidateJwtHeaderPolicy("ML-DSA-65", "k1", "ML-DSA-65");
        Assert.True(ok.Ok);
        Assert.Null(ok.Code);
    }

    [Fact]
    public void ValidateJwtClaimsPolicy_ChecksAllInvariants()
    {
        var cfg = new JwtClaimsPolicyConfig
        {
            NowSec = 1_000,
            ClockToleranceSec = 30,
            ExpectedIssuer = "https://api.anonsession.com/v1/projects/prj_1",
            RequireAudience = true,
            RequireAnon = true,
            RequireExp = true,
        };

        var missingExp = AnonSessionPolicy.ValidateJwtClaimsPolicy(
            new JwtClaimsPolicyInput { Iss = cfg.ExpectedIssuer, AudMatch = true, Sub = "prn_1", Anon = true },
            cfg);
        Assert.Equal("missing_exp", missingExp.Code);

        var expired = AnonSessionPolicy.ValidateJwtClaimsPolicy(
            new JwtClaimsPolicyInput { Exp = 969, Iss = cfg.ExpectedIssuer, AudMatch = true, Sub = "prn_1", Anon = true },
            cfg);
        Assert.Equal("token_expired", expired.Code);

        var withinTolerance = AnonSessionPolicy.ValidateJwtClaimsPolicy(
            new JwtClaimsPolicyInput { Exp = 970, Nbf = 1_030, Iss = cfg.ExpectedIssuer, AudMatch = true, Sub = "prn_1", Anon = true },
            cfg);
        Assert.True(withinTolerance.Ok);

        var nbfFuture = AnonSessionPolicy.ValidateJwtClaimsPolicy(
            new JwtClaimsPolicyInput { Exp = 2_000, Nbf = 1_031, Iss = cfg.ExpectedIssuer, AudMatch = true, Sub = "prn_1", Anon = true },
            cfg);
        Assert.Equal("token_not_yet_valid", nbfFuture.Code);

        var badIss = AnonSessionPolicy.ValidateJwtClaimsPolicy(
            new JwtClaimsPolicyInput { Exp = 2_000, Iss = "wrong", AudMatch = true, Sub = "prn_1", Anon = true },
            cfg);
        Assert.Equal("invalid_issuer", badIss.Code);

        var badAud = AnonSessionPolicy.ValidateJwtClaimsPolicy(
            new JwtClaimsPolicyInput { Exp = 2_000, Iss = cfg.ExpectedIssuer, AudMatch = false, Sub = "prn_1", Anon = true },
            cfg);
        Assert.Equal("invalid_audience", badAud.Code);

        var noSub = AnonSessionPolicy.ValidateJwtClaimsPolicy(
            new JwtClaimsPolicyInput { Exp = 2_000, Iss = cfg.ExpectedIssuer, AudMatch = true, Sub = "", Anon = true },
            cfg);
        Assert.Equal("missing_subject", noSub.Code);

        var notAnon = AnonSessionPolicy.ValidateJwtClaimsPolicy(
            new JwtClaimsPolicyInput { Exp = 2_000, Iss = cfg.ExpectedIssuer, AudMatch = true, Sub = "prn_1", Anon = false },
            cfg);
        Assert.Equal("not_anonymous", notAnon.Code);
    }

    [Fact]
    public void WebhookTimestampAndBitCountingAndClientPolicies_WorkCorrectly()
    {
        Assert.True(AnonSessionPolicy.IsWebhookTimestampValid(1_000, 1_300, 300));
        Assert.True(AnonSessionPolicy.IsWebhookTimestampValid(1_300, 1_000, 300));
        Assert.False(AnonSessionPolicy.IsWebhookTimestampValid(999, 1_300, 300));
        Assert.False(AnonSessionPolicy.IsWebhookTimestampValid(0, 100, 300));
        Assert.False(AnonSessionPolicy.IsWebhookTimestampValid(100, 100, -1));

        Assert.Equal(8, AnonSessionPolicy.LeadingZeroBitsByte(0));
        Assert.Equal(7, AnonSessionPolicy.LeadingZeroBitsByte(1));
        Assert.Equal(0, AnonSessionPolicy.LeadingZeroBitsByte(0x80));
        Assert.Equal(16, AnonSessionPolicy.LeadingZeroBits4(0, 0, 0x80, 0));
        Assert.Equal(32, AnonSessionPolicy.LeadingZeroBits4(0, 0, 0, 0));

        Assert.True(AnonSessionPolicy.ShouldRefreshAccessToken(false, 2_000, 1_000, 45));
        Assert.True(AnonSessionPolicy.ShouldRefreshAccessToken(true, 1_045, 1_000, 45));
        Assert.False(AnonSessionPolicy.ShouldRefreshAccessToken(true, 1_046, 1_000, 45));

        Assert.True(AnonSessionPolicy.ShouldRetryWithPow(new AutoPowRetryContext
        {
            AutoPow = true,
            HasTurnstileToken = false,
            Status = 403,
            ErrorCode = "pow_required",
        }));
        Assert.True(AnonSessionPolicy.ShouldRetryWithPow(new AutoPowRetryContext
        {
            AutoPow = true,
            HasTurnstileToken = false,
            Status = 403,
            ErrorCode = "challenge_required",
        }));
        Assert.False(AnonSessionPolicy.ShouldRetryWithPow(new AutoPowRetryContext
        {
            AutoPow = true,
            HasTurnstileToken = true,
            Status = 403,
            ErrorCode = "challenge_required",
        }));

        Assert.Equal(SessionKind.Authenticated, AnonSessionPolicy.SelectSessionKind(true, true));
        Assert.Equal(SessionKind.Anonymous, AnonSessionPolicy.SelectSessionKind(false, true));
        Assert.Equal(SessionKind.None, AnonSessionPolicy.SelectSessionKind(false, false));

        Assert.True(AnonSessionPolicy.IsDefinitiveRefreshAuthError(401, "refresh_token_expired"));
        Assert.True(AnonSessionPolicy.IsDefinitiveRefreshAuthError(401, "principal_not_active"));
        Assert.False(AnonSessionPolicy.IsDefinitiveRefreshAuthError(503, "refresh_token_expired"));
        Assert.False(AnonSessionPolicy.IsDefinitiveRefreshAuthError(401, "unknown_error"));

        Assert.True(AnonSessionPolicy.CanSendVerifiedEmail("a@b.com", true));
        Assert.False(AnonSessionPolicy.CanSendVerifiedEmail("a@b.com", false));
        Assert.False(AnonSessionPolicy.CanSendVerifiedEmail("", true));
        Assert.Equal("a@b.com", AnonSessionPolicy.ExtractVerifiedEmail("a@b.com", true));
        Assert.Null(AnonSessionPolicy.ExtractVerifiedEmail("a@b.com", false));

        Assert.True(AnonSessionPolicy.IsCanonicalPrincipalId("prn_123"));
        Assert.False(AnonSessionPolicy.IsCanonicalPrincipalId("prn_"));
        Assert.False(AnonSessionPolicy.IsCanonicalPrincipalId("usr_123"));

        Assert.Equal("prn_ext", AnonSessionPolicy.ResolveAuthenticatedPrincipalId("prn_ext", "prn_link", "usr_1"));
        Assert.Equal("prn_link", AnonSessionPolicy.ResolveAuthenticatedPrincipalId("legacy_ext", "prn_link", "usr_1"));
        Assert.Equal("usr_1", AnonSessionPolicy.ResolveAuthenticatedPrincipalId("legacy_ext", null, "usr_1"));
    }
}
