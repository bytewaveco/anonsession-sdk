using System.Net;
using Xunit;

namespace AnonSession.Tests;

public sealed class JwksTests
{
    private const string BaseUrl = "https://api.anonsession.test";
    private const string ProjectId = "prj_test";
    private const string JwksUrl = $"{BaseUrl}/v1/projects/{ProjectId}/.well-known/jwks.json";
    private const string Issuer = $"{BaseUrl}/v1/projects/{ProjectId}";

    [Fact]
    public async Task VerifiesRealEs256Rs256MlDsa44AndMlDsa65Tokens()
    {
        var now = new DateTimeOffset(2026, 6, 1, 0, 0, 0, TimeSpan.Zero);
        var time = new FakeTimeProvider(now);
        var nowSec = now.ToUnixTimeSeconds();

        var (esJwk, signEs) = TestCrypto.CreateEs256Signer("kid-es256");
        var (rsJwk, signRs) = TestCrypto.CreateRs256Signer("kid-rs256");
        var (ml44Jwk, signMl44) = TestCrypto.CreateMLDsaSigner(SigningAlgorithm.MLDsa44, "kid-mldsa44");
        var (ml65Jwk, signMl65) = TestCrypto.CreateMLDsaSigner(SigningAlgorithm.MLDsa65, "kid-mldsa65");

        var fetchCount = 0;
        var handler = new StubHttpMessageHandler((_, _) =>
        {
            Interlocked.Increment(ref fetchCount);
            return Task.FromResult(TestCrypto.JsonResponse(new JwksDocument
            {
                Keys = [esJwk, rsJwk, ml44Jwk, ml65Jwk],
            }));
        });

        using var verifier = new JwksVerifier(new JwksVerifierOptions
        {
            JwksUrl = JwksUrl,
            ExpectedIssuer = Issuer,
            ExpectedAudience = ProjectId,
            HttpMessageHandler = handler,
            TimeProvider = time,
        });

        var claimsEs = await verifier.VerifyAnonTokenAsync(signEs(TestCrypto.DefaultAnonClaims(nowSec)));
        var claimsRs = await verifier.VerifyAnonTokenAsync(signRs(TestCrypto.DefaultAnonClaims(nowSec)));
        var claims44 = await verifier.VerifyAnonTokenAsync(signMl44(TestCrypto.DefaultAnonClaims(nowSec)));
        var claims65 = await verifier.VerifyAnonTokenAsync(signMl65(TestCrypto.DefaultAnonClaims(nowSec)));

        Assert.Equal("prn_0195a6f0-1234-7000-8000-000000000001", claimsEs.Sub);
        Assert.Equal("prn_0195a6f0-1234-7000-8000-000000000001", claimsRs.Sub);
        Assert.Equal("prn_0195a6f0-1234-7000-8000-000000000001", claims44.Sub);
        Assert.Equal("prn_0195a6f0-1234-7000-8000-000000000001", claims65.Sub);
        Assert.True(claims65.Anon);
        Assert.Equal("guest", claims65.Ctx!["tier"].GetString());
        Assert.Equal(1, fetchCount);

        // Array audience support
        var arrayAudClaims = TestCrypto.DefaultAnonClaims(nowSec);
        arrayAudClaims["aud"] = new[] { "other_aud", ProjectId };
        var verifiedArrayAud = await verifier.VerifyAnonTokenAsync(signEs(arrayAudClaims));
        Assert.Equal(ProjectId, verifiedArrayAud.Aud);

        // Caller-owned HttpMessageHandler must not be disposed when verifier disposes
        verifier.Dispose();
        Assert.False(handler.Disposed);
    }

    [Fact]
    public async Task RejectsDisallowedAlgsAlgMismatchTamperedSignatureAndTruncatedEs256()
    {
        var now = new DateTimeOffset(2026, 6, 1, 0, 0, 0, TimeSpan.Zero);
        var time = new FakeTimeProvider(now);
        var nowSec = now.ToUnixTimeSeconds();
        var (esJwk, signEs) = TestCrypto.CreateEs256Signer("kid-es");
        var mismatchJwk = esJwk with { Kid = "kid-mismatch", Alg = SigningAlgorithm.RS256 };

        var handler = new StubHttpMessageHandler((_, _) =>
            Task.FromResult(TestCrypto.JsonResponse(new JwksDocument { Keys = [esJwk, mismatchJwk] })));
        using var verifier = new JwksVerifier(new JwksVerifierOptions
        {
            JwksUrl = JwksUrl,
            ExpectedIssuer = Issuer,
            ExpectedAudience = ProjectId,
            HttpMessageHandler = handler,
            TimeProvider = time,
        });

        var payload = TestCrypto.EncodeSegment(TestCrypto.DefaultAnonClaims(nowSec));
        foreach (var badAlg in new[] { "none", "HS256", "EdDSA" })
        {
            var badHeader = TestCrypto.EncodeSegment(new Dictionary<string, object?> { ["alg"] = badAlg, ["kid"] = "kid-es" });
            var badToken = $"{badHeader}.{payload}.AAAA";
            var err = await Assert.ThrowsAsync<AnonSessionException>(() => verifier.VerifyAnonTokenAsync(badToken));
            Assert.Equal("disallowed_alg", err.Code);
        }

        // header.alg != jwk.alg
        var mismatchHeader = TestCrypto.EncodeSegment(new Dictionary<string, object?> { ["alg"] = "ES256", ["kid"] = "kid-mismatch" });
        var mismatchErr = await Assert.ThrowsAsync<AnonSessionException>(() =>
            verifier.VerifyAnonTokenAsync($"{mismatchHeader}.{payload}.AAAA"));
        Assert.Equal("alg_mismatch", mismatchErr.Code);

        // Tampered signature
        var validToken = signEs(TestCrypto.DefaultAnonClaims(nowSec));
        var parts = validToken.Split('.');
        var sigBytes = JwksVerifier.Base64UrlDecode(parts[2]);
        sigBytes[0] ^= 0xff;
        var tamperedToken = $"{parts[0]}.{parts[1]}.{JwksVerifier.Base64UrlEncode(sigBytes)}";
        var sigErr = await Assert.ThrowsAsync<AnonSessionException>(() => verifier.VerifyAnonTokenAsync(tamperedToken));
        Assert.Equal("invalid_signature", sigErr.Code);

        // Truncated 63-byte ES256 signature rejected
        var shortSigToken = $"{parts[0]}.{parts[1]}.{JwksVerifier.Base64UrlEncode(sigBytes.AsSpan(0, 63))}";
        var shortErr = await Assert.ThrowsAsync<AnonSessionException>(() => verifier.VerifyAnonTokenAsync(shortSigToken));
        Assert.Equal("invalid_signature", shortErr.Code);
    }

    [Fact]
    public async Task ConcurrentKidMissAwaitsActiveRefreshAndRotationSucceeds()
    {
        var now = new DateTimeOffset(2026, 6, 1, 0, 0, 0, TimeSpan.Zero);
        var time = new FakeTimeProvider(now);
        var nowSec = now.ToUnixTimeSeconds();

        var (k1, sign1) = TestCrypto.CreateEs256Signer("kid-1");
        var (k2, sign2) = TestCrypto.CreateEs256Signer("kid-2");

        var fetchNum = 0;
        var secondFetchStarted = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var releaseSecondFetch = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);

        var handler = new StubHttpMessageHandler(async (_, ct) =>
        {
            var current = Interlocked.Increment(ref fetchNum);
            if (current == 1)
            {
                return TestCrypto.JsonResponse(new JwksDocument { Keys = [k1] });
            }

            secondFetchStarted.TrySetResult();
            await releaseSecondFetch.Task.WaitAsync(ct);
            return TestCrypto.JsonResponse(new JwksDocument { Keys = [k1, k2] });
        });

        using var verifier = new JwksVerifier(new JwksVerifierOptions
        {
            JwksUrl = JwksUrl,
            ExpectedIssuer = Issuer,
            ExpectedAudience = ProjectId,
            KidMissCooldown = TimeSpan.FromSeconds(30),
            HttpMessageHandler = handler,
            TimeProvider = time,
        });

        // Initial fetch caches k1
        await verifier.VerifyAnonTokenAsync(sign1(TestCrypto.DefaultAnonClaims(nowSec)));
        Assert.Equal(1, fetchNum);

        // Two concurrent callers verify newly rotated k2; caller 2 must await active refresh instead of failing unknown_kid
        var tok2 = sign2(TestCrypto.DefaultAnonClaims(nowSec));
        var taskA = verifier.VerifyAnonTokenAsync(tok2);
        await secondFetchStarted.Task;
        var taskB = verifier.VerifyAnonTokenAsync(tok2);
        releaseSecondFetch.SetResult();

        var results = await Task.WhenAll(taskA, taskB);
        Assert.Equal(2, results.Length);
        Assert.Equal(2, fetchNum);
    }

    [Fact]
    public async Task StaleFallbackSetsFailureBackoffAndRespectsMaxStale()
    {
        var now = new DateTimeOffset(2026, 6, 1, 0, 0, 0, TimeSpan.Zero);
        var time = new FakeTimeProvider(now);
        var (k1, sign1) = TestCrypto.CreateEs256Signer("kid-1");

        var failUpstream = false;
        var fetchCount = 0;
        var handler = new StubHttpMessageHandler((_, _) =>
        {
            Interlocked.Increment(ref fetchCount);
            if (failUpstream)
            {
                return Task.FromResult(new HttpResponseMessage(HttpStatusCode.ServiceUnavailable));
            }

            return Task.FromResult(TestCrypto.JsonResponse(new JwksDocument { Keys = [k1] }));
        });

        using var verifier = new JwksVerifier(new JwksVerifierOptions
        {
            JwksUrl = JwksUrl,
            ExpectedIssuer = Issuer,
            ExpectedAudience = ProjectId,
            CacheTtl = TimeSpan.FromMinutes(5),
            MaxStale = TimeSpan.FromMinutes(60),
            FailureBackoff = TimeSpan.FromSeconds(30),
            HttpMessageHandler = handler,
            TimeProvider = time,
        });

        var claims = TestCrypto.DefaultAnonClaims(now.ToUnixTimeSeconds());
        claims["exp"] = now.AddHours(5).ToUnixTimeSeconds();
        var token = sign1(claims);

        await verifier.VerifyAnonTokenAsync(token);
        Assert.Equal(1, fetchCount);

        // Cache expires, upstream fails -> falls back to stale key and enters 30s failure backoff
        failUpstream = true;
        time.Advance(TimeSpan.FromMinutes(6));
        await verifier.VerifyAnonTokenAsync(token);
        Assert.Equal(2, fetchCount);

        // During backoff window (10s later), does NOT hit failing upstream again
        time.Advance(TimeSpan.FromSeconds(10));
        await verifier.VerifyAnonTokenAsync(token);
        Assert.Equal(2, fetchCount);

        // Past MaxStale (65 minutes after initial fetch) -> fails loudly
        time.Advance(TimeSpan.FromMinutes(60));
        var err = await Assert.ThrowsAsync<AnonSessionException>(() => verifier.VerifyAnonTokenAsync(token));
        Assert.Equal("jwks_fetch_failed", err.Code);
    }

    [Fact]
    public async Task CustomVerifyAlgorithmDelegateIsInvokedAndPeekWorks()
    {
        var now = new DateTimeOffset(2026, 6, 1, 0, 0, 0, TimeSpan.Zero);
        var time = new FakeTimeProvider(now);
        var nowSec = now.ToUnixTimeSeconds();
        var (esJwk, signEs) = TestCrypto.CreateEs256Signer("kid-custom");

        var called = false;
        var handler = new StubHttpMessageHandler((_, _) =>
            Task.FromResult(TestCrypto.JsonResponse(new JwksDocument { Keys = [esJwk] })));
        using var verifier = new JwksVerifier(new JwksVerifierOptions
        {
            JwksUrl = JwksUrl,
            ExpectedIssuer = Issuer,
            ExpectedAudience = ProjectId,
            HttpMessageHandler = handler,
            TimeProvider = time,
            VerifyAlgorithm = (alg, jwk, _, _, _) =>
            {
                called = alg == SigningAlgorithm.ES256 && jwk.Kid == "kid-custom";
                return Task.FromResult(true);
            },
        });

        var token = signEs(TestCrypto.DefaultAnonClaims(nowSec));
        var peek = JwksVerifier.PeekUnverifiedJwtClaims(token);
        Assert.NotNull(peek);
        Assert.Equal(Issuer, peek!.Iss);
        Assert.True(peek.Anon);
        Assert.Single(peek.Aud!);
        Assert.Equal(ProjectId, peek.Aud![0]);

        await verifier.VerifyAnonTokenAsync(token);
        Assert.True(called);
    }

    [Fact]
    public void RejectsHttpMessageHandlerWithUseCookiesEnabled()
    {
        using var cookieClientHandler = new HttpClientHandler { UseCookies = true };
        using var cookieSocketsHandler = new SocketsHttpHandler { UseCookies = true };
        using var isolatedClientHandler = new HttpClientHandler { UseCookies = false };

        Assert.Throws<ArgumentException>(() => new JwksVerifier(new JwksVerifierOptions
        {
            JwksUrl = JwksUrl,
            HttpMessageHandler = cookieClientHandler,
        }));
        Assert.Throws<ArgumentException>(() => new JwksVerifier(new JwksVerifierOptions
        {
            JwksUrl = JwksUrl,
            HttpMessageHandler = cookieSocketsHandler,
        }));

        using var ok = new JwksVerifier(new JwksVerifierOptions
        {
            JwksUrl = JwksUrl,
            HttpMessageHandler = isolatedClientHandler,
        });
    }

    [Fact]
    public async Task SimultaneousKidMissBurstAtomicallyCoalescesWithoutFalseUnknownKid()
    {
        var now = new DateTimeOffset(2026, 6, 1, 0, 0, 0, TimeSpan.Zero);
        var time = new FakeTimeProvider(now);
        var nowSec = now.ToUnixTimeSeconds();
        var (k1, sign1) = TestCrypto.CreateEs256Signer("kid-1");
        var (k2, sign2) = TestCrypto.CreateEs256Signer("kid-2");

        var fetchCount = 0;
        var handler = new StubHttpMessageHandler(async (_, ct) =>
        {
            var n = Interlocked.Increment(ref fetchCount);
            if (n == 1)
            {
                return TestCrypto.JsonResponse(new JwksDocument { Keys = [k1] });
            }

            await Task.Delay(20, ct);
            return TestCrypto.JsonResponse(new JwksDocument { Keys = [k1, k2] });
        });

        using var verifier = new JwksVerifier(new JwksVerifierOptions
        {
            JwksUrl = JwksUrl,
            ExpectedIssuer = Issuer,
            ExpectedAudience = ProjectId,
            KidMissCooldown = TimeSpan.FromSeconds(30),
            HttpMessageHandler = handler,
            TimeProvider = time,
        });

        await verifier.VerifyAnonTokenAsync(sign1(TestCrypto.DefaultAnonClaims(nowSec)));
        Assert.Equal(1, fetchCount);

        // Launch 16 simultaneous verifications for rotated kid-2 before any single caller completes
        var tok2 = sign2(TestCrypto.DefaultAnonClaims(nowSec));
        var startGate = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var tasks = Enumerable.Range(0, 16)
            .Select(async _ =>
            {
                await startGate.Task;
                return await verifier.VerifyAnonTokenAsync(tok2);
            })
            .ToArray();

        startGate.SetResult();
        var results = await Task.WhenAll(tasks);

        Assert.Equal(16, results.Length);
        Assert.Equal(2, fetchCount);
    }

    [Fact]
    public async Task FailureBackoffIsRespectedOnUnknownKidWhenServingEligibleStaleKeys()
    {
        var now = new DateTimeOffset(2026, 6, 1, 0, 0, 0, TimeSpan.Zero);
        var time = new FakeTimeProvider(now);
        var (k1, sign1) = TestCrypto.CreateEs256Signer("kid-1");
        var (k2, sign2) = TestCrypto.CreateEs256Signer("kid-2");

        var mode = "k1";
        var fetchCount = 0;
        var handler = new StubHttpMessageHandler((_, _) =>
        {
            Interlocked.Increment(ref fetchCount);
            if (mode == "fail")
            {
                return Task.FromResult(new HttpResponseMessage(HttpStatusCode.ServiceUnavailable));
            }

            if (mode == "both")
            {
                return Task.FromResult(TestCrypto.JsonResponse(new JwksDocument { Keys = [k1, k2] }));
            }

            return Task.FromResult(TestCrypto.JsonResponse(new JwksDocument { Keys = [k1] }));
        });

        using var verifier = new JwksVerifier(new JwksVerifierOptions
        {
            JwksUrl = JwksUrl,
            ExpectedIssuer = Issuer,
            ExpectedAudience = ProjectId,
            CacheTtl = TimeSpan.FromMinutes(5),
            MaxStale = TimeSpan.FromMinutes(60),
            KidMissCooldown = TimeSpan.FromSeconds(30),
            FailureBackoff = TimeSpan.FromSeconds(30),
            HttpMessageHandler = handler,
            TimeProvider = time,
        });

        var claims1 = TestCrypto.DefaultAnonClaims(now.ToUnixTimeSeconds());
        claims1["exp"] = now.AddHours(2).ToUnixTimeSeconds();
        var tok1 = sign1(claims1);
        var tok2 = sign2(claims1);

        // Initial fetch caches k1
        await verifier.VerifyAnonTokenAsync(tok1);
        Assert.Equal(1, fetchCount);

        // Cache expires, upstream fails -> serves stale k1 and enters 30s failureBackoff
        mode = "fail";
        time.Advance(TimeSpan.FromMinutes(6));
        await verifier.VerifyAnonTokenAsync(tok1);
        Assert.Equal(2, fetchCount);

        // During failureBackoff (5s later), unknown kid-2 MUST NOT trigger a forced JWKS fetch!
        time.Advance(TimeSpan.FromSeconds(5));
        var err = await Assert.ThrowsAsync<AnonSessionException>(() => verifier.VerifyAnonTokenAsync(tok2));
        Assert.Equal("unknown_kid", err.Code);
        Assert.Equal(2, fetchCount);

        // Once failureBackoff elapses (30s later) and upstream recovers, kid-2 triggers refresh and succeeds
        mode = "both";
        time.Advance(TimeSpan.FromSeconds(30));
        var claims2 = await verifier.VerifyAnonTokenAsync(tok2);
        Assert.Equal("prn_0195a6f0-1234-7000-8000-000000000001", claims2.Sub);
        Assert.Equal(3, fetchCount);
    }
}
