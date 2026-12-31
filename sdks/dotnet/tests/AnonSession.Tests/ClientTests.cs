using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Xunit;

namespace AnonSession.Tests;

public sealed class ClientTests
{
    private const string BaseUrl = "https://api.anonsession.test";

    [Fact]
    public async Task EnsureSessionCoalescesConcurrentMintsAndCachesUntilLeeway()
    {
        var now = new DateTimeOffset(2026, 6, 1, 0, 0, 0, TimeSpan.Zero);
        var time = new FakeTimeProvider(now);
        var mintCount = 0;

        var handler = new StubHttpMessageHandler(async (req, ct) =>
        {
            if (req.RequestUri!.AbsolutePath == "/v1/sessions")
            {
                Interlocked.Increment(ref mintCount);
                await Task.Delay(25, ct);
                return TestCrypto.JsonResponse(new MintSessionResponse
                {
                    PrincipalId = "prn_guest_1",
                    AccessToken = "jwt_1",
                    RefreshToken = "asr_1",
                    TokenType = "Bearer",
                    ExpiresIn = 300,
                    ExpiresAt = now.AddSeconds(300).ToUnixTimeSeconds(),
                    Alg = SigningAlgorithm.ES256,
                });
            }

            return new HttpResponseMessage(HttpStatusCode.NotFound);
        });

        using var httpClient = new HttpClient(handler);
        var storage = new MemoryTokenStorage();
        using var client = new AnonSessionClient(new AnonSessionClientOptions
        {
            BaseUrl = BaseUrl,
            PublishableKey = "pk_test",
            Storage = storage,
            HttpClient = httpClient,
            TimeProvider = time,
        });

        var results = await Task.WhenAll(
            client.EnsureSessionAsync(),
            client.EnsureSessionAsync(),
            client.EnsureSessionAsync());

        Assert.Equal(1, mintCount);
        Assert.All(results, r => Assert.Equal("prn_guest_1", r.PrincipalId));
        Assert.Equal("asr_1", await storage.GetItemAsync("anonsession.refresh_token"));

        // Still cached before 45s leeway
        time.Advance(TimeSpan.FromSeconds(200));
        var cachedToken = await client.GetAccessTokenAsync();
        Assert.Equal("jwt_1", cachedToken);
        Assert.Equal(1, mintCount);

        client.Dispose();
        Assert.False(handler.Disposed);
    }

    [Fact]
    public async Task AutoPowSolvesChallengeAndRetriesMint()
    {
        var now = new DateTimeOffset(2026, 6, 1, 0, 0, 0, TimeSpan.Zero);
        var time = new FakeTimeProvider(now);
        var mintAttempts = 0;

        var handler = new StubHttpMessageHandler(async (req, ct) =>
        {
            if (req.RequestUri!.AbsolutePath == "/v1/challenges/pow")
            {
                return TestCrypto.JsonResponse(new PowChallengeResponse
                {
                    Challenge = "pow_auto_test",
                    Difficulty = 8,
                    Algorithm = "sha256-leading-zero-bits",
                    ExpiresAt = now.AddMinutes(5).ToUnixTimeSeconds(),
                });
            }

            if (req.RequestUri.AbsolutePath == "/v1/sessions")
            {
                var attempt = Interlocked.Increment(ref mintAttempts);
                var body = await req.Content!.ReadAsStringAsync(ct);
                if (attempt == 1)
                {
                    return TestCrypto.JsonResponse(
                        new { error = new { code = "pow_required", message = "Solve PoW" } },
                        HttpStatusCode.Forbidden);
                }

                using var doc = JsonDocument.Parse(body);
                var challenge = doc.RootElement.GetProperty("pow_challenge").GetString()!;
                var nonce = doc.RootElement.GetProperty("pow_nonce").GetString()!;
                var digest = SHA256.HashData(Encoding.UTF8.GetBytes($"{challenge}:{nonce}"));
                Assert.True(ProofOfWork.CountLeadingZeroBits(digest) >= 8);

                return TestCrypto.JsonResponse(new MintSessionResponse
                {
                    PrincipalId = "prn_pow_ok",
                    AccessToken = "jwt_pow",
                    RefreshToken = "asr_pow",
                    TokenType = "Bearer",
                    ExpiresIn = 300,
                    ExpiresAt = now.AddSeconds(300).ToUnixTimeSeconds(),
                    Alg = SigningAlgorithm.ES256,
                });
            }

            return new HttpResponseMessage(HttpStatusCode.NotFound);
        });

        using var httpClient = new HttpClient(handler);
        using var client = new AnonSessionClient(new AnonSessionClientOptions
        {
            BaseUrl = BaseUrl,
            PublishableKey = "pk_test",
            AutoPow = true,
            HttpClient = httpClient,
            TimeProvider = time,
        });

        var session = await client.EnsureSessionAsync();
        Assert.Equal("prn_pow_ok", session.PrincipalId);
        Assert.Equal(2, mintAttempts);
    }

    [Fact]
    public async Task RefreshPreservesIdentityOnTransient503AndOnlyMintsOnDefinitive401()
    {
        var now = new DateTimeOffset(2026, 6, 1, 0, 0, 0, TimeSpan.Zero);
        var time = new FakeTimeProvider(now);
        var mintCount = 0;
        var refreshStatus = HttpStatusCode.ServiceUnavailable;
        var refreshCode = "upstream_down";

        var handler = new StubHttpMessageHandler((req, _) =>
        {
            if (req.RequestUri!.AbsolutePath == "/v1/sessions/refresh")
            {
                return Task.FromResult(TestCrypto.JsonResponse(
                    new { error = new { code = refreshCode, message = "refresh failed" } },
                    refreshStatus));
            }

            if (req.RequestUri.AbsolutePath == "/v1/sessions")
            {
                Interlocked.Increment(ref mintCount);
                return Task.FromResult(TestCrypto.JsonResponse(new MintSessionResponse
                {
                    PrincipalId = "prn_replacement",
                    AccessToken = "jwt_replacement",
                    RefreshToken = "asr_replacement",
                    TokenType = "Bearer",
                    ExpiresIn = 300,
                    ExpiresAt = now.AddSeconds(300).ToUnixTimeSeconds(),
                    Alg = SigningAlgorithm.ES256,
                }));
            }

            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.NotFound));
        });

        using var httpClient = new HttpClient(handler);
        var storage = new MemoryTokenStorage();
        await storage.SetItemAsync("anonsession.refresh_token", "asr_existing");

        using var client = new AnonSessionClient(new AnonSessionClientOptions
        {
            BaseUrl = BaseUrl,
            PublishableKey = "pk_test",
            Storage = storage,
            HttpClient = httpClient,
            TimeProvider = time,
        });

        // Transient 503 must NOT mint a replacement identity or delete stored refresh token
        var transientErr = await Assert.ThrowsAsync<AnonSessionException>(() => client.EnsureSessionAsync());
        Assert.Equal(503, transientErr.Status);
        Assert.Equal(0, mintCount);
        Assert.Equal("asr_existing", await storage.GetItemAsync("anonsession.refresh_token"));

        // Definitive 401 refresh_token_expired clears dead token and mints replacement
        refreshStatus = HttpStatusCode.Unauthorized;
        refreshCode = "refresh_token_expired";
        var session = await client.EnsureSessionAsync();
        Assert.Equal("prn_replacement", session.PrincipalId);
        Assert.Equal(1, mintCount);
        Assert.Equal("asr_replacement", await storage.GetItemAsync("anonsession.refresh_token"));
    }

    [Fact]
    public async Task HydrateClearsOldRefreshTokenOnPrincipalSwitchAndGenerationGuardsResetAndHandoff()
    {
        var now = new DateTimeOffset(2026, 6, 1, 0, 0, 0, TimeSpan.Zero);
        var time = new FakeTimeProvider(now);
        var refreshStarted = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var releaseRefresh = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        string? capturedChallenge = null;

        var handler = new StubHttpMessageHandler(async (req, ct) =>
        {
            if (req.RequestUri!.AbsolutePath == "/v1/sessions/refresh")
            {
                refreshStarted.TrySetResult();
                await releaseRefresh.Task.WaitAsync(ct);
                return TestCrypto.JsonResponse(new RefreshSessionResponse
                {
                    PrincipalId = "prn_stale",
                    AccessToken = "jwt_stale",
                    RefreshToken = "asr_stale_rotated",
                    TokenType = "Bearer",
                    ExpiresIn = 300,
                    ExpiresAt = now.AddSeconds(300).ToUnixTimeSeconds(),
                    Alg = SigningAlgorithm.ES256,
                });
            }

            if (req.RequestUri.AbsolutePath == "/v1/claims/handoff")
            {
                var body = await req.Content!.ReadAsStringAsync(ct);
                using var doc = JsonDocument.Parse(body);
                capturedChallenge = doc.RootElement.GetProperty("code_challenge").GetString();
                return TestCrypto.JsonResponse(new HandoffClaimStarted
                {
                    HandoffId = "clm_h1",
                    ClaimCode = "ABCD-EFGH",
                    ExpiresAt = now.AddMinutes(10).ToUnixTimeSeconds(),
                });
            }

            if (req.RequestUri.AbsolutePath == "/v1/claims/handoff/poll")
            {
                return TestCrypto.JsonResponse(new HandoffPollResponse
                {
                    Status = HandoffStatus.Redeemed,
                    Claim = new ClaimOutcome
                    {
                        Outcome = ClaimOutcomeKind.Promoted,
                        PrincipalId = "prn_claimed_final",
                        Provider = "workos",
                        ProviderUserId = "usr_99",
                        ContextJson = "{}",
                        ShouldWriteExternalId = true,
                        IdempotentReplay = false,
                    },
                });
            }

            if (req.RequestUri.AbsolutePath == "/v1/sessions/revoke")
            {
                return new HttpResponseMessage(HttpStatusCode.NoContent);
            }

            return new HttpResponseMessage(HttpStatusCode.NotFound);
        });

        using var httpClient = new HttpClient(handler);
        var storage = new MemoryTokenStorage();
        using var client = new AnonSessionClient(new AnonSessionClientOptions
        {
            BaseUrl = BaseUrl,
            PublishableKey = "pk_test",
            Storage = storage,
            HttpClient = httpClient,
            TimeProvider = time,
        });

        // 1. Hydrate clears old refresh token when switching principal without a refresh token
        await client.HydrateAsync("prn_a", "jwt_a", "asr_a", now.AddMinutes(5).ToUnixTimeSeconds());
        Assert.Equal("asr_a", await storage.GetItemAsync("anonsession.refresh_token"));

        await client.HydrateAsync("prn_b", "jwt_b", null, now.AddMinutes(5).ToUnixTimeSeconds());
        Assert.Null(await storage.GetItemAsync("anonsession.refresh_token"));
        Assert.Equal("prn_b", client.PrincipalId);

        // 2. Generation race: ResetAsync during in-flight refresh prevents stale refresh from overwriting state/storage
        await client.HydrateAsync("prn_stale", "jwt_old", "asr_stale", now.AddSeconds(-10).ToUnixTimeSeconds());
        var refreshTask = client.RefreshAsync();
        await refreshStarted.Task;
        await client.ResetAsync();
        releaseRefresh.SetResult();
        await refreshTask;

        Assert.Null(client.PrincipalId);
        Assert.Null(await storage.GetItemAsync("anonsession.refresh_token"));

        // 3. Stale handoff poll after ResetAsync must NOT transition new session to Claimed
        await client.HydrateAsync("prn_h1", "jwt_h1", "asr_h1", now.AddMinutes(5).ToUnixTimeSeconds());
        var handoff = await client.StartHandoffAsync();
        Assert.NotNull(capturedChallenge);
        var expectedChallenge = Convert.ToHexString(SHA256.HashData(Encoding.ASCII.GetBytes(handoff.HandoffSecret))).ToLowerInvariant();
        Assert.Equal(expectedChallenge, capturedChallenge);

        await client.ResetAsync();
        await client.HydrateAsync("prn_fresh", "jwt_fresh", "asr_fresh", now.AddMinutes(5).ToUnixTimeSeconds());
        await client.PollHandoffAsync(handoff);
        Assert.False(client.IsClaimed);
        Assert.Equal("prn_fresh", client.PrincipalId);

        // 4. Active generation handoff poll transitions to terminal Claimed state
        var activeHandoff = await client.StartHandoffAsync();
        var pollResult = await client.PollHandoffAsync(activeHandoff);
        Assert.Equal(HandoffStatus.Redeemed, pollResult.Status);
        Assert.True(client.IsClaimed);
        Assert.Equal("prn_claimed_final", client.PrincipalId);
        Assert.Null(await storage.GetItemAsync("anonsession.refresh_token"));

        var claimedErr = await Assert.ThrowsAsync<AnonSessionException>(() => client.EnsureSessionAsync());
        Assert.Equal(409, claimedErr.Status);
        Assert.Equal("session_already_claimed", claimedErr.Code);

        // Revoke clears state
        await client.ResetAsync();
        await client.HydrateAsync("prn_rev", "jwt_rev", "asr_rev", now.AddMinutes(5).ToUnixTimeSeconds());
        await client.RevokeAsync();
        Assert.Null(client.PrincipalId);
        Assert.Null(await storage.GetItemAsync("anonsession.refresh_token"));
    }

    [Fact]
    public async Task MintEndpointAndTurnstileTokenWork()
    {
        var now = new DateTimeOffset(2026, 6, 1, 0, 0, 0, TimeSpan.Zero);
        var time = new FakeTimeProvider(now);
        string? seenTurnstile = null;
        string? seenEndpoint = null;

        var handler = new StubHttpMessageHandler(async (req, ct) =>
        {
            var body = await req.Content!.ReadAsStringAsync(ct);
            using var doc = JsonDocument.Parse(body);
            if (req.RequestUri!.AbsoluteUri == "https://app.example.test/api/anon/session")
            {
                seenEndpoint = req.RequestUri.AbsoluteUri;
                return TestCrypto.JsonResponse(new MintSessionResponse
                {
                    PrincipalId = "prn_proxy",
                    AccessToken = "jwt_proxy",
                    RefreshToken = "asr_proxy",
                    TokenType = "Bearer",
                    ExpiresIn = 300,
                    ExpiresAt = now.AddSeconds(300).ToUnixTimeSeconds(),
                    Alg = SigningAlgorithm.ES256,
                });
            }

            seenTurnstile = doc.RootElement.GetProperty("turnstile_token").GetString();
            return TestCrypto.JsonResponse(new MintSessionResponse
            {
                PrincipalId = "prn_ts",
                AccessToken = "jwt_ts",
                RefreshToken = "asr_ts",
                TokenType = "Bearer",
                ExpiresIn = 300,
                ExpiresAt = now.AddSeconds(300).ToUnixTimeSeconds(),
                Alg = SigningAlgorithm.ES256,
            });
        });

        using var httpClient = new HttpClient(handler);
        using var proxyClient = new AnonSessionClient(new AnonSessionClientOptions
        {
            PublishableKey = "pk_test",
            MintEndpoint = "https://app.example.test/api/anon/session",
            HttpClient = httpClient,
            TimeProvider = time,
        });
        var proxySession = await proxyClient.EnsureSessionAsync();
        Assert.Equal("prn_proxy", proxySession.PrincipalId);
        Assert.Equal("https://app.example.test/api/anon/session", seenEndpoint);

        using var tsClient = new AnonSessionClient(new AnonSessionClientOptions
        {
            BaseUrl = BaseUrl,
            PublishableKey = "pk_test",
            GetTurnstileToken = _ => Task.FromResult<string?>("cf_turnstile_tok"),
            HttpClient = httpClient,
            TimeProvider = time,
        });
        var tsSession = await tsClient.EnsureSessionAsync();
        Assert.Equal("prn_ts", tsSession.PrincipalId);
        Assert.Equal("cf_turnstile_tok", seenTurnstile);
    }
}
