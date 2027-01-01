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

        var storage = new MemoryTokenStorage();
        using var client = new AnonSessionClient(new AnonSessionClientOptions
        {
            BaseUrl = BaseUrl,
            PublishableKey = "pk_test",
            Storage = storage,
            HttpMessageHandler = handler,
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

        using var client = new AnonSessionClient(new AnonSessionClientOptions
        {
            BaseUrl = BaseUrl,
            PublishableKey = "pk_test",
            AutoPow = true,
            HttpMessageHandler = handler,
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

        var storage = new MemoryTokenStorage();
        await storage.SetItemAsync("anonsession.refresh_token", "asr_existing");

        using var client = new AnonSessionClient(new AnonSessionClientOptions
        {
            BaseUrl = BaseUrl,
            PublishableKey = "pk_test",
            Storage = storage,
            HttpMessageHandler = handler,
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

        var storage = new MemoryTokenStorage();
        using var client = new AnonSessionClient(new AnonSessionClientOptions
        {
            BaseUrl = BaseUrl,
            PublishableKey = "pk_test",
            Storage = storage,
            HttpMessageHandler = handler,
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

        using var proxyClient = new AnonSessionClient(new AnonSessionClientOptions
        {
            PublishableKey = "pk_test",
            MintEndpoint = "https://app.example.test/api/anon/session",
            HttpMessageHandler = handler,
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
            HttpMessageHandler = handler,
            TimeProvider = time,
        });
        var tsSession = await tsClient.EnsureSessionAsync();
        Assert.Equal("prn_ts", tsSession.PrincipalId);
        Assert.Equal("cf_turnstile_tok", seenTurnstile);
    }

    [Fact]
    public void RejectsHttpMessageHandlerWithUseCookiesEnabled()
    {
        using var cookieClientHandler = new HttpClientHandler { UseCookies = true };
        using var cookieSocketsHandler = new SocketsHttpHandler { UseCookies = true };
        using var wrappedCookieHandler = new PassthroughDelegatingHandler(new SocketsHttpHandler { UseCookies = true });
        using var isolatedClientHandler = new HttpClientHandler { UseCookies = false };
        using var isolatedSocketsHandler = new SocketsHttpHandler { UseCookies = false };

        Assert.Throws<ArgumentException>(() => new AnonSessionClient(new AnonSessionClientOptions
        {
            PublishableKey = "pk_test",
            HttpMessageHandler = cookieClientHandler,
        }));
        Assert.Throws<ArgumentException>(() => new AnonSessionClient(new AnonSessionClientOptions
        {
            PublishableKey = "pk_test",
            Transport = SessionTransport.Cookie,
            HttpMessageHandler = cookieSocketsHandler,
        }));
        Assert.Throws<ArgumentException>(() => new AnonSessionClient(new AnonSessionClientOptions
        {
            PublishableKey = "pk_test",
            HttpMessageHandler = wrappedCookieHandler,
        }));

        using var ok1 = new AnonSessionClient(new AnonSessionClientOptions
        {
            PublishableKey = "pk_test",
            HttpMessageHandler = isolatedClientHandler,
        });
        using var ok2 = new AnonSessionClient(new AnonSessionClientOptions
        {
            PublishableKey = "pk_test",
            Transport = SessionTransport.Cookie,
            HttpMessageHandler = isolatedSocketsHandler,
        });
    }

    [Fact]
    public async Task ColdHydrateWithoutRefreshTokenClearsPriorPersistedTokenWhileSamePrincipalPreservesIt()
    {
        var now = new DateTimeOffset(2026, 6, 1, 0, 0, 0, TimeSpan.Zero);
        var time = new FakeTimeProvider(now);
        var storage = new MemoryTokenStorage();
        await storage.SetItemAsync("anonsession.refresh_token", "asr_prior_process");

        using var client = new AnonSessionClient(new AnonSessionClientOptions
        {
            BaseUrl = BaseUrl,
            PublishableKey = "pk_test",
            Storage = storage,
            HttpMessageHandler = new StubHttpMessageHandler((_, _) => Task.FromResult(new HttpResponseMessage(HttpStatusCode.NotFound))),
            TimeProvider = time,
        });

        // Cold hydrate (PrincipalId was null) with refreshToken == null MUST clear prior stored token
        await client.HydrateAsync("prn_new", "jwt_new", null, now.AddMinutes(5).ToUnixTimeSeconds());
        Assert.Equal("prn_new", client.PrincipalId);
        Assert.Null(await storage.GetItemAsync("anonsession.refresh_token"));

        // Hydrate with a refresh token, then re-hydrate the EXACT SAME principal without refresh token -> preserved
        await client.HydrateAsync("prn_new", "jwt_new_2", "asr_new", now.AddMinutes(5).ToUnixTimeSeconds());
        Assert.Equal("asr_new", await storage.GetItemAsync("anonsession.refresh_token"));

        await client.HydrateAsync("prn_new", "jwt_new_3", null, now.AddMinutes(5).ToUnixTimeSeconds());
        Assert.Equal("asr_new", await storage.GetItemAsync("anonsession.refresh_token"));
    }

    [Fact]
    public async Task CookieModeManagesAsRefreshExplicitlyAndClearsOnResetRevokeHandoffAndStaleCommit()
    {
        var now = new DateTimeOffset(2026, 6, 1, 0, 0, 0, TimeSpan.Zero);
        var time = new FakeTimeProvider(now);
        var seenCookies = new List<string?>();
        var mintCount = 0;
        var mintPaused = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var releaseMint = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var pauseNextMint = false;

        var handler = new StubHttpMessageHandler(async (req, ct) =>
        {
            var cookieHeader = req.Headers.TryGetValues("Cookie", out var vals) ? string.Join("; ", vals) : null;
            seenCookies.Add(cookieHeader);

            var path = req.RequestUri!.AbsolutePath;
            if (path == "/v1/sessions/refresh")
            {
                if (cookieHeader is null)
                {
                    return TestCrypto.JsonResponse(
                        new { error = new { code = "missing_refresh_token", message = "Missing cookie" } },
                        HttpStatusCode.Unauthorized);
                }

                var res = TestCrypto.JsonResponse(new RefreshSessionResponse
                {
                    PrincipalId = "prn_cookie",
                    AccessToken = "jwt_refreshed",
                    TokenType = "Bearer",
                    ExpiresIn = 300,
                    ExpiresAt = time.GetUtcNow().AddSeconds(300).ToUnixTimeSeconds(),
                    Alg = SigningAlgorithm.ES256,
                });
                res.Headers.TryAddWithoutValidation("Set-Cookie", "other=ignore_me; Path=/");
                res.Headers.TryAddWithoutValidation("Set-Cookie", "as_refresh=asr_cookie_v2; HttpOnly; Secure; Path=/");
                return res;
            }

            if (path == "/v1/sessions")
            {
                var n = Interlocked.Increment(ref mintCount);
                if (pauseNextMint)
                {
                    pauseNextMint = false;
                    mintPaused.TrySetResult();
                    await releaseMint.Task.WaitAsync(ct);
                }

                var res = TestCrypto.JsonResponse(new MintSessionResponse
                {
                    PrincipalId = $"prn_cookie_{n}",
                    AccessToken = $"jwt_mint_{n}",
                    TokenType = "Bearer",
                    ExpiresIn = 300,
                    ExpiresAt = time.GetUtcNow().AddSeconds(300).ToUnixTimeSeconds(),
                    Alg = SigningAlgorithm.ES256,
                });
                res.Headers.TryAddWithoutValidation("Set-Cookie", "ignored_cookie=xyz; Path=/");
                res.Headers.TryAddWithoutValidation("Set-Cookie", $"as_refresh=asr_cookie_mint_{n}; HttpOnly; Path=/");
                return res;
            }

            if (path == "/v1/sessions/revoke")
            {
                return new HttpResponseMessage(HttpStatusCode.NoContent);
            }

            if (path == "/v1/claims/handoff")
            {
                return TestCrypto.JsonResponse(new HandoffClaimStarted
                {
                    HandoffId = "clm_cookie_h1",
                    ClaimCode = "COOK-1234",
                    ExpiresAt = now.AddMinutes(5).ToUnixTimeSeconds(),
                });
            }

            if (path == "/v1/claims/handoff/poll")
            {
                return TestCrypto.JsonResponse(new HandoffPollResponse
                {
                    Status = HandoffStatus.Redeemed,
                    Claim = new ClaimOutcome
                    {
                        Outcome = ClaimOutcomeKind.Promoted,
                        PrincipalId = "prn_cookie_claimed",
                        Provider = "workos",
                        ProviderUserId = "usr_1",
                        ContextJson = "{}",
                        ShouldWriteExternalId = true,
                        IdempotentReplay = false,
                    },
                });
            }

            return new HttpResponseMessage(HttpStatusCode.NotFound);
        });

        using var client = new AnonSessionClient(new AnonSessionClientOptions
        {
            BaseUrl = BaseUrl,
            PublishableKey = "pk_test",
            Transport = SessionTransport.Cookie,
            HttpMessageHandler = handler,
            TimeProvider = time,
        });

        // 1. Initial mint stores ONLY as_refresh (ignoring other Set-Cookie headers)
        await client.EnsureSessionAsync();
        time.Advance(TimeSpan.FromSeconds(280));
        await client.EnsureSessionAsync();
        Assert.Equal("as_refresh=asr_cookie_mint_1", seenCookies[^1]);

        // 2. Rotated cookie is used on next refresh
        time.Advance(TimeSpan.FromSeconds(280));
        await client.EnsureSessionAsync();
        Assert.Equal("as_refresh=asr_cookie_v2", seenCookies[^1]);

        // 3. ResetAsync clears as_refresh cookie state -> next refresh sends NO Cookie header
        await client.ResetAsync();
        await client.EnsureSessionAsync();
        Assert.Null(seenCookies[^2]); // refresh after reset had no Cookie -> 401 -> mint #2

        // 4. RevokeAsync clears as_refresh cookie state
        await client.RevokeAsync();
        Assert.Equal("as_refresh=asr_cookie_mint_2", seenCookies[^1]); // revoke sent the active cookie
        await client.EnsureSessionAsync();
        Assert.Null(seenCookies[^2]); // refresh after revoke had no Cookie -> 401 -> mint #3

        // 5. Redeemed PollHandoffAsync clears as_refresh cookie state immediately (even before ResetAsync)
        var handoff = await client.StartHandoffAsync();
        Assert.Equal("as_refresh=asr_cookie_mint_3", seenCookies[^1]);
        await client.PollHandoffAsync(handoff);
        Assert.True(client.IsClaimed);
        await client.RevokeAsync();
        Assert.Null(seenCookies[^1]); // revoke after redeemed handoff has NO Cookie header!
        await client.ResetAsync();

        // 6. Mid-flight ResetAsync prevents stale Set-Cookie from committing
        pauseNextMint = true;
        var staleMintTask = client.EnsureSessionAsync();
        await mintPaused.Task;
        await client.ResetAsync();
        releaseMint.SetResult();
        await staleMintTask;

        // Next EnsureSessionAsync must NOT send the stale cookie from mint #4
        await client.EnsureSessionAsync();
        Assert.Null(seenCookies[^2]);
    }

    [Fact]
    public async Task DelayedStorageWriteIsSerializedWithResetAsync()
    {
        var now = new DateTimeOffset(2026, 6, 1, 0, 0, 0, TimeSpan.Zero);
        var time = new FakeTimeProvider(now);
        var setStarted = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var releaseSet = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var storage = new DelayedTokenStorage(setStarted, releaseSet);

        var handler = new StubHttpMessageHandler((req, _) =>
        {
            if (req.RequestUri!.AbsolutePath == "/v1/sessions")
            {
                return Task.FromResult(TestCrypto.JsonResponse(new MintSessionResponse
                {
                    PrincipalId = "prn_delayed",
                    AccessToken = "jwt_delayed",
                    RefreshToken = "asr_delayed",
                    TokenType = "Bearer",
                    ExpiresIn = 300,
                    ExpiresAt = now.AddSeconds(300).ToUnixTimeSeconds(),
                    Alg = SigningAlgorithm.ES256,
                }));
            }

            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.NotFound));
        });

        using var client = new AnonSessionClient(new AnonSessionClientOptions
        {
            BaseUrl = BaseUrl,
            PublishableKey = "pk_test",
            Storage = storage,
            HttpMessageHandler = handler,
            TimeProvider = time,
        });

        var ensureTask = client.EnsureSessionAsync();
        await setStarted.Task;

        // ResetAsync starts while CommitIfCurrentAsync is blocked in storage.SetItemAsync
        var resetTask = client.ResetAsync();
        Assert.False(resetTask.IsCompleted);

        releaseSet.SetResult();
        await Task.WhenAll(ensureTask, resetTask);

        // ResetAsync MUST have run strictly after CommitIfCurrentAsync finished, leaving both memory and storage empty
        Assert.Null(client.PrincipalId);
        Assert.Null(await storage.GetItemAsync("anonsession.refresh_token"));
    }

    [Fact]
    public async Task InitialHydrateInvalidatesInflightMintAndDetachesFlight()
    {
        var now = new DateTimeOffset(2026, 6, 1, 0, 0, 0, TimeSpan.Zero);
        var time = new FakeTimeProvider(now);
        var mintStarted = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var releaseMint = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);

        var handler = new StubHttpMessageHandler(async (req, ct) =>
        {
            if (req.RequestUri!.AbsolutePath == "/v1/sessions")
            {
                mintStarted.TrySetResult();
                await releaseMint.Task.WaitAsync(ct);
                return TestCrypto.JsonResponse(new MintSessionResponse
                {
                    PrincipalId = "prn_stale_mint",
                    AccessToken = "jwt_stale_mint",
                    RefreshToken = "asr_stale_mint",
                    TokenType = "Bearer",
                    ExpiresIn = 300,
                    ExpiresAt = now.AddSeconds(300).ToUnixTimeSeconds(),
                    Alg = SigningAlgorithm.ES256,
                });
            }

            return new HttpResponseMessage(HttpStatusCode.NotFound);
        });

        var storage = new MemoryTokenStorage();
        using var client = new AnonSessionClient(new AnonSessionClientOptions
        {
            BaseUrl = BaseUrl,
            PublishableKey = "pk_test",
            Storage = storage,
            HttpMessageHandler = handler,
            TimeProvider = time,
        });

        // Cold client (PrincipalId is null) starts an in-flight mint
        var inflightMint = client.EnsureSessionAsync();
        await mintStarted.Task;

        // Initial HydrateAsync MUST increment generation and detach _inflightSession
        await client.HydrateAsync("prn_hydrated", "jwt_hydrated", "asr_hydrated", now.AddMinutes(5).ToUnixTimeSeconds());

        // Subsequent EnsureSessionAsync immediately returns hydrated session without joining stale mint
        var active = await client.EnsureSessionAsync();
        Assert.Equal("prn_hydrated", active.PrincipalId);
        Assert.Equal("jwt_hydrated", active.AccessToken);

        // Stale mint finishes later and MUST NOT overwrite hydrated state or storage
        releaseMint.SetResult();
        await inflightMint;
        Assert.Equal("prn_hydrated", client.PrincipalId);
        Assert.Equal("asr_hydrated", await storage.GetItemAsync("anonsession.refresh_token"));
    }

    [Fact]
    public async Task PostRevokeDoesNotJoinRevokedFlight()
    {
        var now = new DateTimeOffset(2026, 6, 1, 0, 0, 0, TimeSpan.Zero);
        var time = new FakeTimeProvider(now);
        var firstMintStarted = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var releaseFirstMint = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var mintCallCount = 0;

        var handler = new StubHttpMessageHandler(async (req, ct) =>
        {
            if (req.RequestUri!.AbsolutePath == "/v1/sessions")
            {
                var n = Interlocked.Increment(ref mintCallCount);
                if (n == 1)
                {
                    firstMintStarted.TrySetResult();
                    await releaseFirstMint.Task.WaitAsync(ct);
                    return TestCrypto.JsonResponse(new MintSessionResponse
                    {
                        PrincipalId = "prn_revoked_flight",
                        AccessToken = "jwt_revoked_flight",
                        RefreshToken = "asr_revoked_flight",
                        TokenType = "Bearer",
                        ExpiresIn = 300,
                        ExpiresAt = now.AddSeconds(300).ToUnixTimeSeconds(),
                        Alg = SigningAlgorithm.ES256,
                    });
                }

                return TestCrypto.JsonResponse(new MintSessionResponse
                {
                    PrincipalId = "prn_fresh_after_revoke",
                    AccessToken = "jwt_fresh_after_revoke",
                    RefreshToken = "asr_fresh_after_revoke",
                    TokenType = "Bearer",
                    ExpiresIn = 300,
                    ExpiresAt = now.AddSeconds(300).ToUnixTimeSeconds(),
                    Alg = SigningAlgorithm.ES256,
                });
            }

            if (req.RequestUri.AbsolutePath == "/v1/sessions/revoke")
            {
                return new HttpResponseMessage(HttpStatusCode.NoContent);
            }

            return new HttpResponseMessage(HttpStatusCode.NotFound);
        });

        var storage = new MemoryTokenStorage();
        using var client = new AnonSessionClient(new AnonSessionClientOptions
        {
            BaseUrl = BaseUrl,
            PublishableKey = "pk_test",
            Storage = storage,
            HttpMessageHandler = handler,
            TimeProvider = time,
        });

        var revokedFlight = client.EnsureSessionAsync();
        await firstMintStarted.Task;

        // Revoke detaches the in-flight session even while flight #1 is still blocked
        await client.RevokeAsync();

        // Post-revoke EnsureSessionAsync must start flight #2 instead of joining blocked flight #1
        var fresh = await client.EnsureSessionAsync();
        Assert.Equal("prn_fresh_after_revoke", fresh.PrincipalId);
        Assert.Equal(2, mintCallCount);

        // Unblock flight #1 -> must NOT clobber flight #2
        releaseFirstMint.SetResult();
        await revokedFlight;
        Assert.Equal("prn_fresh_after_revoke", client.PrincipalId);
        Assert.Equal("asr_fresh_after_revoke", await storage.GetItemAsync("anonsession.refresh_token"));
    }

    [Fact]
    public async Task InternalCommitChangingPrincipalInvalidatesPriorHandoffs()
    {
        var now = new DateTimeOffset(2026, 6, 1, 0, 0, 0, TimeSpan.Zero);
        var time = new FakeTimeProvider(now);

        var handler = new StubHttpMessageHandler((req, _) =>
        {
            var path = req.RequestUri!.AbsolutePath;
            if (path == "/v1/claims/handoff")
            {
                return Task.FromResult(TestCrypto.JsonResponse(new HandoffClaimStarted
                {
                    HandoffId = "clm_old_principal_a",
                    ClaimCode = "OLD1-AAAA",
                    ExpiresAt = now.AddMinutes(10).ToUnixTimeSeconds(),
                }));
            }

            if (path == "/v1/sessions/refresh")
            {
                return Task.FromResult(TestCrypto.JsonResponse(
                    new { error = new { code = "refresh_token_expired", message = "Expired" } },
                    HttpStatusCode.Unauthorized));
            }

            if (path == "/v1/sessions")
            {
                return Task.FromResult(TestCrypto.JsonResponse(new MintSessionResponse
                {
                    PrincipalId = "prn_principal_b",
                    AccessToken = "jwt_b",
                    RefreshToken = "asr_b",
                    TokenType = "Bearer",
                    ExpiresIn = 300,
                    ExpiresAt = now.AddSeconds(300).ToUnixTimeSeconds(),
                    Alg = SigningAlgorithm.ES256,
                }));
            }

            if (path == "/v1/claims/handoff/poll")
            {
                return Task.FromResult(TestCrypto.JsonResponse(new HandoffPollResponse
                {
                    Status = HandoffStatus.Redeemed,
                    Claim = new ClaimOutcome
                    {
                        Outcome = ClaimOutcomeKind.Promoted,
                        PrincipalId = "prn_principal_a",
                        Provider = "workos",
                        ProviderUserId = "usr_a",
                        ContextJson = "{}",
                        ShouldWriteExternalId = true,
                        IdempotentReplay = false,
                    },
                }));
            }

            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.NotFound));
        });

        var storage = new MemoryTokenStorage();
        using var client = new AnonSessionClient(new AnonSessionClientOptions
        {
            BaseUrl = BaseUrl,
            PublishableKey = "pk_test",
            Storage = storage,
            HttpMessageHandler = handler,
            TimeProvider = time,
        });

        // Hydrate Principal A and start handoff bound to Principal A
        await client.HydrateAsync("prn_principal_a", "jwt_a", "asr_a", now.AddSeconds(60).ToUnixTimeSeconds());
        var handoffA = await client.StartHandoffAsync();

        // Advance past expiry; refresh gets 401 -> internal commit mints Principal B
        time.Advance(TimeSpan.FromSeconds(120));
        var sessionB = await client.EnsureSessionAsync();
        Assert.Equal("prn_principal_b", sessionB.PrincipalId);

        // Polling Principal A's handoff MUST NOT claim Principal B!
        await client.PollHandoffAsync(handoffA);
        Assert.False(client.IsClaimed);
        Assert.Equal("prn_principal_b", client.PrincipalId);
        Assert.Equal("asr_b", await storage.GetItemAsync("anonsession.refresh_token"));
    }

    [Fact]
    public async Task DelayedRevokeDoesNotClearNewerHydratedSession()
    {
        var now = new DateTimeOffset(2026, 6, 1, 0, 0, 0, TimeSpan.Zero);
        var time = new FakeTimeProvider(now);
        var revokeInFlight = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var releaseRevoke = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        string? revokedRefreshToken = null;

        var handler = new StubHttpMessageHandler(async (req, ct) =>
        {
            if (req.RequestUri!.AbsolutePath == "/v1/sessions/revoke")
            {
                var body = await req.Content!.ReadAsStringAsync(ct);
                using var doc = JsonDocument.Parse(body);
                revokedRefreshToken = doc.RootElement.GetProperty("refresh_token").GetString();
                revokeInFlight.TrySetResult();
                await releaseRevoke.Task.WaitAsync(ct);
                return new HttpResponseMessage(HttpStatusCode.NoContent);
            }

            return new HttpResponseMessage(HttpStatusCode.NotFound);
        });

        var storage = new MemoryTokenStorage();
        using var client = new AnonSessionClient(new AnonSessionClientOptions
        {
            BaseUrl = BaseUrl,
            PublishableKey = "pk_test",
            Storage = storage,
            HttpMessageHandler = handler,
            TimeProvider = time,
        });

        await client.HydrateAsync("prn_old", "jwt_old", "asr_old", now.AddMinutes(5).ToUnixTimeSeconds());

        var revokeTask = client.RevokeAsync();
        await revokeInFlight.Task;

        // Local credentials were already cleared before HTTP revoke returned
        Assert.Null(client.PrincipalId);
        Assert.Null(await storage.GetItemAsync("anonsession.refresh_token"));

        // Hydrate a newer session while POST /v1/sessions/revoke is still in flight
        await client.HydrateAsync("prn_new", "jwt_new", "asr_new", now.AddMinutes(5).ToUnixTimeSeconds());

        releaseRevoke.SetResult();
        await revokeTask;

        Assert.Equal("asr_old", revokedRefreshToken);
        Assert.Equal("prn_new", client.PrincipalId);
        Assert.Equal("asr_new", await storage.GetItemAsync("anonsession.refresh_token"));

        var active = await client.EnsureSessionAsync();
        Assert.Equal("prn_new", active.PrincipalId);
        Assert.Equal("jwt_new", active.AccessToken);
    }

    [Fact]
    public async Task StaleEnsureSessionDoesNotSendNewSessionsRefreshToken()
    {
        var now = new DateTimeOffset(2026, 6, 1, 0, 0, 0, TimeSpan.Zero);
        var time = new FakeTimeProvider(now);
        var refreshCallCount = 0;
        var mintCallCount = 0;

        var handler = new StubHttpMessageHandler((req, _) =>
        {
            if (req.RequestUri!.AbsolutePath == "/v1/sessions/refresh")
            {
                Interlocked.Increment(ref refreshCallCount);
            }
            else if (req.RequestUri.AbsolutePath == "/v1/sessions")
            {
                Interlocked.Increment(ref mintCallCount);
            }

            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.InternalServerError));
        });

        var storage = new PausableRemoveTokenStorage();
        using var client = new AnonSessionClient(new AnonSessionClientOptions
        {
            BaseUrl = BaseUrl,
            PublishableKey = "pk_test",
            Storage = storage,
            HttpMessageHandler = handler,
            TimeProvider = time,
        });

        // 1. Stale EnsureSessionAsync queued behind HydrateAsync must abort before refresh/mint
        await client.HydrateAsync("prn_old", "jwt_old", "asr_old", now.AddMinutes(5).ToUnixTimeSeconds());
        var (removeStarted1, releaseRemove1) = storage.ArmNextRemovePause();
        var resetTask1 = client.ResetAsync();
        await removeStarted1.Task;

        var hydrateTask1 = client.HydrateAsync("prn_new", "jwt_new", "asr_new", now.AddMinutes(5).ToUnixTimeSeconds());
        var staleEnsureTask = client.EnsureSessionAsync();

        releaseRemove1.SetResult();
        await Task.WhenAll(resetTask1, hydrateTask1);

        var staleEnsureErr = await Assert.ThrowsAsync<AnonSessionException>(() => staleEnsureTask);
        Assert.Equal(409, staleEnsureErr.Status);
        Assert.Equal("stale_session_operation", staleEnsureErr.Code);

        // 2. Stale RefreshAsync queued behind HydrateAsync must also abort inside RefreshForGenerationAsync
        var (removeStarted2, releaseRemove2) = storage.ArmNextRemovePause();
        var resetTask2 = client.ResetAsync();
        await removeStarted2.Task;

        var hydrateTask2 = client.HydrateAsync("prn_new_2", "jwt_new_2", "asr_new_2", now.AddMinutes(5).ToUnixTimeSeconds());
        var staleRefreshTask = client.RefreshAsync();

        releaseRemove2.SetResult();
        await Task.WhenAll(resetTask2, hydrateTask2);

        var staleRefreshErr = await Assert.ThrowsAsync<AnonSessionException>(() => staleRefreshTask);
        Assert.Equal(409, staleRefreshErr.Status);
        Assert.Equal("stale_session_operation", staleRefreshErr.Code);

        Assert.Equal(0, refreshCallCount);
        Assert.Equal(0, mintCallCount);
        Assert.Equal("prn_new_2", client.PrincipalId);
        Assert.Equal("asr_new_2", await storage.GetItemAsync("anonsession.refresh_token"));
    }

    [Fact]
    public async Task StartHandoffAndRedirectUpgradeSerializeWithSlowHydrate()
    {
        var now = new DateTimeOffset(2026, 6, 1, 0, 0, 0, TimeSpan.Zero);
        var time = new FakeTimeProvider(now);
        var handoffTokens = new List<string?>();
        var redirectTokens = new List<string?>();
        var pauseNextHandoff = false;
        var handoffInFlight = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var releaseHandoff = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);

        var handler = new StubHttpMessageHandler(async (req, ct) =>
        {
            var path = req.RequestUri!.AbsolutePath;
            if (path == "/v1/claims/handoff")
            {
                var body = await req.Content!.ReadAsStringAsync(ct);
                using var doc = JsonDocument.Parse(body);
                var rt = doc.RootElement.TryGetProperty("refresh_token", out var prop) ? prop.GetString() : null;
                handoffTokens.Add(rt);

                if (pauseNextHandoff)
                {
                    pauseNextHandoff = false;
                    handoffInFlight.TrySetResult();
                    await releaseHandoff.Task.WaitAsync(ct);
                }

                return TestCrypto.JsonResponse(new HandoffClaimStarted
                {
                    HandoffId = rt == "asr_a" ? "clm_for_a" : "clm_for_b",
                    ClaimCode = rt == "asr_a" ? "AAAA-1111" : "BBBB-2222",
                    ExpiresAt = now.AddMinutes(10).ToUnixTimeSeconds(),
                });
            }

            if (path == "/v1/claims/redirect")
            {
                var body = await req.Content!.ReadAsStringAsync(ct);
                using var doc = JsonDocument.Parse(body);
                var rt = doc.RootElement.TryGetProperty("refresh_token", out var prop) ? prop.GetString() : null;
                redirectTokens.Add(rt);

                return TestCrypto.JsonResponse(new RedirectClaimStarted
                {
                    TicketId = "clm_redir_b",
                    State = "state_b",
                    ExpiresAt = now.AddMinutes(10).ToUnixTimeSeconds(),
                });
            }

            if (path == "/v1/claims/handoff/poll")
            {
                var body = await req.Content!.ReadAsStringAsync(ct);
                using var doc = JsonDocument.Parse(body);
                var handoffId = doc.RootElement.GetProperty("handoff_id").GetString();
                return TestCrypto.JsonResponse(new HandoffPollResponse
                {
                    Status = HandoffStatus.Redeemed,
                    Claim = new ClaimOutcome
                    {
                        Outcome = ClaimOutcomeKind.Promoted,
                        PrincipalId = handoffId == "clm_for_a" ? "prn_a_claimed" : "prn_b_claimed",
                        Provider = "workos",
                        ProviderUserId = "usr_1",
                        ContextJson = "{}",
                        ShouldWriteExternalId = true,
                        IdempotentReplay = false,
                    },
                });
            }

            return new HttpResponseMessage(HttpStatusCode.NotFound);
        });

        var storage = new PausableSetTokenStorage();
        using var client = new AnonSessionClient(new AnonSessionClientOptions
        {
            BaseUrl = BaseUrl,
            PublishableKey = "pk_test",
            Storage = storage,
            HttpMessageHandler = handler,
            TimeProvider = time,
        });

        // 1. Hydrate A, then start slow HydrateAsync(B) paused before storage overwrites "asr_a"
        await client.HydrateAsync("prn_a", "jwt_a", "asr_a", now.AddMinutes(5).ToUnixTimeSeconds());
        var (setStarted, releaseSet) = storage.ArmNextSetPause();
        var hydrateBTask = client.HydrateAsync("prn_b", "jwt_b", "asr_b", now.AddMinutes(5).ToUnixTimeSeconds());
        await setStarted.Task;

        // While HydrateAsync(B) holds _lifecycleLock, both StartHandoffAsync and StartRedirectUpgradeAsync
        // must wait instead of reading stale "asr_a" from storage under B's generation.
        var handoffBTask = client.StartHandoffAsync();
        var redirectBTask = client.StartRedirectUpgradeAsync();
        Assert.False(handoffBTask.IsCompleted);
        Assert.False(redirectBTask.IsCompleted);
        Assert.Empty(handoffTokens);
        Assert.Empty(redirectTokens);

        releaseSet.SetResult();
        await hydrateBTask;
        var handoffB = await handoffBTask;
        var redirectB = await redirectBTask;

        Assert.Equal(["asr_b"], handoffTokens);
        Assert.Equal("clm_for_b", handoffB.HandoffId);
        Assert.Equal(["asr_b"], redirectTokens);
        Assert.Equal("clm_redir_b", redirectB.TicketId);

        // 2. StartHandoffAsync(A) that read A before HydrateAsync(B) must NOT attach A's handoff to B's generation
        await client.HydrateAsync("prn_a", "jwt_a", "asr_a", now.AddMinutes(5).ToUnixTimeSeconds());
        pauseNextHandoff = true;
        var handoffATask = client.StartHandoffAsync();
        await handoffInFlight.Task;

        await client.HydrateAsync("prn_b", "jwt_b", "asr_b", now.AddMinutes(5).ToUnixTimeSeconds());
        releaseHandoff.SetResult();
        var handoffA = await handoffATask;
        Assert.Equal("clm_for_a", handoffA.HandoffId);

        // Redeeming A's handoff must NOT claim B or delete B's stored refresh token
        await client.PollHandoffAsync(handoffA);
        Assert.False(client.IsClaimed);
        Assert.Equal("prn_b", client.PrincipalId);
        Assert.Equal("asr_b", await storage.GetItemAsync("anonsession.refresh_token"));
    }

    [Fact]
    public async Task SendsSessionTypeOnMintPowRetryAndMintEndpoint()
    {
        var now = new DateTimeOffset(2026, 6, 1, 0, 0, 0, TimeSpan.Zero);
        var time = new FakeTimeProvider(now);
        var sessionBodies = new List<string>();
        var proxyBodies = new List<string>();
        var requirePow = true;

        var handler = new StubHttpMessageHandler(async (req, ct) =>
        {
            var path = req.RequestUri!.AbsolutePath;
            var body = req.Content is not null ? await req.Content.ReadAsStringAsync(ct) : "{}";
            if (path == "/v1/challenges/pow")
            {
                return TestCrypto.JsonResponse(new PowChallengeResponse
                {
                    Challenge = "dotnet_st_pow",
                    Difficulty = 4,
                    Algorithm = "sha256-leading-zero-bits",
                    ExpiresAt = now.AddSeconds(120).ToUnixTimeSeconds(),
                });
            }

            if (path == "/v1/sessions")
            {
                sessionBodies.Add(body);
                using var doc = JsonDocument.Parse(body);
                var st = doc.RootElement.TryGetProperty("session_type", out var stProp) ? stProp.GetString() : null;
                if (st == SessionType.Agent && !doc.RootElement.TryGetProperty("pow_nonce", out _) && requirePow)
                {
                    requirePow = false;
                    return TestCrypto.JsonResponse(
                        new { error = new { code = "pow_required", message = "PoW required" } },
                        HttpStatusCode.Forbidden);
                }

                return TestCrypto.JsonResponse(new MintSessionResponse
                {
                    PrincipalId = "prn_st_1",
                    AccessToken = "jwt_st_1",
                    RefreshToken = "asr_st_1",
                    TokenType = "Bearer",
                    ExpiresIn = 300,
                    ExpiresAt = now.AddSeconds(300).ToUnixTimeSeconds(),
                    Alg = SigningAlgorithm.ES256,
                    SessionType = st,
                });
            }

            if (path == "/api/proxy-st")
            {
                proxyBodies.Add(body);
                return TestCrypto.JsonResponse(new MintSessionResponse
                {
                    PrincipalId = "prn_proxy_st",
                    AccessToken = "jwt_proxy_st",
                    RefreshToken = "asr_proxy_st",
                    TokenType = "Bearer",
                    ExpiresIn = 300,
                    ExpiresAt = now.AddSeconds(300).ToUnixTimeSeconds(),
                    Alg = SigningAlgorithm.ES256,
                    SessionType = SessionType.Human,
                });
            }

            return new HttpResponseMessage(HttpStatusCode.NotFound);
        });

        using var agentClient = new AnonSessionClient(new AnonSessionClientOptions
        {
            BaseUrl = BaseUrl,
            PublishableKey = "pk_test",
            SessionType = SessionType.Agent,
            HttpMessageHandler = handler,
            TimeProvider = time,
        });
        await agentClient.EnsureSessionAsync();

        using var proxyClient = new AnonSessionClient(new AnonSessionClientOptions
        {
            BaseUrl = BaseUrl,
            PublishableKey = "pk_test",
            MintEndpoint = "https://app.example.test/api/proxy-st",
            SessionType = SessionType.Human,
            HttpMessageHandler = handler,
            TimeProvider = time,
        });
        await proxyClient.EnsureSessionAsync();

        Assert.Equal(2, sessionBodies.Count);
        using (var firstDoc = JsonDocument.Parse(sessionBodies[0]))
        {
            Assert.Equal("agent", firstDoc.RootElement.GetProperty("session_type").GetString());
        }

        using (var retryDoc = JsonDocument.Parse(sessionBodies[1]))
        {
            Assert.Equal("agent", retryDoc.RootElement.GetProperty("session_type").GetString());
            Assert.True(retryDoc.RootElement.TryGetProperty("pow_nonce", out _));
        }

        Assert.Single(proxyBodies);
        using (var proxyDoc = JsonDocument.Parse(proxyBodies[0]))
        {
            Assert.Equal("human", proxyDoc.RootElement.GetProperty("session_type").GetString());
        }
    }

    private sealed class PassthroughDelegatingHandler : DelegatingHandler
    {
        public PassthroughDelegatingHandler(HttpMessageHandler inner)
            : base(inner)
        {
        }
    }

    private sealed class DelayedTokenStorage : ITokenStorage
    {
        private readonly MemoryTokenStorage _inner = new();
        private readonly TaskCompletionSource _setStarted;
        private readonly TaskCompletionSource _releaseSet;

        public DelayedTokenStorage(TaskCompletionSource setStarted, TaskCompletionSource releaseSet)
        {
            _setStarted = setStarted;
            _releaseSet = releaseSet;
        }

        public ValueTask<string?> GetItemAsync(string key, CancellationToken cancellationToken = default) =>
            _inner.GetItemAsync(key, cancellationToken);

        public async ValueTask SetItemAsync(string key, string value, CancellationToken cancellationToken = default)
        {
            _setStarted.TrySetResult();
            await _releaseSet.Task.WaitAsync(cancellationToken).ConfigureAwait(false);
            await _inner.SetItemAsync(key, value, cancellationToken).ConfigureAwait(false);
        }

        public ValueTask RemoveItemAsync(string key, CancellationToken cancellationToken = default) =>
            _inner.RemoveItemAsync(key, cancellationToken);
    }

    private sealed class PausableRemoveTokenStorage : ITokenStorage
    {
        private readonly MemoryTokenStorage _inner = new();
        private (TaskCompletionSource Started, TaskCompletionSource Release)? _pendingPause;

        public (TaskCompletionSource Started, TaskCompletionSource Release) ArmNextRemovePause()
        {
            var gate = (
                new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously),
                new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously));
            _pendingPause = gate;
            return gate;
        }

        public ValueTask<string?> GetItemAsync(string key, CancellationToken cancellationToken = default) =>
            _inner.GetItemAsync(key, cancellationToken);

        public ValueTask SetItemAsync(string key, string value, CancellationToken cancellationToken = default) =>
            _inner.SetItemAsync(key, value, cancellationToken);

        public async ValueTask RemoveItemAsync(string key, CancellationToken cancellationToken = default)
        {
            var gate = _pendingPause;
            _pendingPause = null;
            if (gate is not null)
            {
                gate.Value.Started.TrySetResult();
                await gate.Value.Release.Task.WaitAsync(cancellationToken).ConfigureAwait(false);
            }

            await _inner.RemoveItemAsync(key, cancellationToken).ConfigureAwait(false);
        }
    }

    private sealed class PausableSetTokenStorage : ITokenStorage
    {
        private readonly MemoryTokenStorage _inner = new();
        private (TaskCompletionSource Started, TaskCompletionSource Release)? _pendingPause;

        public (TaskCompletionSource Started, TaskCompletionSource Release) ArmNextSetPause()
        {
            var gate = (
                new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously),
                new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously));
            _pendingPause = gate;
            return gate;
        }

        public ValueTask<string?> GetItemAsync(string key, CancellationToken cancellationToken = default) =>
            _inner.GetItemAsync(key, cancellationToken);

        public async ValueTask SetItemAsync(string key, string value, CancellationToken cancellationToken = default)
        {
            var gate = _pendingPause;
            _pendingPause = null;
            if (gate is not null)
            {
                gate.Value.Started.TrySetResult();
                await gate.Value.Release.Task.WaitAsync(cancellationToken).ConfigureAwait(false);
            }

            await _inner.SetItemAsync(key, value, cancellationToken).ConfigureAwait(false);
        }

        public ValueTask RemoveItemAsync(string key, CancellationToken cancellationToken = default) =>
            _inner.RemoveItemAsync(key, cancellationToken);
    }
}
