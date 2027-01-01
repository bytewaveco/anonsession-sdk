using System.Net;
using System.Text.Json;
using Xunit;

namespace AnonSession.Tests;

public sealed class ServerTests
{
    private const string BaseUrl = "https://api.anonsession.test";
    private const string ProjectId = "prj_test";
    private const string SecretKey = "sk_test_secret";
    private const string WebhookSecret = "whsec_test_secret";

    [Fact]
    public async Task ResolveRespectsPrecedenceCanonicalExternalIdAndLinkCacheWithStaleFallback()
    {
        var now = new DateTimeOffset(2026, 6, 1, 0, 0, 0, TimeSpan.Zero);
        var time = new FakeTimeProvider(now);
        var nowSec = now.ToUnixTimeSeconds();
        var (esJwk, signEs) = TestCrypto.CreateEs256Signer("kid-1");

        var resolveCalls = 0;
        var failResolve = false;

        var handler = new StubHttpMessageHandler((req, _) =>
        {
            if (req.RequestUri!.AbsolutePath.EndsWith("/.well-known/jwks.json", StringComparison.Ordinal))
            {
                return Task.FromResult(TestCrypto.JsonResponse(new JwksDocument { Keys = [esJwk] }));
            }

            if (req.RequestUri.AbsolutePath == "/v1/principals/resolve")
            {
                Interlocked.Increment(ref resolveCalls);
                if (failResolve)
                {
                    return Task.FromResult(new HttpResponseMessage(HttpStatusCode.ServiceUnavailable));
                }

                return Task.FromResult(TestCrypto.JsonResponse(new ResolveProviderResponse
                {
                    Found = true,
                    PrincipalId = "prn_linked_1",
                    ExternalIdSynced = false,
                }));
            }

            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.NotFound));
        });

        using var server = new AnonSessionServer(new AnonSessionServerOptions
        {
            BaseUrl = BaseUrl,
            ProjectId = ProjectId,
            SecretKey = SecretKey,
            HttpMessageHandler = handler,
            TimeProvider = time,
        });

        var guestJwt = signEs(TestCrypto.DefaultAnonClaims(nowSec));
        var guestHeaders = new Dictionary<string, string> { ["Authorization"] = $"Bearer {guestJwt}" };

        // 1. Guest-only resolves locally via JWKS
        var guestSession = await server.ResolveHeadersAsync(guestHeaders);
        Assert.NotNull(guestSession);
        Assert.True(guestSession!.IsAnonymous);
        Assert.Equal("prn_0195a6f0-1234-7000-8000-000000000001", guestSession.PrincipalId);

        // 2. Canonical prn_ externalId skips /v1/principals/resolve completely and takes precedence over guest token
        var fastAuth = await server.ResolveHeadersAsync(
            guestHeaders,
            new AuthenticatedUserInput
            {
                Provider = "workos",
                UserId = "usr_fast",
                ExternalId = "prn_fast_ext",
            });
        Assert.NotNull(fastAuth);
        Assert.False(fastAuth!.IsAnonymous);
        Assert.Equal("prn_fast_ext", fastAuth.PrincipalId);
        Assert.True(fastAuth.Authenticated!.PrincipalLinked);
        Assert.Equal(0, resolveCalls);

        // 3. Non-prn_ externalId calls /v1/principals/resolve and caches for 60s
        var linkedAuth = await server.ResolveHeadersAsync(
            guestHeaders,
            new AuthenticatedUserInput
            {
                Provider = "workos",
                UserId = "usr_linked",
                ExternalId = "legacy_customer_id",
            });
        Assert.Equal("prn_linked_1", linkedAuth!.PrincipalId);
        Assert.Equal(1, resolveCalls);

        time.Advance(TimeSpan.FromSeconds(30));
        var cachedAuth = await server.ResolveHeadersAsync(
            guestHeaders,
            new AuthenticatedUserInput { Provider = "workos", UserId = "usr_linked" });
        Assert.Equal("prn_linked_1", cachedAuth!.PrincipalId);
        Assert.Equal(1, resolveCalls);

        // 4. After 60s TTL, upstream 503 serves stale link instead of failing
        time.Advance(TimeSpan.FromSeconds(35));
        failResolve = true;
        var staleAuth = await server.ResolveHeadersAsync(
            guestHeaders,
            new AuthenticatedUserInput { Provider = "workos", UserId = "usr_linked" });
        Assert.Equal("prn_linked_1", staleAuth!.PrincipalId);
        Assert.Equal(2, resolveCalls);

        server.Dispose();
        Assert.False(handler.Disposed);
    }

    [Fact]
    public async Task ClaimFlowsIsolateCookiesGuardVerifiedEmailAndInvokeHooksWithReplayRecovery()
    {
        var capturedBodies = new List<string>();
        var forwardedCookieHeader = false;
        var currentOutcome = new ClaimOutcome
        {
            Outcome = ClaimOutcomeKind.Promoted,
            PrincipalId = "prn_promoted",
            MergedFromPrincipalId = null,
            Provider = "workos",
            ProviderUserId = "usr_1",
            ContextJson = "{\"plan\":\"pro\"}",
            ShouldWriteExternalId = true,
            IdempotentReplay = false,
        };

        var handler = new StubHttpMessageHandler(async (req, ct) =>
        {
            if (req.Headers.Contains("Cookie"))
            {
                forwardedCookieHeader = true;
            }

            var body = req.Content is not null ? await req.Content.ReadAsStringAsync(ct) : string.Empty;
            capturedBodies.Add(body);

            if (req.RequestUri!.AbsolutePath == "/v1/claims/redirect")
            {
                return TestCrypto.JsonResponse(new RedirectClaimStarted
                {
                    TicketId = "clm_redir_1",
                    State = "state_abc",
                    ExpiresAt = 1_800_000_000,
                });
            }

            if (req.RequestUri.AbsolutePath == "/v1/claims/complete")
            {
                return TestCrypto.JsonResponse(
                    currentOutcome,
                    headers: new Dictionary<string, string>
                    {
                        ["Set-Cookie"] = "as_refresh=; Max-Age=0; HttpOnly",
                    });
            }

            return new HttpResponseMessage(HttpStatusCode.NotFound);
        });

        var promoteHookCalls = 0;
        var mergeHookCalls = 0;

        using var server = new AnonSessionServer(new AnonSessionServerOptions
        {
            BaseUrl = BaseUrl,
            ProjectId = ProjectId,
            SecretKey = SecretKey,
            WebhookSecret = WebhookSecret,
            HttpMessageHandler = handler,
            OnPromote = (_, _) =>
            {
                promoteHookCalls++;
                return Task.CompletedTask;
            },
            OnMerge = (_, _) =>
            {
                mergeHookCalls++;
                return Task.CompletedTask;
            },
        });

        var incomingHeaders = new Dictionary<string, string>
        {
            ["Cookie"] = "session_id=do_not_leak; as_refresh=asr_from_cookie; theme=dark",
        };

        // Flow A: StartRedirectClaim + ClaimAsync(redirect) must NOT forward Cookie header
        var started = await server.StartRedirectClaimAsync(incomingHeaders);
        Assert.Equal("state_abc", started.State);
        Assert.False(forwardedCookieHeader);
        using (var startDoc = JsonDocument.Parse(capturedBodies[^1]))
        {
            Assert.Equal("asr_from_cookie", startDoc.RootElement.GetProperty("refresh_token").GetString());
        }

        var redirectResult = await server.ClaimAsync(
            new ClaimOptions
            {
                Provider = "workos",
                UserId = "usr_1",
                State = started.State,
            },
            incomingHeaders);

        Assert.False(forwardedCookieHeader);
        Assert.Equal(ClaimOutcomeKind.Promoted, redirectResult.Outcome);
        Assert.Equal("pro", redirectResult.Context["plan"].GetString());
        Assert.Equal("as_refresh=; Max-Age=0; HttpOnly", redirectResult.ClearCookieHeader);
        Assert.Equal(1, promoteHookCalls);
        using (var redirDoc = JsonDocument.Parse(capturedBodies[^1]))
        {
            Assert.Equal(ClaimMode.Redirect, redirDoc.RootElement.GetProperty("mode").GetString());
            Assert.Equal("asr_from_cookie", redirDoc.RootElement.GetProperty("refresh_token").GetString());
        }

        // Flow B: Embedded
        await server.ClaimAsync(
            new ClaimOptions { Provider = "clerk", UserId = "usr_2" },
            incomingHeaders);
        using (var embDoc = JsonDocument.Parse(capturedBodies[^1]))
        {
            Assert.Equal(ClaimMode.Embedded, embDoc.RootElement.GetProperty("mode").GetString());
            Assert.Equal("asr_from_cookie", embDoc.RootElement.GetProperty("refresh_token").GetString());
        }

        // Flow C: Handoff + Merge + Idempotent replay hook recovery
        currentOutcome = new ClaimOutcome
        {
            Outcome = ClaimOutcomeKind.Merged,
            PrincipalId = "prn_existing",
            MergedFromPrincipalId = "prn_guest",
            Provider = "clerk",
            ProviderUserId = "usr_3",
            ContextJson = "{}",
            ShouldWriteExternalId = false,
            IdempotentReplay = true,
        };
        var handoffResult = await server.ClaimAsync(new ClaimOptions
        {
            Provider = "clerk",
            UserId = "usr_3",
            ClaimCode = "WXYZ-1234",
        });
        Assert.Equal(ClaimOutcomeKind.Merged, handoffResult.Outcome);
        Assert.Equal("prn_guest", handoffResult.MergedFromPrincipalId);
        Assert.Equal(1, mergeHookCalls);
        using (var handoffDoc = JsonDocument.Parse(capturedBodies[^1]))
        {
            Assert.Equal(ClaimMode.Handoff, handoffDoc.RootElement.GetProperty("mode").GetString());
            Assert.Equal("WXYZ-1234", handoffDoc.RootElement.GetProperty("claim_code").GetString());
        }

        // Flow D: Deferred with EmailVerified = false must NOT send verified_email
        await server.ClaimAsync(new ClaimOptions
        {
            Provider = "workos",
            UserId = "usr_4",
            DeferredToken = "dct_token_1",
            Email = "unverified@example.com",
            EmailVerified = false,
        });
        using (var unverifiedDoc = JsonDocument.Parse(capturedBodies[^1]))
        {
            Assert.Equal(ClaimMode.Deferred, unverifiedDoc.RootElement.GetProperty("mode").GetString());
            Assert.False(unverifiedDoc.RootElement.TryGetProperty("verified_email", out _));
        }

        // Flow D: Deferred with EmailVerified = true sends verified_email
        await server.ClaimAsync(new ClaimOptions
        {
            Provider = "workos",
            UserId = "usr_4",
            DeferredToken = "dct_token_2",
            Email = "verified@example.com",
            EmailVerified = true,
        });
        using (var verifiedDoc = JsonDocument.Parse(capturedBodies[^1]))
        {
            Assert.Equal("verified@example.com", verifiedDoc.RootElement.GetProperty("verified_email").GetString());
        }

        Assert.False(forwardedCookieHeader);
    }

    [Fact]
    public async Task ManagementEndpointsAndErrorMetadataWork()
    {
        var handler = new StubHttpMessageHandler((req, _) =>
        {
            var path = req.RequestUri!.AbsolutePath;
            if (path == "/v1/sessions")
            {
                return Task.FromResult(TestCrypto.JsonResponse(
                    new MintSessionResponse
                    {
                        PrincipalId = "prn_srv_1",
                        AccessToken = "jwt_srv",
                        RefreshToken = "asr_srv",
                        TokenType = "Bearer",
                        ExpiresIn = 300,
                        ExpiresAt = 1_800_000_000,
                        Alg = SigningAlgorithm.MLDsa44,
                        Deduped = true,
                    },
                    headers: new Dictionary<string, string> { ["Set-Cookie"] = "as_refresh=asr_srv; HttpOnly" }));
            }

            if (path == "/v1/principals/prn_srv_1/context")
            {
                return Task.FromResult(TestCrypto.JsonResponse(new PrincipalInfo
                {
                    Id = "prn_srv_1",
                    ProjectId = ProjectId,
                    Status = PrincipalStatus.Active,
                    ContextJson = "{\"role\":\"beta\"}",
                    CreatedAt = 1_700_000_000,
                    LastSeenAt = 1_700_000_100,
                    ExpiresAt = 1_702_592_000,
                }));
            }

            if (path == "/v1/principals/prn_srv_1")
            {
                return Task.FromResult(TestCrypto.JsonResponse(new PrincipalInfo
                {
                    Id = "prn_srv_1",
                    ProjectId = ProjectId,
                    Status = PrincipalStatus.Active,
                    ContextJson = "{}",
                }));
            }

            if (path == "/v1/principals/prn_srv_1/revoke")
            {
                return Task.FromResult(new HttpResponseMessage(HttpStatusCode.NoContent));
            }

            if (path == "/v1/claims/deferred")
            {
                return Task.FromResult(TestCrypto.JsonResponse(new DeferredClaimCreated
                {
                    TicketId = "clm_def_1",
                    DeferredToken = "dct_123",
                    ExpiresAt = 1_800_000_000,
                }));
            }

            if (path == "/v1/principals/prn_rate_limited")
            {
                return Task.FromResult(TestCrypto.JsonResponse(
                    new { error = new { code = "rate_limited", message = "Slow down" } },
                    HttpStatusCode.TooManyRequests,
                    new Dictionary<string, string>
                    {
                        ["X-Request-Id"] = "req_abc123",
                        ["Retry-After"] = "42",
                    }));
            }

            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.NotFound));
        });

        using var server = new AnonSessionServer(new AnonSessionServerOptions
        {
            BaseUrl = BaseUrl,
            ProjectId = ProjectId,
            SecretKey = SecretKey,
            HttpMessageHandler = handler,
        });

        var minted = await server.MintSessionAsync(new ServerMintSessionOptions
        {
            Context = new Dictionary<string, object?> { ["source"] = "cli" },
            DedupeKey = "twitch:123",
        });
        Assert.Equal("prn_srv_1", minted.Session.PrincipalId);
        Assert.True(minted.Session.Deduped);
        Assert.Equal("as_refresh=asr_srv; HttpOnly", minted.SetCookie);

        var updated = await server.UpdateContextAsync("prn_srv_1", new Dictionary<string, object?> { ["role"] = "beta" });
        Assert.Equal("prn_srv_1", updated.Id);

        var info = await server.GetPrincipalAsync("prn_srv_1");
        Assert.Equal(PrincipalStatus.Active, info.Status);

        await server.RevokePrincipalAsync("prn_srv_1");

        var deferred = await server.CreateDeferredClaimAsync("prn_srv_1", new CreateDeferredClaimOptions
        {
            TtlSeconds = 86_400,
            ExpectedEmail = "user@example.com",
        });
        Assert.Equal("dct_123", deferred.DeferredToken);

        var rateErr = await Assert.ThrowsAsync<AnonSessionException>(() => server.GetPrincipalAsync("prn_rate_limited"));
        Assert.Equal(429, rateErr.Status);
        Assert.Equal("rate_limited", rateErr.Code);
        Assert.Equal("req_abc123", rateErr.RequestId);
        Assert.Equal(42, rateErr.RetryAfter);

        // Missing webhook secret throws 500 missing_webhook_secret
        var whErr = Assert.Throws<AnonSessionException>(() =>
            server.VerifyWebhook(new Dictionary<string, string>(), "{}"));
        Assert.Equal(500, whErr.Status);
        Assert.Equal("missing_webhook_secret", whErr.Code);
    }

    [Fact]
    public void RejectsHttpMessageHandlerWithUseCookiesEnabled()
    {
        using var cookieClientHandler = new HttpClientHandler { UseCookies = true };
        using var cookieSocketsHandler = new SocketsHttpHandler { UseCookies = true };
        using var isolatedSocketsHandler = new SocketsHttpHandler { UseCookies = false };

        Assert.Throws<ArgumentException>(() => new AnonSessionServer(new AnonSessionServerOptions
        {
            ProjectId = ProjectId,
            SecretKey = SecretKey,
            HttpMessageHandler = cookieClientHandler,
        }));
        Assert.Throws<ArgumentException>(() => new AnonSessionServer(new AnonSessionServerOptions
        {
            ProjectId = ProjectId,
            SecretKey = SecretKey,
            HttpMessageHandler = cookieSocketsHandler,
        }));

        using var okServer = new AnonSessionServer(new AnonSessionServerOptions
        {
            ProjectId = ProjectId,
            SecretKey = SecretKey,
            HttpMessageHandler = isolatedSocketsHandler,
        });
    }

    [Fact]
    public async Task MintSessionAndGetPrincipalPreserveSessionType()
    {
        var bodies = new List<string>();
        var handler = new StubHttpMessageHandler(async (req, ct) =>
        {
            var path = req.RequestUri!.AbsolutePath;
            if (path == "/v1/sessions")
            {
                var body = await req.Content!.ReadAsStringAsync(ct);
                bodies.Add(body);
                using var doc = JsonDocument.Parse(body);
                var st = doc.RootElement.TryGetProperty("session_type", out var stProp) ? stProp.GetString() : null;
                return TestCrypto.JsonResponse(new MintSessionResponse
                {
                    PrincipalId = "prn_st_srv",
                    AccessToken = "jwt_st_srv",
                    RefreshToken = "asr_st_srv",
                    TokenType = "Bearer",
                    ExpiresIn = 300,
                    ExpiresAt = 1_800_000_000,
                    Alg = SigningAlgorithm.ES256,
                    SessionType = st,
                });
            }

            if (path == "/v1/principals/prn_st_srv")
            {
                return TestCrypto.JsonResponse(new PrincipalInfo
                {
                    Id = "prn_st_srv",
                    ProjectId = ProjectId,
                    Status = PrincipalStatus.Active,
                    ContextJson = "{}",
                    SessionType = SessionType.Agent,
                });
            }

            return new HttpResponseMessage(HttpStatusCode.NotFound);
        });

        using var server = new AnonSessionServer(new AnonSessionServerOptions
        {
            BaseUrl = BaseUrl,
            ProjectId = ProjectId,
            SecretKey = SecretKey,
            HttpMessageHandler = handler,
        });

        var minted = await server.MintSessionAsync(new ServerMintSessionOptions
        {
            SessionType = SessionType.Human,
        });
        Assert.Equal(SessionType.Human, minted.Session.SessionType);

        var mintedUnset = await server.MintSessionAsync();
        Assert.Null(mintedUnset.Session.SessionType);

        var info = await server.GetPrincipalAsync("prn_st_srv");
        Assert.Equal(SessionType.Agent, info.SessionType);

        using (var firstDoc = JsonDocument.Parse(bodies[0]))
        {
            Assert.Equal("human", firstDoc.RootElement.GetProperty("session_type").GetString());
        }

        using (var secondDoc = JsonDocument.Parse(bodies[1]))
        {
            Assert.False(secondDoc.RootElement.TryGetProperty("session_type", out _));
        }
    }
}
