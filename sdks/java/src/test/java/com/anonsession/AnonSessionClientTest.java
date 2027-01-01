package com.anonsession;

import static org.junit.jupiter.api.Assertions.*;

import java.net.CookieManager;
import java.net.http.HttpClient;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.Test;

class AnonSessionClientTest {

    @Test
    void coalescesConcurrentEnsureSessionAndHandlesAutoPowAndTurnstile() throws Exception {
        long nowSec = 1_750_000_000L;
        var clock = new TestFixtures.MutableClock(nowSec * 1000L);
        AtomicInteger mintCalls = new AtomicInteger();
        AtomicInteger powCalls = new AtomicInteger();
        CountDownLatch slowMint = new CountDownLatch(1);

        try (var server = new TestFixtures.MockServer()) {
            server.handle("/v1/challenges/pow", ex -> {
                powCalls.incrementAndGet();
                TestFixtures.sendJson(ex, 200, Map.of(
                        "challenge", "chal-auto-pow",
                        "difficulty", 8,
                        "algorithm", "sha256-leading-zero-bits",
                        "expires_at", nowSec + 300));
            });

            server.handle("/v1/sessions", ex -> {
                int call = mintCalls.incrementAndGet();
                Map<String, Object> body = TestFixtures.readJsonBody(ex);
                if (call == 1 && !body.containsKey("pow_nonce") && !body.containsKey("turnstile_token")) {
                    try {
                        slowMint.await(5, TimeUnit.SECONDS);
                    } catch (InterruptedException ignored) {
                        Thread.currentThread().interrupt();
                    }
                    TestFixtures.sendJson(ex, 403, Map.of("error", Map.of(
                            "code", "pow_required",
                            "message", "Solve PoW")));
                    return;
                }
                if (body.containsKey("pow_nonce")) {
                    String expectedPrefix = body.get("pow_challenge") + ":" + body.get("pow_nonce");
                    try {
                        byte[] digest = MessageDigest.getInstance("SHA-256")
                                .digest(expectedPrefix.getBytes(StandardCharsets.UTF_8));
                        assertTrue(ProofOfWork.countLeadingZeroBits(digest) >= 8);
                    } catch (Exception e) {
                        throw new RuntimeException(e);
                    }
                }
                TestFixtures.sendJson(ex, 200, Map.of(
                        "principal_id", "prn_pow_1",
                        "access_token", "jwt_pow_1",
                        "refresh_token", "asr_pow_1",
                        "token_type", "Bearer",
                        "expires_in", 600,
                        "expires_at", nowSec + 600,
                        "alg", "ES256",
                        "deduped", false));
            });

            MemoryStorage storage = new MemoryStorage();
            AnonSessionClient client = AnonSessionClient.builder("pk_test_1")
                    .baseUrl(server.baseUrl())
                    .storage(storage)
                    .clock(clock)
                    .build();

            ExecutorService pool = Executors.newFixedThreadPool(6);
            List<Future<ActiveAnonSession>> futures = new ArrayList<>();
            for (int i = 0; i < 6; i++) {
                futures.add(pool.submit(client::ensureSession));
            }
            Thread.sleep(100);
            slowMint.countDown();
            for (Future<ActiveAnonSession> f : futures) {
                ActiveAnonSession sess = f.get(5, TimeUnit.SECONDS);
                assertEquals("prn_pow_1", sess.principalId());
                assertEquals("jwt_pow_1", sess.accessToken());
            }
            pool.shutdown();

            assertEquals(1, powCalls.get());
            assertEquals(2, mintCalls.get(), "Initial 403 + 1 PoW retry across all 6 concurrent callers");
            assertEquals("asr_pow_1", storage.getItem(AnonSessionClient.DEFAULT_STORAGE_KEY));
        }
    }

    @Test
    void preservesIdentityOnTransientRefreshErrorsAndFallsBackOnlyOnDefinitive401() throws Exception {
        long nowSec = 1_750_000_000L;
        var clock = new TestFixtures.MutableClock(nowSec * 1000L);
        AtomicInteger refreshAttempt = new AtomicInteger();
        AtomicInteger mintCalls = new AtomicInteger();

        try (var server = new TestFixtures.MockServer()) {
            server.handle("/v1/sessions/refresh", ex -> {
                int attempt = refreshAttempt.incrementAndGet();
                if (attempt == 1) {
                    TestFixtures.sendJson(ex, 429,
                            Map.of("error", Map.of("code", "rate_limited", "message", "Slow down")),
                            Map.of("Retry-After", "12", "X-Request-Id", "req_rate_429"));
                } else if (attempt == 2) {
                    TestFixtures.sendJson(ex, 503,
                            Map.of("error", Map.of("code", "upstream_unavailable", "message", "Down")));
                } else {
                    TestFixtures.sendJson(ex, 401,
                            Map.of("error", Map.of("code", "refresh_token_expired", "message", "Expired")));
                }
            });
            server.handle("/v1/sessions", ex -> {
                mintCalls.incrementAndGet();
                TestFixtures.sendJson(ex, 200, Map.of(
                        "principal_id", "prn_fresh",
                        "access_token", "jwt_fresh",
                        "refresh_token", "asr_fresh",
                        "token_type", "Bearer",
                        "expires_in", 600,
                        "expires_at", nowSec + 600,
                        "alg", "ES256",
                        "deduped", false));
            });

            MemoryStorage storage = new MemoryStorage();
            storage.setItem(AnonSessionClient.DEFAULT_STORAGE_KEY, "asr_existing");
            AnonSessionClient client = AnonSessionClient.builder("pk_test")
                    .baseUrl(server.baseUrl())
                    .storage(storage)
                    .clock(clock)
                    .build();

            // 1. 429 must NOT mint replacement or delete stored refresh token
            AnonSessionException rateErr = assertThrows(AnonSessionException.class, client::ensureSession);
            assertEquals(429, rateErr.getStatus());
            assertEquals("rate_limited", rateErr.getCode());
            assertEquals("req_rate_429", rateErr.getRequestId());
            assertEquals(12L, rateErr.getRetryAfter());
            assertEquals(0, mintCalls.get());
            assertEquals("asr_existing", storage.getItem(AnonSessionClient.DEFAULT_STORAGE_KEY));

            // 2. 503 must NOT mint replacement or delete stored refresh token
            AnonSessionException srvErr = assertThrows(AnonSessionException.class, client::ensureSession);
            assertEquals(503, srvErr.getStatus());
            assertEquals(0, mintCalls.get());
            assertEquals("asr_existing", storage.getItem(AnonSessionClient.DEFAULT_STORAGE_KEY));

            // 3. Definitive 401 refresh_token_expired clears old refresh token and mints replacement
            ActiveAnonSession fresh = client.ensureSession();
            assertEquals("prn_fresh", fresh.principalId());
            assertEquals(1, mintCalls.get());
            assertEquals("asr_fresh", storage.getItem(AnonSessionClient.DEFAULT_STORAGE_KEY));
        }
    }

    @Test
    void generationGuardsResetRevokeHydrateAndStaleHandoffPoll() throws Exception {
        long nowSec = 1_750_000_000L;
        var clock = new TestFixtures.MutableClock(nowSec * 1000L);
        CountDownLatch enteredMint = new CountDownLatch(1);
        CountDownLatch releaseMint = new CountDownLatch(1);
        AtomicReference<String> capturedChallenge = new AtomicReference<>();
        AtomicInteger pollCount = new AtomicInteger();

        try (var server = new TestFixtures.MockServer()) {
            server.handle("/v1/sessions", ex -> {
                enteredMint.countDown();
                try {
                    releaseMint.await(5, TimeUnit.SECONDS);
                } catch (InterruptedException ignored) {
                    Thread.currentThread().interrupt();
                }
                TestFixtures.sendJson(ex, 200, Map.of(
                        "principal_id", "prn_stale_mint",
                        "access_token", "jwt_stale_mint",
                        "refresh_token", "asr_stale_mint",
                        "token_type", "Bearer",
                        "expires_in", 600,
                        "expires_at", nowSec + 600,
                        "alg", "ES256",
                        "deduped", false));
            });

            server.handle("/v1/sessions/revoke", ex -> TestFixtures.sendJson(ex, 204, null));

            server.handle("/v1/claims/handoff", ex -> {
                Map<String, Object> body = TestFixtures.readJsonBody(ex);
                capturedChallenge.set((String) body.get("code_challenge"));
                TestFixtures.sendJson(ex, 200, Map.of(
                        "handoff_id", "clm_h1",
                        "claim_code", "ABCD-1234",
                        "expires_at", nowSec + 300));
            });

            server.handle("/v1/claims/handoff/poll", ex -> {
                int c = pollCount.incrementAndGet();
                Map<String, Object> body = TestFixtures.readJsonBody(ex);
                String secret = (String) body.get("handoff_secret");
                try {
                    byte[] digest = MessageDigest.getInstance("SHA-256")
                            .digest(secret.getBytes(StandardCharsets.US_ASCII));
                    assertEquals(capturedChallenge.get(), Webhooks.bytesToHex(digest));
                } catch (Exception e) {
                    throw new RuntimeException(e);
                }

                if (c == 1) {
                    Map<String, Object> pending = new LinkedHashMap<>();
                    pending.put("status", "pending");
                    pending.put("claim", null);
                    TestFixtures.sendJson(ex, 200, pending);
                    return;
                }
                Map<String, Object> claim = new LinkedHashMap<>();
                claim.put("outcome", "promoted");
                claim.put("principal_id", "prn_claimed_canonical");
                claim.put("merged_from_principal_id", null);
                claim.put("provider", "workos");
                claim.put("provider_user_id", "usr_1");
                claim.put("context_json", "{}");
                claim.put("should_write_external_id", true);
                claim.put("idempotent_replay", false);
                TestFixtures.sendJson(ex, 200, Map.of("status", "redeemed", "claim", claim));
            });

            MemoryStorage storage = new MemoryStorage();
            AnonSessionClient client = AnonSessionClient.builder("pk_test")
                    .baseUrl(server.baseUrl())
                    .storage(storage)
                    .clock(clock)
                    .build();

            // 1. reset() during in-flight ensureSession must prevent stale commit
            ExecutorService pool = Executors.newSingleThreadExecutor();
            Future<ActiveAnonSession> inflight = pool.submit(client::ensureSession);
            assertTrue(enteredMint.await(5, TimeUnit.SECONDS));
            client.reset();
            releaseMint.countDown();
            inflight.get(5, TimeUnit.SECONDS);
            assertNull(client.getPrincipalId());
            assertNull(storage.getItem(AnonSessionClient.DEFAULT_STORAGE_KEY));
            pool.shutdown();

            // 2. hydrate switching principals without refresh token clears prior principal's refresh token
            client.hydrate("prn_A", "jwt_A", "asr_A", nowSec + 600);
            assertEquals("asr_A", storage.getItem(AnonSessionClient.DEFAULT_STORAGE_KEY));
            client.hydrate("prn_B", "jwt_B", null, nowSec + 600);
            assertEquals("prn_B", client.getPrincipalId());
            assertNull(storage.getItem(AnonSessionClient.DEFAULT_STORAGE_KEY));

            // 3. Stale handoff poll after reset must NOT claim the new session
            client.hydrate("prn_B", "jwt_B", "asr_B", nowSec + 600);
            ActiveHandoff staleHandoff = client.startHandoff();
            assertEquals("pending", client.pollHandoff(staleHandoff).status().getValue());
            client.reset();
            client.hydrate("prn_C", "jwt_C", "asr_C", nowSec + 600);
            // Redeemed response for staleHandoff must NOT clobber prn_C
            HandoffPollResponse staleRes = client.pollHandoff(staleHandoff);
            assertEquals(HandoffStatus.REDEEMED, staleRes.status());
            assertFalse(client.isClaimed());
            assertEquals("prn_C", client.getPrincipalId());
            assertEquals("asr_C", storage.getItem(AnonSessionClient.DEFAULT_STORAGE_KEY));

            // 4. Current-generation handoff transitions client to terminal claimed state
            ActiveHandoff currentHandoff = client.startHandoff();
            ClaimOutcome outcome = client.waitForHandoff(currentHandoff, Duration.ofMillis(10), Duration.ofSeconds(2));
            assertNotNull(outcome);
            assertTrue(client.isClaimed());
            assertEquals("prn_claimed_canonical", client.getPrincipalId());
            assertNull(storage.getItem(AnonSessionClient.DEFAULT_STORAGE_KEY));

            AnonSessionException claimedErr = assertThrows(AnonSessionException.class, client::ensureSession);
            assertEquals(409, claimedErr.getStatus());
            assertEquals("session_already_claimed", claimedErr.getCode());

            // 5. revoke() clears credentials
            client.reset();
            client.hydrate("prn_D", "jwt_D", "asr_D", nowSec + 600);
            client.revoke();
            assertNull(client.getPrincipalId());
            assertNull(storage.getItem(AnonSessionClient.DEFAULT_STORAGE_KEY));
        }
    }

    @Test
    void cookieTransportIsolatesPerClientAndBearerRejectsCookieHandlerAndMintEndpointWorks() throws Exception {
        long nowSec = 1_750_000_000L;
        var clock = new TestFixtures.MutableClock(nowSec * 1000L);
        AtomicInteger cookieMintSeq = new AtomicInteger();

        // Both bearer and cookie clients must reject HttpClient with a CookieHandler
        HttpClient withCookies = HttpClient.newBuilder().cookieHandler(new CookieManager()).build();
        assertThrows(
                IllegalArgumentException.class,
                () -> AnonSessionClient.builder("pk_1")
                        .transport(SessionTransport.BEARER)
                        .httpClient(withCookies)
                        .build());
        assertThrows(
                IllegalArgumentException.class,
                () -> AnonSessionClient.builder("pk_1")
                        .transport(SessionTransport.COOKIE)
                        .httpClient(withCookies)
                        .build());

        AtomicReference<String> lastRefreshCookieHeader = new AtomicReference<>();
        try (var server = new TestFixtures.MockServer()) {
            server.handle("/v1/sessions/refresh", ex -> {
                String cookie = ex.getRequestHeaders().getFirst("Cookie");
                lastRefreshCookieHeader.set(cookie);
                if (cookie == null || !cookie.contains("as_refresh=")) {
                    TestFixtures.sendJson(ex, 401,
                            Map.of("error", Map.of("code", "missing_refresh_token", "message", "Missing")));
                    return;
                }
                String rt = cookie.substring(cookie.indexOf("as_refresh=") + "as_refresh=".length());
                String prn = rt.replace("asr_", "prn_");
                TestFixtures.sendJson(ex, 200, Map.of(
                        "principal_id", prn,
                        "access_token", "jwt_ref_" + prn,
                        "token_type", "Bearer",
                        "expires_in", 600,
                        "expires_at", nowSec + 600,
                        "alg", "ES256"));
            });

            server.handle("/v1/sessions", ex -> {
                int id = cookieMintSeq.incrementAndGet();
                ex.getResponseHeaders().add("Set-Cookie", "unrelated=evil_value; Path=/");
                ex.getResponseHeaders().add("Set-Cookie", "as_refresh=asr_c" + id + "; Path=/; HttpOnly");
                TestFixtures.sendJson(ex, 200, Map.of(
                        "principal_id", "prn_c" + id,
                        "access_token", "jwt_c" + id,
                        "token_type", "Bearer",
                        "expires_in", 600,
                        "expires_at", nowSec + 600,
                        "alg", "ES256",
                        "deduped", false));
            });

            server.handle("/api/proxy/mint", ex -> {
                ex.getResponseHeaders().add("Set-Cookie", "proxy_other=ignore_me; Path=/");
                ex.getResponseHeaders().add("Set-Cookie", "as_refresh=asr_proxy_cookie; Path=/; HttpOnly");
                TestFixtures.sendJson(ex, 200, Map.of(
                        "principal_id", "prn_proxy",
                        "access_token", "jwt_proxy",
                        "refresh_token", "asr_proxy",
                        "token_type", "Bearer",
                        "expires_in", 600,
                        "expires_at", nowSec + 600,
                        "alg", "ES256",
                        "deduped", true));
            });

            AnonSessionClient cookieClient1 = AnonSessionClient.builder("pk_test")
                    .baseUrl(server.baseUrl())
                    .transport(SessionTransport.COOKIE)
                    .clock(clock)
                    .build();
            AnonSessionClient cookieClient2 = AnonSessionClient.builder("pk_test")
                    .baseUrl(server.baseUrl())
                    .transport(SessionTransport.COOKIE)
                    .clock(clock)
                    .build();

            assertEquals("prn_c1", cookieClient1.ensureSession().principalId());
            assertEquals("prn_c2", cookieClient2.ensureSession().principalId());
            assertEquals("prn_c1", cookieClient1.refresh().principalId());
            assertEquals("as_refresh=asr_c1", lastRefreshCookieHeader.get(),
                    "Cookie mode must send only as_refresh and ignore unrelated cookies");
            assertEquals("prn_c2", cookieClient2.refresh().principalId());
            assertEquals("as_refresh=asr_c2", lastRefreshCookieHeader.get());

            // reset() in cookie mode must clear as_refresh so refresh() sends no cookie and ensureSession() mints fresh
            cookieClient1.reset();
            lastRefreshCookieHeader.set("sentinel");
            assertThrows(AnonSessionException.class, cookieClient1::refresh);
            assertNull(lastRefreshCookieHeader.get(), "reset() must clear cookie-mode as_refresh");
            assertEquals("prn_c3", cookieClient1.ensureSession().principalId());

            AnonSessionClient proxyClient = AnonSessionClient.builder("pk_test")
                    .baseUrl(server.baseUrl())
                    .mintEndpoint(server.baseUrl() + "/api/proxy/mint")
                    .clock(clock)
                    .build();
            assertEquals("prn_proxy", proxyClient.ensureSession().principalId());

            // Cookie-mode mintEndpoint must capture only as_refresh and ignore unrelated cookies
            AnonSessionClient cookieProxyClient = AnonSessionClient.builder("pk_test")
                    .baseUrl(server.baseUrl())
                    .transport(SessionTransport.COOKIE)
                    .mintEndpoint(server.baseUrl() + "/api/proxy/mint")
                    .clock(clock)
                    .build();
            assertEquals("prn_proxy", cookieProxyClient.ensureSession().principalId());
            assertEquals("prn_proxy_cookie", cookieProxyClient.refresh().principalId());
            assertEquals("as_refresh=asr_proxy_cookie", lastRefreshCookieHeader.get());
        }
    }

    @Test
    void coldHydrateClearsStaleTokenAndInitialHydrateInvalidatesInflightAndRevokeDetachesInflightAndPrincipalChangeInvalidatesHandoff() throws Exception {
        long nowSec = 1_750_000_000L;
        var clock = new TestFixtures.MutableClock(nowSec * 1000L);

        // 1. Cold hydration without refresh token clears prior persisted bearer refresh token
        MemoryStorage coldStorage = new MemoryStorage();
        coldStorage.setItem(AnonSessionClient.DEFAULT_STORAGE_KEY, "asr_prior_principal");
        AnonSessionClient coldClient = AnonSessionClient.builder("pk_test")
                .storage(coldStorage)
                .clock(clock)
                .build();
        coldClient.hydrate("prn_cold_new", "jwt_cold_new", null, nowSec + 600);
        assertEquals("prn_cold_new", coldClient.getPrincipalId());
        assertNull(coldStorage.getItem(AnonSessionClient.DEFAULT_STORAGE_KEY),
                "Cold hydration without refreshToken must remove prior stored refresh token");

        // Warm hydration for the exact same principal without refreshToken preserves stored refresh token
        coldClient.hydrate("prn_cold_new", "jwt_cold_new", "asr_cold_new", nowSec + 600);
        coldClient.hydrate("prn_cold_new", "jwt_cold_refreshed", null, nowSec + 600);
        assertEquals("asr_cold_new", coldStorage.getItem(AnonSessionClient.DEFAULT_STORAGE_KEY));

        // 2. Initial hydrate invalidates in-flight mint AND cookie-mode reset prevents stale cookie capture
        CountDownLatch enteredMint1 = new CountDownLatch(1);
        CountDownLatch releaseMint1 = new CountDownLatch(1);
        AtomicInteger mintSeq = new AtomicInteger();
        AtomicReference<String> refreshCookieSeen = new AtomicReference<>();

        try (var server = new TestFixtures.MockServer()) {
            server.handle("/v1/sessions", ex -> {
                int seq = mintSeq.incrementAndGet();
                if (seq == 1 || seq == 2 || seq == 3) {
                    if (seq == 1 || seq == 3) {
                        enteredMint1.countDown();
                        try {
                            releaseMint1.await(5, TimeUnit.SECONDS);
                        } catch (InterruptedException ignored) {
                            Thread.currentThread().interrupt();
                        }
                    }
                }
                ex.getResponseHeaders().add("Set-Cookie", "as_refresh=asr_m" + seq + "; Path=/; HttpOnly");
                TestFixtures.sendJson(ex, 200, Map.of(
                        "principal_id", "prn_m" + seq,
                        "access_token", "jwt_m" + seq,
                        "refresh_token", "asr_m" + seq,
                        "token_type", "Bearer",
                        "expires_in", 600,
                        "expires_at", nowSec + 600,
                        "alg", "ES256",
                        "deduped", false));
            });
            server.handle("/v1/sessions/revoke", ex -> TestFixtures.sendJson(ex, 204, null));
            server.handle("/v1/sessions/refresh", ex -> {
                refreshCookieSeen.set(ex.getRequestHeaders().getFirst("Cookie"));
                TestFixtures.sendJson(ex, 401,
                        Map.of("error", Map.of("code", "refresh_token_expired", "message", "Expired")));
            });
            server.handle("/v1/claims/handoff", ex -> TestFixtures.sendJson(ex, 200, Map.of(
                    "handoff_id", "clm_h_old",
                    "claim_code", "AAAA-BBBB",
                    "expires_at", nowSec + 300)));
            server.handle("/v1/claims/handoff/poll", ex -> {
                Map<String, Object> claim = new LinkedHashMap<>();
                claim.put("outcome", "promoted");
                claim.put("principal_id", "prn_old_claimed");
                claim.put("merged_from_principal_id", null);
                claim.put("provider", "workos");
                claim.put("provider_user_id", "usr_1");
                claim.put("context_json", "{}");
                claim.put("should_write_external_id", true);
                claim.put("idempotent_replay", false);
                TestFixtures.sendJson(ex, 200, Map.of("status", "redeemed", "claim", claim));
            });

            // 2a. Initial hydrate on cold client invalidates pending mint
            MemoryStorage raceStorage = new MemoryStorage();
            AnonSessionClient hydrateClient = AnonSessionClient.builder("pk_test")
                    .baseUrl(server.baseUrl())
                    .storage(raceStorage)
                    .clock(clock)
                    .build();

            ExecutorService pool = Executors.newFixedThreadPool(2);
            try {
                Future<ActiveAnonSession> staleMint = pool.submit(hydrateClient::ensureSession);
                assertTrue(enteredMint1.await(5, TimeUnit.SECONDS));
                hydrateClient.hydrate("prn_hydrated", "jwt_hydrated", "asr_hydrated", nowSec + 600);
                releaseMint1.countDown();
                staleMint.get(5, TimeUnit.SECONDS);

                assertEquals("prn_hydrated", hydrateClient.getPrincipalId());
                assertEquals("asr_hydrated", raceStorage.getItem(AnonSessionClient.DEFAULT_STORAGE_KEY));

                // 3. Post-revoke ensureSession must NOT join the revoked in-flight flight
                CountDownLatch revokeEntered = new CountDownLatch(1);
                CountDownLatch revokeRelease = new CountDownLatch(1);
                AtomicInteger revSeq = new AtomicInteger();
                try (var revServer = new TestFixtures.MockServer()) {
                    revServer.handle("/v1/sessions", ex -> {
                        int n = revSeq.incrementAndGet();
                        if (n == 1) {
                            revokeEntered.countDown();
                            try {
                                revokeRelease.await(5, TimeUnit.SECONDS);
                            } catch (InterruptedException ignored) {
                                Thread.currentThread().interrupt();
                            }
                        }
                        ex.getResponseHeaders().add("Set-Cookie", "as_refresh=asr_rev_" + n + "; Path=/; HttpOnly");
                        TestFixtures.sendJson(ex, 200, Map.of(
                                "principal_id", "prn_rev_" + n,
                                "access_token", "jwt_rev_" + n,
                                "refresh_token", "asr_rev_" + n,
                                "token_type", "Bearer",
                                "expires_in", 600,
                                "expires_at", nowSec + 600,
                                "alg", "ES256",
                                "deduped", false));
                    });
                    revServer.handle("/v1/sessions/revoke", ex -> TestFixtures.sendJson(ex, 204, null));
                    revServer.handle("/v1/sessions/refresh", ex -> {
                        refreshCookieSeen.set(ex.getRequestHeaders().getFirst("Cookie"));
                        TestFixtures.sendJson(ex, 401,
                                Map.of("error", Map.of("code", "missing_refresh_token", "message", "Missing")));
                    });

                    MemoryStorage revStorage = new MemoryStorage();
                    AnonSessionClient revClient = AnonSessionClient.builder("pk_test")
                            .baseUrl(revServer.baseUrl())
                            .storage(revStorage)
                            .clock(clock)
                            .build();

                    Future<ActiveAnonSession> revokedFlight = pool.submit(revClient::ensureSession);
                    assertTrue(revokeEntered.await(5, TimeUnit.SECONDS));
                    revClient.revoke();

                    // Must NOT join revokedFlight (which is still blocked on revokeRelease)
                    Future<ActiveAnonSession> freshFlight = pool.submit(revClient::ensureSession);
                    ActiveAnonSession freshSess = freshFlight.get(5, TimeUnit.SECONDS);
                    assertEquals("prn_rev_2", freshSess.principalId());

                    revokeRelease.countDown();
                    revokedFlight.get(5, TimeUnit.SECONDS);
                    assertEquals("prn_rev_2", revClient.getPrincipalId());
                    assertEquals("asr_rev_2", revStorage.getItem(AnonSessionClient.DEFAULT_STORAGE_KEY));

                    // Cookie-mode stale mint interrupted by reset() must not store Set-Cookie
                    CountDownLatch cookieEntered = new CountDownLatch(1);
                    CountDownLatch cookieRelease = new CountDownLatch(1);
                    try (var cookieServer = new TestFixtures.MockServer()) {
                        cookieServer.handle("/v1/sessions", ex -> {
                            cookieEntered.countDown();
                            try {
                                cookieRelease.await(5, TimeUnit.SECONDS);
                            } catch (InterruptedException ignored) {
                                Thread.currentThread().interrupt();
                            }
                            ex.getResponseHeaders().add("Set-Cookie", "as_refresh=asr_stale_cookie; Path=/; HttpOnly");
                            TestFixtures.sendJson(ex, 200, Map.of(
                                    "principal_id", "prn_stale_cookie",
                                    "access_token", "jwt_stale_cookie",
                                    "token_type", "Bearer",
                                    "expires_in", 600,
                                    "expires_at", nowSec + 600,
                                    "alg", "ES256",
                                    "deduped", false));
                        });
                        cookieServer.handle("/v1/sessions/refresh", ex -> {
                            refreshCookieSeen.set(ex.getRequestHeaders().getFirst("Cookie"));
                            TestFixtures.sendJson(ex, 401,
                                    Map.of("error", Map.of("code", "missing_refresh_token", "message", "Missing")));
                        });

                        AnonSessionClient cookieClient = AnonSessionClient.builder("pk_test")
                                .baseUrl(cookieServer.baseUrl())
                                .transport(SessionTransport.COOKIE)
                                .clock(clock)
                                .build();
                        Future<ActiveAnonSession> staleCookieFlight = pool.submit(cookieClient::ensureSession);
                        assertTrue(cookieEntered.await(5, TimeUnit.SECONDS));
                        cookieClient.reset();
                        cookieRelease.countDown();
                        staleCookieFlight.get(5, TimeUnit.SECONDS);

                        refreshCookieSeen.set("sentinel");
                        assertThrows(AnonSessionException.class, cookieClient::refresh);
                        assertNull(refreshCookieSeen.get(),
                                "Stale cookie-mode mint must NOT capture Set-Cookie after reset()");
                    }
                }
            } finally {
                pool.shutdown();
            }

            // 4. Internal commit changing principal (401 refresh -> fresh mint) invalidates old handoffGenerations
            MemoryStorage handoffStorage = new MemoryStorage();
            AnonSessionClient handoffClient = AnonSessionClient.builder("pk_test")
                    .baseUrl(server.baseUrl())
                    .storage(handoffStorage)
                    .clock(clock)
                    .build();
            handoffClient.hydrate("prn_A", "jwt_A", "asr_A", nowSec + 600);
            ActiveHandoff handoffForA = handoffClient.startHandoff();

            // Expire prn_A -> refresh returns 401 -> mints prn_m2 (different principal)
            clock.advanceMillis(700_000L);
            ActiveAnonSession newSession = handoffClient.ensureSession();
            assertEquals("prn_m2", newSession.principalId());
            assertEquals("asr_m2", handoffStorage.getItem(AnonSessionClient.DEFAULT_STORAGE_KEY));

            // Redeemed poll for prn_A's old handoff MUST NOT claim or clobber newly minted prn_m2
            HandoffPollResponse pollRes = handoffClient.pollHandoff(handoffForA);
            assertEquals(HandoffStatus.REDEEMED, pollRes.status());
            assertFalse(handoffClient.isClaimed(),
                    "Old handoff started for principal A must NOT claim newly minted principal B");
            assertEquals("prn_m2", handoffClient.getPrincipalId());
            assertEquals("asr_m2", handoffStorage.getItem(AnonSessionClient.DEFAULT_STORAGE_KEY));
        }
    }

    @Test
    void delayedRevokeDoesNotClearNewerSessionAndStaleEnsureSessionDoesNotSendNewRefreshToken() throws Exception {
        long nowSec = 1_750_000_000L;
        var clock = new TestFixtures.MutableClock(nowSec * 1000L);
        CountDownLatch enteredRevoke = new CountDownLatch(1);
        CountDownLatch releaseRevoke = new CountDownLatch(1);
        AtomicReference<String> revokedRefreshToken = new AtomicReference<>();
        AtomicInteger refreshCalls = new AtomicInteger();
        AtomicInteger mintCalls = new AtomicInteger();

        try (var server = new TestFixtures.MockServer()) {
            server.handle("/v1/sessions/revoke", ex -> {
                Map<String, Object> body = TestFixtures.readJsonBody(ex);
                revokedRefreshToken.set((String) body.get("refresh_token"));
                enteredRevoke.countDown();
                try {
                    releaseRevoke.await(5, TimeUnit.SECONDS);
                } catch (InterruptedException ignored) {
                    Thread.currentThread().interrupt();
                }
                TestFixtures.sendJson(ex, 204, null);
            });
            server.handle("/v1/sessions/refresh", ex -> {
                refreshCalls.incrementAndGet();
                TestFixtures.sendJson(ex, 200, Map.of(
                        "principal_id", "prn_unexpected_refresh",
                        "access_token", "jwt_unexpected_refresh",
                        "refresh_token", "asr_unexpected_refresh",
                        "token_type", "Bearer",
                        "expires_in", 600,
                        "expires_at", nowSec + 600,
                        "alg", "ES256"));
            });
            server.handle("/v1/sessions", ex -> {
                mintCalls.incrementAndGet();
                TestFixtures.sendJson(ex, 200, Map.of(
                        "principal_id", "prn_minted_after_revoke",
                        "access_token", "jwt_minted_after_revoke",
                        "refresh_token", "asr_minted_after_revoke",
                        "token_type", "Bearer",
                        "expires_in", 600,
                        "expires_at", nowSec + 600,
                        "alg", "ES256",
                        "deduped", false));
            });

            // 1. Delayed revoke() must NOT wipe a newer session hydrated/minted while /v1/sessions/revoke is in flight
            MemoryStorage revokeStorage = new MemoryStorage();
            AnonSessionClient revokeClient = AnonSessionClient.builder("pk_test")
                    .baseUrl(server.baseUrl())
                    .storage(revokeStorage)
                    .clock(clock)
                    .build();
            revokeClient.hydrate("prn_old", "jwt_old", "asr_old", nowSec + 600);

            ExecutorService pool = Executors.newSingleThreadExecutor();
            try {
                Future<?> revokeFuture = pool.submit(revokeClient::revoke);
                assertTrue(enteredRevoke.await(5, TimeUnit.SECONDS));

                // Credentials were already cleared before HTTP call; hydrate a newer session while revoke is blocked
                assertNull(revokeClient.getPrincipalId());
                assertNull(revokeStorage.getItem(AnonSessionClient.DEFAULT_STORAGE_KEY));
                revokeClient.hydrate("prn_newer", "jwt_newer", "asr_newer", nowSec + 600);

                // Complete delayed revoke and verify the newer session remains intact
                releaseRevoke.countDown();
                revokeFuture.get(5, TimeUnit.SECONDS);

                assertEquals("asr_old", revokedRefreshToken.get());
                assertEquals("prn_newer", revokeClient.getPrincipalId());
                assertEquals("jwt_newer", revokeClient.getAccessToken());
                assertEquals("asr_newer", revokeStorage.getItem(AnonSessionClient.DEFAULT_STORAGE_KEY));
            } finally {
                pool.shutdown();
            }

            // 2. Stale ensureSession whose generation advances before refresh must NOT send the new session's refresh token
            MemoryStorage backingStorage = new MemoryStorage();
            backingStorage.setItem(AnonSessionClient.DEFAULT_STORAGE_KEY, "asr_stale_old");
            AtomicReference<AnonSessionClient> clientRef = new AtomicReference<>();
            AtomicInteger getCalls = new AtomicInteger();
            TokenStorage racingStorage = new TokenStorage() {
                @Override
                public String getItem(String key) {
                    if (getCalls.incrementAndGet() == 1) {
                        clientRef.get().hydrate("prn_fresh_hydrated", "jwt_fresh_hydrated", "asr_fresh_hydrated", nowSec + 600);
                    }
                    return backingStorage.getItem(key);
                }

                @Override
                public void setItem(String key, String value) {
                    backingStorage.setItem(key, value);
                }

                @Override
                public void removeItem(String key) {
                    backingStorage.removeItem(key);
                }
            };

            AnonSessionClient staleClient = AnonSessionClient.builder("pk_test")
                    .baseUrl(server.baseUrl())
                    .storage(racingStorage)
                    .clock(clock)
                    .build();
            clientRef.set(staleClient);

            AnonSessionException staleErr = assertThrows(AnonSessionException.class, staleClient::ensureSession);
            assertEquals(409, staleErr.getStatus());
            assertEquals("stale_session_operation", staleErr.getCode());
            assertEquals(0, refreshCalls.get(), "Stale ensureSession must NOT send /v1/sessions/refresh");
            assertEquals(0, mintCalls.get(), "Stale ensureSession must NOT fall back to /v1/sessions");
            assertEquals("prn_fresh_hydrated", staleClient.getPrincipalId());
            assertEquals("asr_fresh_hydrated", backingStorage.getItem(AnonSessionClient.DEFAULT_STORAGE_KEY));
        }
    }

    @Test
    void sendsSessionTypeOnMintPowRetryAndMintEndpoint() throws Exception {
        long nowSec = 1_750_000_000L;
        var clock = new TestFixtures.MutableClock(nowSec * 1000L);
        List<Map<String, Object>> sessionBodies = Collections.synchronizedList(new ArrayList<>());
        List<Map<String, Object>> proxyBodies = Collections.synchronizedList(new ArrayList<>());
        AtomicBoolean requirePow = new AtomicBoolean(true);

        try (var server = new TestFixtures.MockServer()) {
            server.handle("/v1/challenges/pow", ex -> TestFixtures.sendJson(ex, 200, Map.of(
                    "challenge", "java_st_pow",
                    "difficulty", 4,
                    "algorithm", "sha256-leading-zero-bits",
                    "expires_at", nowSec + 120)));

            server.handle("/v1/sessions", ex -> {
                Map<String, Object> body = TestFixtures.readJsonBody(ex);
                sessionBodies.add(body);
                if ("agent".equals(body.get("session_type"))
                        && !body.containsKey("pow_nonce")
                        && requirePow.getAndSet(false)) {
                    TestFixtures.sendJson(ex, 403,
                            Map.of("error", Map.of("code", "pow_required", "message", "PoW required")));
                    return;
                }
                Map<String, Object> resp = new LinkedHashMap<>();
                resp.put("principal_id", "prn_st_1");
                resp.put("access_token", "jwt_st_1");
                resp.put("refresh_token", "asr_st_1");
                resp.put("token_type", "Bearer");
                resp.put("expires_in", 600);
                resp.put("expires_at", nowSec + 600);
                resp.put("alg", "ES256");
                resp.put("deduped", false);
                resp.put("session_type", body.get("session_type"));
                TestFixtures.sendJson(ex, 200, resp);
            });

            server.handle("/api/proxy-st", ex -> {
                Map<String, Object> body = TestFixtures.readJsonBody(ex);
                proxyBodies.add(body);
                TestFixtures.sendJson(ex, 200, Map.of(
                        "principal_id", "prn_proxy_st",
                        "access_token", "jwt_proxy_st",
                        "refresh_token", "asr_proxy_st",
                        "token_type", "Bearer",
                        "expires_in", 600,
                        "expires_at", nowSec + 600,
                        "alg", "ES256",
                        "deduped", false,
                        "session_type", "human"));
            });

            AnonSessionClient agentClient = AnonSessionClient.builder("pk_test")
                    .baseUrl(server.baseUrl())
                    .sessionType(SessionType.AGENT)
                    .clock(clock)
                    .build();
            assertEquals("prn_st_1", agentClient.ensureSession().principalId());

            AnonSessionClient proxyClient = AnonSessionClient.builder("pk_test")
                    .baseUrl(server.baseUrl())
                    .mintEndpoint(server.baseUrl() + "/api/proxy-st")
                    .sessionType(SessionType.HUMAN)
                    .clock(clock)
                    .build();
            assertEquals("prn_proxy_st", proxyClient.ensureSession().principalId());

            assertEquals(2, sessionBodies.size());
            assertEquals("agent", sessionBodies.get(0).get("session_type"));
            assertEquals("agent", sessionBodies.get(1).get("session_type"));
            assertNotNull(sessionBodies.get(1).get("pow_nonce"));
            assertEquals(1, proxyBodies.size());
            assertEquals("human", proxyBodies.get(0).get("session_type"));
        }
    }
}
