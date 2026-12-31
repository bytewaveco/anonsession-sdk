package com.anonsession;

import static org.junit.jupiter.api.Assertions.*;

import java.net.CookieManager;
import java.net.http.HttpClient;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Duration;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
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

        // Bearer client must reject HttpClient with a CookieHandler
        HttpClient withCookies = HttpClient.newBuilder().cookieHandler(new CookieManager()).build();
        assertThrows(
                IllegalArgumentException.class,
                () -> AnonSessionClient.builder("pk_1")
                        .transport(SessionTransport.BEARER)
                        .httpClient(withCookies)
                        .build());

        try (var server = new TestFixtures.MockServer()) {
            server.handle("/v1/sessions/refresh", ex -> {
                String cookie = ex.getRequestHeaders().getFirst("Cookie");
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
                TestFixtures.sendJson(ex, 200, Map.of(
                        "principal_id", "prn_c" + id,
                        "access_token", "jwt_c" + id,
                        "token_type", "Bearer",
                        "expires_in", 600,
                        "expires_at", nowSec + 600,
                        "alg", "ES256",
                        "deduped", false),
                        Map.of("Set-Cookie", "as_refresh=asr_c" + id + "; Path=/; HttpOnly"));
            });

            server.handle("/api/proxy/mint", ex -> TestFixtures.sendJson(ex, 200, Map.of(
                    "principal_id", "prn_proxy",
                    "access_token", "jwt_proxy",
                    "refresh_token", "asr_proxy",
                    "token_type", "Bearer",
                    "expires_in", 600,
                    "expires_at", nowSec + 600,
                    "alg", "ES256",
                    "deduped", true)));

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
            assertEquals("prn_c2", cookieClient2.refresh().principalId());

            AnonSessionClient proxyClient = AnonSessionClient.builder("pk_test")
                    .baseUrl(server.baseUrl())
                    .mintEndpoint(server.baseUrl() + "/api/proxy/mint")
                    .clock(clock)
                    .build();
            assertEquals("prn_proxy", proxyClient.ensureSession().principalId());
        }
    }
}
