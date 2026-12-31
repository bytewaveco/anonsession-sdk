package com.anonsession;

import static org.junit.jupiter.api.Assertions.*;

import java.net.CookieManager;
import java.net.http.HttpClient;
import java.util.ArrayList;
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

class JwksVerifierTest {

    @Test
    void verifiesEs256Rs256MlDsa44AndMlDsa65AndRejectsTampering() throws Exception {
        var es = TestFixtures.generateEs256("kid-es256");
        var rs = TestFixtures.generateRs256("kid-rs256");
        var m44 = TestFixtures.generateMlDsa("ML-DSA-44", "kid-mldsa44");
        var m65 = TestFixtures.generateMlDsa("ML-DSA-65", "kid-mldsa65");

        long nowSec = 1_750_000_000L;
        var clock = new TestFixtures.MutableClock(nowSec * 1000L);

        try (var server = new TestFixtures.MockServer()) {
            String projectId = "prj_crypto_test";
            String issuer = server.baseUrl() + "/v1/projects/" + projectId;
            String jwksPath = "/v1/projects/" + projectId + "/.well-known/jwks.json";
            server.handle(jwksPath, ex -> TestFixtures.sendJson(
                    ex, 200, new JwksDocument(List.of(es.jwk(), rs.jwk(), m44.jwk(), m65.jwk()))));

            JwksVerifier verifier = JwksVerifier.builder(server.baseUrl() + jwksPath)
                    .expectedIssuer(issuer)
                    .expectedAudience(projectId)
                    .clock(clock)
                    .build();

            for (var bundle : List.of(es, rs, m44, m65)) {
                Map<String, Object> claims = TestFixtures.defaultAnonClaims(issuer, projectId, "prn_" + bundle.jwk().kid(), nowSec);
                String token = TestFixtures.signJwt(bundle.jwk().alg(), bundle.jwk().kid(), claims, bundle.signer());

                AnonJwtClaims verified = verifier.verifyAnonToken(token);
                assertEquals("prn_" + bundle.jwk().kid(), verified.sub());
                assertEquals(List.of(projectId), verified.aud());
                assertTrue(verified.anon());
                assertEquals("guest", verified.ctx().get("role"));

                // Tamper signature -> must fail with invalid_signature
                String[] segs = token.split("\\.");
                byte[] sigBytes = JwksVerifier.base64UrlDecode(segs[2]);
                sigBytes[0] ^= 0x01;
                String tampered = segs[0] + "." + segs[1] + "." + JwksVerifier.base64UrlEncode(sigBytes);
                AnonSessionException err = assertThrows(
                        AnonSessionException.class,
                        () -> verifier.verifyAnonToken(tampered));
                assertEquals("invalid_signature", err.getCode());
            }
        }
    }

    @Test
    void rejectsDisallowedAlgorithmsAndAlgMismatchAndClaimViolations() throws Exception {
        var es = TestFixtures.generateEs256("kid-es");
        long nowSec = 1_750_000_000L;
        var clock = new TestFixtures.MutableClock(nowSec * 1000L);

        try (var server = new TestFixtures.MockServer()) {
            String projectId = "prj_policy";
            String issuer = server.baseUrl() + "/v1/projects/" + projectId;
            String jwksPath = "/v1/projects/" + projectId + "/.well-known/jwks.json";
            server.handle(jwksPath, ex -> TestFixtures.sendJson(
                    ex, 200, new JwksDocument(List.of(es.jwk()))));

            JwksVerifier verifier = JwksVerifier.builder(server.baseUrl() + jwksPath)
                    .expectedIssuer(issuer)
                    .expectedAudience(projectId)
                    .clock(clock)
                    .build();

            Map<String, Object> validClaims = TestFixtures.defaultAnonClaims(issuer, projectId, "prn_1", nowSec);

            for (String badAlg : List.of("none", "HS256", "EdDSA")) {
                String tok = TestFixtures.signJwt(badAlg, "kid-es", validClaims, in -> new byte[64]);
                AnonSessionException ex = assertThrows(AnonSessionException.class, () -> verifier.verifyAnonToken(tok));
                assertEquals("disallowed_alg", ex.getCode());
            }

            // Header alg RS256 vs JWK alg ES256 -> alg_mismatch
            String mismatchTok = TestFixtures.signJwt("RS256", "kid-es", validClaims, in -> new byte[64]);
            AnonSessionException mismatch = assertThrows(
                    AnonSessionException.class, () -> verifier.verifyAnonToken(mismatchTok));
            assertEquals("alg_mismatch", mismatch.getCode());

            // Expired token beyond 30s tolerance
            Map<String, Object> expiredClaims = TestFixtures.defaultAnonClaims(issuer, projectId, "prn_1", nowSec);
            expiredClaims.put("exp", nowSec - 31);
            String expiredTok = TestFixtures.signJwt("ES256", "kid-es", expiredClaims, es.signer());
            assertEquals("token_expired", assertThrows(
                    AnonSessionException.class, () -> verifier.verifyAnonToken(expiredTok)).getCode());

            // Non-anon token rejected by verifyAnonToken
            Map<String, Object> nonAnon = TestFixtures.defaultAnonClaims(issuer, projectId, "prn_1", nowSec);
            nonAnon.put("anon", false);
            String nonAnonTok = TestFixtures.signJwt("ES256", "kid-es", nonAnon, es.signer());
            assertEquals("not_anonymous", assertThrows(
                    AnonSessionException.class, () -> verifier.verifyAnonToken(nonAnonTok)).getCode());

            // Peek unverified claims
            UnverifiedJwtPeek peek = JwksVerifier.peekUnverifiedJwtClaims(expiredTok);
            assertNotNull(peek);
            assertEquals(issuer, peek.iss());
            assertEquals(List.of(projectId), peek.aud());
            assertEquals(Boolean.TRUE, peek.anon());
        }
    }

    @Test
    void concurrentKidMissJoinsActiveRefreshOnRotationAndStaleFailureBackoffWorks() throws Exception {
        var key1 = TestFixtures.generateEs256("kid-v1");
        var key2 = TestFixtures.generateEs256("kid-v2");
        long nowSec = 1_750_000_000L;
        var clock = new TestFixtures.MutableClock(nowSec * 1000L);

        AtomicReference<List<JwkKey>> activeKeys = new AtomicReference<>(List.of(key1.jwk()));
        AtomicInteger fetchCount = new AtomicInteger();
        AtomicBoolean failUpstream = new AtomicBoolean(false);
        AtomicReference<CountDownLatch> slowGate = new AtomicReference<>(null);

        try (var server = new TestFixtures.MockServer()) {
            String projectId = "prj_rot";
            String issuer = server.baseUrl() + "/v1/projects/" + projectId;
            String jwksPath = "/v1/projects/" + projectId + "/.well-known/jwks.json";
            server.handle(jwksPath, ex -> {
                fetchCount.incrementAndGet();
                CountDownLatch gate = slowGate.get();
                if (gate != null) {
                    try {
                        gate.await(5, TimeUnit.SECONDS);
                    } catch (InterruptedException ignored) {
                        Thread.currentThread().interrupt();
                    }
                }
                if (failUpstream.get()) {
                    TestFixtures.sendJson(ex, 503, Map.of("code", "unavailable"));
                    return;
                }
                TestFixtures.sendJson(ex, 200, new JwksDocument(activeKeys.get()));
            });

            JwksVerifier verifier = JwksVerifier.builder(server.baseUrl() + jwksPath)
                    .expectedIssuer(issuer)
                    .expectedAudience(projectId)
                    .cacheTtlMs(10_000L)
                    .maxStaleMs(60_000L)
                    .kidMissCooldownMs(30_000L)
                    .failureBackoffMs(15_000L)
                    .clock(clock)
                    .build();

            String tokV1 = TestFixtures.signJwt("ES256", "kid-v1",
                    TestFixtures.defaultAnonClaims(issuer, projectId, "prn_v1", nowSec), key1.signer());
            assertEquals("prn_v1", verifier.verifyAnonToken(tokV1).sub());
            assertEquals(1, fetchCount.get());

            // Rotate key to kid-v2 and fire 8 concurrent callers with a gate to verify coalescing & no false unknown_kid
            activeKeys.set(List.of(key1.jwk(), key2.jwk()));
            CountDownLatch gate = new CountDownLatch(1);
            slowGate.set(gate);
            String tokV2 = TestFixtures.signJwt("ES256", "kid-v2",
                    TestFixtures.defaultAnonClaims(issuer, projectId, "prn_v2", nowSec), key2.signer());

            ExecutorService pool = Executors.newFixedThreadPool(8);
            List<Future<AnonJwtClaims>> futures = new ArrayList<>();
            for (int i = 0; i < 8; i++) {
                futures.add(pool.submit(() -> verifier.verifyAnonToken(tokV2)));
            }
            Thread.sleep(100);
            gate.countDown();
            for (Future<AnonJwtClaims> f : futures) {
                assertEquals("prn_v2", f.get(5, TimeUnit.SECONDS).sub());
            }
            pool.shutdown();
            slowGate.set(null);
            assertEquals(2, fetchCount.get(), "Concurrent kid-miss should coalesce into a single JWKS refetch");

            // Advance past cacheTtlMs (10s) and simulate upstream outage -> serves stale + backs off for 15s
            failUpstream.set(true);
            clock.advanceMillis(11_000L);
            assertEquals("prn_v1", verifier.verifyAnonToken(tokV1).sub());
            assertEquals(3, fetchCount.get());

            // Within failureBackoffMs (15s), should NOT hit upstream again (for known OR unknown kid)
            clock.advanceMillis(5_000L);
            assertEquals("prn_v1", verifier.verifyAnonToken(tokV1).sub());
            assertEquals(3, fetchCount.get(), "Failure backoff should suppress repeated upstream calls");

            String tokUnknown = TestFixtures.signJwt("ES256", "kid-never-seen",
                    TestFixtures.defaultAnonClaims(issuer, projectId, "prn_unk", nowSec), key1.signer());
            AnonSessionException unkErr = assertThrows(
                    AnonSessionException.class, () -> verifier.verifyAnonToken(tokUnknown));
            assertEquals("unknown_kid", unkErr.getCode());
            assertEquals(3, fetchCount.get(),
                    "Failure backoff must NOT be bypassed by unknown kid when eligible stale keys exist");

            // Also verify failureBackoff is respected on unknown kid even when kidMissCooldownMs == 0
            JwksVerifier zeroCooldownVerifier = JwksVerifier.builder(server.baseUrl() + jwksPath)
                    .expectedIssuer(issuer)
                    .expectedAudience(projectId)
                    .cacheTtlMs(10_000L)
                    .maxStaleMs(60_000L)
                    .kidMissCooldownMs(0L)
                    .failureBackoffMs(15_000L)
                    .clock(clock)
                    .build();
            failUpstream.set(false);
            assertEquals("prn_v1", zeroCooldownVerifier.verifyAnonToken(tokV1).sub());
            int countBeforeOutage = fetchCount.get();
            failUpstream.set(true);
            clock.advanceMillis(11_000L);
            assertEquals("prn_v1", zeroCooldownVerifier.verifyAnonToken(tokV1).sub());
            assertEquals(countBeforeOutage + 1, fetchCount.get());
            AnonSessionException zeroCdUnk = assertThrows(
                    AnonSessionException.class, () -> zeroCooldownVerifier.verifyAnonToken(tokUnknown));
            assertEquals("unknown_kid", zeroCdUnk.getCode());
            assertEquals(countBeforeOutage + 1, fetchCount.get(),
                    "Unknown kid with kidMissCooldownMs=0 must still respect failureBackoff");

            // Advance past maxStaleMs (60s) -> must now fail with jwks_fetch_failed
            clock.advanceMillis(60_000L);
            AnonSessionException staleErr = assertThrows(
                    AnonSessionException.class, () -> verifier.verifyAnonToken(tokV1));
            assertEquals("jwks_fetch_failed", staleErr.getCode());
        }
    }

    @Test
    void decodesStringAndArrayAudClaimsWithoutMalformedJwt() throws Exception {
        var es = TestFixtures.generateEs256("kid-aud");
        long nowSec = 1_750_000_000L;
        var clock = new TestFixtures.MutableClock(nowSec * 1000L);

        try (var server = new TestFixtures.MockServer()) {
            String projectId = "prj_aud_test";
            String issuer = server.baseUrl() + "/v1/projects/" + projectId;
            String jwksPath = "/v1/projects/" + projectId + "/.well-known/jwks.json";
            server.handle(jwksPath, ex -> TestFixtures.sendJson(
                    ex, 200, new JwksDocument(List.of(es.jwk()))));

            JwksVerifier verifier = JwksVerifier.builder(server.baseUrl() + jwksPath)
                    .expectedIssuer(issuer)
                    .expectedAudience(projectId)
                    .clock(clock)
                    .build();

            Map<String, Object> arrayAudClaims = TestFixtures.defaultAnonClaims(issuer, projectId, "prn_arr_aud", nowSec);
            arrayAudClaims.put("aud", List.of("other_service", projectId));
            String arrayAudToken = TestFixtures.signJwt("ES256", "kid-aud", arrayAudClaims, es.signer());

            AnonJwtClaims verified = verifier.verifyAnonToken(arrayAudToken);
            assertEquals("prn_arr_aud", verified.sub());
            assertEquals(List.of("other_service", projectId), verified.aud());

            // Non-string element inside aud array must still be rejected as malformed_jwt
            Map<String, Object> badAudClaims = TestFixtures.defaultAnonClaims(issuer, projectId, "prn_bad_aud", nowSec);
            badAudClaims.put("aud", List.of(projectId, 42));
            String badAudToken = TestFixtures.signJwt("ES256", "kid-aud", badAudClaims, es.signer());
            AnonSessionException badAudErr = assertThrows(
                    AnonSessionException.class, () -> verifier.verifyAnonToken(badAudToken));
            assertEquals("malformed_jwt", badAudErr.getCode());
        }
    }

    @Test
    void rejectsCustomHttpClientWithCookieHandler() {
        HttpClient withCookies = HttpClient.newBuilder()
                .cookieHandler(new CookieManager())
                .build();
        assertThrows(
                IllegalArgumentException.class,
                () -> JwksVerifier.builder("http://127.0.0.1/jwks.json").httpClient(withCookies).build());
    }
}
