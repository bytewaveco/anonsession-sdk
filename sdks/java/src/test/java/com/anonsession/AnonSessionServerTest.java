package com.anonsession;

import static org.junit.jupiter.api.Assertions.*;

import java.net.CookieManager;
import java.net.http.HttpClient;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.Test;

class AnonSessionServerTest {

    @Test
    void verifiesTokensResolvesSessionsWithLinkCacheAndStaleFallback() throws Exception {
        var es = TestFixtures.generateEs256("kid-srv-1");
        long nowSec = 1_750_000_000L;
        var clock = new TestFixtures.MutableClock(nowSec * 1000L);
        AtomicInteger jwksHits = new AtomicInteger();
        AtomicInteger resolveHits = new AtomicInteger();
        AtomicBoolean failResolve = new AtomicBoolean(false);

        try (var mock = new TestFixtures.MockServer()) {
            String projectId = "prj_srv_1";
            String issuer = mock.baseUrl() + "/v1/projects/" + projectId;

            mock.handle("/v1/projects/" + projectId + "/.well-known/jwks.json", ex -> {
                jwksHits.incrementAndGet();
                TestFixtures.sendJson(ex, 200, new JwksDocument(List.of(es.jwk())));
            });

            mock.handle("/v1/principals/resolve", ex -> {
                resolveHits.incrementAndGet();
                if (failResolve.get()) {
                    TestFixtures.sendJson(ex, 503, Map.of("code", "unavailable"));
                    return;
                }
                Map<String, Object> body = TestFixtures.readJsonBody(ex);
                if ("usr_linked".equals(body.get("provider_user_id"))) {
                    TestFixtures.sendJson(ex, 200, Map.of(
                            "found", true,
                            "principal_id", "prn_from_graph",
                            "external_id_synced", true));
                } else {
                    Map<String, Object> notFound = new LinkedHashMap<>();
                    notFound.put("found", false);
                    notFound.put("principal_id", null);
                    notFound.put("external_id_synced", false);
                    TestFixtures.sendJson(ex, 200, notFound);
                }
            });

            AnonSessionServer server = AnonSessionServer.builder(projectId, "sk_test_123")
                    .baseUrl(mock.baseUrl())
                    .clock(clock)
                    .build();

            String guestJwt = TestFixtures.signJwt("ES256", "kid-srv-1",
                    TestFixtures.defaultAnonClaims(issuer, projectId, "prn_guest_1", nowSec), es.signer());
            Map<String, List<String>> guestHeaders = Map.of("Authorization", List.of("Bearer " + guestJwt));

            // 1. Standalone anonymous verification (zero-hop after 1st JWKS fetch)
            AnonymousSession guest = server.verifyRequest(guestHeaders);
            assertNotNull(guest);
            assertEquals("prn_guest_1", guest.principalId());
            assertNotNull(server.verifyHeaders(guestHeaders));
            assertEquals(1, jwksHits.get());

            // 2. Guest-only resolve returns anonymous session
            AppSession anonActor = server.resolve(guestHeaders, null);
            assertNotNull(anonActor);
            assertTrue(anonActor.isAnonymous());
            assertEquals("prn_guest_1", anonActor.principalId());

            // 3. Authenticated user with prn_ externalId skips /v1/principals/resolve
            AuthenticatedUserInput withPrnExt = AuthenticatedUserInput.builder("workos", "usr_ext")
                    .externalId("prn_already_synced")
                    .email("a@example.com")
                    .emailVerified(true)
                    .build();
            AppSession extActor = server.resolve(guestHeaders, withPrnExt);
            assertFalse(extActor.isAnonymous());
            assertEquals("prn_already_synced", extActor.principalId());
            assertTrue(extActor.authenticated().principalLinked());
            assertEquals(0, resolveHits.get());

            // 4. Authenticated user without prn_ externalId calls /resolve and caches for 60s
            AuthenticatedUserInput linkedUser = AuthenticatedUserInput.builder("workos", "usr_linked")
                    .externalId("legacy_customer_id")
                    .build();
            AppSession linked1 = server.resolve(guestHeaders, linkedUser);
            assertEquals("prn_from_graph", linked1.principalId());
            assertTrue(linked1.authenticated().principalLinked());
            assertEquals(1, resolveHits.get());

            clock.advanceMillis(30_000L);
            AppSession linked2 = server.resolve(guestHeaders, linkedUser);
            assertEquals("prn_from_graph", linked2.principalId());
            assertEquals(1, resolveHits.get(), "Should serve cached link within 60s");

            // 5. Stale fallback when upstream fails after 60s TTL
            failResolve.set(true);
            clock.advanceMillis(35_000L);
            AppSession staleLinked = server.resolve(guestHeaders, linkedUser);
            assertEquals("prn_from_graph", staleLinked.principalId());
            assertEquals(2, resolveHits.get());

            // 6. Unlinked authenticated user falls back to userId
            failResolve.set(false);
            AuthenticatedUserInput unlinkedUser = AuthenticatedUserInput.builder("workos", "usr_brand_new").build();
            AppSession unlinked = server.resolve(guestHeaders, unlinkedUser);
            assertEquals("usr_brand_new", unlinked.principalId());
            assertFalse(unlinked.authenticated().principalLinked());
        }
    }

    @Test
    void enforcesCookieIsolationAndSupportsAllFourClaimFlowsAndReplayHooks() throws Exception {
        // Reject custom HttpClient with CookieHandler
        HttpClient withCookies = HttpClient.newBuilder().cookieHandler(new CookieManager()).build();
        assertThrows(
                IllegalArgumentException.class,
                () -> AnonSessionServer.builder("prj_1", "sk_1").httpClient(withCookies).build());

        List<Map<String, Object>> capturedClaims = new ArrayList<>();
        List<String> capturedCookieHeaders = new ArrayList<>();
        AtomicBoolean replayNext = new AtomicBoolean(false);
        AtomicBoolean mergeNext = new AtomicBoolean(false);

        try (var mock = new TestFixtures.MockServer()) {
            mock.handle("/v1/claims/redirect", ex -> {
                capturedCookieHeaders.add(ex.getRequestHeaders().getFirst("Cookie"));
                Map<String, Object> body = TestFixtures.readJsonBody(ex);
                assertEquals("asr_only_this", body.get("refresh_token"));
                TestFixtures.sendJson(ex, 200, Map.of(
                        "ticket_id", "clm_redir_1",
                        "state", "st_opaque_1",
                        "expires_at", 1_800_000_000L));
            });

            mock.handle("/v1/claims/deferred", ex -> {
                Map<String, Object> body = TestFixtures.readJsonBody(ex);
                assertEquals("prn_guest_1", body.get("principal_id"));
                assertEquals("buyer@example.com", body.get("expected_email"));
                TestFixtures.sendJson(ex, 200, Map.of(
                        "ticket_id", "clm_def_1",
                        "deferred_token", "dct_tok_1",
                        "expires_at", 1_800_000_000L));
            });

            mock.handle("/v1/claims/complete", ex -> {
                capturedCookieHeaders.add(ex.getRequestHeaders().getFirst("Cookie"));
                Map<String, Object> body = TestFixtures.readJsonBody(ex);
                capturedClaims.add(body);
                boolean isMerge = mergeNext.get();
                Map<String, Object> outcome = new LinkedHashMap<>();
                outcome.put("outcome", isMerge ? "merged" : "promoted");
                outcome.put("principal_id", isMerge ? "prn_existing" : "prn_promoted");
                outcome.put("merged_from_principal_id", isMerge ? "prn_guest_old" : null);
                outcome.put("provider", body.get("provider"));
                outcome.put("provider_user_id", body.get("provider_user_id"));
                outcome.put("context_json", "{\"cart\":3}");
                outcome.put("should_write_external_id", !isMerge);
                outcome.put("idempotent_replay", replayNext.get());
                TestFixtures.sendJson(ex, 200, outcome,
                        Map.of("Set-Cookie", "as_refresh=; Max-Age=0; Path=/"));
            });

            AtomicInteger promoteHookCount = new AtomicInteger();
            AtomicInteger mergeHookCount = new AtomicInteger();

            AnonSessionServer server = AnonSessionServer.builder("prj_claim", "sk_claim")
                    .baseUrl(mock.baseUrl())
                    .webhookSecret("whsec_srv_123")
                    .onPromote(ev -> {
                        promoteHookCount.incrementAndGet();
                        assertEquals(3, ev.context().get("cart"));
                    })
                    .onMerge(ev -> {
                        mergeHookCount.incrementAndGet();
                        assertEquals("prn_guest_old", ev.fromPrincipalId());
                        assertEquals("prn_existing", ev.toPrincipalId());
                    })
                    .build();

            // Incoming browser headers containing sensitive unrelated cookies + as_refresh
            Map<String, List<String>> incomingHeaders = Map.of(
                    "Cookie", List.of("session_id=top_secret_app_cookie; as_refresh=asr_only_this; csrf=xyz"));

            // Start redirect claim extracts only as_refresh, never forwards Cookie header
            RedirectClaimStarted started = server.startRedirectClaim(incomingHeaders, null);
            assertEquals("st_opaque_1", started.state());

            // Flow A: redirect
            ClaimResult rA = server.claim(incomingHeaders,
                    AnonSessionServer.ClaimOptions.builder("workos", "usr_1")
                            .state("st_opaque_1")
                            .build());
            assertEquals(ClaimOutcomeKind.PROMOTED, rA.outcome());
            assertEquals("as_refresh=; Max-Age=0; Path=/", rA.clearCookieHeader());
            assertEquals("redirect", capturedClaims.get(0).get("mode"));
            assertEquals("asr_only_this", capturedClaims.get(0).get("refresh_token"));

            // Flow B: embedded (default when no state/claimCode/deferredToken)
            mergeNext.set(true);
            ClaimResult rB = server.claim(incomingHeaders,
                    AnonSessionServer.ClaimOptions.builder("clerk", "usr_2").build());
            assertEquals(ClaimOutcomeKind.MERGED, rB.outcome());
            assertEquals("prn_guest_old", rB.mergedFromPrincipalId());
            assertEquals("embedded", capturedClaims.get(1).get("mode"));
            assertEquals("asr_only_this", capturedClaims.get(1).get("refresh_token"));

            // Flow C: handoff
            mergeNext.set(false);
            server.claim(null, AnonSessionServer.ClaimOptions.builder("workos", "usr_3")
                    .claimCode("ABCD-1234")
                    .build());
            assertEquals("handoff", capturedClaims.get(2).get("mode"));
            assertEquals("ABCD-1234", capturedClaims.get(2).get("claim_code"));

            // Flow D: deferred — unverified email MUST NOT send verified_email; verified email MUST send it
            DeferredClaimCreated def = server.createDeferredClaim(
                    "prn_guest_1",
                    new AnonSessionServer.CreateDeferredClaimOptions(86_400L, "buyer@example.com"));
            assertEquals("dct_tok_1", def.deferredToken());

            server.claim(null, AnonSessionServer.ClaimOptions.builder("workos", "usr_4")
                    .deferredToken("dct_tok_1")
                    .email("buyer@example.com")
                    .emailVerified(false)
                    .build());
            assertEquals("deferred", capturedClaims.get(3).get("mode"));
            assertFalse(capturedClaims.get(3).containsKey("verified_email"));

            server.claim(null, AnonSessionServer.ClaimOptions.builder("workos", "usr_4")
                    .deferredToken("dct_tok_1")
                    .email("buyer@example.com")
                    .emailVerified(true)
                    .skipEmailCheck(true)
                    .build());
            assertEquals("buyer@example.com", capturedClaims.get(4).get("verified_email"));
            assertEquals(Boolean.TRUE, capturedClaims.get(4).get("skip_email_check"));

            // Verify ZERO Cookie headers were ever forwarded to AnonSession
            for (String forwardedCookie : capturedCookieHeaders) {
                assertNull(forwardedCookie, "Arbitrary Cookie headers must never be forwarded to AnonSession");
            }

            // Replay hook recovery: default runHooksOnReplay == true runs hook on replay
            int beforeReplay = promoteHookCount.get();
            replayNext.set(true);
            server.claim(null, AnonSessionServer.ClaimOptions.builder("workos", "usr_4")
                    .claimCode("ABCD-1234")
                    .build());
            assertEquals(beforeReplay + 1, promoteHookCount.get());

            // When runHooksOnReplay == false, hook is skipped on replay
            AtomicInteger skippedCount = new AtomicInteger();
            AnonSessionServer skipServer = AnonSessionServer.builder("prj_claim", "sk_claim")
                    .baseUrl(mock.baseUrl())
                    .runHooksOnReplay(false)
                    .onPromote(ev -> skippedCount.incrementAndGet())
                    .build();
            skipServer.claim(null, AnonSessionServer.ClaimOptions.builder("workos", "usr_4")
                    .claimCode("ABCD-1234")
                    .build());
            assertEquals(0, skippedCount.get());

            // Server webhook helper & missing_webhook_secret guard
            long now = 1_750_000_000L;
            byte[] whBody = "{\"principal_ids\":[\"prn_exp\"]}".getBytes(StandardCharsets.UTF_8);
            Map<String, List<String>> whHeaders = Map.of(
                    "X-AnonSession-Signature", List.of("t=" + now + ",v1=" + Webhooks.computeSignatureHex("whsec_srv_123", now, whBody)),
                    "X-AnonSession-Event", List.of("principal.expired"));
            WebhookEvent ev = server.verifyWebhook(
                    whHeaders, whBody, new AnonSessionServer.ServerWebhookOptions(null, 300L, now));
            assertEquals(List.of("prn_exp"), ev.expired().principalIds());

            AnonSessionException missingSecret = assertThrows(
                    AnonSessionException.class,
                    () -> skipServer.verifyWebhook(whHeaders, whBody, null));
            assertEquals("missing_webhook_secret", missingSecret.getCode());
        }
    }

    @Test
    void supportsMintUpdateGetAndRevokePrincipalManagementEndpoints() throws Exception {
        try (var mock = new TestFixtures.MockServer()) {
            mock.handle("/v1/sessions", ex -> {
                Map<String, Object> body = TestFixtures.readJsonBody(ex);
                assertEquals("twitch:42", body.get("dedupe_key"));
                assertEquals("{\"channel\":\"demo\"}", body.get("context_json"));
                TestFixtures.sendJson(ex, 200, Map.of(
                        "principal_id", "prn_m1",
                        "access_token", "jwt_m1",
                        "refresh_token", "asr_m1",
                        "token_type", "Bearer",
                        "expires_in", 600,
                        "expires_at", 1_800_000_000L,
                        "alg", "ML-DSA-44",
                        "deduped", true),
                        Map.of("Set-Cookie", "as_refresh=asr_m1; HttpOnly"));
            });

            mock.handle("/v1/principals/prn_m1/context", ex -> {
                assertEquals("PATCH", ex.getRequestMethod());
                TestFixtures.sendJson(ex, 200, Map.of(
                        "id", "prn_m1",
                        "project_id", "prj_mgmt",
                        "status", "active",
                        "context_json", "{\"channel\":\"demo\",\"vip\":true}",
                        "created_at", 100L,
                        "last_seen_at", 200L,
                        "expires_at", 300L));
            });

            mock.handle("/v1/principals/prn_m1/revoke", ex -> {
                assertEquals("POST", ex.getRequestMethod());
                TestFixtures.sendJson(ex, 204, null);
            });

            mock.handle("/v1/principals/prn_m1", ex -> {
                assertEquals("GET", ex.getRequestMethod());
                TestFixtures.sendJson(ex, 200, Map.of(
                        "id", "prn_m1",
                        "project_id", "prj_mgmt",
                        "status", "revoked",
                        "context_json", "{}",
                        "created_at", 100L,
                        "last_seen_at", 200L,
                        "expires_at", 300L));
            });

            AnonSessionServer server = AnonSessionServer.builder("prj_mgmt", "sk_mgmt")
                    .baseUrl(mock.baseUrl())
                    .build();

            MintedSession minted = server.mintSession(new AnonSessionServer.MintSessionOptions(
                    SessionTransport.BEARER, Map.of("channel", "demo"), "twitch:42"));
            assertEquals("prn_m1", minted.session().principalId());
            assertEquals(SigningAlg.ML_DSA_44, minted.session().alg());
            assertEquals("as_refresh=asr_m1; HttpOnly", minted.setCookie());

            PrincipalInfo updated = server.updateContext("prn_m1", Map.of("vip", true));
            assertEquals(PrincipalStatus.ACTIVE, updated.status());
            assertTrue(updated.contextJson().contains("vip"));

            server.revokePrincipal("prn_m1");
            PrincipalInfo fetched = server.getPrincipal("prn_m1");
            assertEquals(PrincipalStatus.REVOKED, fetched.status());
        }
    }

    @Test
    void mintSessionAndGetPrincipalPreserveSessionType() throws Exception {
        List<Map<String, Object>> bodies = Collections.synchronizedList(new ArrayList<>());
        try (var mock = new TestFixtures.MockServer()) {
            mock.handle("/v1/sessions", ex -> {
                Map<String, Object> body = TestFixtures.readJsonBody(ex);
                bodies.add(body);
                Map<String, Object> resp = new LinkedHashMap<>();
                resp.put("principal_id", "prn_st_srv");
                resp.put("access_token", "jwt_st_srv");
                resp.put("refresh_token", "asr_st_srv");
                resp.put("token_type", "Bearer");
                resp.put("expires_in", 600);
                resp.put("expires_at", 1_800_000_000L);
                resp.put("alg", "ES256");
                resp.put("deduped", false);
                resp.put("session_type", body.get("session_type"));
                TestFixtures.sendJson(ex, 200, resp);
            });
            mock.handle("/v1/principals/prn_st_srv", ex -> TestFixtures.sendJson(ex, 200, Map.of(
                    "id", "prn_st_srv",
                    "project_id", "prj_mgmt",
                    "status", "active",
                    "context_json", "{}",
                    "created_at", 100L,
                    "last_seen_at", 200L,
                    "expires_at", 300L,
                    "session_type", "agent")));
            mock.handle("/v1/principals/prn_st_future", ex -> TestFixtures.sendJson(ex, 200, Map.of(
                    "id", "prn_st_future",
                    "project_id", "prj_mgmt",
                    "status", "active",
                    "context_json", "{}",
                    "created_at", 100L,
                    "last_seen_at", 200L,
                    "expires_at", 300L,
                    "session_type", "future_label")));

            AnonSessionServer server = AnonSessionServer.builder("prj_mgmt", "sk_mgmt")
                    .baseUrl(mock.baseUrl())
                    .build();

            MintedSession minted = server.mintSession(new AnonSessionServer.MintSessionOptions(
                    SessionTransport.BEARER, null, null, SessionType.HUMAN));
            assertEquals(SessionType.HUMAN, minted.session().sessionType());

            MintedSession mintedUnset = server.mintSession(new AnonSessionServer.MintSessionOptions(
                    SessionTransport.BEARER, null, null));
            assertNull(mintedUnset.session().sessionType());

            PrincipalInfo fetched = server.getPrincipal("prn_st_srv");
            assertEquals(SessionType.AGENT, fetched.sessionType());

            PrincipalInfo futureFetched = server.getPrincipal("prn_st_future");
            assertNull(futureFetched.sessionType());

            assertEquals("human", bodies.get(0).get("session_type"));
            assertFalse(bodies.get(1).containsKey("session_type"));
        }
    }
}
