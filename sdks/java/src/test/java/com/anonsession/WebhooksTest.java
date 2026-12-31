package com.anonsession;

import static org.junit.jupiter.api.Assertions.*;

import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.Test;

class WebhooksTest {

    private static final String SECRET = "whsec_test_secret_12345";

    @Test
    void verifiesValidAndRejectsInvalidSignaturesAndReplayWindows() {
        byte[] body = "{\"principal_ids\":[\"prn_1\"]}".getBytes(StandardCharsets.UTF_8);
        long now = 1_700_000_000L;
        String hex = Webhooks.computeSignatureHex(SECRET, now, body);
        String header = "t=" + now + ",v1=" + hex;

        assertTrue(Webhooks.verifyWebhookSignature(SECRET, header, body, 300L, now));
        assertTrue(Webhooks.verifyWebhookSignature(
                SECRET, "t=" + now + ",v1=" + hex.toUpperCase(Locale.ROOT), body, 300L, now + 300L));
        assertFalse(Webhooks.verifyWebhookSignature(SECRET, header, body, 300L, now + 301L));
        assertFalse(Webhooks.verifyWebhookSignature(SECRET, header, body, 300L, now - 301L));
        assertFalse(Webhooks.verifyWebhookSignature("whsec_wrong", header, body, 300L, now));
        assertFalse(Webhooks.verifyWebhookSignature(
                SECRET, header, "{\"principal_ids\":[\"prn_2\"]}".getBytes(StandardCharsets.UTF_8), 300L, now));
        assertFalse(Webhooks.verifyWebhookSignature(SECRET, "v1=" + hex, body, 300L, now));
    }

    @Test
    void dispatchesPromotedMergedAndExpiredEvents() {
        long now = 1_700_000_000L;
        var opts = new Webhooks.VerifyWebhookOptions(SECRET, 300L, now);

        byte[] promotedBody = ("""
                {
                  "principal_id": "prn_new",
                  "provider": "workos",
                  "provider_user_id": "usr_1",
                  "context_json": "{\\"plan\\":\\"pro\\"}",
                  "should_write_external_id": true,
                  "idempotent_replay": false
                }
                """).getBytes(StandardCharsets.UTF_8);
        Map<String, List<String>> promotedHeaders = Map.of(
                "x-anonsession-signature", List.of("t=" + now + ",v1=" + Webhooks.computeSignatureHex(SECRET, now, promotedBody)),
                "x-anonsession-event", List.of("principal.promoted"),
                "x-anonsession-delivery", List.of("evt_1"));

        AtomicInteger specificCount = new AtomicInteger();
        AtomicInteger catchAllCount = new AtomicInteger();
        WebhookEvent promoted = Webhooks.handleWebhook(
                promotedHeaders,
                promotedBody,
                opts,
                Webhooks.WebhookHandlers.builder()
                        .onPromoted(ev -> {
                            specificCount.incrementAndGet();
                            assertEquals("prn_new", ev.principalId());
                            assertEquals("pro", ev.context().get("plan"));
                            assertTrue(ev.shouldWriteExternalId());
                            assertEquals("evt_1", ev.deliveryId());
                        })
                        .onEvent(ev -> catchAllCount.incrementAndGet())
                        .build());
        assertEquals(WebhookEventType.PRINCIPAL_PROMOTED, promoted.type());
        assertEquals(1, specificCount.get());
        assertEquals(1, catchAllCount.get());

        byte[] mergedBody = ("""
                {
                  "principal_id": "prn_target",
                  "merged_from_principal_id": "prn_guest",
                  "provider": "clerk",
                  "provider_user_id": "usr_2",
                  "context_json": "{}"
                }
                """).getBytes(StandardCharsets.UTF_8);
        Map<String, List<String>> mergedHeaders = Map.of(
                "X-AnonSession-Signature", List.of("t=" + now + ",v1=" + Webhooks.computeSignatureHex(SECRET, now, mergedBody)),
                "X-AnonSession-Event", List.of("principal.merged"));
        WebhookEvent merged = Webhooks.handleWebhook(
                mergedHeaders,
                mergedBody,
                opts,
                Webhooks.WebhookHandlers.builder()
                        .onMerged(ev -> {
                            assertEquals("prn_guest", ev.mergedFromPrincipalId());
                            assertEquals("prn_target", ev.principalId());
                        })
                        .build());
        assertEquals(WebhookEventType.PRINCIPAL_MERGED, merged.type());

        byte[] expiredBody = "{\"principal_ids\":[\"prn_a\",\"prn_b\"]}".getBytes(StandardCharsets.UTF_8);
        Map<String, List<String>> expiredHeaders = Map.of(
                "X-AnonSession-Signature", List.of("t=" + now + ",v1=" + Webhooks.computeSignatureHex(SECRET, now, expiredBody)),
                "X-AnonSession-Event", List.of("principal.expired"));
        WebhookEvent expired = Webhooks.verifyWebhookRequest(expiredHeaders, expiredBody, opts);
        assertEquals(List.of("prn_a", "prn_b"), expired.expired().principalIds());
    }

    @Test
    void rejectsMalformedOrUnknownEvents() {
        long now = 1_700_000_000L;
        var opts = new Webhooks.VerifyWebhookOptions(SECRET, 300L, now);

        byte[] badMerged = "{\"principal_id\":\"prn_1\",\"provider\":\"p\",\"provider_user_id\":\"u\"}"
                .getBytes(StandardCharsets.UTF_8);
        Map<String, List<String>> headers = Map.of(
                "X-AnonSession-Signature", List.of("t=" + now + ",v1=" + Webhooks.computeSignatureHex(SECRET, now, badMerged)),
                "X-AnonSession-Event", List.of("principal.merged"));
        AnonSessionException ex = assertThrows(
                AnonSessionException.class,
                () -> Webhooks.verifyWebhookRequest(headers, badMerged, opts));
        assertEquals(400, ex.getStatus());
        assertEquals("invalid_webhook_payload", ex.getCode());

        Map<String, List<String>> unknownHeaders = Map.of(
                "X-AnonSession-Signature", List.of("t=" + now + ",v1=" + Webhooks.computeSignatureHex(SECRET, now, badMerged)),
                "X-AnonSession-Event", List.of("principal.unknown"));
        AnonSessionException unknown = assertThrows(
                AnonSessionException.class,
                () -> Webhooks.verifyWebhookRequest(unknownHeaders, badMerged, opts));
        assertEquals("unknown_webhook_event", unknown.getCode());
    }
}
