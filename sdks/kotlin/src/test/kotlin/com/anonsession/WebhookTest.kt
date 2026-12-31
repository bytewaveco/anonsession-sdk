package com.anonsession

import kotlinx.coroutines.runBlocking
import kotlinx.serialization.json.JsonPrimitive
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

class WebhookTest {

    private val secret = "whsec_test_secret_12345"

    private fun sign(secret: String, timestamp: Long, rawBody: String): String {
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(secret.toByteArray(Charsets.UTF_8), "HmacSHA256"))
        mac.update("$timestamp.$rawBody".toByteArray(Charsets.UTF_8))
        return "t=$timestamp,v1=${bytesToHex(mac.doFinal())}"
    }

    @Test
    fun `verifies signature replay window and dispatches promoted merged expired events`() = runBlocking {
        val now = 1_700_000_000L
        val promotedBody = """
            {
              "outcome": "promoted",
              "principal_id": "prn_guest1",
              "merged_from_principal_id": null,
              "provider": "workos",
              "provider_user_id": "usr_1",
              "context_json": "{\"tier\":\"pro\"}",
              "should_write_external_id": true,
              "idempotent_replay": false
            }
        """.trimIndent()
        val sig = sign(secret, now, promotedBody)

        assertTrue(Webhooks.verifyWebhookSignature(secret, sig, promotedBody, toleranceSec = 300L, nowSec = now + 299L))
        assertFalse(Webhooks.verifyWebhookSignature(secret, sig, promotedBody, toleranceSec = 300L, nowSec = now + 301L))
        assertFalse(Webhooks.verifyWebhookSignature(secret, sig, "$promotedBody ", toleranceSec = 300L, nowSec = now))
        assertFalse(Webhooks.verifyWebhookSignature("whsec_wrong", sig, promotedBody, toleranceSec = 300L, nowSec = now))

        var promotedCalled = false
        var catchAllCalled = false
        val event = Webhooks.handleWebhook(
            headers = mapOf(
                "x-anonsession-signature" to sig,
                "x-anonsession-event" to "principal.promoted",
                "x-anonsession-delivery" to "evt_123",
            ),
            rawBody = promotedBody,
            secret = secret,
            handlers = WebhookHandlers(
                onPromoted = { ev ->
                    promotedCalled = true
                    assertEquals("evt_123", ev.deliveryId)
                    assertEquals("prn_guest1", ev.principalId)
                    assertEquals("workos", ev.provider)
                    assertEquals("usr_1", ev.userId)
                    assertTrue(ev.shouldWriteExternalId)
                    assertEquals(JsonPrimitive("pro"), ev.context["tier"])
                },
                onEvent = { catchAllCalled = true },
            ),
            nowSec = now,
        )
        assertTrue(promotedCalled)
        assertTrue(catchAllCalled)
        assertTrue(event is PrincipalPromotedWebhookEvent)

        // Merged event
        val mergedBody = """
            {
              "outcome": "merged",
              "principal_id": "prn_existing",
              "merged_from_principal_id": "prn_guest2",
              "provider": "clerk",
              "provider_user_id": "user_2",
              "context_json": "{}"
            }
        """.trimIndent()
        var mergedFrom: String? = null
        Webhooks.handleWebhook(
            headers = mapOf(
                "X-AnonSession-Signature" to sign(secret, now, mergedBody),
                "X-AnonSession-Event" to "principal.merged",
            ),
            rawBody = mergedBody,
            secret = secret,
            handlers = WebhookHandlers(onMerged = { mergedFrom = it.mergedFromPrincipalId }),
            nowSec = now,
        )
        assertEquals("prn_guest2", mergedFrom)

        // Expired event
        val expiredBody = """{"principal_ids":["prn_a","prn_b"]}"""
        var expiredIds: List<String> = emptyList()
        Webhooks.handleWebhook(
            headers = mapOf(
                "X-AnonSession-Signature" to sign(secret, now, expiredBody),
                "X-AnonSession-Event" to "principal.expired",
            ),
            rawBody = expiredBody,
            secret = secret,
            handlers = WebhookHandlers(onExpired = { expiredIds = it.principalIds }),
            nowSec = now,
        )
        assertEquals(listOf("prn_a", "prn_b"), expiredIds)
    }

    @Test
    fun `rejects invalid signatures malformed payloads and unknown events`() {
        val now = 1_700_000_000L

        val badSig = assertThrows(AnonSessionException::class.java) {
            Webhooks.verifyWebhookRequest(
                headers = mapOf("X-AnonSession-Signature" to "t=$now,v1=deadbeef", "X-AnonSession-Event" to "principal.expired"),
                rawBody = """{"principal_ids":[]}""",
                secret = secret,
                nowSec = now,
            )
        }
        assertEquals(401, badSig.status)
        assertEquals("invalid_webhook_signature", badSig.code)

        val missingMergedFrom = """{"principal_id":"prn_1","provider":"workos","provider_user_id":"u1"}"""
        val badMerged = assertThrows(AnonSessionException::class.java) {
            Webhooks.verifyWebhookRequest(
                headers = mapOf(
                    "X-AnonSession-Signature" to sign(secret, now, missingMergedFrom),
                    "X-AnonSession-Event" to "principal.merged",
                ),
                rawBody = missingMergedFrom,
                secret = secret,
                nowSec = now,
            )
        }
        assertEquals(400, badMerged.status)
        assertEquals("invalid_webhook_payload", badMerged.code)

        val unknownBody = """{"ok":true}"""
        val unknown = assertThrows(AnonSessionException::class.java) {
            Webhooks.verifyWebhookRequest(
                headers = mapOf(
                    "X-AnonSession-Signature" to sign(secret, now, unknownBody),
                    "X-AnonSession-Event" to "principal.unknown",
                ),
                rawBody = unknownBody,
                secret = secret,
                nowSec = now,
            )
        }
        assertEquals(400, unknown.status)
        assertEquals("unknown_webhook_event", unknown.code)
    }
}
