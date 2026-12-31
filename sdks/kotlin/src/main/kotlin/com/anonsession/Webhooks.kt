package com.anonsession

import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.contentOrNull
import java.security.MessageDigest
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

/**
 * Typed suspending callback handlers dispatched by [Webhooks.handleWebhook] and [AnonSessionServer.handleWebhook].
 *
 * @property onPromoted Invoked when a new account adopts a guest principal (`principal.promoted`).
 * @property onMerged Invoked when a guest principal merges into an existing account (`principal.merged`).
 * @property onExpired Invoked when unclaimed anonymous principals pass their TTL (`principal.expired`).
 * @property onEvent Catch-all callback invoked for every verified webhook event after any specific handler.
 */
public data class WebhookHandlers(
    val onPromoted: (suspend (PrincipalPromotedWebhookEvent) -> Unit)? = null,
    val onMerged: (suspend (PrincipalMergedWebhookEvent) -> Unit)? = null,
    val onExpired: (suspend (PrincipalExpiredWebhookEvent) -> Unit)? = null,
    val onEvent: (suspend (AnonSessionWebhookEvent) -> Unit)? = null,
)

/**
 * Cryptographic verification and typed dispatch helpers for AnonSession webhooks
 * (`X-AnonSession-Signature`, `X-AnonSession-Event`, `X-AnonSession-Delivery`).
 */
public object Webhooks {
    /**
     * Default replay-window tolerance in seconds (`300` seconds / 5 minutes).
     */
    public const val DEFAULT_TOLERANCE_SEC: Long = 300L

    /**
     * Verifies an `X-AnonSession-Signature: t=<unix>,v1=<hex>` header using constant-time HMAC-SHA256
     * (`MessageDigest.isEqual`) over `"$t.$rawBody"` and validates the replay window.
     *
     * @param secret Project webhook signing secret (`whsec_...`).
     * @param header Raw `X-AnonSession-Signature` header value.
     * @param rawBody Exact raw request body string received over the wire before JSON parsing.
     * @param toleranceSec Maximum allowed timestamp drift in seconds (default: [DEFAULT_TOLERANCE_SEC]).
     * @param nowSec Optional wall-clock Unix timestamp override in seconds (primarily for deterministic tests).
     * @return `true` if the timestamp is within tolerance and the HMAC-SHA256 signature matches.
     */
    public fun verifyWebhookSignature(
        secret: String,
        header: String,
        rawBody: String,
        toleranceSec: Long = DEFAULT_TOLERANCE_SEC,
        nowSec: Long? = null,
    ): Boolean = verifyWebhookSignature(
        secret = secret,
        header = header,
        rawBody = rawBody.toByteArray(Charsets.UTF_8),
        toleranceSec = toleranceSec,
        nowSec = nowSec,
    )

    /**
     * Verifies an `X-AnonSession-Signature: t=<unix>,v1=<hex>` header against raw request body bytes
     * using constant-time HMAC-SHA256 (`MessageDigest.isEqual`).
     *
     * @param secret Project webhook signing secret (`whsec_...`).
     * @param header Raw `X-AnonSession-Signature` header value.
     * @param rawBody Exact raw request body bytes received over the wire before JSON parsing.
     * @param toleranceSec Maximum allowed timestamp drift in seconds (default: [DEFAULT_TOLERANCE_SEC]).
     * @param nowSec Optional wall-clock Unix timestamp override in seconds (primarily for deterministic tests).
     * @return `true` if the timestamp is within tolerance and the HMAC-SHA256 signature matches.
     */
    public fun verifyWebhookSignature(
        secret: String,
        header: String,
        rawBody: ByteArray,
        toleranceSec: Long = DEFAULT_TOLERANCE_SEC,
        nowSec: Long? = null,
    ): Boolean {
        val currentNow = nowSec ?: (System.currentTimeMillis() / 1000L)
        var timestamp: Long? = null
        var sigHex: String? = null

        for (part in header.split(',')) {
            val trimmed = part.trim()
            if (trimmed.startsWith("t=")) {
                val parsed = trimmed.substring(2).toLongOrNull()
                if (parsed != null) timestamp = parsed
            } else if (trimmed.startsWith("v1=")) {
                sigHex = trimmed.substring(3)
            }
        }

        val ts = timestamp ?: return false
        val sig = sigHex?.takeIf { it.isNotEmpty() } ?: return false
        if (!AnonSessionPolicy.isWebhookTimestampValid(ts, currentNow, toleranceSec)) {
            return false
        }

        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(secret.toByteArray(Charsets.UTF_8), "HmacSHA256"))
        mac.update("$ts.".toByteArray(Charsets.UTF_8))
        mac.update(rawBody)
        val expectedHex = bytesToHex(mac.doFinal())

        return MessageDigest.isEqual(
            expectedHex.toByteArray(Charsets.US_ASCII),
            sig.lowercase().toByteArray(Charsets.US_ASCII),
        )
    }

    /**
     * Verifies an incoming webhook request's signature, headers, and JSON body and returns the typed
     * [AnonSessionWebhookEvent].
     *
     * @param headers Incoming HTTP request headers (multi-value map, looked up case-insensitively).
     * @param rawBody Exact raw request body bytes received over the wire.
     * @param secret Project webhook signing secret (`whsec_...`).
     * @param toleranceSec Maximum allowed timestamp drift in seconds (default: [DEFAULT_TOLERANCE_SEC]).
     * @param nowSec Optional wall-clock Unix timestamp override in seconds (primarily for deterministic tests).
     * @return Verified and parsed [AnonSessionWebhookEvent].
     * @throws AnonSessionException With status `401` (`"invalid_webhook_signature"`) on invalid signature,
     *   or status `400` (`"invalid_webhook_payload"` / `"unknown_webhook_event"`) on malformed or unsupported payloads.
     */
    public fun verifyWebhookRequest(
        headers: Map<String, List<String>>,
        rawBody: ByteArray,
        secret: String,
        toleranceSec: Long = DEFAULT_TOLERANCE_SEC,
        nowSec: Long? = null,
    ): AnonSessionWebhookEvent {
        val signature = firstHeaderIgnoreCase(headers, "X-AnonSession-Signature") ?: ""
        val eventType = firstHeaderIgnoreCase(headers, "X-AnonSession-Event") ?: ""
        val deliveryId = firstHeaderIgnoreCase(headers, "X-AnonSession-Delivery")

        val valid = verifyWebhookSignature(
            secret = secret,
            header = signature,
            rawBody = rawBody,
            toleranceSec = toleranceSec,
            nowSec = nowSec,
        )
        if (!valid) {
            throw AnonSessionException(
                status = 401,
                code = "invalid_webhook_signature",
                message = "X-AnonSession-Signature verification failed",
            )
        }

        val parsed = try {
            AnonJson.parseToJsonElement(rawBody.toString(Charsets.UTF_8)) as? JsonObject
                ?: throw AnonSessionException(400, "invalid_webhook_payload", "Webhook body must be a JSON object")
        } catch (e: AnonSessionException) {
            throw e
        } catch (e: Exception) {
            throw AnonSessionException(400, "invalid_webhook_payload", "Webhook body is not valid JSON", cause = e)
        }

        return when (WebhookEventType.fromWireName(eventType)) {
            WebhookEventType.PRINCIPAL_EXPIRED -> {
                val ids = (parsed["principal_ids"] as? JsonArray)
                    ?.mapNotNull { el -> (el as? JsonPrimitive)?.takeIf { it.isString }?.content }
                    ?: emptyList()
                PrincipalExpiredWebhookEvent(
                    deliveryId = deliveryId,
                    principalIds = ids,
                )
            }

            WebhookEventType.PRINCIPAL_PROMOTED, WebhookEventType.PRINCIPAL_MERGED -> {
                val principalId = (parsed["principal_id"] as? JsonPrimitive)?.takeIf { it.isString }?.contentOrNull
                val provider = (parsed["provider"] as? JsonPrimitive)?.takeIf { it.isString }?.contentOrNull
                val providerUserId = (parsed["provider_user_id"] as? JsonPrimitive)?.takeIf { it.isString }?.contentOrNull

                if (principalId.isNullOrEmpty() || provider.isNullOrEmpty() || providerUserId.isNullOrEmpty()) {
                    throw AnonSessionException(
                        status = 400,
                        code = "invalid_webhook_payload",
                        message = "Malformed $eventType webhook payload",
                    )
                }

                val contextJson = (parsed["context_json"] as? JsonPrimitive)?.takeIf { it.isString }?.content ?: "{}"
                val mergedFrom = (parsed["merged_from_principal_id"] as? JsonPrimitive)
                    ?.takeIf { it.isString }
                    ?.content
                    ?.takeIf { it.isNotEmpty() }
                val shouldWrite = (parsed["should_write_external_id"] as? JsonPrimitive)
                    ?.takeIf { !it.isString }
                    ?.booleanOrNull == true
                val idempotentReplay = (parsed["idempotent_replay"] as? JsonPrimitive)
                    ?.takeIf { !it.isString }
                    ?.booleanOrNull == true

                val isMerged = eventType == WebhookEventType.PRINCIPAL_MERGED.wireName
                val rawOutcome = ClaimOutcome(
                    outcome = if (isMerged) ClaimOutcomeKind.MERGED else ClaimOutcomeKind.PROMOTED,
                    principalId = principalId,
                    mergedFromPrincipalId = mergedFrom,
                    provider = provider,
                    providerUserId = providerUserId,
                    contextJson = contextJson,
                    shouldWriteExternalId = shouldWrite,
                    idempotentReplay = idempotentReplay,
                )

                if (isMerged) {
                    if (mergedFrom == null) {
                        throw AnonSessionException(
                            status = 400,
                            code = "invalid_webhook_payload",
                            message = "principal.merged payload missing merged_from_principal_id",
                        )
                    }
                    PrincipalMergedWebhookEvent(
                        deliveryId = deliveryId,
                        principalId = principalId,
                        mergedFromPrincipalId = mergedFrom,
                        provider = provider,
                        userId = providerUserId,
                        context = parseContextJson(contextJson),
                        raw = rawOutcome,
                    )
                } else {
                    PrincipalPromotedWebhookEvent(
                        deliveryId = deliveryId,
                        principalId = principalId,
                        provider = provider,
                        userId = providerUserId,
                        context = parseContextJson(contextJson),
                        shouldWriteExternalId = shouldWrite,
                        raw = rawOutcome,
                    )
                }
            }

            null -> throw AnonSessionException(
                status = 400,
                code = "unknown_webhook_event",
                message = "Unsupported X-AnonSession-Event header: ${eventType.ifEmpty { "(missing)" }}",
            )
        }
    }

    /**
     * Verifies an incoming webhook request with a UTF-8 string body and multi-value headers.
     *
     * @param headers Incoming HTTP request headers.
     * @param rawBody Exact raw request body string received over the wire.
     * @param secret Project webhook signing secret (`whsec_...`).
     * @param toleranceSec Maximum allowed timestamp drift in seconds (default: [DEFAULT_TOLERANCE_SEC]).
     * @param nowSec Optional wall-clock Unix timestamp override in seconds.
     * @return Verified [AnonSessionWebhookEvent].
     * @throws AnonSessionException On invalid signature or malformed payload.
     */
    public fun verifyWebhookRequest(
        headers: Map<String, List<String>>,
        rawBody: String,
        secret: String,
        toleranceSec: Long = DEFAULT_TOLERANCE_SEC,
        nowSec: Long? = null,
    ): AnonSessionWebhookEvent = verifyWebhookRequest(
        headers = headers,
        rawBody = rawBody.toByteArray(Charsets.UTF_8),
        secret = secret,
        toleranceSec = toleranceSec,
        nowSec = nowSec,
    )

    /**
     * Verifies an incoming webhook request with a UTF-8 string body and single-value headers.
     *
     * @param headers Incoming HTTP request headers (single-value map).
     * @param rawBody Exact raw request body string received over the wire.
     * @param secret Project webhook signing secret (`whsec_...`).
     * @param toleranceSec Maximum allowed timestamp drift in seconds (default: [DEFAULT_TOLERANCE_SEC]).
     * @param nowSec Optional wall-clock Unix timestamp override in seconds.
     * @return Verified [AnonSessionWebhookEvent].
     * @throws AnonSessionException On invalid signature or malformed payload.
     */
    @JvmName("verifyWebhookRequestSingleHeaders")
    public fun verifyWebhookRequest(
        headers: Map<String, String>,
        rawBody: String,
        secret: String,
        toleranceSec: Long = DEFAULT_TOLERANCE_SEC,
        nowSec: Long? = null,
    ): AnonSessionWebhookEvent = verifyWebhookRequest(
        headers = toMultiValueHeaders(headers),
        rawBody = rawBody.toByteArray(Charsets.UTF_8),
        secret = secret,
        toleranceSec = toleranceSec,
        nowSec = nowSec,
    )

    /**
     * Verifies an incoming webhook request and dispatches it to the matching [WebhookHandlers] callbacks.
     *
     * @param headers Incoming HTTP request headers.
     * @param rawBody Exact raw request body bytes received over the wire.
     * @param secret Project webhook signing secret (`whsec_...`).
     * @param handlers Typed event handler callbacks.
     * @param toleranceSec Maximum allowed timestamp drift in seconds (default: [DEFAULT_TOLERANCE_SEC]).
     * @param nowSec Optional wall-clock Unix timestamp override in seconds.
     * @return The verified [AnonSessionWebhookEvent] after handlers complete.
     * @throws AnonSessionException When signature verification fails or the payload is malformed.
     */
    public suspend fun handleWebhook(
        headers: Map<String, List<String>>,
        rawBody: ByteArray,
        secret: String,
        handlers: WebhookHandlers,
        toleranceSec: Long = DEFAULT_TOLERANCE_SEC,
        nowSec: Long? = null,
    ): AnonSessionWebhookEvent {
        val event = verifyWebhookRequest(
            headers = headers,
            rawBody = rawBody,
            secret = secret,
            toleranceSec = toleranceSec,
            nowSec = nowSec,
        )
        when (event) {
            is PrincipalPromotedWebhookEvent -> handlers.onPromoted?.invoke(event)
            is PrincipalMergedWebhookEvent -> handlers.onMerged?.invoke(event)
            is PrincipalExpiredWebhookEvent -> handlers.onExpired?.invoke(event)
        }
        handlers.onEvent?.invoke(event)
        return event
    }

    /**
     * Verifies an incoming webhook request with a UTF-8 string body and dispatches it to [WebhookHandlers].
     *
     * @param headers Incoming HTTP request headers.
     * @param rawBody Exact raw request body string received over the wire.
     * @param secret Project webhook signing secret (`whsec_...`).
     * @param handlers Typed event handler callbacks.
     * @param toleranceSec Maximum allowed timestamp drift in seconds (default: [DEFAULT_TOLERANCE_SEC]).
     * @param nowSec Optional wall-clock Unix timestamp override in seconds.
     * @return The verified [AnonSessionWebhookEvent] after handlers complete.
     * @throws AnonSessionException When signature verification fails or the payload is malformed.
     */
    public suspend fun handleWebhook(
        headers: Map<String, List<String>>,
        rawBody: String,
        secret: String,
        handlers: WebhookHandlers,
        toleranceSec: Long = DEFAULT_TOLERANCE_SEC,
        nowSec: Long? = null,
    ): AnonSessionWebhookEvent = handleWebhook(
        headers = headers,
        rawBody = rawBody.toByteArray(Charsets.UTF_8),
        secret = secret,
        handlers = handlers,
        toleranceSec = toleranceSec,
        nowSec = nowSec,
    )

    /**
     * Verifies an incoming webhook request with single-value headers and a UTF-8 string body and dispatches it.
     *
     * @param headers Incoming HTTP request headers (single-value map).
     * @param rawBody Exact raw request body string received over the wire.
     * @param secret Project webhook signing secret (`whsec_...`).
     * @param handlers Typed event handler callbacks.
     * @param toleranceSec Maximum allowed timestamp drift in seconds (default: [DEFAULT_TOLERANCE_SEC]).
     * @param nowSec Optional wall-clock Unix timestamp override in seconds.
     * @return The verified [AnonSessionWebhookEvent] after handlers complete.
     * @throws AnonSessionException When signature verification fails or the payload is malformed.
     */
    @JvmName("handleWebhookSingleHeaders")
    public suspend fun handleWebhook(
        headers: Map<String, String>,
        rawBody: String,
        secret: String,
        handlers: WebhookHandlers,
        toleranceSec: Long = DEFAULT_TOLERANCE_SEC,
        nowSec: Long? = null,
    ): AnonSessionWebhookEvent = handleWebhook(
        headers = toMultiValueHeaders(headers),
        rawBody = rawBody.toByteArray(Charsets.UTF_8),
        secret = secret,
        handlers = handlers,
        toleranceSec = toleranceSec,
        nowSec = nowSec,
    )
}

internal fun bytesToHex(bytes: ByteArray): String {
    val hexChars = "0123456789abcdef"
    val out = CharArray(bytes.size * 2)
    for (i in bytes.indices) {
        val v = bytes[i].toInt() and 0xFF
        out[i * 2] = hexChars[v ushr 4]
        out[i * 2 + 1] = hexChars[v and 0x0F]
    }
    return String(out)
}
