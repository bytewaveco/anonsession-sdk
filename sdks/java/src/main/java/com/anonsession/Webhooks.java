package com.anonsession;

import com.fasterxml.jackson.databind.JsonNode;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.function.Consumer;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/**
 * Webhook signature verification and typed event dispatch utilities for AnonSession webhooks
 * ({@code X-AnonSession-Signature}, {@code X-AnonSession-Event}, {@code X-AnonSession-Delivery}).
 */
public final class Webhooks {

    /**
     * Default allowed webhook timestamp replay tolerance in seconds ({@code 300}).
     */
    public static final long DEFAULT_TOLERANCE_SECONDS = 300L;

    private static final char[] HEX_CHARS = "0123456789abcdef".toCharArray();

    private Webhooks() {
    }

    /**
     * Options controlling webhook verification replay windows and deterministic test clocks.
     *
     * @param secret project webhook signing secret ({@code whsec_...}).
     * @param toleranceSeconds maximum allowed timestamp drift in seconds (defaults to {@value #DEFAULT_TOLERANCE_SECONDS} when {@code null}).
     * @param nowSeconds optional Unix timestamp override in seconds for deterministic tests, or {@code null} to use wall clock.
     */
    public record VerifyWebhookOptions(
            String secret,
            Long toleranceSeconds,
            Long nowSeconds) {

        /**
         * Creates verification options using the default 300-second replay window and system clock.
         *
         * @param secret project webhook signing secret ({@code whsec_...}).
         * @return configured {@link VerifyWebhookOptions}.
         */
        public static VerifyWebhookOptions of(String secret) {
            return new VerifyWebhookOptions(secret, null, null);
        }
    }

    /**
     * Optional typed callbacks dispatched by {@link #handleWebhook}.
     */
    public static final class WebhookHandlers {
        private final Consumer<PrincipalPromotedWebhookEvent> onPromoted;
        private final Consumer<PrincipalMergedWebhookEvent> onMerged;
        private final Consumer<PrincipalExpiredWebhookEvent> onExpired;
        private final Consumer<WebhookEvent> onEvent;

        private WebhookHandlers(Builder builder) {
            this.onPromoted = builder.onPromoted;
            this.onMerged = builder.onMerged;
            this.onExpired = builder.onExpired;
            this.onEvent = builder.onEvent;
        }

        /**
         * Creates a new builder for {@link WebhookHandlers}.
         *
         * @return new builder instance.
         */
        public static Builder builder() {
            return new Builder();
        }

        /**
         * Returns the {@code principal.promoted} handler, or {@code null}.
         *
         * @return promoted event consumer, or {@code null}.
         */
        public Consumer<PrincipalPromotedWebhookEvent> getOnPromoted() {
            return onPromoted;
        }

        /**
         * Returns the {@code principal.merged} handler, or {@code null}.
         *
         * @return merged event consumer, or {@code null}.
         */
        public Consumer<PrincipalMergedWebhookEvent> getOnMerged() {
            return onMerged;
        }

        /**
         * Returns the {@code principal.expired} handler, or {@code null}.
         *
         * @return expired event consumer, or {@code null}.
         */
        public Consumer<PrincipalExpiredWebhookEvent> getOnExpired() {
            return onExpired;
        }

        /**
         * Returns the catch-all event handler, or {@code null}.
         *
         * @return catch-all event consumer, or {@code null}.
         */
        public Consumer<WebhookEvent> getOnEvent() {
            return onEvent;
        }

        /**
         * Builder for {@link WebhookHandlers}.
         */
        public static final class Builder {
            private Consumer<PrincipalPromotedWebhookEvent> onPromoted;
            private Consumer<PrincipalMergedWebhookEvent> onMerged;
            private Consumer<PrincipalExpiredWebhookEvent> onExpired;
            private Consumer<WebhookEvent> onEvent;

            private Builder() {
            }

            /**
             * Sets the callback invoked for {@code principal.promoted} events.
             *
             * @param onPromoted promoted event handler.
             * @return this builder.
             */
            public Builder onPromoted(Consumer<PrincipalPromotedWebhookEvent> onPromoted) {
                this.onPromoted = onPromoted;
                return this;
            }

            /**
             * Sets the callback invoked for {@code principal.merged} events.
             *
             * @param onMerged merged event handler.
             * @return this builder.
             */
            public Builder onMerged(Consumer<PrincipalMergedWebhookEvent> onMerged) {
                this.onMerged = onMerged;
                return this;
            }

            /**
             * Sets the callback invoked for {@code principal.expired} events.
             *
             * @param onExpired expired event handler.
             * @return this builder.
             */
            public Builder onExpired(Consumer<PrincipalExpiredWebhookEvent> onExpired) {
                this.onExpired = onExpired;
                return this;
            }

            /**
             * Sets the catch-all callback invoked for every verified webhook event after any
             * specific handler completes.
             *
             * @param onEvent catch-all event handler.
             * @return this builder.
             */
            public Builder onEvent(Consumer<WebhookEvent> onEvent) {
                this.onEvent = onEvent;
                return this;
            }

            /**
             * Builds an immutable {@link WebhookHandlers} instance.
             *
             * @return configured {@link WebhookHandlers}.
             */
            public WebhookHandlers build() {
                return new WebhookHandlers(this);
            }
        }
    }

    /**
     * Verifies an {@code X-AnonSession-Signature: t=<unix>,v1=<hex>} header using constant-time
     * HMAC-SHA256 over {@code "<t>.<rawBody>"} with default 300-second replay window.
     *
     * @param secret project webhook signing secret ({@code whsec_...}).
     * @param header raw value of the incoming {@code X-AnonSession-Signature} header.
     * @param rawBody exact raw request body bytes received over the wire.
     * @return {@code true} if the timestamp is within tolerance and the HMAC-SHA256 signature matches.
     */
    public static boolean verifyWebhookSignature(String secret, String header, byte[] rawBody) {
        return verifyWebhookSignature(secret, header, rawBody, DEFAULT_TOLERANCE_SECONDS, null);
    }

    /**
     * Verifies an {@code X-AnonSession-Signature: t=<unix>,v1=<hex>} header using constant-time
     * HMAC-SHA256 over {@code "<t>.<rawBody>"}.
     *
     * @param secret project webhook signing secret ({@code whsec_...}).
     * @param header raw value of the incoming {@code X-AnonSession-Signature} header.
     * @param rawBody exact raw request body bytes received over the wire.
     * @param toleranceSeconds maximum permitted clock drift in seconds.
     * @param nowSeconds optional Unix timestamp override in seconds, or {@code null} for system clock.
     * @return {@code true} if the timestamp is within tolerance and the HMAC-SHA256 signature matches.
     */
    public static boolean verifyWebhookSignature(
            String secret,
            String header,
            byte[] rawBody,
            long toleranceSeconds,
            Long nowSeconds) {
        if (secret == null || secret.isEmpty() || header == null || header.isEmpty() || rawBody == null) {
            return false;
        }
        long now = nowSeconds != null ? nowSeconds : Instant.now().getEpochSecond();

        Long timestamp = null;
        String sigHex = null;
        for (String part : header.split(",")) {
            String trimmed = part.trim();
            if (trimmed.startsWith("t=")) {
                try {
                    timestamp = Long.parseLong(trimmed.substring(2));
                } catch (NumberFormatException ignored) {
                    // ignore malformed timestamp part
                }
            } else if (trimmed.startsWith("v1=")) {
                sigHex = trimmed.substring(3);
            }
        }

        if (timestamp == null || sigHex == null || sigHex.isEmpty()) {
            return false;
        }
        if (!AnonSessionPolicy.isWebhookTimestampValid(timestamp, now, toleranceSeconds)) {
            return false;
        }

        byte[] expectedHex = computeSignatureHex(secret, timestamp, rawBody).getBytes(StandardCharsets.US_ASCII);
        byte[] actualHex = sigHex.toLowerCase(Locale.ROOT).getBytes(StandardCharsets.US_ASCII);
        return MessageDigest.isEqual(expectedHex, actualHex);
    }

    /**
     * Computes the lowercase hex HMAC-SHA256 signature for {@code "<timestamp>.<rawBody>"}.
     *
     * @param secret project webhook signing secret ({@code whsec_...}).
     * @param timestamp Unix timestamp in seconds.
     * @param rawBody raw request body bytes.
     * @return lowercase hex HMAC-SHA256 digest.
     */
    public static String computeSignatureHex(String secret, long timestamp, byte[] rawBody) {
        Objects.requireNonNull(secret, "secret");
        Objects.requireNonNull(rawBody, "rawBody");
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(secret.getBytes(StandardCharsets.UTF_8), "HmacSHA256"));
            mac.update(Long.toString(timestamp).getBytes(StandardCharsets.US_ASCII));
            mac.update((byte) '.');
            mac.update(rawBody);
            return bytesToHex(mac.doFinal());
        } catch (GeneralSecurityException e) {
            throw new AnonSessionException(500, "crypto_unavailable", "HmacSHA256 unavailable", e);
        }
    }

    /**
     * Verifies an incoming webhook request's signature, headers, and JSON body and returns the
     * strongly typed {@link WebhookEvent}.
     *
     * @param headers incoming HTTP headers (case-insensitive lookup for {@code X-AnonSession-Signature}, {@code X-AnonSession-Event}, and {@code X-AnonSession-Delivery}).
     * @param rawBody exact raw request body bytes received over the wire.
     * @param options signing secret and optional replay-window configuration.
     * @return verified and parsed {@link WebhookEvent}.
     * @throws AnonSessionException with status {@code 401} on invalid signature or {@code 400} on malformed/unknown event payload.
     */
    public static WebhookEvent verifyWebhookRequest(
            Map<String, List<String>> headers,
            byte[] rawBody,
            VerifyWebhookOptions options) {
        Objects.requireNonNull(options, "options");
        String signature = AnonHttpClient.firstHeaderValue(headers, "x-anonsession-signature");
        String eventTypeHeader = AnonHttpClient.firstHeaderValue(headers, "x-anonsession-event");
        String deliveryId = AnonHttpClient.firstHeaderValue(headers, "x-anonsession-delivery");

        long tolerance = options.toleranceSeconds() != null
                ? options.toleranceSeconds()
                : DEFAULT_TOLERANCE_SECONDS;

        boolean valid = verifyWebhookSignature(
                options.secret(),
                signature,
                rawBody,
                tolerance,
                options.nowSeconds());
        if (!valid) {
            throw new AnonSessionException(
                    401,
                    "invalid_webhook_signature",
                    "X-AnonSession-Signature verification failed");
        }

        JsonNode root;
        try {
            root = JsonSupport.MAPPER.readTree(rawBody);
        } catch (IOException e) {
            throw new AnonSessionException(
                    400,
                    "invalid_webhook_payload",
                    "Webhook body is not valid JSON",
                    e);
        }
        if (root == null || !root.isObject()) {
            throw new AnonSessionException(
                    400,
                    "invalid_webhook_payload",
                    "Webhook body must be a JSON object");
        }

        WebhookEventType eventType = WebhookEventType.fromValueOrNull(eventTypeHeader);
        if (eventType == null) {
            String label = (eventTypeHeader == null || eventTypeHeader.isEmpty())
                    ? "(missing)"
                    : eventTypeHeader;
            throw new AnonSessionException(
                    400,
                    "unknown_webhook_event",
                    "Unsupported X-AnonSession-Event header: " + label);
        }

        if (eventType == WebhookEventType.PRINCIPAL_EXPIRED) {
            List<String> ids = new ArrayList<>();
            JsonNode rawIds = root.get("principal_ids");
            if (rawIds != null && rawIds.isArray()) {
                for (JsonNode item : rawIds) {
                    if (item.isTextual()) {
                        ids.add(item.asText());
                    }
                }
            }
            PrincipalExpiredWebhookEvent expired = new PrincipalExpiredWebhookEvent(deliveryId, ids);
            return new WebhookEvent(WebhookEventType.PRINCIPAL_EXPIRED, deliveryId, null, null, expired);
        }

        String principalId = readTextOrNull(root, "principal_id");
        String provider = readTextOrNull(root, "provider");
        String providerUserId = readTextOrNull(root, "provider_user_id");
        if (principalId == null || principalId.isEmpty()
                || provider == null || provider.isEmpty()
                || providerUserId == null || providerUserId.isEmpty()) {
            throw new AnonSessionException(
                    400,
                    "invalid_webhook_payload",
                    "Malformed " + eventType.getValue() + " webhook payload");
        }

        String contextJson = readTextOrNull(root, "context_json");
        if (contextJson == null) {
            contextJson = "{}";
        }
        String mergedFrom = readTextOrNull(root, "merged_from_principal_id");
        if (mergedFrom != null && mergedFrom.isEmpty()) {
            mergedFrom = null;
        }
        boolean shouldWriteExternalId = root.has("should_write_external_id")
                && root.get("should_write_external_id").isBoolean()
                && root.get("should_write_external_id").asBoolean();
        boolean idempotentReplay = root.has("idempotent_replay")
                && root.get("idempotent_replay").isBoolean()
                && root.get("idempotent_replay").asBoolean();

        ClaimOutcomeKind kind = eventType == WebhookEventType.PRINCIPAL_MERGED
                ? ClaimOutcomeKind.MERGED
                : ClaimOutcomeKind.PROMOTED;
        ClaimOutcome rawOutcome = new ClaimOutcome(
                kind,
                principalId,
                mergedFrom,
                provider,
                providerUserId,
                contextJson,
                shouldWriteExternalId,
                idempotentReplay);
        Map<String, Object> parsedContext = JsonSupport.parseContextJson(contextJson);

        if (eventType == WebhookEventType.PRINCIPAL_MERGED) {
            if (mergedFrom == null) {
                throw new AnonSessionException(
                        400,
                        "invalid_webhook_payload",
                        "principal.merged payload missing merged_from_principal_id");
            }
            PrincipalMergedWebhookEvent merged = new PrincipalMergedWebhookEvent(
                    deliveryId,
                    principalId,
                    mergedFrom,
                    provider,
                    providerUserId,
                    parsedContext,
                    rawOutcome);
            return new WebhookEvent(WebhookEventType.PRINCIPAL_MERGED, deliveryId, null, merged, null);
        }

        PrincipalPromotedWebhookEvent promoted = new PrincipalPromotedWebhookEvent(
                deliveryId,
                principalId,
                provider,
                providerUserId,
                parsedContext,
                shouldWriteExternalId,
                rawOutcome);
        return new WebhookEvent(WebhookEventType.PRINCIPAL_PROMOTED, deliveryId, promoted, null, null);
    }

    /**
     * Verifies an incoming webhook request and dispatches it to any configured {@link WebhookHandlers}.
     *
     * @param headers incoming HTTP headers.
     * @param rawBody exact raw request body bytes received over the wire.
     * @param options signing secret and optional replay-window configuration.
     * @param handlers optional typed event callbacks, or {@code null}.
     * @return verified {@link WebhookEvent} after handlers complete.
     * @throws AnonSessionException when signature verification fails or the payload is malformed.
     */
    public static WebhookEvent handleWebhook(
            Map<String, List<String>> headers,
            byte[] rawBody,
            VerifyWebhookOptions options,
            WebhookHandlers handlers) {
        WebhookEvent event = verifyWebhookRequest(headers, rawBody, options);
        if (handlers != null) {
            switch (event.type()) {
                case PRINCIPAL_PROMOTED -> {
                    if (handlers.getOnPromoted() != null) {
                        handlers.getOnPromoted().accept(event.promoted());
                    }
                }
                case PRINCIPAL_MERGED -> {
                    if (handlers.getOnMerged() != null) {
                        handlers.getOnMerged().accept(event.merged());
                    }
                }
                case PRINCIPAL_EXPIRED -> {
                    if (handlers.getOnExpired() != null) {
                        handlers.getOnExpired().accept(event.expired());
                    }
                }
            }
            if (handlers.getOnEvent() != null) {
                handlers.getOnEvent().accept(event);
            }
        }
        return event;
    }

    private static String readTextOrNull(JsonNode node, String field) {
        JsonNode child = node.get(field);
        return (child != null && child.isTextual()) ? child.asText() : null;
    }

    static String bytesToHex(byte[] bytes) {
        char[] out = new char[bytes.length * 2];
        for (int i = 0; i < bytes.length; i++) {
            int v = bytes[i] & 0xFF;
            out[i * 2] = HEX_CHARS[v >>> 4];
            out[i * 2 + 1] = HEX_CHARS[v & 0x0F];
        }
        return new String(out);
    }
}
