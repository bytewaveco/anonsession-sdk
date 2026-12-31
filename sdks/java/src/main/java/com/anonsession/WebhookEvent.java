package com.anonsession;

/**
 * Unified verified webhook event returned by {@link Webhooks#verifyWebhookRequest} and
 * {@link Webhooks#handleWebhook}.
 *
 * <p>Exactly one of {@code promoted}, {@code merged}, or {@code expired} is non-null, matching
 * {@code type}.
 *
 * @param type verified event type ({@code principal.promoted}, {@code principal.merged}, or {@code principal.expired}).
 * @param deliveryId delivery identifier from {@code X-AnonSession-Delivery}, or {@code null}.
 * @param promoted populated when {@code type == WebhookEventType.PRINCIPAL_PROMOTED}, otherwise {@code null}.
 * @param merged populated when {@code type == WebhookEventType.PRINCIPAL_MERGED}, otherwise {@code null}.
 * @param expired populated when {@code type == WebhookEventType.PRINCIPAL_EXPIRED}, otherwise {@code null}.
 */
public record WebhookEvent(
        WebhookEventType type,
        String deliveryId,
        PrincipalPromotedWebhookEvent promoted,
        PrincipalMergedWebhookEvent merged,
        PrincipalExpiredWebhookEvent expired) {
}
