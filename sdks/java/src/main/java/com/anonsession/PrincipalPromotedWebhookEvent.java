package com.anonsession;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Verified {@code principal.promoted} webhook event emitted when a new account adopts a guest
 * principal.
 *
 * @param deliveryId unique delivery identifier from {@code X-AnonSession-Delivery} ({@code evt_...}), or {@code null}.
 * @param principalId canonical promoted principal identifier ({@code prn_...}).
 * @param provider auth provider slug.
 * @param userId upstream provider user identifier.
 * @param context parsed server-controlled JSON context attached to the promoted principal.
 * @param shouldWriteExternalId {@code true} when the host app may persist {@code principalId} to the provider's {@code external_id}.
 * @param raw underlying {@link ClaimOutcome} payload delivered by AnonSession.
 */
public record PrincipalPromotedWebhookEvent(
        String deliveryId,
        String principalId,
        String provider,
        String userId,
        Map<String, Object> context,
        boolean shouldWriteExternalId,
        ClaimOutcome raw) {

    /**
     * Compact constructor ensuring {@code context} is always a non-null unmodifiable map.
     */
    public PrincipalPromotedWebhookEvent {
        context = context == null
                ? Collections.emptyMap()
                : Collections.unmodifiableMap(new LinkedHashMap<>(context));
    }
}
