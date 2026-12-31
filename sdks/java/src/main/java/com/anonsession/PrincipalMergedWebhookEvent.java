package com.anonsession;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Verified {@code principal.merged} webhook event emitted when a guest principal merges into an
 * existing account.
 *
 * @param deliveryId unique delivery identifier from {@code X-AnonSession-Delivery} ({@code evt_...}), or {@code null}.
 * @param principalId surviving canonical principal identifier ({@code prn_...}).
 * @param mergedFromPrincipalId guest principal identifier whose rows should be re-parented ({@code prn_...}).
 * @param provider auth provider slug.
 * @param userId upstream provider user identifier.
 * @param context parsed server-controlled JSON context attached to the merged guest principal.
 * @param raw underlying {@link ClaimOutcome} payload delivered by AnonSession.
 */
public record PrincipalMergedWebhookEvent(
        String deliveryId,
        String principalId,
        String mergedFromPrincipalId,
        String provider,
        String userId,
        Map<String, Object> context,
        ClaimOutcome raw) {

    /**
     * Compact constructor ensuring {@code context} is always a non-null unmodifiable map.
     */
    public PrincipalMergedWebhookEvent {
        context = context == null
                ? Collections.emptyMap()
                : Collections.unmodifiableMap(new LinkedHashMap<>(context));
    }
}
