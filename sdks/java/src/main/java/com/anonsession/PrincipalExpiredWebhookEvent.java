package com.anonsession;

import java.util.Collections;
import java.util.List;

/**
 * Verified {@code principal.expired} webhook event emitted when unclaimed anonymous principals pass
 * their TTL.
 *
 * @param deliveryId unique delivery identifier from {@code X-AnonSession-Delivery} ({@code evt_...}), or {@code null}.
 * @param principalIds expired anonymous principal identifiers ({@code prn_...}) eligible for cleanup.
 */
public record PrincipalExpiredWebhookEvent(
        String deliveryId,
        List<String> principalIds) {

    /**
     * Compact constructor ensuring {@code principalIds} is always a non-null unmodifiable list.
     */
    public PrincipalExpiredWebhookEvent {
        principalIds = principalIds == null ? Collections.emptyList() : List.copyOf(principalIds);
    }
}
