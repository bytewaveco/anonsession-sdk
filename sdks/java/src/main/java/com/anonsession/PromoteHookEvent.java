package com.anonsession;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Event payload passed to the {@code onPromote} hook of {@link AnonSessionServer} when a new
 * account adopts a guest principal.
 *
 * @param principalId canonical principal identifier promoted onto the new account ({@code prn_...}).
 * @param provider provider slug supplied during the claim.
 * @param userId user identifier in your auth system.
 * @param context server-controlled JSON context originally attached to the anonymous principal.
 * @param shouldWriteExternalId {@code true} when the host app may persist {@code principalId} to the provider's {@code external_id}.
 * @param outcome full {@link ClaimOutcome} returned by AnonSession.
 */
public record PromoteHookEvent(
        String principalId,
        String provider,
        String userId,
        Map<String, Object> context,
        boolean shouldWriteExternalId,
        ClaimOutcome outcome) {

    /**
     * Compact constructor ensuring {@code context} is always a non-null unmodifiable map.
     */
    public PromoteHookEvent {
        context = context == null
                ? Collections.emptyMap()
                : Collections.unmodifiableMap(new LinkedHashMap<>(context));
    }
}
