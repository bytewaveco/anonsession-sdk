package com.anonsession;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Event payload passed to the {@code onMerge} hook of {@link AnonSessionServer} when a guest
 * principal merges into an existing account.
 *
 * @param fromPrincipalId guest principal identifier whose rows should be re-parented ({@code prn_...}).
 * @param toPrincipalId existing account's canonical surviving principal identifier ({@code prn_...}).
 * @param provider provider slug supplied during the claim.
 * @param userId user identifier in your auth system.
 * @param context server-controlled JSON context originally attached to the merged guest principal.
 * @param outcome full {@link ClaimOutcome} returned by AnonSession.
 */
public record MergeHookEvent(
        String fromPrincipalId,
        String toPrincipalId,
        String provider,
        String userId,
        Map<String, Object> context,
        ClaimOutcome outcome) {

    /**
     * Compact constructor ensuring {@code context} is always a non-null unmodifiable map.
     */
    public MergeHookEvent {
        context = context == null
                ? Collections.emptyMap()
                : Collections.unmodifiableMap(new LinkedHashMap<>(context));
    }
}
