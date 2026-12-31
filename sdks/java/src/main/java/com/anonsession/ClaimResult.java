package com.anonsession;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Normalized result returned by {@link AnonSessionServer#claim}.
 *
 * @param outcome {@link ClaimOutcomeKind#PROMOTED} or {@link ClaimOutcomeKind#MERGED}.
 * @param principalId canonical surviving principal identifier ({@code prn_...}).
 * @param mergedFromPrincipalId guest principal identifier whose rows should be re-parented on merge, or {@code null}.
 * @param provider auth provider slug.
 * @param userId user identifier in your auth system.
 * @param context parsed server-controlled JSON context originally attached to the claimed principal.
 * @param shouldWriteExternalId {@code true} when the host app may persist {@code principalId} to the provider's {@code external_id}.
 * @param idempotentReplay {@code true} when this response is an idempotent replay of an already-completed claim.
 * @param clearCookieHeader {@code Set-Cookie} header clearing {@code as_refresh} on browser claims, or {@code null}.
 * @param raw underlying API {@link ClaimOutcome} payload.
 */
public record ClaimResult(
        ClaimOutcomeKind outcome,
        String principalId,
        String mergedFromPrincipalId,
        String provider,
        String userId,
        Map<String, Object> context,
        boolean shouldWriteExternalId,
        boolean idempotentReplay,
        String clearCookieHeader,
        ClaimOutcome raw) {

    /**
     * Compact constructor ensuring {@code context} is always a non-null unmodifiable map.
     */
    public ClaimResult {
        context = context == null
                ? Collections.emptyMap()
                : Collections.unmodifiableMap(new LinkedHashMap<>(context));
    }
}
