package com.anonsession;

/**
 * Authenticated user session paired with its canonical AnonSession {@code principalId}.
 *
 * @param principalId canonical surviving principal identifier ({@code prn_...} when linked, or {@code userId} when unlinked).
 * @param principalLinked {@code true} when {@code principalId} resolved to a linked AnonSession {@code prn_...} principal.
 * @param provider provider slug supplied by your auth system.
 * @param userId user identifier supplied by your auth system.
 * @param orgId active organization identifier, or {@code null}.
 * @param email user email address, or {@code null}.
 */
public record AuthenticatedSession(
        String principalId,
        boolean principalLinked,
        String provider,
        String userId,
        String orgId,
        String email) {
}
