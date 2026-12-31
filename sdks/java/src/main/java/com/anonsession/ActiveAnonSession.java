package com.anonsession;

/**
 * Active anonymous session credentials returned by {@link AnonSessionClient#ensureSession}.
 *
 * @param principalId stable canonical principal identifier ({@code prn_...}).
 * @param accessToken short-lived signed Bearer JWT.
 * @param expiresAt access token expiry Unix timestamp in seconds.
 */
public record ActiveAnonSession(
        String principalId,
        String accessToken,
        long expiresAt) {
}
