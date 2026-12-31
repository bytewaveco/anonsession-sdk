package com.anonsession;

/**
 * Active PKCE cross-context handoff returned by {@link AnonSessionClient#startHandoff}.
 *
 * @param handoffId handoff ticket identifier ({@code clm_...}).
 * @param claimCode human-enterable claim code ({@code XXXX-YYYY}) for browser confirmation.
 * @param handoffSecret high-entropy client-side PKCE secret retained locally for polling.
 * @param expiresAt handoff expiry Unix timestamp in seconds.
 */
public record ActiveHandoff(
        String handoffId,
        String claimCode,
        String handoffSecret,
        long expiresAt) {
}
