package com.anonsession;

/**
 * Pairs a server-minted {@link MintSessionResponse} with any {@code Set-Cookie} header returned by
 * AnonSession.
 *
 * @param session minted session credentials.
 * @param setCookie {@code Set-Cookie} header returned by AnonSession (for example in cookie transport), or {@code null}.
 */
public record MintedSession(
        MintSessionResponse session,
        String setCookie) {
}
