package com.anonsession;

/**
 * Unified session returned by {@link AnonSessionServer#resolve} and
 * {@link AnonSessionServer#resolveHeaders}.
 *
 * <p>Exactly one of {@code anonymous} or {@code authenticated} is non-null, matching {@code kind}.
 *
 * @param kind {@link SessionKind#ANONYMOUS} or {@link SessionKind#AUTHENTICATED}.
 * @param principalId canonical surviving principal identifier for either session kind.
 * @param isAnonymous {@code true} when {@code kind == SessionKind.ANONYMOUS}.
 * @param anonymous populated when {@code kind == SessionKind.ANONYMOUS}, otherwise {@code null}.
 * @param authenticated populated when {@code kind == SessionKind.AUTHENTICATED}, otherwise {@code null}.
 */
public record AppSession(
        SessionKind kind,
        String principalId,
        boolean isAnonymous,
        AnonymousSession anonymous,
        AuthenticatedSession authenticated) {

    /**
     * Wraps an {@link AnonymousSession} in an {@link AppSession}.
     *
     * @param session verified anonymous session.
     * @return unified anonymous {@link AppSession}.
     */
    public static AppSession ofAnonymous(AnonymousSession session) {
        return new AppSession(SessionKind.ANONYMOUS, session.principalId(), true, session, null);
    }

    /**
     * Wraps an {@link AuthenticatedSession} in an {@link AppSession}.
     *
     * @param session resolved authenticated session.
     * @return unified authenticated {@link AppSession}.
     */
    public static AppSession ofAuthenticated(AuthenticatedSession session) {
        return new AppSession(SessionKind.AUTHENTICATED, session.principalId(), false, null, session);
    }
}
