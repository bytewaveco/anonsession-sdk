package com.anonsession;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Verified anonymous session resolved locally from a Bearer JWT via cached JWKS.
 *
 * @param principalId stable canonical principal identifier ({@code prn_...}).
 * @param context server-controlled immutable context object embedded in the JWT ({@code ctx}).
 * @param expiresAt token expiration Unix timestamp in seconds.
 * @param claims full verified anonymous JWT claims.
 */
public record AnonymousSession(
        String principalId,
        Map<String, Object> context,
        long expiresAt,
        AnonJwtClaims claims) {

    /**
     * Compact constructor ensuring {@code context} is always a non-null unmodifiable map.
     */
    public AnonymousSession {
        context = context == null
                ? Collections.emptyMap()
                : Collections.unmodifiableMap(new LinkedHashMap<>(context));
    }
}
