package com.anonsession;

import java.util.Collections;
import java.util.List;

/**
 * Unverified JWT routing fields decoded strictly before cryptographic verification.
 *
 * <p>Never trust returned values for authorization decisions; always verify cryptographically via
 * {@link JwksVerifier#verify}.
 *
 * @param iss unverified {@code iss} claim, or {@code null} when absent.
 * @param aud unverified {@code aud} claim normalized to an unmodifiable list (empty when absent).
 * @param anon unverified {@code anon} claim, or {@code null} when absent.
 */
public record UnverifiedJwtPeek(
        String iss,
        List<String> aud,
        Boolean anon) {

    /**
     * Compact constructor ensuring {@code aud} is always a non-null unmodifiable list.
     */
    public UnverifiedJwtPeek {
        aud = aud == null ? Collections.emptyList() : List.copyOf(aud);
    }
}
