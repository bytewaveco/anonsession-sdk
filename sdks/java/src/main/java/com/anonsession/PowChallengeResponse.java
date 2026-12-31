package com.anonsession;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import com.fasterxml.jackson.annotation.JsonProperty;

/**
 * Stateless SHA-256 Proof-of-Work challenge returned by {@code POST /v1/challenges/pow}.
 *
 * @param challenge HMAC-signed challenge string bound to project, difficulty, and expiry.
 * @param difficulty required number of leading zero bits in {@code SHA-256("<challenge>:<nonce>")}.
 * @param algorithm Proof-of-Work algorithm identifier ({@code "sha256-leading-zero-bits"}).
 * @param expiresAt Unix timestamp (seconds) after which this challenge expires.
 */
@JsonIgnoreProperties(ignoreUnknown = true)
public record PowChallengeResponse(
        @JsonProperty("challenge") String challenge,
        @JsonProperty("difficulty") int difficulty,
        @JsonProperty("algorithm") String algorithm,
        @JsonProperty("expires_at") long expiresAt) {
}
