package com.anonsession;

import com.fasterxml.jackson.annotation.JsonCreator;
import com.fasterxml.jackson.annotation.JsonValue;

/**
 * JWT signing algorithm supported by AnonSession JWKS verification and key rotation.
 */
public enum SigningAlg {

    /**
     * ECDSA over NIST P-256 with SHA-256.
     */
    ES256("ES256"),

    /**
     * Post-quantum FIPS 204 ML-DSA-44 (RFC 9964).
     */
    ML_DSA_44("ML-DSA-44"),

    /**
     * Post-quantum FIPS 204 ML-DSA-65 (RFC 9964).
     */
    ML_DSA_65("ML-DSA-65"),

    /**
     * RSASSA-PKCS1-v1_5 with SHA-256.
     */
    RS256("RS256");

    private final String value;

    SigningAlg(String value) {
        this.value = value;
    }

    /**
     * Returns the JWS wire algorithm identifier string.
     *
     * @return algorithm identifier (for example {@code "ES256"} or {@code "ML-DSA-44"}).
     */
    @JsonValue
    public String getValue() {
        return value;
    }

    /**
     * Parses a JWS wire algorithm identifier into a {@link SigningAlg}.
     *
     * @param value wire algorithm identifier string.
     * @return matching {@link SigningAlg}.
     * @throws IllegalArgumentException when {@code value} is not a supported signing algorithm.
     */
    @JsonCreator
    public static SigningAlg fromValue(String value) {
        for (SigningAlg alg : values()) {
            if (alg.value.equals(value)) {
                return alg;
            }
        }
        throw new IllegalArgumentException("Unsupported signing algorithm: " + value);
    }
}
