package com.anonsession;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import com.fasterxml.jackson.annotation.JsonProperty;

/**
 * Single public key entry inside a JWKS document (supports RFC 7517 EC/RSA and RFC 9964 ML-DSA AKP
 * keys).
 *
 * @param kty key type ({@code "EC"}, {@code "RSA"}, or RFC 9964 {@code "AKP"} for ML-DSA).
 * @param kid key identifier matched against the JWT header {@code kid}.
 * @param alg intended signing algorithm ({@code "ES256"}, {@code "RS256"}, {@code "ML-DSA-44"}, {@code "ML-DSA-65"}).
 * @param use intended key use (typically {@code "sig"}).
 * @param crv elliptic curve name for EC keys (for example {@code "P-256"}).
 * @param x base64url-encoded EC {@code x} coordinate.
 * @param y base64url-encoded EC {@code y} coordinate.
 * @param n base64url-encoded RSA modulus.
 * @param e base64url-encoded RSA public exponent.
 * @param pub base64url-encoded RFC 9964 AKP raw public key for {@code ML-DSA-44} or {@code ML-DSA-65}.
 */
@JsonIgnoreProperties(ignoreUnknown = true)
public record JwkKey(
        @JsonProperty("kty") String kty,
        @JsonProperty("kid") String kid,
        @JsonProperty("alg") String alg,
        @JsonProperty("use") String use,
        @JsonProperty("crv") String crv,
        @JsonProperty("x") String x,
        @JsonProperty("y") String y,
        @JsonProperty("n") String n,
        @JsonProperty("e") String e,
        @JsonProperty("pub") String pub) {
}
