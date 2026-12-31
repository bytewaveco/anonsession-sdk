package com.anonsession;

/**
 * Pluggable JWS signature verification callback used to override or extend {@link JwksVerifier}.
 */
@FunctionalInterface
public interface AlgorithmVerifier {

    /**
     * Verifies a JWS signature over {@code signingInput} using the resolved {@link JwkKey}.
     *
     * @param alg JWS algorithm identifier from the validated JWT header (for example {@code "ES256"} or {@code "ML-DSA-44"}).
     * @param jwk matched public key from the project's JWKS document.
     * @param signingInput UTF-8 bytes of {@code "<base64url(header)>.<base64url(payload)>"}.
     * @param signature raw decoded signature bytes.
     * @return {@code true} if the signature is cryptographically valid.
     * @throws AnonSessionException if the algorithm is unsupported or verification fails with a protocol error.
     */
    boolean verify(String alg, JwkKey jwk, byte[] signingInput, byte[] signature);
}
