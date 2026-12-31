package com.anonsession;

import org.bouncycastle.pqc.crypto.mldsa.MLDSAParameters;
import org.bouncycastle.pqc.crypto.mldsa.MLDSAPublicKeyParameters;
import org.bouncycastle.pqc.crypto.mldsa.MLDSASigner;

/**
 * Isolated pure-Java FIPS 204 ML-DSA-44 and ML-DSA-65 verification helper backed by Bouncy Castle.
 *
 * <p>Kept in a separate class so {@link JwksVerifier} can still load and verify ES256/RS256 tokens
 * even if Bouncy Castle is excluded at runtime, throwing {@code pqc_runtime_unsupported} only when
 * an ML-DSA token is verified without a custom {@link AlgorithmVerifier}.
 */
final class MlDsaSupport {

    static final int ML_DSA_44_PUB_BYTES = 1312;
    static final int ML_DSA_65_PUB_BYTES = 1952;

    private MlDsaSupport() {
    }

    static boolean verify(String alg, byte[] rawPublicKey, byte[] signingInput, byte[] signature) {
        MLDSAParameters params;
        int expectedKeyLen;
        if ("ML-DSA-44".equals(alg)) {
            params = MLDSAParameters.ml_dsa_44;
            expectedKeyLen = ML_DSA_44_PUB_BYTES;
        } else if ("ML-DSA-65".equals(alg)) {
            params = MLDSAParameters.ml_dsa_65;
            expectedKeyLen = ML_DSA_65_PUB_BYTES;
        } else {
            return false;
        }

        if (rawPublicKey == null || rawPublicKey.length != expectedKeyLen
                || signature == null || signature.length == 0) {
            return false;
        }

        try {
            MLDSAPublicKeyParameters pubParams = new MLDSAPublicKeyParameters(params, rawPublicKey);
            MLDSASigner verifier = new MLDSASigner();
            verifier.init(false, pubParams);
            verifier.update(signingInput, 0, signingInput.length);
            return verifier.verifySignature(signature);
        } catch (RuntimeException e) {
            return false;
        }
    }
}
