package com.anonsession;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Objects;
import java.util.function.BooleanSupplier;

/**
 * Stateless SHA-256 leading-zero-bit Proof-of-Work utilities matching the AnonSession
 * {@code sha256-leading-zero-bits} challenge specification.
 */
public final class ProofOfWork {

    /**
     * Default safety cap on Proof-of-Work hash iterations ({@code 10_000_000}).
     */
    public static final long DEFAULT_MAX_ITERATIONS = 10_000_000L;

    private ProofOfWork() {
    }

    /**
     * Counts the number of consecutive leading zero bits from the most-significant bit of a digest.
     *
     * @param digest raw digest bytes (typically a 32-byte SHA-256 output).
     * @return consecutive leading zero bit count.
     */
    public static int countLeadingZeroBits(byte[] digest) {
        Objects.requireNonNull(digest, "digest");
        int bits = 0;
        for (byte b : digest) {
            if (b == 0) {
                bits += 8;
            } else {
                return bits + AnonSessionPolicy.leadingZeroBitsByte(b);
            }
        }
        return bits;
    }

    /**
     * Solves a stateless SHA-256 Proof-of-Work challenge using default iteration cap
     * ({@value #DEFAULT_MAX_ITERATIONS}) and starting nonce {@code 0}.
     *
     * @param challenge signed challenge string returned by {@code POST /v1/challenges/pow}.
     * @param difficulty required number of leading zero bits in {@code SHA-256("<challenge>:<nonce>")} ({@code 1..32}).
     * @return decimal nonce string satisfying {@code difficulty}.
     * @throws AnonSessionException when {@code difficulty} is outside {@code 1..32}, the thread is interrupted, or no solution is found within {@value #DEFAULT_MAX_ITERATIONS} iterations.
     */
    public static String solveChallenge(String challenge, int difficulty) {
        return solveChallenge(challenge, difficulty, DEFAULT_MAX_ITERATIONS, 0L, null);
    }

    /**
     * Solves a stateless SHA-256 Proof-of-Work challenge with a custom iteration cap and starting
     * nonce.
     *
     * @param challenge signed challenge string returned by {@code POST /v1/challenges/pow}.
     * @param difficulty required number of leading zero bits ({@code 1..32}).
     * @param maxIterations maximum hash iterations to attempt (defaults to {@value #DEFAULT_MAX_ITERATIONS} when {@code <= 0}).
     * @param startNonce starting decimal nonce value (must be {@code >= 0}).
     * @return decimal nonce string satisfying {@code difficulty}.
     * @throws AnonSessionException when {@code difficulty} is invalid, the solve is interrupted, or no solution is found within {@code maxIterations}.
     */
    public static String solveChallenge(
            String challenge,
            int difficulty,
            long maxIterations,
            long startNonce) {
        return solveChallenge(challenge, difficulty, maxIterations, startNonce, null);
    }

    /**
     * Solves a stateless SHA-256 Proof-of-Work challenge with custom iteration cap, starting nonce,
     * and cooperative cancellation callback.
     *
     * @param challenge signed challenge string returned by {@code POST /v1/challenges/pow}.
     * @param difficulty required number of leading zero bits ({@code 1..32}).
     * @param maxIterations maximum hash iterations to attempt (defaults to {@value #DEFAULT_MAX_ITERATIONS} when {@code <= 0}).
     * @param startNonce starting decimal nonce value (must be {@code >= 0}).
     * @param cancelled optional cancellation predicate checked periodically, or {@code null}.
     * @return decimal nonce string satisfying {@code difficulty}.
     * @throws AnonSessionException when {@code difficulty} or {@code startNonce} is invalid, solving is canceled/interrupted, or no solution is found within {@code maxIterations}.
     */
    public static String solveChallenge(
            String challenge,
            int difficulty,
            long maxIterations,
            long startNonce,
            BooleanSupplier cancelled) {
        Objects.requireNonNull(challenge, "challenge");
        if (difficulty < 1 || difficulty > 32) {
            throw new AnonSessionException(400, "invalid_pow_difficulty", "Invalid PoW difficulty: " + difficulty);
        }
        if (startNonce < 0L) {
            throw new AnonSessionException(400, "invalid_pow_nonce", "Invalid PoW startNonce: " + startNonce);
        }
        long cap = maxIterations <= 0L ? DEFAULT_MAX_ITERATIONS : maxIterations;

        MessageDigest sha256;
        try {
            sha256 = MessageDigest.getInstance("SHA-256");
        } catch (NoSuchAlgorithmException e) {
            throw new AnonSessionException(500, "crypto_unavailable", "SHA-256 not available", e);
        }

        byte[] prefix = (challenge + ":").getBytes(StandardCharsets.UTF_8);
        byte[] nonceBuf = new byte[24];

        for (long i = 0; i < cap; i++) {
            if ((i & 0xFFFL) == 0L) {
                if (Thread.currentThread().isInterrupted()
                        || (cancelled != null && cancelled.getAsBoolean())) {
                    throw new AnonSessionException(499, "pow_aborted", "Proof-of-Work solve aborted");
                }
            }

            long nonce = startNonce + i;
            int len = writeAsciiLong(nonce, nonceBuf);
            sha256.reset();
            sha256.update(prefix);
            sha256.update(nonceBuf, 0, len);
            byte[] digest = sha256.digest();
            if (countLeadingZeroBits(digest) >= difficulty) {
                return Long.toString(nonce);
            }
        }

        throw new AnonSessionException(
                500,
                "pow_exhausted",
                "Failed to solve Proof-of-Work within " + cap + " iterations");
    }

    private static int writeAsciiLong(long value, byte[] buf) {
        if (value == 0L) {
            buf[0] = '0';
            return 1;
        }
        int pos = buf.length;
        long v = value;
        while (v > 0L) {
            buf[--pos] = (byte) ('0' + (v % 10L));
            v /= 10L;
        }
        int len = buf.length - pos;
        System.arraycopy(buf, pos, buf, 0, len);
        return len;
    }
}
