package com.anonsession

import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import java.security.MessageDigest

/**
 * Stateless SHA-256 Proof-of-Work utilities for AnonSession abuse protection (`POST /v1/challenges/pow`).
 */
public object ProofOfWork {
    /**
     * Default safety cap on Proof-of-Work hash iterations before failing (`10_000_000`).
     */
    public const val DEFAULT_MAX_ITERATIONS: Int = 10_000_000

    /**
     * Counts consecutive leading zero bits from the most-significant bit of [digest].
     *
     * @param digest Raw digest bytes (typically a 32-byte SHA-256 output).
     * @return Number of consecutive leading zero bits from bit 0.
     */
    public fun countLeadingZeroBits(digest: ByteArray): Int {
        var bits = 0
        for (byte in digest) {
            val unsigned = byte.toInt() and 0xFF
            if (unsigned == 0) {
                bits += 8
            } else {
                return bits + AnonSessionPolicy.leadingZeroBitsByte(unsigned)
            }
        }
        return bits
    }

    /**
     * Solves an AnonSession stateless SHA-256 Proof-of-Work challenge.
     *
     * Finds a decimal nonce string such that `SHA-256("$challenge:$nonce")` has at least [difficulty]
     * leading zero bits. Periodically checks coroutine cancellation via `ensureActive()`.
     *
     * @param challenge Stateless challenge string returned by `POST /v1/challenges/pow`.
     * @param difficulty Required leading zero bits (`1..32`).
     * @param maxIterations Maximum number of candidate nonces to test before failing (default: [DEFAULT_MAX_ITERATIONS]).
     * @param startNonce Starting decimal nonce value (default: `0`).
     * @return Decimal nonce string satisfying the challenge difficulty.
     * @throws AnonSessionException With status `400` and code `"invalid_pow_difficulty"` when [difficulty] is outside `1..32`,
     *   or status `500` and code `"pow_exhausted"` when no solution is found within [maxIterations].
     * @throws kotlinx.coroutines.CancellationException When the calling coroutine is cancelled.
     */
    public suspend fun solveChallenge(
        challenge: String,
        difficulty: Int,
        maxIterations: Int = DEFAULT_MAX_ITERATIONS,
        startNonce: Long = 0L,
    ): String {
        if (difficulty !in 1..32) {
            throw AnonSessionException(
                status = 400,
                code = "invalid_pow_difficulty",
                message = "Invalid PoW difficulty: $difficulty",
            )
        }
        val effectiveMaxIterations = if (maxIterations > 0) maxIterations else DEFAULT_MAX_ITERATIONS
        val prefixBytes = "$challenge:".toByteArray(Charsets.UTF_8)
        val digest = MessageDigest.getInstance("SHA-256")
        val ctx = currentCoroutineContext()

        for (i in 0 until effectiveMaxIterations) {
            if ((i and 0xFFF) == 0) {
                ctx.ensureActive()
            }
            val nonce = (startNonce + i.toLong()).toString()
            digest.reset()
            digest.update(prefixBytes)
            digest.update(nonce.toByteArray(Charsets.US_ASCII))
            val hash = digest.digest()
            if (countLeadingZeroBits(hash) >= difficulty) {
                return nonce
            }
        }

        throw AnonSessionException(
            status = 500,
            code = "pow_exhausted",
            message = "Failed to solve Proof-of-Work within $effectiveMaxIterations iterations",
        )
    }
}
