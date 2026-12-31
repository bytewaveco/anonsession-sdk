package anonsession

import (
	"context"
	"crypto/sha256"
	"fmt"
	"strconv"
)

// DefaultMaxPowIterations is the default safety cap on Proof-of-Work hash iterations.
const DefaultMaxPowIterations = 20_000_000

// CountLeadingZeroBits counts consecutive leading zero bits from the most-significant bit of digest.
func CountLeadingZeroBits(digest []byte) int {
	bits := 0
	for _, b := range digest {
		if b == 0 {
			bits += 8
		} else {
			return bits + LeadingZeroBitsByte(b)
		}
	}
	return bits
}

// SolvePowOptions configures SolvePowChallengeWithOptions.
type SolvePowOptions struct {
	// MaxIterations caps the number of hash attempts before failing (default: DefaultMaxPowIterations).
	MaxIterations int
}

// SolvePowChallenge solves an AnonSession stateless SHA-256 Proof-of-Work challenge.
//
// It finds a decimal nonce string such that SHA-256("<challenge>:<nonce>") has at least
// difficulty leading zero bits (1..32). Cancellation via ctx aborts solving cleanly.
func SolvePowChallenge(ctx context.Context, challenge string, difficulty int) (string, error) {
	return SolvePowChallengeWithOptions(ctx, challenge, difficulty, SolvePowOptions{})
}

// SolvePowChallengeWithOptions solves a SHA-256 Proof-of-Work challenge with custom iteration limits.
func SolvePowChallengeWithOptions(
	ctx context.Context,
	challenge string,
	difficulty int,
	opts SolvePowOptions,
) (string, error) {
	if difficulty < 1 || difficulty > 32 {
		return "", NewError(400, "invalid_pow_difficulty", fmt.Sprintf("Invalid PoW difficulty: %d", difficulty))
	}

	maxIter := opts.MaxIterations
	if maxIter <= 0 {
		maxIter = DefaultMaxPowIterations
	}

	prefix := []byte(challenge + ":")
	buf := make([]byte, len(prefix), len(prefix)+24)
	copy(buf, prefix)

	for n := 0; n < maxIter; n++ {
		if (n&0xfff) == 0 && ctx != nil {
			if err := ctx.Err(); err != nil {
				return "", NewError(499, "pow_aborted", "Proof-of-Work solve aborted")
			}
		}

		candidate := strconv.AppendInt(buf[:len(prefix)], int64(n), 10)
		sum := sha256.Sum256(candidate)
		if CountLeadingZeroBits(sum[:]) >= difficulty {
			return string(candidate[len(prefix):]), nil
		}
	}

	return "", NewError(500, "pow_exhausted", fmt.Sprintf("Failed to solve Proof-of-Work within %d iterations", maxIter))
}
