"""Stateless SHA-256 Proof-of-Work challenge solver for AnonSession."""

from __future__ import annotations

import hashlib
from collections.abc import Callable

from .policy import leading_zero_bits_byte


def count_leading_zero_bits(digest: bytes) -> int:
    """Count consecutive leading zero bits from the most-significant bit of a digest.

    Args:
        digest: Raw digest bytes (typically a 32-byte SHA-256 output).

    Returns:
        Number of consecutive leading zero bits.
    """
    bits = 0
    for b in digest:
        if b == 0:
            bits += 8
        else:
            return bits + leading_zero_bits_byte(b)
    return bits


def solve_pow_challenge(
    challenge: str,
    difficulty: int,
    *,
    max_iterations: int = 20_000_000,
    cancel_check: Callable[[], bool] | None = None,
) -> str:
    """Solve an AnonSession stateless SHA-256 Proof-of-Work challenge.

    Finds a decimal nonce string such that ``SHA-256("<challenge>:<nonce>")`` has at least
    ``difficulty`` leading zero bits.

    Args:
        challenge: Stateless challenge string returned by ``POST /v1/challenges/pow``.
        difficulty: Required leading zero bits (integer in ``1..32``).
        max_iterations: Safety cap on hash iterations before aborting (default: ``20_000_000``).
        cancel_check: Optional predicate checked periodically; returning ``True`` aborts solving.

    Returns:
        Decimal nonce string satisfying the challenge difficulty.

    Raises:
        ValueError: When ``difficulty`` is not an integer in ``1..32``.
        InterruptedError: When ``cancel_check`` returns ``True``.
        RuntimeError: When no solution is found within ``max_iterations``.
    """
    if isinstance(difficulty, bool) or not isinstance(difficulty, int) or not 1 <= difficulty <= 32:
        raise ValueError(f"Invalid PoW difficulty: {difficulty}")

    prefix = f"{challenge}:".encode()
    base_hasher = hashlib.sha256(prefix)

    for n in range(max_iterations):
        if (n & 0xFFF) == 0 and cancel_check is not None and cancel_check():
            raise InterruptedError("Proof-of-Work solve aborted")

        nonce = str(n)
        h = base_hasher.copy()
        h.update(nonce.encode("ascii"))
        if count_leading_zero_bits(h.digest()) >= difficulty:
            return nonce

    raise RuntimeError(f"Failed to solve Proof-of-Work within {max_iterations} iterations")
