//! Stateless SHA-256 Proof-of-Work challenge solver for AnonSession.

use std::sync::atomic::{AtomicBool, Ordering};

use sha2::{Digest, Sha256};

use crate::error::{AnonSessionError, Result};
use crate::policy::leading_zero_bits_byte;

/// Counts consecutive leading zero bits from the most-significant bit of `digest`.
pub fn count_leading_zero_bits(digest: &[u8]) -> u32 {
    let mut bits = 0u32;
    for &b in digest {
        if b == 0 {
            bits += 8;
        } else {
            return bits + leading_zero_bits_byte(b);
        }
    }
    bits
}

/// Optional controls for [`solve_pow_challenge_with_options`].
#[derive(Debug, Clone, Copy)]
pub struct SolvePowOptions<'a> {
    /// Safety cap on hash iterations before aborting (default: `20_000_000`).
    pub max_iterations: u64,
    /// Optional cancellation flag checked periodically during solving.
    pub cancel: Option<&'a AtomicBool>,
}

impl Default for SolvePowOptions<'_> {
    fn default() -> Self {
        Self {
            max_iterations: 20_000_000,
            cancel: None,
        }
    }
}

/// Solves an AnonSession stateless SHA-256 Proof-of-Work challenge using default options.
///
/// Finds a decimal nonce string such that `SHA-256("<challenge>:<nonce>")` has at least
/// `difficulty` leading zero bits (`1..=32`).
///
/// # Arguments
/// - `challenge` - Stateless challenge string returned by `POST /v1/challenges/pow`.
/// - `difficulty` - Required leading zero bits (`1..=32`).
///
/// # Errors
/// Returns [`AnonSessionError`] with code `"invalid_pow_difficulty"` when `difficulty` is outside
/// `1..=32`, or `"pow_exhausted"` if no solution is found within the default iteration cap.
pub fn solve_pow_challenge(challenge: &str, difficulty: u32) -> Result<String> {
    solve_pow_challenge_with_options(challenge, difficulty, SolvePowOptions::default())
}

/// Solves an AnonSession stateless SHA-256 Proof-of-Work challenge with custom iteration cap or cancellation.
///
/// # Arguments
/// - `challenge` - Stateless challenge string returned by `POST /v1/challenges/pow`.
/// - `difficulty` - Required leading zero bits (`1..=32`).
/// - `opts` - Iteration cap and optional cancellation flag.
///
/// # Errors
/// Returns [`AnonSessionError`] with code `"invalid_pow_difficulty"`, `"pow_aborted"`, or `"pow_exhausted"`.
pub fn solve_pow_challenge_with_options(
    challenge: &str,
    difficulty: u32,
    opts: SolvePowOptions<'_>,
) -> Result<String> {
    if !(1..=32).contains(&difficulty) {
        return Err(AnonSessionError::new(
            400,
            "invalid_pow_difficulty",
            format!("Invalid PoW difficulty: {difficulty}"),
        ));
    }

    let mut base_hasher = Sha256::new();
    base_hasher.update(challenge.as_bytes());
    base_hasher.update(b":");

    let mut nonce_buf = String::with_capacity(24);
    for n in 0..opts.max_iterations {
        if (n & 0xfff) == 0 && opts.cancel.is_some_and(|flag| flag.load(Ordering::Relaxed)) {
            return Err(AnonSessionError::new(
                499,
                "pow_aborted",
                "Proof-of-Work solve aborted",
            ));
        }

        nonce_buf.clear();
        use std::fmt::Write as _;
        let _ = write!(nonce_buf, "{n}");

        let mut hasher = base_hasher.clone();
        hasher.update(nonce_buf.as_bytes());
        let digest = hasher.finalize();

        if count_leading_zero_bits(&digest) >= difficulty {
            return Ok(nonce_buf);
        }
    }

    Err(AnonSessionError::new(
        500,
        "pow_exhausted",
        format!(
            "Failed to solve Proof-of-Work within {} iterations",
            opts.max_iterations
        ),
    ))
}
