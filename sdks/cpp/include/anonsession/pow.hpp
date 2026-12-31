/// @file pow.hpp
/// @brief Stateless SHA-256 Proof-of-Work challenge solver using OpenSSL.

#pragma once

#include <atomic>
#include <cstdint>
#include <span>
#include <string>
#include <string_view>

namespace anonsession::pow {

/// @brief Default safety cap on Proof-of-Work hash iterations.
inline constexpr std::uint64_t kDefaultMaxPowIterations = 10'000'000;

/// @brief Options controlling `solve_pow_challenge`.
struct SolvePowOptions {
  /// @brief Maximum number of hash iterations before failing (default: 10,000,000).
  std::uint64_t max_iterations = kDefaultMaxPowIterations;
  /// @brief Starting decimal nonce value (default: 0).
  std::uint64_t start_nonce = 0;
  /// @brief Optional cancellation flag; when set to `true`, solving aborts promptly.
  const std::atomic<bool>* cancel = nullptr;
};

/// @brief Counts consecutive leading zero bits from the most-significant bit of a digest.
/// @param digest Raw digest bytes (typically a 32-byte SHA-256 output).
/// @return Total consecutive leading zero bits.
[[nodiscard]] int count_leading_zero_bits(std::span<const std::uint8_t> digest) noexcept;

/// @brief Solves an AnonSession stateless SHA-256 Proof-of-Work challenge.
///
/// Finds a decimal nonce string such that `SHA-256("<challenge>:<nonce>")` has at least
/// `difficulty` leading zero bits (`1..32`).
///
/// @param challenge Stateless challenge string returned by `POST /v1/challenges/pow`.
/// @param difficulty Required number of leading zero bits (`1..32`).
/// @param opts Optional iteration cap, starting nonce, and cancellation flag.
/// @return Decimal nonce string satisfying the challenge difficulty.
/// @throws AnonSessionError With status 400 (`invalid_pow_difficulty`) if difficulty is outside `1..32`,
/// status 499 (`pow_aborted`) if canceled, or status 500 (`pow_exhausted`) if exhausted.
[[nodiscard]] std::string solve_pow_challenge(
    std::string_view challenge,
    int difficulty,
    const SolvePowOptions& opts = {});

}  // namespace anonsession::pow
