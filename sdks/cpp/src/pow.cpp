#include "anonsession/pow.hpp"

#include <openssl/evp.h>

#include <array>
#include <charconv>
#include <memory>
#include <string>

#include "anonsession/error.hpp"
#include "anonsession/policy.hpp"

namespace anonsession::pow {

namespace {

struct EvpMdCtxDeleter {
  void operator()(EVP_MD_CTX* ctx) const noexcept { EVP_MD_CTX_free(ctx); }
};

using EvpMdCtxPtr = std::unique_ptr<EVP_MD_CTX, EvpMdCtxDeleter>;

}  // namespace

int count_leading_zero_bits(std::span<const std::uint8_t> digest) noexcept {
  int bits = 0;
  for (std::uint8_t b : digest) {
    if (b == 0) {
      bits += 8;
    } else {
      return bits + policy::leading_zero_bits_byte(b);
    }
  }
  return bits;
}

std::string solve_pow_challenge(
    std::string_view challenge,
    int difficulty,
    const SolvePowOptions& opts) {
  if (difficulty < 1 || difficulty > 32) {
    throw AnonSessionError(
        400, "invalid_pow_difficulty", "Invalid PoW difficulty: " + std::to_string(difficulty));
  }

  const std::uint64_t max_iterations =
      opts.max_iterations == 0 ? kDefaultMaxPowIterations : opts.max_iterations;

  EvpMdCtxPtr ctx(EVP_MD_CTX_new());
  if (!ctx) {
    throw AnonSessionError(500, "crypto_error", "Failed to allocate OpenSSL EVP_MD_CTX");
  }
  const EVP_MD* sha256 = EVP_sha256();

  std::string buffer;
  buffer.reserve(challenge.size() + 1 + 24);
  buffer.append(challenge);
  buffer.push_back(':');
  const std::size_t prefix_len = buffer.size();

  std::array<char, 24> num_buf{};
  std::array<std::uint8_t, EVP_MAX_MD_SIZE> digest{};
  unsigned int digest_len = 0;

  for (std::uint64_t i = 0; i < max_iterations; ++i) {
    if ((i & 0xfffU) == 0 && opts.cancel != nullptr &&
        opts.cancel->load(std::memory_order_relaxed)) {
      throw AnonSessionError(499, "pow_aborted", "Proof-of-Work solve aborted");
    }

    const std::uint64_t nonce = opts.start_nonce + i;
    auto [ptr, ec] = std::to_chars(num_buf.data(), num_buf.data() + num_buf.size(), nonce);
    if (ec != std::errc{}) {
      throw AnonSessionError(500, "pow_error", "Failed to format PoW nonce");
    }
    const std::size_t num_len = static_cast<std::size_t>(ptr - num_buf.data());
    buffer.resize(prefix_len);
    buffer.append(num_buf.data(), num_len);

    if (EVP_DigestInit_ex(ctx.get(), sha256, nullptr) != 1 ||
        EVP_DigestUpdate(ctx.get(), buffer.data(), buffer.size()) != 1 ||
        EVP_DigestFinal_ex(ctx.get(), digest.data(), &digest_len) != 1) {
      throw AnonSessionError(500, "crypto_error", "OpenSSL SHA-256 digest failed during PoW solve");
    }

    if (count_leading_zero_bits(std::span<const std::uint8_t>(digest.data(), digest_len)) >=
        difficulty) {
      return std::string(num_buf.data(), num_len);
    }
  }

  throw AnonSessionError(
      500,
      "pow_exhausted",
      "Failed to solve Proof-of-Work within " + std::to_string(max_iterations) + " iterations");
}

}  // namespace anonsession::pow
