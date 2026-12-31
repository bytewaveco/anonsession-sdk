#include <openssl/evp.h>

#include <array>
#include <atomic>

#include "test_harness.hpp"

using namespace anonsession;
using namespace anonsession::pow;

TEST_CASE(count_leading_zero_bits_cases) {
  std::array<std::uint8_t, 4> d1 = {0x00, 0x00, 0x0f, 0xff};
  REQUIRE_EQ(count_leading_zero_bits(d1), 20);

  std::array<std::uint8_t, 4> d2 = {0xff, 0x00, 0x00, 0x00};
  REQUIRE_EQ(count_leading_zero_bits(d2), 0);

  std::array<std::uint8_t, 3> d3 = {0x00, 0x00, 0x00};
  REQUIRE_EQ(count_leading_zero_bits(d3), 24);
}

TEST_CASE(solve_pow_challenge_verified_with_sha256) {
  const std::string challenge = "test-challenge-cpp-0.3.2";
  const int difficulty = 12;
  const std::string nonce = solve_pow_challenge(challenge, difficulty);
  REQUIRE(!nonce.empty());

  const std::string preimage = challenge + ":" + nonce;
  std::array<std::uint8_t, EVP_MAX_MD_SIZE> digest{};
  unsigned int digest_len = 0;
  REQUIRE(EVP_Digest(
              preimage.data(), preimage.size(), digest.data(), &digest_len, EVP_sha256(), nullptr) ==
          1);
  REQUIRE(count_leading_zero_bits(std::span<const std::uint8_t>(digest.data(), digest_len)) >=
          difficulty);
}

TEST_CASE(solve_pow_start_nonce_and_errors) {
  SolvePowOptions start_opts;
  start_opts.start_nonce = 1000;
  const std::string nonce = solve_pow_challenge("start-nonce-test", 8, start_opts);
  REQUIRE(std::stoull(nonce) >= 1000ULL);

  REQUIRE_ERROR(solve_pow_challenge("c", 0), 400, "invalid_pow_difficulty");
  REQUIRE_ERROR(solve_pow_challenge("c", 33), 400, "invalid_pow_difficulty");

  SolvePowOptions exhaust_opts;
  exhaust_opts.max_iterations = 2;
  REQUIRE_ERROR(solve_pow_challenge("impossible-in-2", 24, exhaust_opts), 500, "pow_exhausted");

  std::atomic<bool> cancel{true};
  SolvePowOptions cancel_opts;
  cancel_opts.cancel = &cancel;
  REQUIRE_ERROR(solve_pow_challenge("cancel-me", 16, cancel_opts), 499, "pow_aborted");
}

int main() {
  return anonsession::test::run_all_tests("pow");
}
