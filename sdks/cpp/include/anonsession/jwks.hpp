/// @file jwks.hpp
/// @brief Zero-hop local JWKS verifier supporting ES256, RS256, and RFC 9964 Post-Quantum ML-DSA-44 / ML-DSA-65.

#pragma once

#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <exception>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "anonsession/http.hpp"
#include "anonsession/types.hpp"

namespace anonsession {

/// @brief Single public key entry inside a JWKS document (RFC 7517 EC/RSA and RFC 9964 ML-DSA AKP).
struct JwkKey {
  /// @brief Key type (`"EC"`, `"RSA"`, or RFC 9964 `"AKP"` for ML-DSA).
  std::string kty;
  /// @brief Key identifier (`kid`) matched against the JWT header.
  std::optional<std::string> kid;
  /// @brief Intended signing algorithm (`"ES256"`, `"RS256"`, `"ML-DSA-44"`, `"ML-DSA-65"`).
  std::optional<std::string> alg;
  /// @brief Intended key use (typically `"sig"`).
  std::optional<std::string> use;
  /// @brief Elliptic curve name for EC keys (e.g., `"P-256"`).
  std::optional<std::string> crv;
  /// @brief Base64url-encoded EC `x` coordinate.
  std::optional<std::string> x;
  /// @brief Base64url-encoded EC `y` coordinate.
  std::optional<std::string> y;
  /// @brief Base64url-encoded RSA modulus.
  std::optional<std::string> n;
  /// @brief Base64url-encoded RSA public exponent.
  std::optional<std::string> e;
  /// @brief Base64url-encoded RFC 9964 AKP raw public key for `ML-DSA-44` or `ML-DSA-65`.
  std::optional<std::string> pub;
};

/// @brief JSON Web Key Set (JWKS) response document returned by `/.well-known/jwks.json`.
struct JwksDocument {
  /// @brief Active and retiring public keys published for the project.
  std::vector<JwkKey> keys;
};

/// @brief Unverified routing claims decoded from a compact JWT payload strictly before cryptographic verification.
struct UnverifiedJwtPeek {
  /// @brief Unverified `iss` claim, if present.
  std::optional<std::string> iss;
  /// @brief Unverified `aud` claim normalized to a vector of strings, if present.
  std::optional<std::vector<std::string>> aud;
  /// @brief Unverified `anon` claim, if present.
  std::optional<bool> anon;
};

/// @brief Pluggable signature verifier callback for overriding or extending supported algorithms.
using VerifyAlgorithmFn = std::function<bool(
    const std::string& alg,
    const JwkKey& jwk,
    std::span<const std::uint8_t> signing_input,
    std::span<const std::uint8_t> signature)>;

/// @brief Configuration options for `JwksVerifier`.
struct JwksVerifierOptions {
  /// @brief Project JWKS endpoint URL (`https://<host>/v1/projects/<project_id>/.well-known/jwks.json`).
  std::string jwks_url;
  /// @brief Optional expected `iss` claim enforced during verification.
  std::optional<std::string> expected_issuer;
  /// @brief Optional expected `aud` claim (typically the project ID `prj_...`).
  std::optional<std::string> expected_audience;
  /// @brief In-memory JWKS cache lifetime in milliseconds (default: 300,000 ms / 5 minutes).
  std::int64_t cache_ttl_ms = 5 * 60 * 1000;
  /// @brief Maximum age in milliseconds to serve stale cached keys during upstream outages (default: 3,600,000 ms / 1 hour).
  std::int64_t max_stale_ms = 60 * 60 * 1000;
  /// @brief Minimum cooldown in milliseconds between forced refetches on unknown `kid` (default: 30,000 ms / 30 seconds).
  /// Set to a negative value to disable cooldown.
  std::int64_t kid_miss_cooldown_ms = 30 * 1000;
  /// @brief Minimum delay in milliseconds before retrying a failed upstream refresh while serving eligible stale keys (default: 30,000 ms / 30 seconds).
  /// Set to a negative value to disable failure backoff.
  std::int64_t failure_backoff_ms = 30 * 1000;
  /// @brief Allowed clock-skew leeway in seconds for `exp`/`nbf` checks (default: 30).
  std::int64_t clock_tolerance_seconds = 30;
  /// @brief Optional custom stateless HTTP transport (defaults to `CurlHttpTransport`).
  std::shared_ptr<HttpTransport> transport;
  /// @brief Optional custom signature verifier callback (for example, to plug in a custom PQC implementation on OpenSSL < 3.5).
  VerifyAlgorithmFn verify_algorithm;
};

/// @brief Per-call validation options for `JwksVerifier::verify_claims`.
struct VerifyJwtOptions {
  /// @brief Require the verified JWT payload to include `anon == true`.
  bool require_anon = false;
  /// @brief Require the verified JWT payload to include a numeric `exp` claim.
  bool require_exp = false;
  /// @brief Optional wall-clock override in Unix seconds (primarily for deterministic tests).
  std::optional<std::int64_t> now_sec;
};

/// @brief Decodes an RFC 4648 base64url string (with or without padding) into raw bytes.
/// @param input Base64url-encoded string.
/// @return Decoded raw byte vector.
/// @throws AnonSessionError With status 401 (`malformed_jwt`) on invalid base64url input.
[[nodiscard]] std::vector<std::uint8_t> base64url_decode(std::string_view input);

/// @brief Encodes raw bytes into an unpadded RFC 4648 base64url string.
/// @param bytes Byte span to encode.
/// @return Unpadded base64url string.
[[nodiscard]] std::string base64url_encode(std::span<const std::uint8_t> bytes);

/// @brief Decodes a compact JWT payload without verifying its signature strictly for pre-verification routing.
///
/// Never trust returned values for authorization decisions; always verify cryptographically via `JwksVerifier`.
///
/// @param token Compact three-segment JWT string.
/// @return Minimal unverified routing fields, or std::nullopt if the token is not a well-formed JWT.
[[nodiscard]] std::optional<UnverifiedJwtPeek> peek_unverified_jwt_claims(std::string_view token);

/// @brief Reports whether the linked OpenSSL runtime natively supports FIPS 204 `ML-DSA-44` and `ML-DSA-65`.
/// @return `true` when OpenSSL >= 3.5 with ML-DSA provider support is active.
[[nodiscard]] bool is_native_mldsa_supported() noexcept;

/// @brief Verifies a JWS signature against a JWK for `ES256`, `RS256`, `ML-DSA-44`, or `ML-DSA-65`.
/// @param alg JWS algorithm identifier (`"ES256"`, `"RS256"`, `"ML-DSA-44"`, or `"ML-DSA-65"`).
/// @param jwk Matched public key entry from JWKS.
/// @param signing_input ASCII bytes of `"<base64url(header)>.<base64url(payload)>"`.
/// @param signature Raw decoded JWS signature bytes.
/// @return `true` if the cryptographic signature is valid.
/// @throws AnonSessionError With status 501 (`pqc_runtime_unsupported`) if an ML-DSA algorithm is requested
/// on an OpenSSL runtime without native ML-DSA support.
[[nodiscard]] bool verify_signature_with_key(
    const std::string& alg,
    const JwkKey& jwk,
    std::span<const std::uint8_t> signing_input,
    std::span<const std::uint8_t> signature);

/// @brief Thread-safe zero-hop local JWKS verifier supporting `ES256`, `RS256`, `ML-DSA-44`, and `ML-DSA-65`.
///
/// Caches keys in memory, coalesces concurrent refreshes via single-flight condition variables,
/// rate-limits unknown-`kid` refetches, and backs off failed refreshes while serving eligible stale keys.
class JwksVerifier {
 public:
  /// @brief Constructs a local JWKS verifier bound to a project's `/.well-known/jwks.json` endpoint.
  /// @param opts Verifier URL, claim expectations, cache/backoff timings, and optional transport/verifier hooks.
  explicit JwksVerifier(JwksVerifierOptions opts);

  /// @brief Fetches and replaces the cached JWKS key map from `jwks_url`, coalescing concurrent refreshes.
  /// @throws AnonSessionError With code `"jwks_fetch_failed"` when fetching or parsing JWKS fails.
  void refresh_keys();

  /// @brief Verifies a compact JWS/JWT signature and validates header, expiry, not-before, issuer, audience, and subject claims.
  /// @param token Compact three-segment JWT string (`header.payload.signature`).
  /// @param opts Per-call claim enforcement flags (`require_anon`, `require_exp`, `now_sec`).
  /// @return Verified raw JSON claims object.
  /// @throws AnonSessionError On malformed JWTs, disallowed algorithms, unknown keys, invalid signatures, or policy failures.
  [[nodiscard]] JsonObject verify_claims(
      std::string_view token,
      const VerifyJwtOptions& opts = {});

  /// @brief Verifies a compact anonymous JWT (enforcing `anon == true` and `exp`) and returns typed `AnonJwtClaims`.
  /// @param token Compact anonymous JWT string.
  /// @param now_sec Optional wall-clock override in Unix seconds (primarily for deterministic tests).
  /// @return Verified `AnonJwtClaims`.
  /// @throws AnonSessionError When verification or claim policy validation fails.
  [[nodiscard]] AnonJwtClaims verify_anon_token(
      std::string_view token,
      std::optional<std::int64_t> now_sec = std::nullopt);

 private:
  struct InflightRefresh {
    std::mutex mutex;
    std::condition_variable cv;
    bool done = false;
    std::exception_ptr error;
  };

  std::map<std::string, JwkKey> fetch_keys();
  void complete_inflight_refresh(std::shared_ptr<InflightRefresh> flight);
  std::optional<JwkKey> get_key(const std::string& kid);

  std::string jwks_url_;
  std::optional<std::string> expected_issuer_;
  std::optional<std::string> expected_audience_;
  std::chrono::milliseconds cache_ttl_;
  std::chrono::milliseconds max_stale_;
  std::chrono::milliseconds kid_miss_cooldown_;
  std::chrono::milliseconds failure_backoff_;
  std::int64_t clock_tolerance_seconds_;
  std::shared_ptr<HttpTransport> transport_;
  VerifyAlgorithmFn custom_verify_;

  std::mutex mutex_;
  std::map<std::string, JwkKey> cached_keys_;
  bool has_cached_at_ = false;
  std::chrono::steady_clock::time_point cached_at_{};
  bool has_last_forced_refresh_ = false;
  std::chrono::steady_clock::time_point last_forced_refresh_{};
  bool has_last_failed_refresh_ = false;
  std::chrono::steady_clock::time_point last_failed_refresh_{};
  std::shared_ptr<InflightRefresh> inflight_;
};

}  // namespace anonsession
