/// @file policy.hpp
/// @brief Pure protocol, security, JWT, webhook, PoW, and session-resolution policy predicates.

#pragma once

#include <array>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>

#include "anonsession/types.hpp"

namespace anonsession::policy {

/// @brief Signing algorithms accepted by AnonSession JWKS verification.
inline constexpr std::array<std::string_view, 4> kAllowedSigningAlgs = {
    "ES256",
    "ML-DSA-44",
    "ML-DSA-65",
    "RS256",
};

/// @brief Checks whether a JWT header `alg` is in AnonSession's strict allowlist.
/// @param alg Algorithm identifier from the JWT header.
/// @return `true` if `alg` is `"ES256"`, `"ML-DSA-44"`, `"ML-DSA-65"`, or `"RS256"`.
[[nodiscard]] bool is_allowed_signing_alg(std::string_view alg) noexcept;

/// @brief Result of validating a JWT header against allowed algorithms and the matched JWK.
struct JwtHeaderPolicyResult {
  /// @brief `true` when header validation succeeded.
  bool ok = false;
  /// @brief Exact machine-readable rejection reason when `!ok`
  /// (`"missing_jwt_header"`, `"disallowed_alg"`, or `"alg_mismatch"`).
  std::string code;
};

/// @brief Validates JWT header `alg` and `kid` presence, allowlist membership, and JWK agreement.
/// @param header_alg Optional `alg` field from the decoded JWT header.
/// @param header_kid Optional `kid` field from the decoded JWT header.
/// @param jwk_alg Optional `alg` declared on the matched JWK entry.
/// @return Policy result indicating acceptance or the exact rejection code.
[[nodiscard]] JwtHeaderPolicyResult validate_jwt_header_policy(
    std::optional<std::string_view> header_alg,
    std::optional<std::string_view> header_kid,
    std::optional<std::string_view> jwk_alg);

/// @brief Normalized claim fields evaluated by `validate_jwt_claims_policy`.
struct JwtClaimsPolicyInput {
  /// @brief Token expiry Unix timestamp in seconds, if present.
  std::optional<std::int64_t> exp;
  /// @brief Optional not-before Unix timestamp in seconds.
  std::optional<std::int64_t> nbf;
  /// @brief Token issuer (`iss`) claim, if present.
  std::optional<std::string_view> iss;
  /// @brief Pre-evaluated audience match result (`true` when `aud` contains the expected project ID).
  bool aud_match = false;
  /// @brief Subject (`sub`) claim carrying the principal ID, if present.
  std::optional<std::string_view> sub;
  /// @brief Anonymous session discriminator (`anon`) claim, if present.
  std::optional<bool> anon;
};

/// @brief Policy parameters controlling JWT claim validation.
struct JwtClaimsPolicyConfig {
  /// @brief Current wall-clock Unix timestamp in seconds.
  std::int64_t now_sec = 0;
  /// @brief Allowed clock-skew leeway in seconds (negative values clamp to `0`).
  std::int64_t clock_tolerance_sec = 30;
  /// @brief Optional required issuer string.
  std::optional<std::string_view> expected_issuer;
  /// @brief Whether audience matching (`aud_match`) is required.
  bool require_audience = false;
  /// @brief Whether `claims.anon == true` is required.
  bool require_anon = false;
  /// @brief Whether a numeric `exp` claim is required.
  bool require_exp = false;
};

/// @brief Result of validating decoded JWT claims against time, issuer, audience, subject, and `anon` policies.
struct JwtClaimsPolicyResult {
  /// @brief `true` when all policy checks passed.
  bool ok = false;
  /// @brief Machine-readable rejection code for the first failing check when `!ok`.
  std::string code;
};

/// @brief Evaluates decoded JWT claims against expiry, not-before, issuer, audience, subject, and anonymous-token rules.
/// @param claims Normalized claims extracted from the verified JWT payload.
/// @param cfg Current clock and policy expectations.
/// @return Policy result indicating acceptance or the exact rejection code.
[[nodiscard]] JwtClaimsPolicyResult validate_jwt_claims_policy(
    const JwtClaimsPolicyInput& claims,
    const JwtClaimsPolicyConfig& cfg);

/// @brief Checks whether a webhook signature timestamp falls within the allowed replay window.
/// @param timestamp Unix timestamp (seconds) parsed from the `t=` signature parameter.
/// @param now_sec Current wall-clock Unix timestamp in seconds.
/// @param tolerance_sec Maximum permitted clock drift in seconds (must be non-negative).
/// @return `true` if `timestamp > 0`, `tolerance_sec >= 0`, and `|now_sec - timestamp| <= tolerance_sec`.
[[nodiscard]] bool is_webhook_timestamp_valid(
    std::int64_t timestamp,
    std::int64_t now_sec,
    std::int64_t tolerance_sec) noexcept;

/// @brief Counts the exact number of leading zero bits in a single unsigned byte (`0..8`).
/// @param b Unsigned byte value.
/// @return Number of leading zero bits (`0..8`).
[[nodiscard]] int leading_zero_bits_byte(std::uint8_t b) noexcept;

/// @brief Counts the exact number of leading zero bits across the first four bytes of a SHA-256 digest (`0..32`).
/// @param b0 First digest byte.
/// @param b1 Second digest byte.
/// @param b2 Third digest byte.
/// @param b3 Fourth digest byte.
/// @return Total leading zero bits across the 32-bit prefix (`0..32`).
[[nodiscard]] int leading_zero_bits_4(
    std::uint8_t b0,
    std::uint8_t b1,
    std::uint8_t b2,
    std::uint8_t b3) noexcept;

/// @brief Determines whether the client must refresh or mint a new Bearer access token before use.
/// @param has_token `true` when an in-memory access token and principal ID are currently cached.
/// @param expires_at Cached access token expiration Unix timestamp in seconds.
/// @param now_sec Current wall-clock Unix timestamp in seconds.
/// @param leeway_sec Early-refresh buffer in seconds (negative values clamp to `0`).
/// @return `true` when the client must refresh or mint a fresh session.
[[nodiscard]] bool should_refresh_access_token(
    bool has_token,
    std::int64_t expires_at,
    std::int64_t now_sec,
    std::int64_t leeway_sec) noexcept;

/// @brief Inputs evaluated by `should_retry_with_pow`.
struct AutoPowRetryContext {
  /// @brief Whether automatic Proof-of-Work solving is enabled on the client.
  bool auto_pow = true;
  /// @brief Whether the caller already supplied a Cloudflare Turnstile token on the failed attempt.
  bool has_turnstile_token = false;
  /// @brief HTTP status code returned by `POST /v1/sessions`.
  int status = 0;
  /// @brief Machine-readable AnonSession error code from the rejected mint response.
  std::string_view error_code;
};

/// @brief Determines whether `AnonSessionClient` should automatically fetch and solve a Proof-of-Work challenge.
/// @param ctx Client configuration and HTTP failure details from the initial mint attempt.
/// @return `true` only on `403 pow_required` or `403 challenge_required` when `auto_pow` is enabled and no Turnstile token was sent.
[[nodiscard]] bool should_retry_with_pow(const AutoPowRetryContext& ctx) noexcept;

/// @brief Inputs evaluated by `select_session_kind`.
struct SessionPrecedenceInput {
  /// @brief `true` when the upstream auth provider verified an authenticated user session.
  bool has_provider_user = false;
  /// @brief `true` when a valid anonymous Bearer JWT was verified locally via JWKS.
  bool has_valid_anon_claims = false;
};

/// @brief Resolves unified session precedence so authenticated provider users never downgrade to anonymous sessions.
/// @param input Presence flags for authenticated provider sessions and anonymous JWT claims.
/// @return `SessionKind::Authenticated`, `SessionKind::Anonymous`, or `SessionKind::None`.
[[nodiscard]] SessionKind select_session_kind(const SessionPrecedenceInput& input) noexcept;

/// @brief Determines whether a refresh error definitively means the anonymous session is absent or dead
/// and it is safe to mint a replacement identity (as opposed to transient 5xx, 429, or network errors).
/// @param status HTTP status code returned by `POST /v1/sessions/refresh`.
/// @param code Machine-readable AnonSession error code.
/// @return `true` only on definitive `401` refresh-token authentication failures.
[[nodiscard]] bool is_definitive_refresh_auth_error(int status, std::string_view code) noexcept;

/// @brief Checks whether an email address may be forwarded as `verified_email` during deferred claim completion.
/// @param email Optional email address returned by the upstream auth provider.
/// @param email_verified Provider's `email_verified` flag.
/// @return `true` only when `email_verified` is `true` and `email` is non-empty.
[[nodiscard]] bool can_send_verified_email(
    const std::optional<std::string>& email,
    bool email_verified) noexcept;

/// @brief Returns the provider email address for deferred-claim verification only when the provider verified ownership.
/// @param email Optional email address returned by the upstream auth provider.
/// @param email_verified Provider's `email_verified` flag.
/// @return The email string only when `email_verified` is `true` and `email` is non-empty; otherwise std::nullopt.
[[nodiscard]] std::optional<std::string> extract_verified_email(
    const std::optional<std::string>& email,
    bool email_verified);

/// @brief Checks whether an identifier is an AnonSession canonical principal ID (`prn_...`).
/// @param value Candidate identifier string.
/// @return `true` when `value` starts with `"prn_"` and has characters after the prefix.
[[nodiscard]] bool is_canonical_principal_id(std::string_view value) noexcept;

/// @brief Resolves the canonical principal ID for an authenticated provider user.
///
/// Only accepts `external_id` when it carries an AnonSession `prn_...` identifier so unrelated
/// pre-existing customer `external_id` values never shadow a linked AnonSession principal.
///
/// @param external_id Optional principal ID read directly from the provider's `external_id` claim.
/// @param resolved_link_id Optional principal ID resolved from AnonSession `provider_links`.
/// @param provider_user_id Fallback upstream provider user identifier.
/// @return Highest-precedence canonical identifier (`prn_` `external_id` > `resolved_link_id` > `provider_user_id`).
[[nodiscard]] std::string resolve_authenticated_principal_id(
    const std::optional<std::string>& external_id,
    const std::optional<std::string>& resolved_link_id,
    std::string_view provider_user_id);

}  // namespace anonsession::policy
