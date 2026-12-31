#include "anonsession/policy.hpp"

#include <bit>

namespace anonsession::policy {

bool is_allowed_signing_alg(std::string_view alg) noexcept {
  return alg == "ES256" || alg == "ML-DSA-44" || alg == "ML-DSA-65" || alg == "RS256";
}

JwtHeaderPolicyResult validate_jwt_header_policy(
    std::optional<std::string_view> header_alg,
    std::optional<std::string_view> header_kid,
    std::optional<std::string_view> jwk_alg) {
  if (!header_alg.has_value() || header_alg->empty() || !header_kid.has_value() ||
      header_kid->empty()) {
    return {false, "missing_jwt_header"};
  }

  if (!is_allowed_signing_alg(*header_alg)) {
    return {false, "disallowed_alg"};
  }

  if (jwk_alg.has_value() && !jwk_alg->empty() && *jwk_alg != *header_alg) {
    return {false, "alg_mismatch"};
  }

  return {true, {}};
}

JwtClaimsPolicyResult validate_jwt_claims_policy(
    const JwtClaimsPolicyInput& claims,
    const JwtClaimsPolicyConfig& cfg) {
  const std::int64_t tolerance = cfg.clock_tolerance_sec < 0 ? 0 : cfg.clock_tolerance_sec;

  if (cfg.require_exp && !claims.exp.has_value()) {
    return {false, "missing_exp"};
  }

  if (claims.exp.has_value() && *claims.exp + tolerance < cfg.now_sec) {
    return {false, "token_expired"};
  }

  if (claims.nbf.has_value() && *claims.nbf - tolerance > cfg.now_sec) {
    return {false, "token_not_yet_valid"};
  }

  if (cfg.expected_issuer.has_value() &&
      (!claims.iss.has_value() || *claims.iss != *cfg.expected_issuer)) {
    return {false, "invalid_issuer"};
  }

  if (cfg.require_audience && !claims.aud_match) {
    return {false, "invalid_audience"};
  }

  if (!claims.sub.has_value() || claims.sub->empty()) {
    return {false, "missing_subject"};
  }

  if (cfg.require_anon && (!claims.anon.has_value() || !*claims.anon)) {
    return {false, "not_anonymous"};
  }

  return {true, {}};
}

bool is_webhook_timestamp_valid(
    std::int64_t timestamp,
    std::int64_t now_sec,
    std::int64_t tolerance_sec) noexcept {
  if (timestamp <= 0 || tolerance_sec < 0) {
    return false;
  }
  return (now_sec - timestamp <= tolerance_sec) && (timestamp - now_sec <= tolerance_sec);
}

int leading_zero_bits_byte(std::uint8_t b) noexcept {
  return std::countl_zero(b);
}

int leading_zero_bits_4(
    std::uint8_t b0,
    std::uint8_t b1,
    std::uint8_t b2,
    std::uint8_t b3) noexcept {
  if (b0 != 0) return leading_zero_bits_byte(b0);
  if (b1 != 0) return 8 + leading_zero_bits_byte(b1);
  if (b2 != 0) return 16 + leading_zero_bits_byte(b2);
  return 24 + leading_zero_bits_byte(b3);
}

bool should_refresh_access_token(
    bool has_token,
    std::int64_t expires_at,
    std::int64_t now_sec,
    std::int64_t leeway_sec) noexcept {
  if (!has_token) {
    return true;
  }
  const std::int64_t safe_leeway = leeway_sec < 0 ? 0 : leeway_sec;
  return expires_at - safe_leeway <= now_sec;
}

bool should_retry_with_pow(const AutoPowRetryContext& ctx) noexcept {
  return ctx.auto_pow && !ctx.has_turnstile_token && ctx.status == 403 &&
         (ctx.error_code == "pow_required" || ctx.error_code == "challenge_required");
}

SessionKind select_session_kind(const SessionPrecedenceInput& input) noexcept {
  if (input.has_provider_user) return SessionKind::Authenticated;
  if (input.has_valid_anon_claims) return SessionKind::Anonymous;
  return SessionKind::None;
}

bool is_definitive_refresh_auth_error(int status, std::string_view code) noexcept {
  if (status != 401) {
    return false;
  }
  return code == "missing_refresh_token" || code == "invalid_refresh_token" ||
         code == "refresh_token_expired" || code == "refresh_token_revoked" ||
         code == "refresh_token_reused" || code == "principal_not_active";
}

bool can_send_verified_email(
    const std::optional<std::string>& email,
    bool email_verified) noexcept {
  return email_verified && email.has_value() && !email->empty();
}

std::optional<std::string> extract_verified_email(
    const std::optional<std::string>& email,
    bool email_verified) {
  if (!can_send_verified_email(email, email_verified)) {
    return std::nullopt;
  }
  return *email;
}

bool is_canonical_principal_id(std::string_view value) noexcept {
  return value.size() > 4 && value.starts_with("prn_");
}

std::string resolve_authenticated_principal_id(
    const std::optional<std::string>& external_id,
    const std::optional<std::string>& resolved_link_id,
    std::string_view provider_user_id) {
  if (external_id.has_value() && is_canonical_principal_id(*external_id)) {
    return *external_id;
  }
  if (resolved_link_id.has_value() && !resolved_link_id->empty()) {
    return *resolved_link_id;
  }
  return std::string(provider_user_id);
}

}  // namespace anonsession::policy
