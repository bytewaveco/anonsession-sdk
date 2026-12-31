#include "test_harness.hpp"

using namespace anonsession;
using namespace anonsession::policy;

TEST_CASE(allowed_signing_algs) {
  REQUIRE(is_allowed_signing_alg("ES256"));
  REQUIRE(is_allowed_signing_alg("RS256"));
  REQUIRE(is_allowed_signing_alg("ML-DSA-44"));
  REQUIRE(is_allowed_signing_alg("ML-DSA-65"));

  REQUIRE(!is_allowed_signing_alg(""));
  REQUIRE(!is_allowed_signing_alg("none"));
  REQUIRE(!is_allowed_signing_alg("HS256"));
  REQUIRE(!is_allowed_signing_alg("EdDSA"));
  REQUIRE(!is_allowed_signing_alg("ML-DSA-87"));
}

TEST_CASE(validate_jwt_header_policy_cases) {
  REQUIRE(validate_jwt_header_policy("ES256", "k1", "ES256").ok);
  REQUIRE(validate_jwt_header_policy("ML-DSA-44", "k2", std::nullopt).ok);

  auto r1 = validate_jwt_header_policy(std::nullopt, "k1", std::nullopt);
  REQUIRE(!r1.ok);
  REQUIRE_EQ(r1.code, "missing_jwt_header");

  auto r2 = validate_jwt_header_policy("ES256", "", std::nullopt);
  REQUIRE(!r2.ok);
  REQUIRE_EQ(r2.code, "missing_jwt_header");

  auto r3 = validate_jwt_header_policy("HS256", "k1", "HS256");
  REQUIRE(!r3.ok);
  REQUIRE_EQ(r3.code, "disallowed_alg");

  auto r4 = validate_jwt_header_policy("ES256", "k1", "RS256");
  REQUIRE(!r4.ok);
  REQUIRE_EQ(r4.code, "alg_mismatch");
}

TEST_CASE(validate_jwt_claims_policy_cases) {
  JwtClaimsPolicyInput valid;
  valid.exp = 1000;
  valid.nbf = 900;
  valid.iss = "https://api.anonsession.com/v1/projects/prj_1";
  valid.aud_match = true;
  valid.sub = "prn_123";
  valid.anon = true;

  JwtClaimsPolicyConfig cfg;
  cfg.now_sec = 950;
  cfg.clock_tolerance_sec = 30;
  cfg.expected_issuer = "https://api.anonsession.com/v1/projects/prj_1";
  cfg.require_audience = true;
  cfg.require_anon = true;
  cfg.require_exp = true;

  REQUIRE(validate_jwt_claims_policy(valid, cfg).ok);

  // Missing exp
  {
    auto c = valid;
    c.exp = std::nullopt;
    auto r = validate_jwt_claims_policy(c, cfg);
    REQUIRE(!r.ok);
    REQUIRE_EQ(r.code, "missing_exp");
  }

  // Expired beyond tolerance, and negative tolerance clamping
  {
    auto cfg2 = cfg;
    cfg2.now_sec = 1030;
    REQUIRE(validate_jwt_claims_policy(valid, cfg2).ok);
    cfg2.now_sec = 1031;
    auto r = validate_jwt_claims_policy(valid, cfg2);
    REQUIRE(!r.ok);
    REQUIRE_EQ(r.code, "token_expired");

    cfg2.clock_tolerance_sec = -50;
    cfg2.now_sec = 1000;
    REQUIRE(validate_jwt_claims_policy(valid, cfg2).ok);
    cfg2.now_sec = 1001;
    REQUIRE_EQ(validate_jwt_claims_policy(valid, cfg2).code, "token_expired");
  }

  // Not yet valid
  {
    auto cfg2 = cfg;
    cfg2.now_sec = 870;
    REQUIRE(validate_jwt_claims_policy(valid, cfg2).ok);
    cfg2.now_sec = 869;
    REQUIRE_EQ(validate_jwt_claims_policy(valid, cfg2).code, "token_not_yet_valid");
  }

  // Issuer, audience, subject, anon
  {
    auto c = valid;
    c.iss = "https://evil.example";
    REQUIRE_EQ(validate_jwt_claims_policy(c, cfg).code, "invalid_issuer");
  }
  {
    auto c = valid;
    c.aud_match = false;
    REQUIRE_EQ(validate_jwt_claims_policy(c, cfg).code, "invalid_audience");
  }
  {
    auto c = valid;
    c.sub = "";
    REQUIRE_EQ(validate_jwt_claims_policy(c, cfg).code, "missing_subject");
  }
  {
    auto c = valid;
    c.anon = false;
    REQUIRE_EQ(validate_jwt_claims_policy(c, cfg).code, "not_anonymous");
  }
}

TEST_CASE(webhook_timestamp_and_pow_bits) {
  REQUIRE(is_webhook_timestamp_valid(1000, 1000, 300));
  REQUIRE(is_webhook_timestamp_valid(700, 1000, 300));
  REQUIRE(is_webhook_timestamp_valid(1300, 1000, 300));
  REQUIRE(!is_webhook_timestamp_valid(699, 1000, 300));
  REQUIRE(!is_webhook_timestamp_valid(1301, 1000, 300));
  REQUIRE(!is_webhook_timestamp_valid(0, 1000, 300));
  REQUIRE(!is_webhook_timestamp_valid(1000, 1000, -1));

  REQUIRE_EQ(leading_zero_bits_byte(0x00), 8);
  REQUIRE_EQ(leading_zero_bits_byte(0x01), 7);
  REQUIRE_EQ(leading_zero_bits_byte(0x02), 6);
  REQUIRE_EQ(leading_zero_bits_byte(0x80), 0);
  REQUIRE_EQ(leading_zero_bits_4(0x00, 0x00, 0x0f, 0xff), 20);
  REQUIRE_EQ(leading_zero_bits_4(0x00, 0x00, 0x00, 0x00), 32);
}

TEST_CASE(refresh_pow_session_and_principal_policies) {
  REQUIRE(should_refresh_access_token(false, 2000, 1000, 45));
  REQUIRE(!should_refresh_access_token(true, 1046, 1000, 45));
  REQUIRE(should_refresh_access_token(true, 1045, 1000, 45));
  REQUIRE(!should_refresh_access_token(true, 1001, 1000, -10));

  REQUIRE(should_retry_with_pow({true, false, 403, "pow_required"}));
  REQUIRE(should_retry_with_pow({true, false, 403, "challenge_required"}));
  REQUIRE(!should_retry_with_pow({false, false, 403, "pow_required"}));
  REQUIRE(!should_retry_with_pow({true, true, 403, "pow_required"}));
  REQUIRE(!should_retry_with_pow({true, false, 401, "pow_required"}));

  REQUIRE_EQ(select_session_kind({true, true}), SessionKind::Authenticated);
  REQUIRE_EQ(select_session_kind({false, true}), SessionKind::Anonymous);
  REQUIRE_EQ(select_session_kind({false, false}), SessionKind::None);

  REQUIRE(is_definitive_refresh_auth_error(401, "missing_refresh_token"));
  REQUIRE(is_definitive_refresh_auth_error(401, "invalid_refresh_token"));
  REQUIRE(is_definitive_refresh_auth_error(401, "refresh_token_expired"));
  REQUIRE(is_definitive_refresh_auth_error(401, "refresh_token_revoked"));
  REQUIRE(is_definitive_refresh_auth_error(401, "refresh_token_reused"));
  REQUIRE(is_definitive_refresh_auth_error(401, "principal_not_active"));
  REQUIRE(!is_definitive_refresh_auth_error(503, "invalid_refresh_token"));
  REQUIRE(!is_definitive_refresh_auth_error(429, "rate_limited"));
  REQUIRE(!is_definitive_refresh_auth_error(401, "unknown_error"));

  REQUIRE(can_send_verified_email(std::string("a@b.com"), true));
  REQUIRE(!can_send_verified_email(std::string("a@b.com"), false));
  REQUIRE(!can_send_verified_email(std::string(""), true));
  REQUIRE(!can_send_verified_email(std::nullopt, true));
  REQUIRE_EQ(*extract_verified_email(std::string("a@b.com"), true), "a@b.com");
  REQUIRE(!extract_verified_email(std::string("a@b.com"), false).has_value());

  REQUIRE(is_canonical_principal_id("prn_abc"));
  REQUIRE(!is_canonical_principal_id("prn_"));
  REQUIRE(!is_canonical_principal_id("usr_123"));

  REQUIRE_EQ(
      resolve_authenticated_principal_id(std::string("prn_ext"), std::string("prn_link"), "usr_1"),
      "prn_ext");
  REQUIRE_EQ(
      resolve_authenticated_principal_id(std::string("cust_99"), std::string("prn_link"), "usr_1"),
      "prn_link");
  REQUIRE_EQ(
      resolve_authenticated_principal_id(std::nullopt, std::nullopt, "usr_1"),
      "usr_1");
}

int main() {
  return anonsession::test::run_all_tests("policy");
}
