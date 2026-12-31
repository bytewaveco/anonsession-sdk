# frozen_string_literal: true

require_relative "test_helper"

class PolicyTest < Minitest::Test
  def test_allowed_jwt_algorithm
    %w[ES256 RS256 ML-DSA-44 ML-DSA-65].each do |alg|
      assert AnonSession::Policy.allowed_jwt_algorithm?(alg), "expected #{alg} to be allowed"
    end

    ["none", "None", "HS256", "HS384", "HS512", "EdDSA", "PS256", "", nil, 123].each do |alg|
      refute AnonSession::Policy.allowed_jwt_algorithm?(alg), "expected #{alg.inspect} to be rejected"
    end
  end

  def test_should_accept_jwks_key_and_validate_header_policy
    assert AnonSession::Policy.should_accept_jwks_key?("ES256", "kid-1", "ES256")
    assert AnonSession::Policy.should_accept_jwks_key?("ML-DSA-65", "kid-pq", nil)

    refute AnonSession::Policy.should_accept_jwks_key?("HS256", "kid-1", "HS256")
    refute AnonSession::Policy.should_accept_jwks_key?("ES256", "", "ES256")
    refute AnonSession::Policy.should_accept_jwks_key?("ES256", "kid-1", "RS256")

    missing = AnonSession::Policy.validate_jwt_header_policy(nil, "kid-1", nil)
    refute missing.ok?
    assert_equal "missing_jwt_header", missing.code

    disallowed = AnonSession::Policy.validate_jwt_header_policy("none", "kid-1", nil)
    refute disallowed.ok?
    assert_equal "disallowed_alg", disallowed.code

    mismatch = AnonSession::Policy.validate_jwt_header_policy("RS256", "kid-1", "ES256")
    refute mismatch.ok?
    assert_equal "alg_mismatch", mismatch.code
  end

  def test_should_attempt_session_refresh
    assert AnonSession::Policy.should_attempt_session_refresh?(has_token: false, expires_at: 2000, now_sec: 1000)
    assert AnonSession::Policy.should_attempt_session_refresh?(
      has_token: true, expires_at: 1045, now_sec: 1000, leeway_sec: 45
    )
    refute AnonSession::Policy.should_attempt_session_refresh?(
      has_token: true, expires_at: 1046, now_sec: 1000, leeway_sec: 45
    )
    # Negative leeway clamps to 0
    refute AnonSession::Policy.should_attempt_session_refresh?(
      has_token: true, expires_at: 1001, now_sec: 1000, leeway_sec: -10
    )
  end

  def test_definitive_refresh_failure
    %w[
      missing_refresh_token
      invalid_refresh_token
      refresh_token_expired
      refresh_token_revoked
      refresh_token_reused
      principal_not_active
    ].each do |code|
      assert AnonSession::Policy.definitive_refresh_failure?(401, code)
      refute AnonSession::Policy.definitive_refresh_failure?(500, code)
      refute AnonSession::Policy.definitive_refresh_failure?(429, code)
    end

    refute AnonSession::Policy.definitive_refresh_failure?(401, "unauthorized")
    refute AnonSession::Policy.definitive_refresh_failure?(503, "network_error")
    refute AnonSession::Policy.definitive_refresh_failure?(429, "rate_limited")
  end

  def test_safe_cookie_forward
    assert AnonSession::Policy.safe_cookie_forward?("as_refresh")
    refute AnonSession::Policy.safe_cookie_forward?("_rails_session")
    refute AnonSession::Policy.safe_cookie_forward?("AS_REFRESH")
    refute AnonSession::Policy.safe_cookie_forward?("")
    refute AnonSession::Policy.safe_cookie_forward?(nil)
  end

  def test_stale_cache_eligible
    assert AnonSession::Policy.stale_cache_eligible?(has_keys: true, age_ms: 1000, max_stale_ms: 3_600_000)
    assert AnonSession::Policy.stale_cache_eligible?(has_keys: true, age_ms: 3_600_000, max_stale_ms: 3_600_000)
    refute AnonSession::Policy.stale_cache_eligible?(has_keys: true, age_ms: 3_600_001, max_stale_ms: 3_600_000)
    refute AnonSession::Policy.stale_cache_eligible?(has_keys: false, age_ms: 0, max_stale_ms: 3_600_000)
    refute AnonSession::Policy.stale_cache_eligible?(has_keys: true, age_ms: -1, max_stale_ms: 3_600_000)
  end

  def test_kid_miss_cooldown_elapsed
    assert AnonSession::Policy.kid_miss_cooldown_elapsed?(last_forced_refresh_ms: nil, now_ms: 1000,
                                                          cooldown_ms: 30_000)
    assert AnonSession::Policy.kid_miss_cooldown_elapsed?(last_forced_refresh_ms: 0, now_ms: 1000, cooldown_ms: 30_000)
    refute AnonSession::Policy.kid_miss_cooldown_elapsed?(
      last_forced_refresh_ms: 1000, now_ms: 30_999, cooldown_ms: 30_000
    )
    assert AnonSession::Policy.kid_miss_cooldown_elapsed?(
      last_forced_refresh_ms: 1000, now_ms: 31_000, cooldown_ms: 30_000
    )
    assert AnonSession::Policy.kid_miss_cooldown_elapsed?(
      last_forced_refresh_ms: 1000, now_ms: 1000, cooldown_ms: 0
    )
  end

  def test_select_canonical_user_id_and_should_resolve_provider_link
    assert_equal "prn_ext123", AnonSession::Policy.select_canonical_user_id("prn_ext123", "prn_link", "usr_1")
    assert_equal "prn_link", AnonSession::Policy.select_canonical_user_id("legacy_ext", "prn_link", "usr_1")
    assert_equal "prn_link", AnonSession::Policy.select_canonical_user_id("prn_", "prn_link", "usr_1")
    assert_equal "usr_1", AnonSession::Policy.select_canonical_user_id(nil, nil, "usr_1")

    refute AnonSession::Policy.should_resolve_provider_link?("prn_12345")
    assert AnonSession::Policy.should_resolve_provider_link?("prn_")
    assert AnonSession::Policy.should_resolve_provider_link?("legacy_customer_id")
    assert AnonSession::Policy.should_resolve_provider_link?(nil)
  end

  def test_can_send_verified_email
    assert AnonSession::Policy.can_send_verified_email?("alice@example.com", true)
    refute AnonSession::Policy.can_send_verified_email?("alice@example.com", false)
    refute AnonSession::Policy.can_send_verified_email?("alice@example.com", nil)
    refute AnonSession::Policy.can_send_verified_email?("", true)
    refute AnonSession::Policy.can_send_verified_email?(nil, true)
  end

  def test_webhook_timestamp_fresh
    assert AnonSession::Policy.webhook_timestamp_fresh?(1_700_000_000, 1_700_000_300, 300)
    assert AnonSession::Policy.webhook_timestamp_fresh?(1_700_000_300, 1_700_000_000, 300)
    refute AnonSession::Policy.webhook_timestamp_fresh?(1_700_000_000, 1_700_000_301, 300)
    refute AnonSession::Policy.webhook_timestamp_fresh?(1_700_000_301, 1_700_000_000, 300)
    refute AnonSession::Policy.webhook_timestamp_fresh?(0, 100, 300)
    refute AnonSession::Policy.webhook_timestamp_fresh?(100, 100, -1)
  end

  def test_terminal_client_state
    assert AnonSession::Policy.terminal_client_state?(true)
    assert AnonSession::Policy.terminal_client_state?("claimed")
    assert AnonSession::Policy.terminal_client_state?("merged")
    assert AnonSession::Policy.terminal_client_state?("expired")
    assert AnonSession::Policy.terminal_client_state?("revoked")
    refute AnonSession::Policy.terminal_client_state?(false)
    refute AnonSession::Policy.terminal_client_state?(nil)
    refute AnonSession::Policy.terminal_client_state?("active")
  end

  def test_auto_pow_and_session_precedence_and_leading_zero_bits
    assert AnonSession::Policy.should_retry_with_pow?(
      auto_pow: true, has_turnstile_token: false, status: 403, error_code: "pow_required"
    )
    assert AnonSession::Policy.should_retry_with_pow?(
      auto_pow: true, has_turnstile_token: false, status: 403, error_code: "challenge_required"
    )
    refute AnonSession::Policy.should_retry_with_pow?(
      auto_pow: false, has_turnstile_token: false, status: 403, error_code: "pow_required"
    )
    refute AnonSession::Policy.should_retry_with_pow?(
      auto_pow: true, has_turnstile_token: true, status: 403, error_code: "pow_required"
    )

    assert_equal "authenticated",
                 AnonSession::Policy.select_session_kind(has_provider_user: true, has_valid_anon_claims: true)
    assert_equal "anonymous",
                 AnonSession::Policy.select_session_kind(has_provider_user: false, has_valid_anon_claims: true)
    assert_equal "none", AnonSession::Policy.select_session_kind(has_provider_user: false, has_valid_anon_claims: false)

    assert_equal 8, AnonSession::Policy.leading_zero_bits_byte(0)
    assert_equal 7, AnonSession::Policy.leading_zero_bits_byte(1)
    assert_equal 0, AnonSession::Policy.leading_zero_bits_byte(128)
    assert_equal 12, AnonSession::Policy.leading_zero_bits_4(0, 0x0f, 0xff, 0xff)
    assert_equal 32, AnonSession::Policy.leading_zero_bits_4(0, 0, 0, 0)
  end
end
