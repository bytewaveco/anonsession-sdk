defmodule AnonSession.PolicyAndPowTest do
  use ExUnit.Case, async: true

  alias AnonSession.Error
  alias AnonSession.Policy
  alias AnonSession.Pow

  test "root module exposes version and default base URL" do
    assert AnonSession.version() == "0.3.2"
    assert AnonSession.default_base_url() == "https://api.anonsession.com"
  end

  test "allowed_signing_alg? enforces strict allowlist" do
    assert Policy.allowed_signing_algs() == ["ES256", "ML-DSA-44", "ML-DSA-65", "RS256"]
    assert Policy.allowed_signing_alg?("ES256")
    assert Policy.allowed_signing_alg?("RS256")
    assert Policy.allowed_signing_alg?("ML-DSA-44")
    assert Policy.allowed_signing_alg?("ML-DSA-65")

    refute Policy.allowed_signing_alg?("none")
    refute Policy.allowed_signing_alg?("HS256")
    refute Policy.allowed_signing_alg?("EdDSA")
    refute Policy.allowed_signing_alg?("")
    refute Policy.allowed_signing_alg?(nil)
  end

  test "validate_jwt_header_policy checks presence, allowlist, and JWK match" do
    assert Policy.validate_jwt_header_policy("ES256", "kid_1", "ES256") == :ok
    assert Policy.validate_jwt_header_policy("ES256", "kid_1", nil) == :ok

    assert Policy.validate_jwt_header_policy(nil, "kid_1", nil) ==
             {:error, "missing_jwt_header"}

    assert Policy.validate_jwt_header_policy("ES256", "", nil) ==
             {:error, "missing_jwt_header"}

    assert Policy.validate_jwt_header_policy("HS256", "kid_1", nil) ==
             {:error, "disallowed_alg"}

    assert Policy.validate_jwt_header_policy("ES256", "kid_1", "RS256") ==
             {:error, "alg_mismatch"}
  end

  test "validate_jwt_claims_policy validates exp, nbf, iss, aud, sub, anon, and leeway" do
    base_claims = %{
      exp: 1_000,
      nbf: 900,
      iss: "https://api.anonsession.com/v1/projects/prj_1",
      aud_match: true,
      sub: "prn_123",
      anon: true
    }

    base_cfg = %{
      now_sec: 950,
      clock_tolerance_sec: 30,
      expected_issuer: "https://api.anonsession.com/v1/projects/prj_1",
      require_audience: true,
      require_anon: true,
      require_exp: true
    }

    assert Policy.validate_jwt_claims_policy(base_claims, base_cfg) == :ok

    # Within clock tolerance (exp=1000 + 30 >= 1030)
    assert Policy.validate_jwt_claims_policy(base_claims, %{base_cfg | now_sec: 1_030}) == :ok

    # Past clock tolerance
    assert Policy.validate_jwt_claims_policy(base_claims, %{base_cfg | now_sec: 1_031}) ==
             {:error, "token_expired"}

    # Negative clock tolerance clamps to 0
    assert Policy.validate_jwt_claims_policy(
             base_claims,
             %{base_cfg | now_sec: 1_001, clock_tolerance_sec: -10}
           ) == {:error, "token_expired"}

    # Missing exp when required
    assert Policy.validate_jwt_claims_policy(Map.delete(base_claims, :exp), base_cfg) ==
             {:error, "missing_exp"}

    # Not yet valid
    assert Policy.validate_jwt_claims_policy(base_claims, %{base_cfg | now_sec: 869}) ==
             {:error, "token_not_yet_valid"}

    # Wrong issuer
    assert Policy.validate_jwt_claims_policy(%{base_claims | iss: "https://evil"}, base_cfg) ==
             {:error, "invalid_issuer"}

    # Wrong audience
    assert Policy.validate_jwt_claims_policy(%{base_claims | aud_match: false}, base_cfg) ==
             {:error, "invalid_audience"}

    # Missing subject
    assert Policy.validate_jwt_claims_policy(%{base_claims | sub: ""}, base_cfg) ==
             {:error, "missing_subject"}

    # Not anonymous
    assert Policy.validate_jwt_claims_policy(%{base_claims | anon: false}, base_cfg) ==
             {:error, "not_anonymous"}
  end

  test "webhook_timestamp_valid? enforces positive timestamp and symmetric replay window" do
    assert Policy.webhook_timestamp_valid?(1_000, 1_300, 300)
    assert Policy.webhook_timestamp_valid?(1_300, 1_000, 300)
    refute Policy.webhook_timestamp_valid?(1_000, 1_301, 300)
    refute Policy.webhook_timestamp_valid?(1_301, 1_000, 300)
    refute Policy.webhook_timestamp_valid?(0, 0, 300)
    refute Policy.webhook_timestamp_valid?(1_000, 1_000, -1)
  end

  test "leading_zero_bits_byte and leading_zero_bits_4 compute exact counts" do
    assert Policy.leading_zero_bits_byte(0) == 8
    assert Policy.leading_zero_bits_byte(1) == 7
    assert Policy.leading_zero_bits_byte(2) == 6
    assert Policy.leading_zero_bits_byte(0x0F) == 4
    assert Policy.leading_zero_bits_byte(0x80) == 0

    assert Policy.leading_zero_bits_4(0x40, 0, 0, 0) == 1
    assert Policy.leading_zero_bits_4(0, 0x08, 0, 0) == 12
    assert Policy.leading_zero_bits_4(0, 0, 0x01, 0) == 23
    assert Policy.leading_zero_bits_4(0, 0, 0, 0) == 32
  end

  test "should_refresh_access_token?, should_retry_with_pow?, and session precedence" do
    assert Policy.should_refresh_access_token?(false, 2_000, 1_000, 45)
    assert Policy.should_refresh_access_token?(true, 1_045, 1_000, 45)
    refute Policy.should_refresh_access_token?(true, 1_046, 1_000, 45)
    refute Policy.should_refresh_access_token?(true, 1_001, 1_000, -30)

    assert Policy.should_retry_with_pow?(%{
             auto_pow: true,
             has_turnstile_token: false,
             status: 403,
             error_code: "pow_required"
           })

    assert Policy.should_retry_with_pow?(%{
             auto_pow: true,
             has_turnstile_token: false,
             status: 403,
             error_code: "challenge_required"
           })

    refute Policy.should_retry_with_pow?(%{
             auto_pow: true,
             has_turnstile_token: true,
             status: 403,
             error_code: "pow_required"
           })

    refute Policy.should_retry_with_pow?(%{
             auto_pow: false,
             has_turnstile_token: false,
             status: 403,
             error_code: "pow_required"
           })

    assert Policy.select_session_kind(true, true) == :authenticated
    assert Policy.select_session_kind(true, false) == :authenticated
    assert Policy.select_session_kind(false, true) == :anonymous
    assert Policy.select_session_kind(false, false) == :none
  end

  test "definitive_refresh_auth_error?, verified email guard, and canonical principal resolution" do
    assert Policy.definitive_refresh_auth_error?(401, "missing_refresh_token")
    assert Policy.definitive_refresh_auth_error?(401, "refresh_token_expired")
    assert Policy.definitive_refresh_auth_error?(401, "refresh_token_reused")
    assert Policy.definitive_refresh_auth_error?(401, "principal_not_active")

    refute Policy.definitive_refresh_auth_error?(500, "refresh_token_expired")
    refute Policy.definitive_refresh_auth_error?(429, "rate_limited")
    refute Policy.definitive_refresh_auth_error?(401, "unknown_error")

    assert Policy.can_send_verified_email?("a@b.com", true)
    refute Policy.can_send_verified_email?("a@b.com", false)
    refute Policy.can_send_verified_email?("", true)
    refute Policy.can_send_verified_email?(nil, true)
    assert Policy.extract_verified_email("a@b.com", true) == "a@b.com"
    assert Policy.extract_verified_email("a@b.com", false) == nil

    assert Policy.canonical_principal_id?("prn_abc")
    refute Policy.canonical_principal_id?("prn_")
    refute Policy.canonical_principal_id?("user_123")
    refute Policy.canonical_principal_id?(nil)

    assert Policy.resolve_authenticated_principal_id("prn_ext", "prn_link", "usr_1") ==
             "prn_ext"

    assert Policy.resolve_authenticated_principal_id("legacy", "prn_link", "usr_1") ==
             "prn_link"

    assert Policy.resolve_authenticated_principal_id("legacy", nil, "usr_1") == "usr_1"
  end

  test "Pow.count_leading_zero_bits and Pow.solve_challenge" do
    assert Pow.count_leading_zero_bits(<<0, 0, 0x10, 0xFF>>) == 19
    assert Pow.count_leading_zero_bits(<<0, 0>>) == 16

    {:ok, nonce} = Pow.solve_challenge("elixir-pow-test", 10, start_nonce: 5)
    assert String.to_integer(nonce) >= 5
    digest = :crypto.hash(:sha256, "elixir-pow-test:#{nonce}")
    assert Pow.count_leading_zero_bits(digest) >= 10

    assert {:error, %Error{status: 400, code: "invalid_pow_difficulty"}} =
             Pow.solve_challenge("abc", 0)

    assert {:error, %Error{status: 400, code: "invalid_pow_difficulty"}} =
             Pow.solve_challenge("abc", 33)

    assert {:error, %Error{status: 500, code: "pow_exhausted"}} =
             Pow.solve_challenge("hard-challenge", 30, max_iterations: 3)
  end
end
