"""Contract tests for pure policy predicates and SHA-256 Proof-of-Work solving."""

from __future__ import annotations

import hashlib

import pytest

from anonsession import (
    AutoPowRetryContext,
    JwtClaimsPolicyConfig,
    JwtClaimsPolicyInput,
    count_leading_zero_bits,
    extract_verified_email,
    is_allowed_signing_alg,
    is_definitive_refresh_auth_error,
    is_webhook_timestamp_valid,
    leading_zero_bits_4,
    leading_zero_bits_byte,
    resolve_authenticated_principal_id,
    select_session_kind,
    should_refresh_access_token,
    should_retry_with_pow,
    solve_pow_challenge,
    validate_jwt_claims_policy,
    validate_jwt_header_policy,
)


@pytest.mark.parametrize(
    ("alg", "expected"),
    [
        ("ES256", True),
        ("ML-DSA-44", True),
        ("ML-DSA-65", True),
        ("RS256", True),
        ("HS256", False),
        ("none", False),
        ("EdDSA", False),
        ("", False),
    ],
)
def test_jwt_header_policy_allowlist_and_alg_agreement(alg: str, expected: bool) -> None:
    assert is_allowed_signing_alg(alg) is expected
    res = validate_jwt_header_policy(alg, "kid_1", alg)
    assert res.ok is expected
    if not expected:
        assert res.code in ("missing_jwt_header", "disallowed_alg")

    if expected:
        other = "RS256" if alg != "RS256" else "ES256"
        mismatch = validate_jwt_header_policy(alg, "kid_1", other)
        assert mismatch.ok is False
        assert mismatch.code == "alg_mismatch"


def test_jwt_claims_policy_enforces_expiry_nbf_issuer_audience_subject_anon() -> None:
    base_cfg = JwtClaimsPolicyConfig(
        now_sec=1_700_000_000,
        clock_tolerance_sec=30,
        expected_issuer="https://api.anonsession.com/v1/projects/prj_1",
        require_audience=True,
        require_anon=True,
        require_exp=True,
    )

    ok = validate_jwt_claims_policy(
        JwtClaimsPolicyInput(
            exp=1_700_000_600,
            nbf=1_700_000_000,
            iss="https://api.anonsession.com/v1/projects/prj_1",
            aud_match=True,
            sub="prn_1",
            anon=True,
        ),
        base_cfg,
    )
    assert ok.ok is True

    cases = [
        (
            JwtClaimsPolicyInput(
                exp=None,
                iss=base_cfg.expected_issuer,
                aud_match=True,
                sub="prn_1",
                anon=True,
            ),
            "missing_exp",
        ),
        (
            JwtClaimsPolicyInput(
                exp=1_700_000_000 - 31,
                iss=base_cfg.expected_issuer,
                aud_match=True,
                sub="prn_1",
                anon=True,
            ),
            "token_expired",
        ),
        (
            JwtClaimsPolicyInput(
                exp=1_700_000_600,
                nbf=1_700_000_000 + 31,
                iss=base_cfg.expected_issuer,
                aud_match=True,
                sub="prn_1",
                anon=True,
            ),
            "token_not_yet_valid",
        ),
        (
            JwtClaimsPolicyInput(
                exp=1_700_000_600,
                iss="https://evil.example",
                aud_match=True,
                sub="prn_1",
                anon=True,
            ),
            "invalid_issuer",
        ),
        (
            JwtClaimsPolicyInput(
                exp=1_700_000_600,
                iss=base_cfg.expected_issuer,
                aud_match=False,
                sub="prn_1",
                anon=True,
            ),
            "invalid_audience",
        ),
        (
            JwtClaimsPolicyInput(
                exp=1_700_000_600,
                iss=base_cfg.expected_issuer,
                aud_match=True,
                sub="",
                anon=True,
            ),
            "missing_subject",
        ),
        (
            JwtClaimsPolicyInput(
                exp=1_700_000_600,
                iss=base_cfg.expected_issuer,
                aud_match=True,
                sub="prn_1",
                anon=False,
            ),
            "not_anonymous",
        ),
    ]
    for claims, expected_code in cases:
        res = validate_jwt_claims_policy(claims, base_cfg)
        assert res.ok is False
        assert res.code == expected_code


def test_webhook_replay_window_and_refresh_and_resolution_policies() -> None:
    now = 1_767_000_000
    assert is_webhook_timestamp_valid(now - 300, now, 300) is True
    assert is_webhook_timestamp_valid(now + 300, now, 300) is True
    assert is_webhook_timestamp_valid(now - 301, now, 300) is False
    assert is_webhook_timestamp_valid(0, now, 300) is False
    assert is_webhook_timestamp_valid(now, now, -1) is False

    assert should_refresh_access_token(False, now + 600, now, 45) is True
    assert should_refresh_access_token(True, now + 45, now, 45) is True
    assert should_refresh_access_token(True, now + 46, now, 45) is False

    assert should_retry_with_pow(
        AutoPowRetryContext(
            auto_pow=True,
            has_turnstile_token=False,
            status=403,
            error_code="challenge_required",
        )
    )
    assert not should_retry_with_pow(
        AutoPowRetryContext(
            auto_pow=True,
            has_turnstile_token=True,
            status=403,
            error_code="challenge_required",
        )
    )
    assert not should_retry_with_pow(
        AutoPowRetryContext(
            auto_pow=True,
            has_turnstile_token=False,
            status=403,
            error_code="turnstile_failed",
        )
    )

    assert select_session_kind(has_provider_user=True, has_valid_anon_claims=True) == (
        "authenticated"
    )
    assert select_session_kind(has_provider_user=False, has_valid_anon_claims=True) == "anonymous"
    assert select_session_kind(has_provider_user=False, has_valid_anon_claims=False) == "none"

    assert is_definitive_refresh_auth_error(401, "refresh_token_expired") is True
    assert is_definitive_refresh_auth_error(503, "service_unavailable") is False
    assert is_definitive_refresh_auth_error(401, "rate_limited") is False

    assert extract_verified_email("a@b.com", True) == "a@b.com"
    assert extract_verified_email("a@b.com", False) is None
    assert extract_verified_email("", True) is None

    assert resolve_authenticated_principal_id("prn_ext", "prn_link", "usr_1") == "prn_ext"
    assert resolve_authenticated_principal_id("crm_999", "prn_link", "usr_1") == "prn_link"
    assert resolve_authenticated_principal_id("crm_999", None, "usr_1") == "usr_1"


def test_leading_zero_bits_and_pow_solver() -> None:
    for b in range(256):
        z = leading_zero_bits_byte(b)
        assert 0 <= z <= 8
        for k in range(9):
            assert (z >= k) is (b < (1 << (8 - k)))

    assert leading_zero_bits_4(0, 0, 63, 255) >= 18
    assert leading_zero_bits_4(0, 0, 64, 0) < 18

    challenge = "pow_test_challenge_123"
    nonce = solve_pow_challenge(challenge, 10)
    digest = hashlib.sha256(f"{challenge}:{nonce}".encode()).digest()
    assert count_leading_zero_bits(digest) >= 10

    with pytest.raises(ValueError):
        solve_pow_challenge(challenge, 0)
    with pytest.raises(ValueError):
        solve_pow_challenge(challenge, 33)
    with pytest.raises(InterruptedError):
        solve_pow_challenge(challenge, 24, cancel_check=lambda: True)
