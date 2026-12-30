use std::sync::atomic::AtomicBool;

use anonsession::{
    count_leading_zero_bits, extract_verified_email, is_allowed_signing_alg,
    is_definitive_refresh_auth_error, is_webhook_timestamp_valid, leading_zero_bits_4,
    leading_zero_bits_byte, resolve_authenticated_principal_id, select_session_kind,
    should_refresh_access_token, should_retry_with_pow, solve_pow_challenge,
    solve_pow_challenge_with_options, validate_jwt_claims_policy, validate_jwt_header_policy,
    AutoPowRetryContext, JwtClaimsPolicyConfig, JwtClaimsPolicyInput, JwtClaimsRejectCode,
    JwtHeaderRejectCode, SessionKind, SolvePowOptions,
};
use sha2::{Digest, Sha256};

#[test]
fn jwt_header_and_claims_policies_enforce_invariants() {
    for alg in ["ES256", "ML-DSA-44", "ML-DSA-65", "RS256"] {
        assert!(is_allowed_signing_alg(alg));
        assert!(validate_jwt_header_policy(Some(alg), Some("kid_1"), Some(alg)).is_ok());
        let other = if alg == "RS256" { "ES256" } else { "RS256" };
        assert_eq!(
            validate_jwt_header_policy(Some(alg), Some("kid_1"), Some(other)),
            Err(JwtHeaderRejectCode::AlgMismatch)
        );
    }

    for bad in ["HS256", "none", "EdDSA"] {
        assert!(!is_allowed_signing_alg(bad));
        assert_eq!(
            validate_jwt_header_policy(Some(bad), Some("kid_1"), Some(bad)),
            Err(JwtHeaderRejectCode::DisallowedAlg)
        );
    }
    assert_eq!(
        validate_jwt_header_policy(Some(""), Some("kid_1"), None),
        Err(JwtHeaderRejectCode::MissingJwtHeader)
    );

    let cfg = JwtClaimsPolicyConfig {
        now_sec: 1_700_000_000,
        clock_tolerance_sec: 30,
        expected_issuer: Some("https://api.anonsession.com/v1/projects/prj_1"),
        require_audience: true,
        require_anon: true,
        require_exp: true,
    };

    let valid = JwtClaimsPolicyInput {
        exp: Some(1_700_000_600),
        nbf: Some(1_700_000_000),
        iss: cfg.expected_issuer,
        aud_match: true,
        sub: Some("prn_1"),
        anon: Some(true),
    };
    assert!(validate_jwt_claims_policy(valid, cfg).is_ok());

    assert_eq!(
        validate_jwt_claims_policy(JwtClaimsPolicyInput { exp: None, ..valid }, cfg),
        Err(JwtClaimsRejectCode::MissingExp)
    );
    assert_eq!(
        validate_jwt_claims_policy(
            JwtClaimsPolicyInput {
                exp: Some(1_700_000_000 - 31),
                ..valid
            },
            cfg
        ),
        Err(JwtClaimsRejectCode::TokenExpired)
    );
    assert_eq!(
        validate_jwt_claims_policy(
            JwtClaimsPolicyInput {
                nbf: Some(1_700_000_000 + 31),
                ..valid
            },
            cfg
        ),
        Err(JwtClaimsRejectCode::TokenNotYetValid)
    );
    assert_eq!(
        validate_jwt_claims_policy(
            JwtClaimsPolicyInput {
                iss: Some("https://evil.example"),
                ..valid
            },
            cfg
        ),
        Err(JwtClaimsRejectCode::InvalidIssuer)
    );
    assert_eq!(
        validate_jwt_claims_policy(
            JwtClaimsPolicyInput {
                aud_match: false,
                ..valid
            },
            cfg
        ),
        Err(JwtClaimsRejectCode::InvalidAudience)
    );
    assert_eq!(
        validate_jwt_claims_policy(
            JwtClaimsPolicyInput {
                sub: Some(""),
                ..valid
            },
            cfg
        ),
        Err(JwtClaimsRejectCode::MissingSubject)
    );
    assert_eq!(
        validate_jwt_claims_policy(
            JwtClaimsPolicyInput {
                anon: Some(false),
                ..valid
            },
            cfg
        ),
        Err(JwtClaimsRejectCode::NotAnonymous)
    );
}

#[test]
fn webhook_refresh_pow_and_resolution_policies() {
    let now = 1_767_000_000;
    assert!(is_webhook_timestamp_valid(now - 300, now, 300));
    assert!(is_webhook_timestamp_valid(now + 300, now, 300));
    assert!(!is_webhook_timestamp_valid(now - 301, now, 300));
    assert!(!is_webhook_timestamp_valid(0, now, 300));
    assert!(!is_webhook_timestamp_valid(now, now, -1));

    assert!(should_refresh_access_token(false, now + 600, now, 45));
    assert!(should_refresh_access_token(true, now + 45, now, 45));
    assert!(!should_refresh_access_token(true, now + 46, now, 45));

    assert!(should_retry_with_pow(AutoPowRetryContext {
        auto_pow: true,
        has_turnstile_token: false,
        status: 403,
        error_code: "challenge_required",
    }));
    assert!(!should_retry_with_pow(AutoPowRetryContext {
        auto_pow: true,
        has_turnstile_token: true,
        status: 403,
        error_code: "challenge_required",
    }));
    assert!(!should_retry_with_pow(AutoPowRetryContext {
        auto_pow: true,
        has_turnstile_token: false,
        status: 403,
        error_code: "turnstile_failed",
    }));

    assert_eq!(select_session_kind(true, true), SessionKind::Authenticated);
    assert_eq!(select_session_kind(false, true), SessionKind::Anonymous);
    assert_eq!(select_session_kind(false, false), SessionKind::None);

    assert!(is_definitive_refresh_auth_error(
        401,
        "refresh_token_expired"
    ));
    assert!(!is_definitive_refresh_auth_error(
        503,
        "service_unavailable"
    ));
    assert!(!is_definitive_refresh_auth_error(401, "rate_limited"));

    assert_eq!(
        extract_verified_email(Some("a@b.com"), true),
        Some("a@b.com")
    );
    assert_eq!(extract_verified_email(Some("a@b.com"), false), None);
    assert_eq!(extract_verified_email(Some(""), true), None);

    assert_eq!(
        resolve_authenticated_principal_id(Some("prn_ext"), Some("prn_link"), "usr_1"),
        "prn_ext"
    );
    assert_eq!(
        resolve_authenticated_principal_id(Some("crm_999"), Some("prn_link"), "usr_1"),
        "prn_link"
    );
    assert_eq!(
        resolve_authenticated_principal_id(Some("crm_999"), None, "usr_1"),
        "usr_1"
    );
}

#[test]
fn leading_zero_bits_and_pow_solver_work() {
    for b in 0u8..=255 {
        let z = leading_zero_bits_byte(b);
        assert!(z <= 8);
        for k in 0u32..=8 {
            let threshold = 1u16 << (8 - k);
            assert_eq!(z >= k, (b as u16) < threshold);
        }
    }

    assert!(leading_zero_bits_4(0, 0, 63, 255) >= 18);
    assert!(leading_zero_bits_4(0, 0, 64, 0) < 18);

    let challenge = "pow_rust_challenge";
    let nonce = solve_pow_challenge(challenge, 10).unwrap();
    let digest = Sha256::digest(format!("{challenge}:{nonce}").as_bytes());
    assert!(count_leading_zero_bits(&digest) >= 10);

    assert!(solve_pow_challenge(challenge, 0).is_err());
    assert!(solve_pow_challenge(challenge, 33).is_err());

    let cancel = AtomicBool::new(true);
    let err = solve_pow_challenge_with_options(
        challenge,
        24,
        SolvePowOptions {
            max_iterations: 100_000,
            cancel: Some(&cancel),
        },
    )
    .unwrap_err();
    assert_eq!(err.code, "pow_aborted");
}
