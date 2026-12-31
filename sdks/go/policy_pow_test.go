package anonsession_test

import (
	"context"
	"crypto/sha256"
	"fmt"
	"testing"

	"github.com/bytewaveco/anonsession-sdk/sdks/go"
)

func TestAllowedSigningAlgsAndHeaderPolicy(t *testing.T) {
	allowed := []string{"ES256", "RS256", "ML-DSA-44", "ML-DSA-65"}
	for _, alg := range allowed {
		if !anonsession.IsAllowedSigningAlg(alg) {
			t.Fatalf("expected %s to be allowed", alg)
		}
		res := anonsession.ValidateJwtHeaderPolicy(alg, "k1", alg)
		if !res.OK {
			t.Fatalf("expected header policy OK for %s, got %s", alg, res.Code)
		}
	}

	disallowed := []string{"", "none", "None", "HS256", "EdDSA", "ML-DSA-87", "PS256"}
	for _, alg := range disallowed {
		if anonsession.IsAllowedSigningAlg(alg) {
			t.Fatalf("expected %q to be disallowed", alg)
		}
	}

	if r := anonsession.ValidateJwtHeaderPolicy("", "k1", ""); r.OK || r.Code != "missing_jwt_header" {
		t.Fatalf("unexpected result for missing alg: %+v", r)
	}
	if r := anonsession.ValidateJwtHeaderPolicy("ES256", "", ""); r.OK || r.Code != "missing_jwt_header" {
		t.Fatalf("unexpected result for missing kid: %+v", r)
	}
	if r := anonsession.ValidateJwtHeaderPolicy("HS256", "k1", "HS256"); r.OK || r.Code != "disallowed_alg" {
		t.Fatalf("unexpected result for disallowed alg: %+v", r)
	}
	if r := anonsession.ValidateJwtHeaderPolicy("ES256", "k1", "RS256"); r.OK || r.Code != "alg_mismatch" {
		t.Fatalf("unexpected result for alg mismatch: %+v", r)
	}
}

func TestJwtClaimsPolicy(t *testing.T) {
	now := int64(1_700_000_000)
	expValid := now + 60
	expExpired := now - 31
	nbfFuture := now + 31
	anonTrue := true
	anonFalse := false

	baseCfg := anonsession.JwtClaimsPolicyConfig{
		NowSec:            now,
		ClockToleranceSec: 30,
		ExpectedIssuer:    "https://api.anonsession.com/v1/projects/prj_1",
		RequireAudience:   true,
		RequireAnon:       true,
		RequireExp:        true,
	}

	cases := []struct {
		name     string
		claims   anonsession.JwtClaimsPolicyInput
		wantCode string
	}{
		{
			name: "valid",
			claims: anonsession.JwtClaimsPolicyInput{
				Exp: &expValid, Iss: baseCfg.ExpectedIssuer, AudMatch: true, Sub: "prn_1", Anon: &anonTrue,
			},
			wantCode: "",
		},
		{
			name: "missing exp",
			claims: anonsession.JwtClaimsPolicyInput{
				Iss: baseCfg.ExpectedIssuer, AudMatch: true, Sub: "prn_1", Anon: &anonTrue,
			},
			wantCode: "missing_exp",
		},
		{
			name: "expired beyond tolerance",
			claims: anonsession.JwtClaimsPolicyInput{
				Exp: &expExpired, Iss: baseCfg.ExpectedIssuer, AudMatch: true, Sub: "prn_1", Anon: &anonTrue,
			},
			wantCode: "token_expired",
		},
		{
			name: "nbf in future",
			claims: anonsession.JwtClaimsPolicyInput{
				Exp: &expValid, Nbf: &nbfFuture, Iss: baseCfg.ExpectedIssuer, AudMatch: true, Sub: "prn_1", Anon: &anonTrue,
			},
			wantCode: "token_not_yet_valid",
		},
		{
			name: "wrong issuer",
			claims: anonsession.JwtClaimsPolicyInput{
				Exp: &expValid, Iss: "https://evil.example", AudMatch: true, Sub: "prn_1", Anon: &anonTrue,
			},
			wantCode: "invalid_issuer",
		},
		{
			name: "wrong audience",
			claims: anonsession.JwtClaimsPolicyInput{
				Exp: &expValid, Iss: baseCfg.ExpectedIssuer, AudMatch: false, Sub: "prn_1", Anon: &anonTrue,
			},
			wantCode: "invalid_audience",
		},
		{
			name: "missing subject",
			claims: anonsession.JwtClaimsPolicyInput{
				Exp: &expValid, Iss: baseCfg.ExpectedIssuer, AudMatch: true, Sub: "", Anon: &anonTrue,
			},
			wantCode: "missing_subject",
		},
		{
			name: "not anonymous",
			claims: anonsession.JwtClaimsPolicyInput{
				Exp: &expValid, Iss: baseCfg.ExpectedIssuer, AudMatch: true, Sub: "prn_1", Anon: &anonFalse,
			},
			wantCode: "not_anonymous",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res := anonsession.ValidateJwtClaimsPolicy(tc.claims, baseCfg)
			if tc.wantCode == "" && !res.OK {
				t.Fatalf("expected OK, got %+v", res)
			}
			if tc.wantCode != "" && (res.OK || res.Code != tc.wantCode) {
				t.Fatalf("expected code %q, got %+v", tc.wantCode, res)
			}
		})
	}
}

func TestIdentityAndRefreshPolicies(t *testing.T) {
	if anonsession.SelectSessionKind(true, true) != anonsession.SessionKindAuthenticated {
		t.Fatal("authenticated user must never downgrade to anonymous")
	}
	if anonsession.SelectSessionKind(false, true) != anonsession.SessionKindAnonymous {
		t.Fatal("expected anonymous kind")
	}
	if anonsession.SelectSessionKind(false, false) != anonsession.SessionKindNone {
		t.Fatal("expected none kind")
	}

	if got := anonsession.ResolveAuthenticatedPrincipalID("prn_ext", "prn_link", "usr_1"); got != "prn_ext" {
		t.Fatalf("expected prn_ext, got %s", got)
	}
	if got := anonsession.ResolveAuthenticatedPrincipalID("legacy_ext", "prn_link", "usr_1"); got != "prn_link" {
		t.Fatalf("non-prn externalId must not shadow resolved link; got %s", got)
	}
	if got := anonsession.ResolveAuthenticatedPrincipalID("", "", "usr_1"); got != "usr_1" {
		t.Fatalf("expected fallback provider user id, got %s", got)
	}

	if anonsession.ExtractVerifiedEmail("a@b.com", false) != "" {
		t.Fatal("unverified email must not be forwarded")
	}
	if anonsession.ExtractVerifiedEmail("a@b.com", true) != "a@b.com" {
		t.Fatal("verified email must be returned")
	}

	if !anonsession.IsDefinitiveRefreshAuthError(401, "refresh_token_revoked") {
		t.Fatal("401 refresh_token_revoked must be definitive")
	}
	if anonsession.IsDefinitiveRefreshAuthError(500, "refresh_token_revoked") {
		t.Fatal("500 must never be definitive refresh auth error")
	}
	if anonsession.IsDefinitiveRefreshAuthError(429, "rate_limited") {
		t.Fatal("429 must never be definitive refresh auth error")
	}
}

func TestPowChallengeSolver(t *testing.T) {
	if got := anonsession.CountLeadingZeroBits([]byte{0x00, 0x0f, 0xff}); got != 12 {
		t.Fatalf("expected 12 leading zero bits, got %d", got)
	}

	challenge := "pow-test-challenge-go"
	difficulty := 10
	nonce, err := anonsession.SolvePowChallenge(context.Background(), challenge, difficulty)
	if err != nil {
		t.Fatalf("SolvePowChallenge failed: %v", err)
	}
	sum := sha256.Sum256([]byte(fmt.Sprintf("%s:%s", challenge, nonce)))
	if got := anonsession.CountLeadingZeroBits(sum[:]); got < difficulty {
		t.Fatalf("solved nonce %q has only %d leading zero bits, want >= %d", nonce, got, difficulty)
	}

	// Exhaustion returns 500 pow_exhausted
	_, err = anonsession.SolvePowChallengeWithOptions(
		context.Background(),
		challenge,
		64,
		anonsession.SolvePowOptions{MaxIterations: 16},
	)
	if err == nil {
		t.Fatal("expected pow_exhausted error")
	}
}
