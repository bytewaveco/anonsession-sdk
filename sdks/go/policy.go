package anonsession

import (
	"math/bits"
	"strings"
)

// AllowedSigningAlgs lists the JWT signing algorithms accepted by AnonSession JWKS verification.
var AllowedSigningAlgs = []SigningAlg{
	SigningAlgES256,
	SigningAlgMLDSA44,
	SigningAlgMLDSA65,
	SigningAlgRS256,
}

// IsAllowedSigningAlg reports whether alg is in AnonSession's allowlist, preventing algorithm-confusion attacks.
func IsAllowedSigningAlg(alg string) bool {
	switch SigningAlg(alg) {
	case SigningAlgES256, SigningAlgMLDSA44, SigningAlgMLDSA65, SigningAlgRS256:
		return true
	default:
		return false
	}
}

// JwtHeaderPolicyResult is the outcome of validating a JWT header against allowed algorithms and the matched JWK.
type JwtHeaderPolicyResult struct {
	// OK is true when header validation passed.
	OK bool
	// Code is the exact machine-readable rejection reason ("missing_jwt_header", "disallowed_alg", or "alg_mismatch").
	Code string
}

// ValidateJwtHeaderPolicy validates JWT header alg/kid presence, allowlist membership, and JWK agreement.
func ValidateJwtHeaderPolicy(headerAlg, headerKid, jwkAlg string) JwtHeaderPolicyResult {
	if headerAlg == "" || headerKid == "" {
		return JwtHeaderPolicyResult{OK: false, Code: "missing_jwt_header"}
	}
	if !IsAllowedSigningAlg(headerAlg) {
		return JwtHeaderPolicyResult{OK: false, Code: "disallowed_alg"}
	}
	if jwkAlg != "" && jwkAlg != headerAlg {
		return JwtHeaderPolicyResult{OK: false, Code: "alg_mismatch"}
	}
	return JwtHeaderPolicyResult{OK: true}
}

// JwtClaimsPolicyInput holds normalized claim fields evaluated by ValidateJwtClaimsPolicy.
type JwtClaimsPolicyInput struct {
	// Exp is the token expiry Unix timestamp in seconds, if present.
	Exp *int64
	// Nbf is the optional not-before Unix timestamp in seconds.
	Nbf *int64
	// Iss is the token issuer claim.
	Iss string
	// AudMatch reports whether aud matched the expected project ID.
	AudMatch bool
	// Sub is the subject claim carrying the principal ID.
	Sub string
	// Anon is the anonymous session discriminator claim, if present.
	Anon *bool
}

// JwtClaimsPolicyConfig holds clock and policy expectations for ValidateJwtClaimsPolicy.
type JwtClaimsPolicyConfig struct {
	// NowSec is the current wall-clock Unix timestamp in seconds.
	NowSec int64
	// ClockToleranceSec is the allowed clock-skew leeway in seconds (negative values clamp to 0).
	ClockToleranceSec int64
	// ExpectedIssuer is an optional required issuer string.
	ExpectedIssuer string
	// RequireAudience reports whether AudMatch must be true.
	RequireAudience bool
	// RequireAnon reports whether Anon must be true.
	RequireAnon bool
	// RequireExp reports whether Exp must be present.
	RequireExp bool
}

// JwtClaimsPolicyResult is the outcome of ValidateJwtClaimsPolicy.
type JwtClaimsPolicyResult struct {
	// OK is true when all policy checks passed.
	OK bool
	// Code is the machine-readable rejection reason for the first failing check.
	Code string
}

// ValidateJwtClaimsPolicy evaluates decoded JWT claims against expiry, not-before, issuer, audience, subject, and anon rules.
func ValidateJwtClaimsPolicy(claims JwtClaimsPolicyInput, cfg JwtClaimsPolicyConfig) JwtClaimsPolicyResult {
	tolerance := cfg.ClockToleranceSec
	if tolerance < 0 {
		tolerance = 0
	}

	if cfg.RequireExp && claims.Exp == nil {
		return JwtClaimsPolicyResult{OK: false, Code: "missing_exp"}
	}
	if claims.Exp != nil && *claims.Exp+tolerance < cfg.NowSec {
		return JwtClaimsPolicyResult{OK: false, Code: "token_expired"}
	}
	if claims.Nbf != nil && *claims.Nbf-tolerance > cfg.NowSec {
		return JwtClaimsPolicyResult{OK: false, Code: "token_not_yet_valid"}
	}
	if cfg.ExpectedIssuer != "" && claims.Iss != cfg.ExpectedIssuer {
		return JwtClaimsPolicyResult{OK: false, Code: "invalid_issuer"}
	}
	if cfg.RequireAudience && !claims.AudMatch {
		return JwtClaimsPolicyResult{OK: false, Code: "invalid_audience"}
	}
	if claims.Sub == "" {
		return JwtClaimsPolicyResult{OK: false, Code: "missing_subject"}
	}
	if cfg.RequireAnon && (claims.Anon == nil || !*claims.Anon) {
		return JwtClaimsPolicyResult{OK: false, Code: "not_anonymous"}
	}

	return JwtClaimsPolicyResult{OK: true}
}

// IsWebhookTimestampValid reports whether a webhook signature timestamp falls within the allowed replay window.
func IsWebhookTimestampValid(timestamp, nowSec, toleranceSec int64) bool {
	if timestamp <= 0 || toleranceSec < 0 {
		return false
	}
	return nowSec-timestamp <= toleranceSec && timestamp-nowSec <= toleranceSec
}

// LeadingZeroBitsByte counts the exact number of leading zero bits in a single unsigned byte (0..8).
func LeadingZeroBitsByte(b byte) int {
	return bits.LeadingZeros8(b)
}

// LeadingZeroBits4 counts the exact number of leading zero bits across the first four bytes of a SHA-256 digest.
func LeadingZeroBits4(b0, b1, b2, b3 byte) int {
	if b0 != 0 {
		return LeadingZeroBitsByte(b0)
	}
	if b1 != 0 {
		return 8 + LeadingZeroBitsByte(b1)
	}
	if b2 != 0 {
		return 16 + LeadingZeroBitsByte(b2)
	}
	return 24 + LeadingZeroBitsByte(b3)
}

// ShouldRefreshAccessToken reports whether the client must refresh or mint a new Bearer access token before use.
func ShouldRefreshAccessToken(hasToken bool, expiresAt, nowSec, leewaySec int64) bool {
	if !hasToken {
		return true
	}
	safeLeeway := leewaySec
	if safeLeeway < 0 {
		safeLeeway = 0
	}
	return expiresAt-safeLeeway <= nowSec
}

// AutoPowRetryContext holds inputs evaluated by ShouldRetryWithPow.
type AutoPowRetryContext struct {
	// AutoPow reports whether automatic Proof-of-Work solving is enabled on the client.
	AutoPow bool
	// HasTurnstileToken reports whether the caller already supplied a Turnstile token.
	HasTurnstileToken bool
	// Status is the HTTP status code returned by POST /v1/sessions.
	Status int
	// ErrorCode is the machine-readable AnonSession error code from the rejected mint response.
	ErrorCode string
}

// ShouldRetryWithPow reports whether the client should automatically fetch and solve a Proof-of-Work challenge.
func ShouldRetryWithPow(ctx AutoPowRetryContext) bool {
	return ctx.AutoPow &&
		!ctx.HasTurnstileToken &&
		ctx.Status == 403 &&
		(ctx.ErrorCode == "pow_required" || ctx.ErrorCode == "challenge_required")
}

// SessionKind classifies the resolved session precedence.
type SessionKind string

const (
	// SessionKindAuthenticated indicates an authenticated provider user session.
	SessionKindAuthenticated SessionKind = "authenticated"
	// SessionKindAnonymous indicates a locally verified anonymous session.
	SessionKindAnonymous SessionKind = "anonymous"
	// SessionKindNone indicates neither an authenticated nor anonymous session is present.
	SessionKindNone SessionKind = "none"
)

// SelectSessionKind resolves unified session precedence so authenticated provider users never downgrade to anonymous.
func SelectSessionKind(hasProviderUser, hasValidAnonClaims bool) SessionKind {
	if hasProviderUser {
		return SessionKindAuthenticated
	}
	if hasValidAnonClaims {
		return SessionKindAnonymous
	}
	return SessionKindNone
}

// IsDefinitiveRefreshAuthError reports whether a refresh error definitively means the anonymous session is dead
// and it is safe to mint a replacement identity (as opposed to transient 5xx, 429, or network errors).
func IsDefinitiveRefreshAuthError(status int, code string) bool {
	if status != 401 {
		return false
	}
	switch code {
	case "missing_refresh_token",
		"invalid_refresh_token",
		"refresh_token_expired",
		"refresh_token_revoked",
		"refresh_token_reused",
		"principal_not_active":
		return true
	default:
		return false
	}
}

// ExtractVerifiedEmail returns email for deferred-claim verification only when emailVerified is true and email is non-empty.
func ExtractVerifiedEmail(email string, emailVerified bool) string {
	if !emailVerified || email == "" {
		return ""
	}
	return email
}

// IsCanonicalPrincipalID reports whether value is an AnonSession canonical principal ID (prn_...).
func IsCanonicalPrincipalID(value string) bool {
	return len(value) > 4 && strings.HasPrefix(value, "prn_")
}

// ResolveAuthenticatedPrincipalID resolves the highest-precedence canonical principal ID
// (prn_ externalID > resolvedLinkID > providerUserID).
func ResolveAuthenticatedPrincipalID(externalID, resolvedLinkID, providerUserID string) string {
	if IsCanonicalPrincipalID(externalID) {
		return externalID
	}
	if resolvedLinkID != "" {
		return resolvedLinkID
	}
	return providerUserID
}
