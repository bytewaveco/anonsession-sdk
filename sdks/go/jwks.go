package anonsession

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/cloudflare/circl/sign/mldsa/mldsa44"
	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
)

// JwkKey represents a single public key entry inside a JWKS document
// (RFC 7517 EC/RSA and RFC 9964 ML-DSA AKP).
type JwkKey struct {
	// Kty is the key type ("EC", "RSA", or RFC 9964 "AKP" for ML-DSA).
	Kty string `json:"kty"`
	// Kid is the key identifier matched against the JWT header kid.
	Kid string `json:"kid,omitempty"`
	// Alg is the intended signing algorithm ("ES256", "RS256", "ML-DSA-44", "ML-DSA-65").
	Alg string `json:"alg,omitempty"`
	// Use is the intended key use (typically "sig").
	Use string `json:"use,omitempty"`
	// Crv is the elliptic curve name for EC keys (for example "P-256").
	Crv string `json:"crv,omitempty"`
	// X is the base64url-encoded EC x coordinate.
	X string `json:"x,omitempty"`
	// Y is the base64url-encoded EC y coordinate.
	Y string `json:"y,omitempty"`
	// N is the base64url-encoded RSA modulus.
	N string `json:"n,omitempty"`
	// E is the base64url-encoded RSA public exponent.
	E string `json:"e,omitempty"`
	// Pub is the base64url-encoded RFC 9964 AKP raw public key for ML-DSA-44 or ML-DSA-65.
	Pub string `json:"pub,omitempty"`
}

// JwksDocument is the JSON Web Key Set returned by /.well-known/jwks.json.
type JwksDocument struct {
	// Keys lists active and retiring public keys published for the project.
	Keys []JwkKey `json:"keys"`
}

// UnverifiedJwtPeek holds unverified JWT routing fields decoded strictly before cryptographic verification.
type UnverifiedJwtPeek struct {
	// Iss is the unverified iss claim, if present.
	Iss string
	// Aud is the unverified aud claim normalized to a slice, if present.
	Aud []string
	// Anon is the unverified anon claim, if present.
	Anon *bool
}

// CustomVerifyFunc overrides or extends signature verification for JwksVerifier.
type CustomVerifyFunc func(alg string, jwk JwkKey, signingInput, signature []byte) (bool, error)

// JwksVerifierOptions configures a JwksVerifier.
type JwksVerifierOptions struct {
	// JwksURL is the project JWKS endpoint URL (https://<host>/v1/projects/<project_id>/.well-known/jwks.json).
	JwksURL string
	// ExpectedIssuer is an optional required iss claim enforced during verification.
	ExpectedIssuer string
	// ExpectedAudience is an optional required aud claim (typically the project ID prj_...).
	ExpectedAudience string
	// CacheTTL is the in-memory JWKS cache lifetime (default: 5 minutes).
	CacheTTL time.Duration
	// MaxStale is the maximum age to serve stale cached keys during upstream outages (default: 1 hour).
	MaxStale time.Duration
	// KidMissCooldown is the minimum cooldown between forced refetches on unknown kid values (default: 30 seconds).
	// Set KidMissCooldown to a negative duration to disable cooldown (useful in tests).
	KidMissCooldown time.Duration
	// FailureBackoff is the minimum delay before retrying a failed upstream refresh while serving eligible stale keys (default: 30 seconds).
	FailureBackoff time.Duration
	// ClockToleranceSec is the allowed clock-skew leeway in seconds for exp/nbf checks (default: 30).
	ClockToleranceSec int64
	// HTTPClient is an optional custom *http.Client (defaults to an isolated client with finite timeouts).
	HTTPClient *http.Client
	// VerifyAlgorithm is an optional custom signature verifier callback.
	VerifyAlgorithm CustomVerifyFunc
}

// VerifyJwtOptions controls per-call claim enforcement for JwksVerifier.Verify.
type VerifyJwtOptions struct {
	// RequireAnon requires the verified JWT payload to include anon == true.
	RequireAnon bool
	// RequireExp requires the verified JWT payload to include a numeric exp claim.
	RequireExp bool
	// NowSec overrides the current Unix timestamp in seconds when non-zero (primarily for deterministic tests).
	NowSec int64
}

// Base64URLDecode decodes an RFC 4648 base64url string (with or without padding) into raw bytes.
func Base64URLDecode(input string) ([]byte, error) {
	trimmed := strings.TrimRight(input, "=")
	out, err := base64.RawURLEncoding.DecodeString(trimmed)
	if err != nil {
		return nil, NewError(401, "malformed_jwt", "Invalid base64url encoding")
	}
	return out, nil
}

// Base64URLEncode encodes raw bytes into an unpadded RFC 4648 base64url string.
func Base64URLEncode(data []byte) string {
	return base64.RawURLEncoding.EncodeToString(data)
}

// PeekUnverifiedJwtClaims decodes a compact JWT payload without verifying its signature strictly
// for pre-verification routing. Never trust returned values for authorization decisions.
func PeekUnverifiedJwtClaims(token string) *UnverifiedJwtPeek {
	parts := strings.Split(token, ".")
	if len(parts) != 3 || parts[1] == "" {
		return nil
	}
	raw, err := Base64URLDecode(parts[1])
	if err != nil {
		return nil
	}
	var obj map[string]any
	if err := json.Unmarshal(raw, &obj); err != nil {
		return nil
	}
	peek := &UnverifiedJwtPeek{}
	if iss, ok := obj["iss"].(string); ok {
		peek.Iss = iss
	}
	switch aud := obj["aud"].(type) {
	case string:
		peek.Aud = []string{aud}
	case []any:
		var list []string
		for _, item := range aud {
			s, ok := item.(string)
			if !ok {
				list = nil
				break
			}
			list = append(list, s)
		}
		peek.Aud = list
	}
	if anon, ok := obj["anon"].(bool); ok {
		peek.Anon = &anon
	}
	return peek
}

// VerifySignatureWithKey verifies a JWS signature against a JWK for ES256, RS256, ML-DSA-44, or ML-DSA-65.
func VerifySignatureWithKey(alg string, jwk JwkKey, signingInput, signature []byte) (bool, error) {
	switch SigningAlg(alg) {
	case SigningAlgES256:
		if jwk.X == "" || jwk.Y == "" || len(signature) != 64 {
			return false, nil
		}
		xBytes, err := Base64URLDecode(jwk.X)
		if err != nil || len(xBytes) == 0 || len(xBytes) > 32 {
			return false, nil
		}
		yBytes, err := Base64URLDecode(jwk.Y)
		if err != nil || len(yBytes) == 0 || len(yBytes) > 32 {
			return false, nil
		}
		curve := elliptic.P256()
		x := new(big.Int).SetBytes(xBytes)
		y := new(big.Int).SetBytes(yBytes)
		if !curve.IsOnCurve(x, y) {
			return false, nil
		}
		pub := &ecdsa.PublicKey{Curve: curve, X: x, Y: y}
		hash := sha256.Sum256(signingInput)
		r := new(big.Int).SetBytes(signature[:32])
		s := new(big.Int).SetBytes(signature[32:])
		return ecdsa.Verify(pub, hash[:], r, s), nil

	case SigningAlgRS256:
		if jwk.N == "" || jwk.E == "" {
			return false, nil
		}
		nBytes, err := Base64URLDecode(jwk.N)
		if err != nil || len(nBytes) == 0 {
			return false, nil
		}
		eBytes, err := Base64URLDecode(jwk.E)
		if err != nil || len(eBytes) == 0 {
			return false, nil
		}
		eBig := new(big.Int).SetBytes(eBytes)
		if !eBig.IsInt64() || eBig.Int64() < 2 || eBig.Int64() > int64(^uint(0)>>1) {
			return false, nil
		}
		pub := &rsa.PublicKey{
			N: new(big.Int).SetBytes(nBytes),
			E: int(eBig.Int64()),
		}
		hash := sha256.Sum256(signingInput)
		return rsa.VerifyPKCS1v15(pub, crypto.SHA256, hash[:], signature) == nil, nil

	case SigningAlgMLDSA44:
		if jwk.Pub == "" {
			return false, nil
		}
		rawPub, err := Base64URLDecode(jwk.Pub)
		if err != nil {
			return false, nil
		}
		var pk mldsa44.PublicKey
		if err := pk.UnmarshalBinary(rawPub); err != nil {
			return false, nil
		}
		return mldsa44.Verify(&pk, signingInput, nil, signature), nil

	case SigningAlgMLDSA65:
		if jwk.Pub == "" {
			return false, nil
		}
		rawPub, err := Base64URLDecode(jwk.Pub)
		if err != nil {
			return false, nil
		}
		var pk mldsa65.PublicKey
		if err := pk.UnmarshalBinary(rawPub); err != nil {
			return false, nil
		}
		return mldsa65.Verify(&pk, signingInput, nil, signature), nil

	default:
		return false, nil
	}
}

type inflightRefresh struct {
	done chan struct{}
	err  error
}

// JwksVerifier is a zero-hop local JWKS verifier supporting ES256, RS256, ML-DSA-44, and ML-DSA-65.
//
// It caches keys in memory, coalesces concurrent refreshes, rate-limits unknown-kid refetches,
// backs off failed refreshes while serving eligible stale keys, and is safe for concurrent use.
type JwksVerifier struct {
	jwksURL           string
	expectedIssuer    string
	expectedAudience  string
	cacheTTL          time.Duration
	maxStale          time.Duration
	kidMissCooldown   time.Duration
	failureBackoff    time.Duration
	clockToleranceSec int64
	client            *http.Client
	customVerify      CustomVerifyFunc

	mu                sync.Mutex
	cachedKeys        map[string]JwkKey
	cachedAt          time.Time
	lastForcedRefresh time.Time
	lastFailedRefresh time.Time
	inflight          *inflightRefresh
}

// NewJwksVerifier creates a local JWKS verifier bound to a project's /.well-known/jwks.json endpoint.
func NewJwksVerifier(opts JwksVerifierOptions) *JwksVerifier {
	cacheTTL := opts.CacheTTL
	if cacheTTL == 0 {
		cacheTTL = 5 * time.Minute
	}
	maxStale := opts.MaxStale
	if maxStale == 0 {
		maxStale = time.Hour
	}
	kidCooldown := opts.KidMissCooldown
	if kidCooldown == 0 {
		kidCooldown = 30 * time.Second
	} else if kidCooldown < 0 {
		kidCooldown = 0
	}
	failureBackoff := opts.FailureBackoff
	if failureBackoff == 0 {
		failureBackoff = 30 * time.Second
	} else if failureBackoff < 0 {
		failureBackoff = 0
	}
	clockTolerance := opts.ClockToleranceSec
	if clockTolerance == 0 {
		clockTolerance = 30
	}

	return &JwksVerifier{
		jwksURL:           opts.JwksURL,
		expectedIssuer:    opts.ExpectedIssuer,
		expectedAudience:  opts.ExpectedAudience,
		cacheTTL:          cacheTTL,
		maxStale:          maxStale,
		kidMissCooldown:   kidCooldown,
		failureBackoff:    failureBackoff,
		clockToleranceSec: clockTolerance,
		client:            cloneWithoutCookieJar(opts.HTTPClient),
		customVerify:      opts.VerifyAlgorithm,
		cachedKeys:        make(map[string]JwkKey),
	}
}

func waitForFlight(ctx context.Context, flight *inflightRefresh) error {
	select {
	case <-flight.done:
		return flight.err
	case <-ctx.Done():
		return NewError(503, "jwks_fetch_failed", fmt.Sprintf("JWKS fetch canceled: %v", ctx.Err()))
	}
}

func (v *JwksVerifier) runReservedRefresh(ctx context.Context, flight *inflightRefresh) error {
	fetchTimeout := v.client.Timeout
	if fetchTimeout <= 0 {
		fetchTimeout = DefaultHTTPTimeout
	}
	fetchCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), fetchTimeout)

	go func() {
		defer cancel()
		keys, err := v.fetchKeys(fetchCtx)

		v.mu.Lock()
		if err == nil {
			v.cachedKeys = keys
			v.cachedAt = time.Now()
			v.lastFailedRefresh = time.Time{}
		} else {
			v.lastFailedRefresh = time.Now()
		}
		flight.err = err
		if v.inflight == flight {
			v.inflight = nil
		}
		close(flight.done)
		v.mu.Unlock()
	}()

	return waitForFlight(ctx, flight)
}

func (v *JwksVerifier) inFailureBackoffLocked(now time.Time) bool {
	if len(v.cachedKeys) == 0 || v.cachedAt.IsZero() {
		return false
	}
	age := now.Sub(v.cachedAt)
	return age <= v.maxStale &&
		!v.lastFailedRefresh.IsZero() &&
		v.failureBackoff > 0 &&
		now.Sub(v.lastFailedRefresh) < v.failureBackoff
}

// lastRefreshFailed reports whether the most recent refresh attempt failed.
func (v *JwksVerifier) lastRefreshFailed() bool {
	v.mu.Lock()
	defer v.mu.Unlock()
	return !v.lastFailedRefresh.IsZero()
}

// RefreshKeys fetches and replaces the cached JWKS key map, coalescing concurrent refreshes.
func (v *JwksVerifier) RefreshKeys(ctx context.Context) error {
	v.mu.Lock()
	if v.inflight != nil {
		flight := v.inflight
		v.mu.Unlock()
		return waitForFlight(ctx, flight)
	}
	if err := ctx.Err(); err != nil {
		v.mu.Unlock()
		return NewError(503, "jwks_fetch_failed", fmt.Sprintf("JWKS fetch canceled: %v", err))
	}

	flight := &inflightRefresh{done: make(chan struct{})}
	v.inflight = flight
	v.mu.Unlock()

	return v.runReservedRefresh(ctx, flight)
}

func (v *JwksVerifier) fetchKeys(ctx context.Context) (map[string]JwkKey, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, v.jwksURL, nil)
	if err != nil {
		return nil, NewError(500, "jwks_fetch_failed", fmt.Sprintf("Invalid JWKS URL: %v", err))
	}
	req.Header.Set("Accept", "application/jwk-set+json, application/json")

	res, err := v.client.Do(req)
	if err != nil {
		return nil, NewError(503, "jwks_fetch_failed", fmt.Sprintf("JWKS fetch failed: %v", err))
	}
	defer res.Body.Close()

	if res.StatusCode < 200 || res.StatusCode >= 300 {
		return nil, NewError(res.StatusCode, "jwks_fetch_failed", fmt.Sprintf("JWKS fetch failed (%d)", res.StatusCode))
	}

	raw, err := io.ReadAll(res.Body)
	if err != nil {
		return nil, NewError(502, "jwks_fetch_failed", fmt.Sprintf("JWKS body read failed: %v", err))
	}

	var doc JwksDocument
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, NewError(502, "jwks_fetch_failed", fmt.Sprintf("JWKS JSON parse failed: %v", err))
	}

	next := make(map[string]JwkKey, len(doc.Keys))
	for _, k := range doc.Keys {
		if k.Kid != "" {
			next[k.Kid] = k
		}
	}
	return next, nil
}

func (v *JwksVerifier) getKey(ctx context.Context, kid string) (JwkKey, bool, error) {
	v.mu.Lock()
	now := time.Now()
	hasKeys := len(v.cachedKeys) > 0
	age := now.Sub(v.cachedAt)
	stale := v.cachedAt.IsZero() || age > v.cacheTTL
	inFailureBackoff := v.inFailureBackoffLocked(now)
	if hasKeys && (!stale || inFailureBackoff) {
		if key, ok := v.cachedKeys[kid]; ok {
			v.mu.Unlock()
			return key, true, nil
		}
	}

	var ttlFlight *inflightRefresh
	var isTTLLeader bool
	if (!hasKeys || stale) && !inFailureBackoff {
		if v.inflight != nil {
			ttlFlight = v.inflight
		} else if err := ctx.Err(); err != nil {
			v.mu.Unlock()
			return JwkKey{}, false, NewError(503, "jwks_fetch_failed", fmt.Sprintf("JWKS fetch canceled: %v", err))
		} else {
			ttlFlight = &inflightRefresh{done: make(chan struct{})}
			v.inflight = ttlFlight
			isTTLLeader = true
		}
	}
	v.mu.Unlock()

	if ttlFlight != nil {
		var err error
		if isTTLLeader {
			err = v.runReservedRefresh(ctx, ttlFlight)
		} else {
			err = waitForFlight(ctx, ttlFlight)
		}
		if err != nil {
			if ctx.Err() != nil {
				return JwkKey{}, false, err
			}
			v.mu.Lock()
			stillHasKeys := len(v.cachedKeys) > 0
			stillWithinMaxStale := !v.cachedAt.IsZero() && time.Since(v.cachedAt) <= v.maxStale
			v.mu.Unlock()
			if !stillHasKeys || !stillWithinMaxStale {
				return JwkKey{}, false, err
			}
		}
	}

	v.mu.Lock()
	if key, ok := v.cachedKeys[kid]; ok {
		v.mu.Unlock()
		return key, true, nil
	}

	// Atomically join any active refresh OR reserve a new forced refresh together with
	// lastForcedRefresh under the same mutex acquisition so concurrent callers verifying
	// a newly rotated kid never observe a cooldown block without an in-flight refresh to join.
	if v.inflight != nil {
		flight := v.inflight
		v.mu.Unlock()
		if err := waitForFlight(ctx, flight); err != nil && ctx.Err() != nil {
			return JwkKey{}, false, err
		}
		v.mu.Lock()
		key, ok := v.cachedKeys[kid]
		v.mu.Unlock()
		return key, ok, nil
	}

	now = time.Now()
	if v.inFailureBackoffLocked(now) {
		v.mu.Unlock()
		return JwkKey{}, false, nil
	}

	canForce := v.lastForcedRefresh.IsZero() || v.kidMissCooldown <= 0 || now.Sub(v.lastForcedRefresh) >= v.kidMissCooldown
	if !canForce {
		v.mu.Unlock()
		return JwkKey{}, false, nil
	}

	if err := ctx.Err(); err != nil {
		v.mu.Unlock()
		return JwkKey{}, false, NewError(503, "jwks_fetch_failed", fmt.Sprintf("JWKS fetch canceled: %v", err))
	}

	v.lastForcedRefresh = now
	forcedFlight := &inflightRefresh{done: make(chan struct{})}
	v.inflight = forcedFlight
	v.mu.Unlock()

	if err := v.runReservedRefresh(ctx, forcedFlight); err != nil {
		if ctx.Err() != nil {
			return JwkKey{}, false, err
		}
		return JwkKey{}, false, nil
	}

	v.mu.Lock()
	key, ok := v.cachedKeys[kid]
	v.mu.Unlock()
	return key, ok, nil
}

// Verify verifies a compact JWS/JWT signature and validates header, expiry, issuer, audience,
// and subject claims, unmarshaling the verified payload into out (if non-nil).
func (v *JwksVerifier) Verify(ctx context.Context, token string, opts VerifyJwtOptions, out any) error {
	parts := strings.Split(token, ".")
	if len(parts) != 3 || parts[0] == "" || parts[1] == "" || parts[2] == "" {
		return NewError(401, "malformed_jwt", "JWT must have 3 segments")
	}

	headerBytes, err := Base64URLDecode(parts[0])
	if err != nil {
		return NewError(401, "malformed_jwt", "JWT header is not valid base64url")
	}

	var header struct {
		Alg string `json:"alg"`
		Kid string `json:"kid"`
	}
	if err := json.Unmarshal(headerBytes, &header); err != nil {
		return NewError(401, "malformed_jwt", "JWT header is not valid base64url JSON")
	}

	preCheck := ValidateJwtHeaderPolicy(header.Alg, header.Kid, "")
	if !preCheck.OK {
		return NewError(401, preCheck.Code, fmt.Sprintf("Invalid JWT header (%s)", preCheck.Code))
	}

	jwk, found, err := v.getKey(ctx, header.Kid)
	if err != nil {
		return err
	}
	if !found {
		return NewError(401, "unknown_kid", fmt.Sprintf("Unknown signing key: %s", header.Kid))
	}

	jwkCheck := ValidateJwtHeaderPolicy(header.Alg, header.Kid, jwk.Alg)
	if !jwkCheck.OK {
		return NewError(401, jwkCheck.Code, "JWT alg does not match JWK alg")
	}

	signature, err := Base64URLDecode(parts[2])
	if err != nil {
		return NewError(401, "malformed_jwt", "JWT signature is not valid base64url")
	}

	signingInput := []byte(parts[0] + "." + parts[1])
	var valid bool
	if v.customVerify != nil {
		valid, err = v.customVerify(header.Alg, jwk, signingInput, signature)
	} else {
		valid, err = VerifySignatureWithKey(header.Alg, jwk, signingInput, signature)
	}
	if err != nil {
		return err
	}
	if !valid {
		return NewError(401, "invalid_signature", "JWT signature verification failed")
	}

	payloadBytes, err := Base64URLDecode(parts[1])
	if err != nil {
		return NewError(401, "malformed_jwt", "JWT payload is not valid base64url")
	}

	var rawClaims map[string]any
	if err := json.Unmarshal(payloadBytes, &rawClaims); err != nil || rawClaims == nil {
		return NewError(401, "malformed_jwt", "JWT payload is not valid base64url JSON")
	}

	audMatch := true
	if v.expectedAudience != "" {
		audMatch = false
		switch aud := rawClaims["aud"].(type) {
		case string:
			audMatch = aud == v.expectedAudience
		case []any:
			for _, item := range aud {
				if s, ok := item.(string); ok && s == v.expectedAudience {
					audMatch = true
					break
				}
			}
		}
	}

	var expPtr, nbfPtr *int64
	if expF, ok := rawClaims["exp"].(float64); ok {
		e := int64(expF)
		expPtr = &e
	}
	if nbfF, ok := rawClaims["nbf"].(float64); ok {
		n := int64(nbfF)
		nbfPtr = &n
	}
	iss, _ := rawClaims["iss"].(string)
	sub, _ := rawClaims["sub"].(string)
	var anonPtr *bool
	if anonB, ok := rawClaims["anon"].(bool); ok {
		anonPtr = &anonB
	}

	nowSec := opts.NowSec
	if nowSec == 0 {
		nowSec = time.Now().Unix()
	}

	claimsCheck := ValidateJwtClaimsPolicy(
		JwtClaimsPolicyInput{
			Exp:      expPtr,
			Nbf:      nbfPtr,
			Iss:      iss,
			AudMatch: audMatch,
			Sub:      sub,
			Anon:     anonPtr,
		},
		JwtClaimsPolicyConfig{
			NowSec:            nowSec,
			ClockToleranceSec: v.clockToleranceSec,
			ExpectedIssuer:    v.expectedIssuer,
			RequireAudience:   v.expectedAudience != "",
			RequireAnon:       opts.RequireAnon,
			RequireExp:        opts.RequireExp,
		},
	)
	if !claimsCheck.OK {
		return NewError(401, claimsCheck.Code, fmt.Sprintf("JWT claim validation failed (%s)", claimsCheck.Code))
	}

	if out != nil {
		if err := json.Unmarshal(payloadBytes, out); err != nil {
			return NewError(401, "malformed_jwt", fmt.Sprintf("JWT claims decode failed: %v", err))
		}
	}
	return nil
}

// VerifyAnonToken verifies a compact anonymous JWT (enforcing anon == true and exp) and returns AnonJwtClaims.
func (v *JwksVerifier) VerifyAnonToken(ctx context.Context, token string) (*AnonJwtClaims, error) {
	var claims AnonJwtClaims
	if err := v.Verify(ctx, token, VerifyJwtOptions{RequireAnon: true, RequireExp: true}, &claims); err != nil {
		return nil, err
	}
	if claims.Ctx == nil {
		claims.Ctx = JsonObject{}
	}
	return &claims, nil
}
