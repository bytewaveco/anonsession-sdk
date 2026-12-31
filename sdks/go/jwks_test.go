package anonsession_test

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bytewaveco/anonsession-sdk/sdks/go"
	"github.com/cloudflare/circl/sign/mldsa/mldsa44"
	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
)

func pad32(n *big.Int) []byte {
	b := n.Bytes()
	if len(b) >= 32 {
		return b[len(b)-32:]
	}
	out := make([]byte, 32)
	copy(out[32-len(b):], b)
	return out
}

func makeJWT(t *testing.T, header map[string]any, payload map[string]any, sign func([]byte) []byte) string {
	t.Helper()
	hb, err := json.Marshal(header)
	if err != nil {
		t.Fatal(err)
	}
	pb, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	signingInput := anonsession.Base64URLEncode(hb) + "." + anonsession.Base64URLEncode(pb)
	sig := sign([]byte(signingInput))
	return signingInput + "." + anonsession.Base64URLEncode(sig)
}

func newES256Key(t *testing.T, kid string) (anonsession.JwkKey, func([]byte) []byte) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	jwk := anonsession.JwkKey{
		Kty: "EC",
		Kid: kid,
		Alg: "ES256",
		Use: "sig",
		Crv: "P-256",
		X:   anonsession.Base64URLEncode(pad32(priv.X)),
		Y:   anonsession.Base64URLEncode(pad32(priv.Y)),
	}
	signer := func(msg []byte) []byte {
		h := sha256.Sum256(msg)
		r, s, err := ecdsa.Sign(rand.Reader, priv, h[:])
		if err != nil {
			t.Fatal(err)
		}
		return append(pad32(r), pad32(s)...)
	}
	return jwk, signer
}

func newRS256Key(t *testing.T, kid string) (anonsession.JwkKey, func([]byte) []byte) {
	t.Helper()
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	jwk := anonsession.JwkKey{
		Kty: "RSA",
		Kid: kid,
		Alg: "RS256",
		Use: "sig",
		N:   anonsession.Base64URLEncode(priv.N.Bytes()),
		E:   anonsession.Base64URLEncode(big.NewInt(int64(priv.E)).Bytes()),
	}
	signer := func(msg []byte) []byte {
		h := sha256.Sum256(msg)
		sig, err := rsa.SignPKCS1v15(rand.Reader, priv, crypto.SHA256, h[:])
		if err != nil {
			t.Fatal(err)
		}
		return sig
	}
	return jwk, signer
}

func newMLDSA44Key(t *testing.T, kid string) (anonsession.JwkKey, func([]byte) []byte) {
	t.Helper()
	pub, priv, err := mldsa44.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rawPub, err := pub.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	jwk := anonsession.JwkKey{
		Kty: "AKP",
		Kid: kid,
		Alg: "ML-DSA-44",
		Use: "sig",
		Pub: anonsession.Base64URLEncode(rawPub),
	}
	signer := func(msg []byte) []byte {
		sig := make([]byte, mldsa44.SignatureSize)
		if err := mldsa44.SignTo(priv, msg, nil, false, sig); err != nil {
			t.Fatal(err)
		}
		return sig
	}
	return jwk, signer
}

func newMLDSA65Key(t *testing.T, kid string) (anonsession.JwkKey, func([]byte) []byte) {
	t.Helper()
	pub, priv, err := mldsa65.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rawPub, err := pub.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	jwk := anonsession.JwkKey{
		Kty: "AKP",
		Kid: kid,
		Alg: "ML-DSA-65",
		Use: "sig",
		Pub: anonsession.Base64URLEncode(rawPub),
	}
	signer := func(msg []byte) []byte {
		sig := make([]byte, mldsa65.SignatureSize)
		if err := mldsa65.SignTo(priv, msg, nil, false, sig); err != nil {
			t.Fatal(err)
		}
		return sig
	}
	return jwk, signer
}

func TestJwksVerifierAllAlgorithmsAndAlgConfusion(t *testing.T) {
	esJwk, esSign := newES256Key(t, "kid-es")
	rsJwk, rsSign := newRS256Key(t, "kid-rs")
	pq44Jwk, pq44Sign := newMLDSA44Key(t, "kid-44")
	pq65Jwk, pq65Sign := newMLDSA65Key(t, "kid-65")

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(anonsession.JwksDocument{
			Keys: []anonsession.JwkKey{esJwk, rsJwk, pq44Jwk, pq65Jwk},
		})
	}))
	defer srv.Close()

	verifier := anonsession.NewJwksVerifier(anonsession.JwksVerifierOptions{
		JwksURL:          srv.URL,
		ExpectedIssuer:   "https://api.anonsession.com/v1/projects/prj_1",
		ExpectedAudience: "prj_1",
	})

	now := time.Now().Unix()
	basePayload := map[string]any{
		"sub":  "prn_test",
		"iss":  "https://api.anonsession.com/v1/projects/prj_1",
		"aud":  "prj_1",
		"exp":  now + 300,
		"iat":  now,
		"anon": true,
		"ctx":  map[string]any{"plan": "guest"},
	}

	algs := []struct {
		alg  string
		kid  string
		sign func([]byte) []byte
	}{
		{"ES256", "kid-es", esSign},
		{"RS256", "kid-rs", rsSign},
		{"ML-DSA-44", "kid-44", pq44Sign},
		{"ML-DSA-65", "kid-65", pq65Sign},
	}

	for _, tc := range algs {
		t.Run(tc.alg, func(t *testing.T) {
			tok := makeJWT(t, map[string]any{"alg": tc.alg, "kid": tc.kid, "typ": "JWT"}, basePayload, tc.sign)
			claims, err := verifier.VerifyAnonToken(context.Background(), tok)
			if err != nil {
				t.Fatalf("%s verification failed: %v", tc.alg, err)
			}
			if claims.Sub != "prn_test" || !claims.Anon || claims.Ctx["plan"] != "guest" {
				t.Fatalf("unexpected claims: %+v", claims)
			}
		})
	}

	// Algorithm mismatch (JWT claims RS256 against ES256 JWK) must fail with alg_mismatch
	mismatchTok := makeJWT(t, map[string]any{"alg": "RS256", "kid": "kid-es"}, basePayload, rsSign)
	_, err := verifier.VerifyAnonToken(context.Background(), mismatchTok)
	var apiErr *anonsession.AnonSessionError
	if !errors.As(err, &apiErr) || apiErr.Code != "alg_mismatch" {
		t.Fatalf("expected alg_mismatch, got %v", err)
	}

	// Disallowed alg (HS256) must fail with disallowed_alg
	hsTok := makeJWT(t, map[string]any{"alg": "HS256", "kid": "kid-es"}, basePayload, func(b []byte) []byte { return []byte("sig") })
	_, err = verifier.VerifyAnonToken(context.Background(), hsTok)
	if !errors.As(err, &apiErr) || apiErr.Code != "disallowed_alg" {
		t.Fatalf("expected disallowed_alg, got %v", err)
	}
}

func TestJwksVerifierConcurrentKidMissAndFailureBackoff(t *testing.T) {
	es1, es1Sign := newES256Key(t, "kid-1")
	es2, es2Sign := newES256Key(t, "kid-2")

	var mu sync.Mutex
	keys := []anonsession.JwkKey{es1}
	failUpstream := false
	slowRefresh := false
	var fetches atomic.Int32
	refreshEntered := make(chan struct{}, 1)
	releaseRefresh := make(chan struct{})

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fetches.Add(1)
		mu.Lock()
		shouldFail := failUpstream
		isSlow := slowRefresh
		cur := append([]anonsession.JwkKey(nil), keys...)
		mu.Unlock()

		if isSlow {
			select {
			case refreshEntered <- struct{}{}:
			default:
			}
			<-releaseRefresh
		}
		if shouldFail {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		_ = json.NewEncoder(w).Encode(anonsession.JwksDocument{Keys: cur})
	}))
	defer srv.Close()

	verifier := anonsession.NewJwksVerifier(anonsession.JwksVerifierOptions{
		JwksURL:         srv.URL,
		CacheTTL:        40 * time.Millisecond,
		MaxStale:        time.Hour,
		KidMissCooldown: 30 * time.Second,
		FailureBackoff:  5 * time.Second,
	})

	now := time.Now().Unix()
	tok1 := makeJWT(t, map[string]any{"alg": "ES256", "kid": "kid-1"}, map[string]any{
		"sub": "prn_1", "exp": now + 300, "anon": true,
	}, es1Sign)
	tok2 := makeJWT(t, map[string]any{"alg": "ES256", "kid": "kid-2"}, map[string]any{
		"sub": "prn_2", "exp": now + 300, "anon": true,
	}, es2Sign)

	// Initial prime with kid-1
	if _, err := verifier.VerifyAnonToken(context.Background(), tok1); err != nil {
		t.Fatalf("prime verify failed: %v", err)
	}

	// Rotate to include kid-2, make refresh slow, and verify two concurrent callers verifying kid-2 both succeed
	mu.Lock()
	keys = []anonsession.JwkKey{es1, es2}
	slowRefresh = true
	mu.Unlock()

	var wg sync.WaitGroup
	errs := make(chan error, 2)
	wg.Add(1)
	go func() {
		defer wg.Done()
		_, err := verifier.VerifyAnonToken(context.Background(), tok2)
		errs <- err
	}()
	<-refreshEntered

	// Second concurrent caller arrives while first refresh is in flight; must join instead of unknown_kid
	wg.Add(1)
	go func() {
		defer wg.Done()
		_, err := verifier.VerifyAnonToken(context.Background(), tok2)
		errs <- err
	}()
	time.Sleep(15 * time.Millisecond)
	close(releaseRefresh)
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("concurrent kid-miss verification failed: %v", err)
		}
	}

	// Now let TTL expire and make upstream fail; stale keys must be served AND failure backoff must prevent hammering
	mu.Lock()
	slowRefresh = false
	failUpstream = true
	mu.Unlock()
	time.Sleep(55 * time.Millisecond)

	beforeFailFetches := fetches.Load()
	for i := 0; i < 5; i++ {
		if _, err := verifier.VerifyAnonToken(context.Background(), tok1); err != nil {
			t.Fatalf("stale fallback call %d failed: %v", i, err)
		}
	}
	afterFailFetches := fetches.Load()
	if afterFailFetches-beforeFailFetches != 1 {
		t.Fatalf("expected exactly 1 upstream fetch during failure backoff, got %d", afterFailFetches-beforeFailFetches)
	}
}

func TestJwksVerifierConcurrent24KidMissFailureBackoffUnknownKidAndAudArray(t *testing.T) {
	es1, es1Sign := newES256Key(t, "kid-1")
	es2, es2Sign := newES256Key(t, "kid-2")

	var mu sync.Mutex
	keys := []anonsession.JwkKey{es1}
	failUpstream := false
	var fetches atomic.Int32

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fetches.Add(1)
		mu.Lock()
		shouldFail := failUpstream
		cur := append([]anonsession.JwkKey(nil), keys...)
		mu.Unlock()
		if shouldFail {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		_ = json.NewEncoder(w).Encode(anonsession.JwksDocument{Keys: cur})
	}))
	defer srv.Close()

	verifier := anonsession.NewJwksVerifier(anonsession.JwksVerifierOptions{
		JwksURL:          srv.URL,
		ExpectedAudience: "prj_1",
		CacheTTL:         40 * time.Millisecond,
		MaxStale:         time.Hour,
		KidMissCooldown:  30 * time.Second,
		FailureBackoff:   5 * time.Second,
	})

	now := time.Now().Unix()
	tok1 := makeJWT(t, map[string]any{"alg": "ES256", "kid": "kid-1"}, map[string]any{
		"sub": "prn_1", "aud": "prj_1", "exp": now + 300, "anon": true,
	}, es1Sign)
	// Test RFC 7519 aud array decoding in VerifyAnonToken
	tok2AudArray := makeJWT(t, map[string]any{"alg": "ES256", "kid": "kid-2"}, map[string]any{
		"sub": "prn_2", "aud": []string{"prj_1", "extra"}, "exp": now + 300, "anon": true,
	}, es2Sign)
	tokUnknown := makeJWT(t, map[string]any{"alg": "ES256", "kid": "kid-missing"}, map[string]any{
		"sub": "prn_3", "aud": "prj_1", "exp": now + 300, "anon": true,
	}, es2Sign)

	// Prime cache with kid-1
	claims1, err := verifier.VerifyAnonToken(context.Background(), tok1)
	if err != nil || !claims1.Aud.Contains("prj_1") || claims1.Aud.String() != "prj_1" {
		t.Fatalf("prime verify failed: claims=%+v err=%v", claims1, err)
	}

	// Rotate to include kid-2 and fire 24 simultaneous goroutines with a barrier
	mu.Lock()
	keys = []anonsession.JwkKey{es1, es2}
	mu.Unlock()
	beforeRotateFetches := fetches.Load()

	const workers = 24
	startGate := make(chan struct{})
	var wg sync.WaitGroup
	errs := make(chan error, workers)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-startGate
			claims, err := verifier.VerifyAnonToken(context.Background(), tok2AudArray)
			if err != nil {
				errs <- err
				return
			}
			if !claims.Aud.Contains("prj_1") || !claims.Aud.Contains("extra") || len(claims.Aud) != 2 {
				errs <- errors.New("unexpected aud array decoded")
			}
		}()
	}
	close(startGate)
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("24-goroutine concurrent kid-miss rotation failed: %v", err)
	}
	if delta := fetches.Load() - beforeRotateFetches; delta != 1 {
		t.Fatalf("expected exactly 1 coalesced forced refresh for 24 callers, got %d", delta)
	}

	// Now verify failureBackoff is respected on unknown kid even when KidMissCooldown is disabled
	backoffVerifier := anonsession.NewJwksVerifier(anonsession.JwksVerifierOptions{
		JwksURL:          srv.URL,
		ExpectedAudience: "prj_1",
		CacheTTL:         30 * time.Millisecond,
		MaxStale:         time.Hour,
		KidMissCooldown:  -1, // disable kid-miss cooldown to isolate failureBackoff
		FailureBackoff:   5 * time.Second,
	})
	if _, err := backoffVerifier.VerifyAnonToken(context.Background(), tok1); err != nil {
		t.Fatalf("backoffVerifier prime failed: %v", err)
	}
	mu.Lock()
	failUpstream = true
	mu.Unlock()
	time.Sleep(45 * time.Millisecond)

	// Trigger one failed TTL refresh -> enters failureBackoff while serving stale kid-1
	fetchesBeforeBackoff := fetches.Load()
	if _, err := backoffVerifier.VerifyAnonToken(context.Background(), tok1); err != nil {
		t.Fatalf("stale fallback failed: %v", err)
	}
	if fetches.Load()-fetchesBeforeBackoff != 1 {
		t.Fatalf("expected 1 failed TTL refresh, got %d", fetches.Load()-fetchesBeforeBackoff)
	}

	// Now call with unknown kid repeatedly: MUST NOT bypass failureBackoff with extra upstream fetches
	fetchesAfterFailure := fetches.Load()
	for i := 0; i < 5; i++ {
		_, err := backoffVerifier.VerifyAnonToken(context.Background(), tokUnknown)
		var apiErr *anonsession.AnonSessionError
		if !errors.As(err, &apiErr) || apiErr.Code != "unknown_kid" {
			t.Fatalf("expected unknown_kid during failureBackoff, got %v", err)
		}
	}
	if fetches.Load() != fetchesAfterFailure {
		t.Fatalf("unknown kid bypassed failureBackoff: triggered %d upstream fetches", fetches.Load()-fetchesAfterFailure)
	}

	// Verify JwtAudience JSON round-trip for both single string and array
	singleJSON, err := json.Marshal(anonsession.JwtAudience{"prj_1"})
	if err != nil || string(singleJSON) != `"prj_1"` {
		t.Fatalf("unexpected single aud JSON: %s %v", singleJSON, err)
	}
	arrJSON, err := json.Marshal(anonsession.JwtAudience{"prj_1", "extra"})
	if err != nil || string(arrJSON) != `["prj_1","extra"]` {
		t.Fatalf("unexpected array aud JSON: %s %v", arrJSON, err)
	}
	var decoded anonsession.JwtAudience
	if err := json.Unmarshal(arrJSON, &decoded); err != nil || len(decoded) != 2 || !decoded.Contains("extra") {
		t.Fatalf("unexpected decoded aud: %+v %v", decoded, err)
	}
}

func TestJwksVerifierLeaderCancelDoesNotPoisonFollowerOrBackoff(t *testing.T) {
	oldKey, _ := newES256Key(t, "kid-old")
	newKey, newSign := newES256Key(t, "kid-new")

	var fetches atomic.Int32
	var reqCanceled atomic.Bool
	enteredRotation := make(chan struct{}, 2)
	releaseRotation := make(chan struct{})
	enteredExplicit := make(chan struct{}, 2)
	releaseExplicit := make(chan struct{})

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := fetches.Add(1)
		switch n {
		case 1:
			_ = json.NewEncoder(w).Encode(anonsession.JwksDocument{Keys: []anonsession.JwkKey{oldKey}})
		case 2:
			enteredRotation <- struct{}{}
			select {
			case <-r.Context().Done():
				reqCanceled.Store(true)
				return
			case <-releaseRotation:
			}
			_ = json.NewEncoder(w).Encode(anonsession.JwksDocument{Keys: []anonsession.JwkKey{oldKey, newKey}})
		default:
			enteredExplicit <- struct{}{}
			select {
			case <-r.Context().Done():
				reqCanceled.Store(true)
				return
			case <-releaseExplicit:
			}
			_ = json.NewEncoder(w).Encode(anonsession.JwksDocument{Keys: []anonsession.JwkKey{oldKey, newKey}})
		}
	}))
	defer srv.Close()

	verifier := anonsession.NewJwksVerifier(anonsession.JwksVerifierOptions{
		JwksURL:          srv.URL,
		ExpectedIssuer:   "https://api.anonsession.com/v1/projects/prj_1",
		ExpectedAudience: "prj_1",
		FailureBackoff:   30 * time.Second,
		KidMissCooldown:  30 * time.Second,
	})

	if err := verifier.RefreshKeys(context.Background()); err != nil {
		t.Fatalf("initial RefreshKeys failed: %v", err)
	}

	now := time.Now().Unix()
	tokNew := makeJWT(t, map[string]any{"alg": "ES256", "kid": "kid-new"}, map[string]any{
		"sub":  "prn_rotated",
		"iss":  "https://api.anonsession.com/v1/projects/prj_1",
		"aud":  "prj_1",
		"exp":  now + 600,
		"anon": true,
	}, newSign)

	// Leader cancels during unknown-kid rotation refetch; follower and subsequent callers must still succeed.
	leaderCtx, cancelLeader := context.WithCancel(context.Background())
	leaderErr := make(chan error, 1)
	followerErr := make(chan error, 1)

	go func() {
		_, err := verifier.VerifyAnonToken(leaderCtx, tokNew)
		leaderErr <- err
	}()
	<-enteredRotation

	go func() {
		claims, err := verifier.VerifyAnonToken(context.Background(), tokNew)
		if err == nil && claims.Sub != "prn_rotated" {
			err = errors.New("unexpected sub: " + claims.Sub)
		}
		followerErr <- err
	}()
	time.Sleep(25 * time.Millisecond)
	cancelLeader()

	select {
	case err := <-leaderErr:
		if err == nil {
			t.Fatal("expected canceled leader to fail")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("canceled leader did not return promptly")
	}

	close(releaseRotation)
	if err := <-followerErr; err != nil {
		t.Fatalf("live follower failed after leader canceled: %v", err)
	}
	if reqCanceled.Load() {
		t.Fatal("leader cancellation aborted shared upstream JWKS fetch")
	}

	// Subsequent verification must succeed without entering failure backoff.
	if claims, err := verifier.VerifyAnonToken(context.Background(), tokNew); err != nil || claims.Sub != "prn_rotated" {
		t.Fatalf("subsequent verification failed (verifier poisoned into backoff): claims=%+v err=%v", claims, err)
	}
	if fetches.Load() != 2 {
		t.Fatalf("expected 2 total fetches, got %d", fetches.Load())
	}

	// Explicit RefreshKeys: canceling leader must not fail waiting follower.
	refreshLeaderCtx, cancelRefreshLeader := context.WithCancel(context.Background())
	refreshLeaderErr := make(chan error, 1)
	refreshFollowerErr := make(chan error, 1)

	go func() {
		refreshLeaderErr <- verifier.RefreshKeys(refreshLeaderCtx)
	}()
	<-enteredExplicit

	go func() {
		refreshFollowerErr <- verifier.RefreshKeys(context.Background())
	}()
	time.Sleep(25 * time.Millisecond)
	cancelRefreshLeader()

	if err := <-refreshLeaderErr; err == nil {
		t.Fatal("expected canceled RefreshKeys leader to return an error")
	}
	close(releaseExplicit)
	if err := <-refreshFollowerErr; err != nil {
		t.Fatalf("live RefreshKeys follower failed after leader canceled: %v", err)
	}
	if reqCanceled.Load() {
		t.Fatal("RefreshKeys leader cancellation aborted shared upstream fetch")
	}
}
