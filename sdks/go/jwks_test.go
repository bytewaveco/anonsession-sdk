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
