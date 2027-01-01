package anonsession_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bytewaveco/anonsession-sdk/sdks/go"
)

func TestClientAutoPowSingleFlightRefreshPreservationAndRaces(t *testing.T) {
	var mintCount atomic.Int32
	var refreshCount atomic.Int32
	var failRefresh500 atomic.Bool
	var slowMintGate chan struct{}
	var mu sync.Mutex

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)

		switch r.URL.Path {
		case "/v1/challenges/pow":
			_ = json.NewEncoder(w).Encode(anonsession.PowChallengeResponse{
				Challenge:  "go-client-pow",
				Difficulty: 8,
				ExpiresAt:  time.Now().Unix() + 120,
			})
		case "/v1/sessions":
			mu.Lock()
			gate := slowMintGate
			mu.Unlock()
			if gate != nil {
				<-gate
			}
			// Require PoW on first attempt
			if body["pow_nonce"] == nil {
				w.WriteHeader(http.StatusForbidden)
				_ = json.NewEncoder(w).Encode(map[string]any{
					"error": map[string]any{
						"code":    "pow_required",
						"message": "Solve PoW challenge",
					},
				})
				return
			}
			sum := sha256.Sum256([]byte(fmt.Sprintf("%v:%v", body["pow_challenge"], body["pow_nonce"])))
			if anonsession.CountLeadingZeroBits(sum[:]) < 8 {
				w.WriteHeader(http.StatusForbidden)
				_ = json.NewEncoder(w).Encode(map[string]any{
					"error": map[string]any{"code": "invalid_pow", "message": "Invalid PoW"},
				})
				return
			}
			n := mintCount.Add(1)
			rt := fmt.Sprintf("asr_mint_%d", n)
			_ = json.NewEncoder(w).Encode(anonsession.MintSessionResponse{
				PrincipalID:  fmt.Sprintf("prn_%d", n),
				AccessToken:  fmt.Sprintf("jwt_mint_%d", n),
				RefreshToken: &rt,
				ExpiresAt:    time.Now().Unix() + 600,
			})
		case "/v1/sessions/refresh":
			if failRefresh500.Load() {
				w.WriteHeader(http.StatusInternalServerError)
				_ = json.NewEncoder(w).Encode(map[string]any{
					"error": map[string]any{"code": "internal_error", "message": "boom"},
				})
				return
			}
			n := refreshCount.Add(1)
			rt := fmt.Sprintf("asr_ref_%d", n)
			_ = json.NewEncoder(w).Encode(anonsession.RefreshSessionResponse{
				PrincipalID:  "prn_1",
				AccessToken:  fmt.Sprintf("jwt_ref_%d", n),
				RefreshToken: &rt,
				ExpiresAt:    time.Now().Unix() + 600,
			})
		case "/v1/claims/handoff":
			if body["code_challenge"] == nil || body["code_challenge"] == "" {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			_ = json.NewEncoder(w).Encode(anonsession.HandoffClaimStarted{
				HandoffID: "clm_1",
				ClaimCode: "ABCD-1234",
				ExpiresAt: time.Now().Unix() + 300,
			})
		case "/v1/claims/handoff/poll":
			_ = json.NewEncoder(w).Encode(anonsession.HandoffPollResponse{
				Status: anonsession.HandoffStatusRedeemed,
				Claim: &anonsession.ClaimOutcome{
					Outcome:        anonsession.ClaimOutcomePromoted,
					PrincipalID:    "prn_1",
					Provider:       "workos",
					ProviderUserID: "user_1",
				},
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	storage := anonsession.NewMemoryStorage()
	client := anonsession.NewClient(anonsession.ClientOptions{
		BaseURL:        srv.URL,
		PublishableKey: "pk_test",
		Storage:        storage,
	})

	// Concurrent EnsureSession coalesces into 1 PoW-solved mint
	var wg sync.WaitGroup
	tokens := make([]string, 4)
	for i := range tokens {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			tok, err := client.GetAccessToken(context.Background())
			if err != nil {
				t.Errorf("caller %d failed: %v", idx, err)
				return
			}
			tokens[idx] = tok
		}(i)
	}
	wg.Wait()
	if mintCount.Load() != 1 {
		t.Fatalf("expected exactly 1 coalesced mint, got %d", mintCount.Load())
	}
	for i, tok := range tokens {
		if tok != "jwt_mint_1" {
			t.Fatalf("caller %d got unexpected token %q", i, tok)
		}
	}

	// Transient 500 during refresh MUST preserve identity and NOT mint a new principal
	client.Hydrate("prn_1", "expired_tok", "asr_mint_1", time.Now().Unix()-10)
	failRefresh500.Store(true)
	_, err := client.EnsureSession(context.Background())
	var apiErr *anonsession.AnonSessionError
	if !errors.As(err, &apiErr) || apiErr.Status != 500 {
		t.Fatalf("expected 500 refresh error, got %v", err)
	}
	if mintCount.Load() != 1 {
		t.Fatalf("transient 500 refresh must NOT trigger fresh mint; mintCount=%d", mintCount.Load())
	}
	if rt, ok := storage.GetItem("anonsession.refresh_token"); !ok || rt != "asr_mint_1" {
		t.Fatalf("refresh token must remain intact after 500; got %q (%v)", rt, ok)
	}
	failRefresh500.Store(false)

	// Hydrate switching principal without replacement refresh token MUST clear old refresh token
	client.Hydrate("prn_other", "jwt_other", "", time.Now().Unix()+600)
	if rt, ok := storage.GetItem("anonsession.refresh_token"); ok && rt != "" {
		t.Fatalf("old principal refresh token must be cleared on principal switch; got %q", rt)
	}

	// Reset while mint is in-flight must prevent stale mint from repopulating credentials
	client.Reset()
	gate := make(chan struct{})
	mu.Lock()
	slowMintGate = gate
	mu.Unlock()
	doneCh := make(chan struct{})
	go func() {
		defer close(doneCh)
		_, _ = client.EnsureSession(context.Background())
	}()
	time.Sleep(25 * time.Millisecond)
	client.Reset()
	close(gate)
	<-doneCh
	if client.PrincipalID() != "" {
		t.Fatalf("stale mint overwrote state after Reset(): principal=%q", client.PrincipalID())
	}
	mu.Lock()
	slowMintGate = nil
	mu.Unlock()

	// PKCE handoff transitions to terminal claimed state
	if _, err := client.EnsureSession(context.Background()); err != nil {
		t.Fatalf("EnsureSession failed: %v", err)
	}
	handoff, err := client.StartHandoff(context.Background())
	if err != nil {
		t.Fatalf("StartHandoff failed: %v", err)
	}
	if len(handoff.HandoffSecret) != 64 {
		t.Fatalf("expected 64-hex-char PKCE secret, got len %d", len(handoff.HandoffSecret))
	}
	// Verify SHA-256 hex digest is deterministic
	h := sha256.Sum256([]byte(handoff.HandoffSecret))
	if len(hex.EncodeToString(h[:])) != 64 {
		t.Fatal("invalid sha256 hex")
	}

	poll, err := client.PollHandoff(context.Background(), *handoff)
	if err != nil || poll.Status != anonsession.HandoffStatusRedeemed {
		t.Fatalf("PollHandoff failed: poll=%+v err=%v", poll, err)
	}
	if !client.IsClaimed() {
		t.Fatal("expected client to be in terminal claimed state")
	}
	if _, err := client.EnsureSession(context.Background()); !errors.As(err, &apiErr) || apiErr.Code != "session_already_claimed" {
		t.Fatalf("expected session_already_claimed after handoff, got %v", err)
	}
}

func TestClientCookieModePersistsCookieAndServerIsolatesCookies(t *testing.T) {
	var seenCookies []string
	var mu sync.Mutex

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seenCookies = append(seenCookies, r.Header.Get("Cookie"))
		mu.Unlock()

		switch r.URL.Path {
		case "/v1/sessions":
			http.SetCookie(w, &http.Cookie{
				Name:     "as_refresh",
				Value:    "asr_cookie_secret",
				Path:     "/",
				HttpOnly: true,
			})
			_ = json.NewEncoder(w).Encode(anonsession.MintSessionResponse{
				PrincipalID: "prn_cookie",
				AccessToken: "jwt_cookie_1",
				ExpiresAt:   time.Now().Unix() + 600,
			})
		case "/v1/sessions/refresh":
			c, err := r.Cookie("as_refresh")
			if err != nil || c.Value != "asr_cookie_secret" {
				w.WriteHeader(http.StatusUnauthorized)
				_ = json.NewEncoder(w).Encode(map[string]any{
					"error": map[string]any{"code": "missing_refresh_token", "message": "Missing refresh token"},
				})
				return
			}
			_ = json.NewEncoder(w).Encode(anonsession.RefreshSessionResponse{
				PrincipalID: "prn_cookie",
				AccessToken: "jwt_cookie_2",
				ExpiresAt:   time.Now().Unix() + 600,
			})
		default:
			w.WriteHeader(http.StatusOK)
			_ = json.NewEncoder(w).Encode(map[string]any{})
		}
	}))
	defer srv.Close()

	// Cookie client must persist as_refresh cookie and send it on Refresh
	cookieClient := anonsession.NewClient(anonsession.ClientOptions{
		BaseURL:        srv.URL,
		PublishableKey: "pk_test",
		Transport:      anonsession.TransportCookie,
	})
	if _, err := cookieClient.EnsureSession(context.Background()); err != nil {
		t.Fatalf("cookie EnsureSession failed: %v", err)
	}
	ref, err := cookieClient.Refresh(context.Background())
	if err != nil || ref.AccessToken != "jwt_cookie_2" {
		t.Fatalf("cookie Refresh failed: ref=%+v err=%v", ref, err)
	}

	// Server must NEVER persist Set-Cookie across requests (even when minting cookie-transport sessions)
	mu.Lock()
	seenCookies = nil
	mu.Unlock()

	server := anonsession.NewServer(anonsession.ServerOptions{
		BaseURL:   srv.URL,
		ProjectID: "prj_1",
		SecretKey: "sk_test",
	})
	minted, err := server.MintSession(context.Background(), anonsession.ServerMintSessionOptions{
		Transport: anonsession.TransportCookie,
	})
	if err != nil || minted.SetCookie == "" {
		t.Fatalf("server MintSession failed: %+v %v", minted, err)
	}
	// Second server call must NOT carry visitor A's as_refresh cookie
	_, _ = server.MintSession(context.Background(), anonsession.ServerMintSessionOptions{
		Transport: anonsession.TransportCookie,
	})

	mu.Lock()
	defer mu.Unlock()
	for i, c := range seenCookies {
		if c != "" {
			t.Fatalf("server leaked Cookie header on request %d: %q", i, c)
		}
	}
}

func TestServerResolveClaimsHooksAndCookieSafety(t *testing.T) {
	esJwk, esSign := newES256Key(t, "kid-srv")
	var resolveCalls atomic.Int32
	var lastClaimBody map[string]any
	var lastIncomingCookie string
	var mu sync.Mutex

	var srvURL string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		lastIncomingCookie = r.Header.Get("Cookie")
		mu.Unlock()

		switch r.URL.Path {
		case "/v1/projects/prj_1/.well-known/jwks.json":
			_ = json.NewEncoder(w).Encode(anonsession.JwksDocument{Keys: []anonsession.JwkKey{esJwk}})
		case "/v1/principals/resolve":
			resolveCalls.Add(1)
			prn := "prn_linked"
			_ = json.NewEncoder(w).Encode(anonsession.ResolveProviderResponse{
				Found:       true,
				PrincipalID: &prn,
			})
		case "/v1/claims/redirect":
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			mu.Lock()
			lastClaimBody = body
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(anonsession.RedirectClaimStarted{
				State:     "st_abc",
				ExpiresAt: time.Now().Unix() + 300,
			})
		case "/v1/claims/complete":
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			mu.Lock()
			lastClaimBody = body
			mu.Unlock()
			mergedFrom := "prn_guest"
			outcome := anonsession.ClaimOutcome{
				Outcome:               anonsession.ClaimOutcomePromoted,
				PrincipalID:           "prn_guest",
				Provider:              "clerk",
				ProviderUserID:        "user_42",
				ShouldWriteExternalID: true,
				ContextJSON:           `{"tier":"starter"}`,
			}
			if body["mode"] == "deferred" {
				outcome.Outcome = anonsession.ClaimOutcomeMerged
				outcome.PrincipalID = "prn_existing"
				outcome.MergedFromPrincipalID = &mergedFrom
				outcome.IdempotentReplay = true
			}
			_ = json.NewEncoder(w).Encode(outcome)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()
	srvURL = srv.URL

	var promotedCount, mergedCount int
	server := anonsession.NewServer(anonsession.ServerOptions{
		BaseURL:   srvURL,
		ProjectID: "prj_1",
		SecretKey: "sk_test",
		OnPromote: func(_ context.Context, e anonsession.PromoteHookEvent) error {
			promotedCount++
			if e.Context["tier"] != "starter" {
				return fmt.Errorf("unexpected context: %+v", e.Context)
			}
			return nil
		},
		OnMerge: func(_ context.Context, e anonsession.MergeHookEvent) error {
			mergedCount++
			if e.FromPrincipalID != "prn_guest" || e.ToPrincipalID != "prn_existing" {
				return fmt.Errorf("unexpected merge: %+v", e)
			}
			return nil
		},
	})

	// Guest token verifies locally
	now := time.Now().Unix()
	guestTok := makeJWT(t, map[string]any{"alg": "ES256", "kid": "kid-srv"}, map[string]any{
		"sub":  "prn_guest",
		"iss":  srvURL + "/v1/projects/prj_1",
		"aud":  "prj_1",
		"exp":  now + 300,
		"anon": true,
	}, esSign)

	headers := http.Header{}
	headers.Set("Authorization", "Bearer "+guestTok)
	sess, err := server.ResolveHeaders(context.Background(), headers, nil)
	if err != nil || sess == nil || !sess.IsAnonymous || sess.PrincipalID != "prn_guest" {
		t.Fatalf("unexpected guest session: %+v %v", sess, err)
	}

	// Authenticated user with prn_ externalId skips /v1/principals/resolve
	authSess, err := server.ResolveHeaders(context.Background(), headers, &anonsession.AuthenticatedUserInput{
		Provider:   "clerk",
		UserID:     "user_1",
		ExternalID: "prn_direct",
	})
	if err != nil || authSess == nil || authSess.IsAnonymous || authSess.PrincipalID != "prn_direct" {
		t.Fatalf("unexpected auth session: %+v %v", authSess, err)
	}
	if resolveCalls.Load() != 0 {
		t.Fatalf("expected 0 resolve calls for prn_ externalId, got %d", resolveCalls.Load())
	}

	// Authenticated user with non-prn externalId resolves via provider_links and caches result
	authSess2, err := server.ResolveHeaders(context.Background(), headers, &anonsession.AuthenticatedUserInput{
		Provider:   "clerk",
		UserID:     "user_2",
		ExternalID: "legacy_id",
	})
	if err != nil || authSess2.PrincipalID != "prn_linked" {
		t.Fatalf("expected prn_linked, got %+v %v", authSess2, err)
	}
	_, _ = server.ResolveHeaders(context.Background(), headers, &anonsession.AuthenticatedUserInput{
		Provider: "clerk",
		UserID:   "user_2",
	})
	if resolveCalls.Load() != 1 {
		t.Fatalf("expected cached resolve link (1 call), got %d", resolveCalls.Load())
	}

	// StartRedirectClaim extracts ONLY as_refresh and NEVER forwards unrelated app cookies
	reqHeaders := http.Header{}
	reqHeaders.Set("Cookie", "app_session=secret_app_cookie; as_refresh=asr_visitor_1; other=123")
	started, err := server.StartRedirectClaim(context.Background(), reqHeaders, anonsession.StartRedirectClaimOptions{})
	if err != nil || started.State != "st_abc" {
		t.Fatalf("StartRedirectClaim failed: %+v %v", started, err)
	}
	mu.Lock()
	if lastIncomingCookie != "" {
		t.Fatalf("StartRedirectClaim forwarded raw Cookie header: %q", lastIncomingCookie)
	}
	if lastClaimBody["refresh_token"] != "asr_visitor_1" {
		t.Fatalf("expected extracted refresh_token asr_visitor_1, got %+v", lastClaimBody)
	}
	mu.Unlock()

	// Flow B embedded claim invokes OnPromote
	res, err := server.Claim(context.Background(), reqHeaders, anonsession.ClaimOptions{
		Provider: "clerk",
		UserID:   "user_42",
	})
	if err != nil || res.Outcome != anonsession.ClaimOutcomePromoted || promotedCount != 1 {
		t.Fatalf("embedded claim failed: res=%+v promotedCount=%d err=%v", res, promotedCount, err)
	}

	// Flow D deferred claim with unverified email omits verified_email AND runs OnMerge on replay by default
	res2, err := server.Claim(context.Background(), http.Header{}, anonsession.ClaimOptions{
		Provider:      "clerk",
		UserID:        "user_42",
		DeferredToken: "dct_123",
		Email:         "unverified@example.com",
		EmailVerified: false,
	})
	if err != nil || res2.Outcome != anonsession.ClaimOutcomeMerged || mergedCount != 1 {
		t.Fatalf("deferred claim failed: res=%+v mergedCount=%d err=%v", res2, mergedCount, err)
	}
	mu.Lock()
	if _, sent := lastClaimBody["verified_email"]; sent {
		t.Fatalf("unverified email must NOT be sent as verified_email: %+v", lastClaimBody)
	}
	mu.Unlock()
}

type blockingSetStorage struct {
	mu          sync.Mutex
	m           map[string]string
	setEntered  chan struct{}
	releaseSet  chan struct{}
	blockOnOnce sync.Once
	shouldBlock atomic.Bool
}

func newBlockingSetStorage() *blockingSetStorage {
	return &blockingSetStorage{
		m:          make(map[string]string),
		setEntered: make(chan struct{}),
		releaseSet: make(chan struct{}),
	}
}

func (s *blockingSetStorage) GetItem(key string) (string, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	v, ok := s.m[key]
	return v, ok
}

func (s *blockingSetStorage) SetItem(key, value string) {
	if s.shouldBlock.Load() {
		s.blockOnOnce.Do(func() {
			close(s.setEntered)
			<-s.releaseSet
		})
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.m[key] = value
}

func (s *blockingSetStorage) RemoveItem(key string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.m, key)
}

func TestClientInjectedCookieIsolationAndCookieLifecycleClears(t *testing.T) {
	var mu sync.Mutex
	var mintNum int
	var seenCookies []string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seenCookies = append(seenCookies, r.Header.Get("Cookie"))
		mu.Unlock()

		switch r.URL.Path {
		case "/v1/sessions":
			mu.Lock()
			mintNum++
			n := mintNum
			mu.Unlock()
			http.SetCookie(w, &http.Cookie{Name: "unrelated", Value: "ignore_me", Path: "/"})
			http.SetCookie(w, &http.Cookie{
				Name:     "as_refresh",
				Value:    fmt.Sprintf("asr_cookie_%d", n),
				Path:     "/",
				HttpOnly: true,
			})
			_ = json.NewEncoder(w).Encode(anonsession.MintSessionResponse{
				PrincipalID: fmt.Sprintf("prn_c_%d", n),
				AccessToken: fmt.Sprintf("jwt_c_%d", n),
				ExpiresAt:   time.Now().Unix() + 600,
			})
		case "/v1/sessions/refresh":
			c, err := r.Cookie("as_refresh")
			if err != nil || c.Value == "" {
				w.WriteHeader(http.StatusUnauthorized)
				_ = json.NewEncoder(w).Encode(map[string]any{
					"error": map[string]any{"code": "missing_refresh_token", "message": "missing"},
				})
				return
			}
			_ = json.NewEncoder(w).Encode(anonsession.RefreshSessionResponse{
				PrincipalID: "prn_from_" + c.Value,
				AccessToken: "jwt_ref_" + c.Value,
				ExpiresAt:   time.Now().Unix() + 600,
			})
		case "/v1/sessions/revoke":
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true})
		case "/v1/claims/handoff":
			_ = json.NewEncoder(w).Encode(anonsession.HandoffClaimStarted{
				HandoffID: "clm_cookie_1",
				ClaimCode: "COOK-1234",
				ExpiresAt: time.Now().Unix() + 300,
			})
		case "/v1/claims/handoff/poll":
			_ = json.NewEncoder(w).Encode(anonsession.HandoffPollResponse{
				Status: anonsession.HandoffStatusRedeemed,
				Claim: &anonsession.ClaimOutcome{
					Outcome:        anonsession.ClaimOutcomePromoted,
					PrincipalID:    "prn_claimed_cookie",
					Provider:       "clerk",
					ProviderUserID: "u_cookie",
				},
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	// Caller-supplied http.Client WITH a pre-populated CookieJar
	callerJar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	srvURL, _ := url.Parse(srv.URL)
	callerJar.SetCookies(srvURL, []*http.Cookie{{Name: "app_session", Value: "caller_secret"}})
	sharedHTTP := &http.Client{Jar: callerJar}

	clientA := anonsession.NewClient(anonsession.ClientOptions{
		BaseURL:        srv.URL,
		PublishableKey: "pk_test",
		Transport:      anonsession.TransportCookie,
		HTTPClient:     sharedHTTP,
	})
	clientB := anonsession.NewClient(anonsession.ClientOptions{
		BaseURL:        srv.URL,
		PublishableKey: "pk_test",
		Transport:      anonsession.TransportCookie,
		HTTPClient:     sharedHTTP,
	})
	// Also test injected http.Client with Jar: nil
	nilJarClient := anonsession.NewClient(anonsession.ClientOptions{
		BaseURL:        srv.URL,
		PublishableKey: "pk_test",
		Transport:      anonsession.TransportCookie,
		HTTPClient:     &http.Client{},
	})

	if _, err := clientA.EnsureSession(context.Background()); err != nil {
		t.Fatalf("clientA EnsureSession failed: %v", err)
	}
	if _, err := clientB.EnsureSession(context.Background()); err != nil {
		t.Fatalf("clientB EnsureSession failed: %v", err)
	}
	if _, err := nilJarClient.EnsureSession(context.Background()); err != nil {
		t.Fatalf("nilJarClient EnsureSession failed: %v", err)
	}

	// Each client must keep its own isolated as_refresh cookie
	refA, err := clientA.Refresh(context.Background())
	if err != nil || refA.AccessToken != "jwt_ref_asr_cookie_1" {
		t.Fatalf("clientA refresh used wrong cookie: ref=%+v err=%v", refA, err)
	}
	refB, err := clientB.Refresh(context.Background())
	if err != nil || refB.AccessToken != "jwt_ref_asr_cookie_2" {
		t.Fatalf("clientB refresh used wrong cookie: ref=%+v err=%v", refB, err)
	}
	refNil, err := nilJarClient.Refresh(context.Background())
	if err != nil || refNil.AccessToken != "jwt_ref_asr_cookie_3" {
		t.Fatalf("nilJarClient refresh failed: ref=%+v err=%v", refNil, err)
	}

	// Caller's jar must NOT have received as_refresh or unrelated cookies from SDK requests
	for _, c := range callerJar.Cookies(srvURL) {
		if c.Name == "as_refresh" || c.Name == "unrelated" {
			t.Fatalf("caller CookieJar was mutated with SDK cookie: %+v", c)
		}
	}
	// None of the SDK requests may have leaked caller's app_session or unrelated cookie
	mu.Lock()
	for _, hdr := range seenCookies {
		if hdr != "" && hdr != "as_refresh=asr_cookie_1" && hdr != "as_refresh=asr_cookie_2" && hdr != "as_refresh=asr_cookie_3" {
			t.Fatalf("unexpected Cookie header sent by SDK: %q", hdr)
		}
	}
	mu.Unlock()

	// Cookie-mode Reset() MUST clear isolated as_refresh cookie so Refresh() fails with 401
	clientA.Reset()
	_, err = clientA.Refresh(context.Background())
	var apiErr *anonsession.AnonSessionError
	if !errors.As(err, &apiErr) || apiErr.Status != 401 {
		t.Fatalf("expected 401 after cookie-mode Reset(), got %v", err)
	}

	// Cookie-mode Revoke() MUST clear isolated as_refresh cookie
	if err := clientB.Revoke(context.Background()); err != nil {
		t.Fatalf("cookie Revoke failed: %v", err)
	}
	_, err = clientB.Refresh(context.Background())
	if !errors.As(err, &apiErr) || apiErr.Status != 401 {
		t.Fatalf("expected 401 after cookie-mode Revoke(), got %v", err)
	}

	// Cookie-mode redeemed PollHandoff() MUST clear isolated as_refresh cookie
	handoff, err := nilJarClient.StartHandoff(context.Background())
	if err != nil {
		t.Fatalf("StartHandoff failed: %v", err)
	}
	if _, err := nilJarClient.PollHandoff(context.Background(), *handoff); err != nil {
		t.Fatalf("PollHandoff failed: %v", err)
	}
	if !nilJarClient.IsClaimed() {
		t.Fatal("expected nilJarClient to be claimed")
	}
	// After Reset, cookie must still be gone
	nilJarClient.Reset()
	_, err = nilJarClient.Refresh(context.Background())
	if !errors.As(err, &apiErr) || apiErr.Status != 401 {
		t.Fatalf("expected 401 after handoff+reset, got %v", err)
	}
}

func TestClientColdHydrateInitialHydrateRevokeDetachStorageRaceAndPrincipalChangeHandoff(t *testing.T) {
	// 1. Cold hydrate without refresh token MUST remove prior persisted bearer refresh token
	storage := anonsession.NewMemoryStorage()
	storage.SetItem("anonsession.refresh_token", "asr_prior_user")
	coldClient := anonsession.NewClient(anonsession.ClientOptions{
		PublishableKey: "pk_test",
		Storage:        storage,
	})
	coldClient.Hydrate("prn_new_cold", "jwt_new_cold", "", time.Now().Unix()+600)
	if rt, ok := storage.GetItem("anonsession.refresh_token"); ok && rt != "" {
		t.Fatalf("cold hydrate retained prior persisted refresh token: %q", rt)
	}

	// Hydrating the SAME already-in-memory non-empty principal without refresh token preserves stored token
	storage.SetItem("anonsession.refresh_token", "asr_same_principal")
	coldClient.Hydrate("prn_new_cold", "jwt_refreshed_same", "", time.Now().Unix()+600)
	if rt, ok := storage.GetItem("anonsession.refresh_token"); !ok || rt != "asr_same_principal" {
		t.Fatalf("same-principal hydrate unexpectedly cleared token: %q (%v)", rt, ok)
	}

	// 2. Initial Hydrate invalidates in-flight mint, Revoke detaches in-flight,
	//    storage race vs Reset, and principal-change invalidates old handoff
	var mu sync.Mutex
	var mintSeq int
	var blockFirstMint bool
	firstMintEntered := make(chan struct{}, 2)
	firstMintRelease := make(chan struct{})
	failRefresh401 := false

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/sessions":
			mu.Lock()
			mintSeq++
			n := mintSeq
			shouldBlock := blockFirstMint
			if shouldBlock {
				blockFirstMint = false
			}
			mu.Unlock()
			if shouldBlock {
				firstMintEntered <- struct{}{}
				<-firstMintRelease
			}
			rt := fmt.Sprintf("asr_m_%d", n)
			http.SetCookie(w, &http.Cookie{Name: "as_refresh", Value: rt, Path: "/"})
			_ = json.NewEncoder(w).Encode(anonsession.MintSessionResponse{
				PrincipalID:  fmt.Sprintf("prn_m_%d", n),
				AccessToken:  fmt.Sprintf("jwt_m_%d", n),
				RefreshToken: &rt,
				ExpiresAt:    time.Now().Unix() + 600,
			})
		case "/v1/sessions/refresh":
			mu.Lock()
			f401 := failRefresh401
			mu.Unlock()
			if f401 {
				w.WriteHeader(http.StatusUnauthorized)
				_ = json.NewEncoder(w).Encode(map[string]any{
					"error": map[string]any{"code": "refresh_token_expired", "message": "expired"},
				})
				return
			}
			rt := "asr_ref_ok"
			_ = json.NewEncoder(w).Encode(anonsession.RefreshSessionResponse{
				PrincipalID:  "prn_ref",
				AccessToken:  "jwt_ref",
				RefreshToken: &rt,
				ExpiresAt:    time.Now().Unix() + 600,
			})
		case "/v1/sessions/revoke":
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true})
		case "/v1/claims/handoff":
			_ = json.NewEncoder(w).Encode(anonsession.HandoffClaimStarted{
				HandoffID: "clm_old_prn",
				ClaimCode: "OLD1-2345",
				ExpiresAt: time.Now().Unix() + 300,
			})
		case "/v1/claims/handoff/poll":
			_ = json.NewEncoder(w).Encode(anonsession.HandoffPollResponse{
				Status: anonsession.HandoffStatusRedeemed,
				Claim: &anonsession.ClaimOutcome{
					Outcome:        anonsession.ClaimOutcomePromoted,
					PrincipalID:    "prn_old_claimed",
					Provider:       "workos",
					ProviderUserID: "u_old",
				},
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	// 2a. Initial Hydrate on cold client MUST invalidate in-flight mint
	stHydrate := anonsession.NewMemoryStorage()
	cHydrate := anonsession.NewClient(anonsession.ClientOptions{
		BaseURL:        srv.URL,
		PublishableKey: "pk_test",
		Storage:        stHydrate,
	})
	mu.Lock()
	blockFirstMint = true
	mu.Unlock()
	mintDone := make(chan struct{})
	go func() {
		defer close(mintDone)
		_, _ = cHydrate.EnsureSession(context.Background())
	}()
	<-firstMintEntered
	cHydrate.Hydrate("prn_hydrated", "jwt_hydrated", "asr_hydrated", time.Now().Unix()+600)
	close(firstMintRelease)
	<-mintDone

	if cHydrate.PrincipalID() != "prn_hydrated" {
		t.Fatalf("in-flight mint overwrote initial Hydrate: got %q", cHydrate.PrincipalID())
	}
	if rt, _ := stHydrate.GetItem("anonsession.refresh_token"); rt != "asr_hydrated" {
		t.Fatalf("in-flight mint overwrote hydrated storage token: got %q", rt)
	}

	// 2b. Revoke MUST detach inflight so post-revoke EnsureSession starts fresh flight
	//     and pre-revoke callers still complete cleanly without overwriting post-revoke state
	firstMintRelease = make(chan struct{})
	mu.Lock()
	blockFirstMint = true
	mu.Unlock()
	stRevoke := anonsession.NewMemoryStorage()
	cRevoke := anonsession.NewClient(anonsession.ClientOptions{
		BaseURL:        srv.URL,
		PublishableKey: "pk_test",
		Storage:        stRevoke,
	})

	preRes1 := make(chan anonsession.ActiveAnonSession, 1)
	preRes2 := make(chan anonsession.ActiveAnonSession, 1)
	go func() {
		s, _ := cRevoke.EnsureSession(context.Background())
		preRes1 <- s
	}()
	<-firstMintEntered
	// Join flight 1 BEFORE Revoke
	go func() {
		s, _ := cRevoke.EnsureSession(context.Background())
		preRes2 <- s
	}()
	time.Sleep(15 * time.Millisecond)

	if err := cRevoke.Revoke(context.Background()); err != nil {
		t.Fatalf("Revoke failed: %v", err)
	}

	// While flight 1 is STILL blocked, post-revoke EnsureSession MUST NOT join flight 1
	postSessCh := make(chan anonsession.ActiveAnonSession, 1)
	go func() {
		s, err := cRevoke.EnsureSession(context.Background())
		if err != nil {
			t.Errorf("post-revoke EnsureSession failed: %v", err)
		}
		postSessCh <- s
	}()

	var postSess anonsession.ActiveAnonSession
	select {
	case postSess = <-postSessCh:
	case <-time.After(2 * time.Second):
		t.Fatal("post-revoke EnsureSession hung waiting on revoked in-flight request")
	}

	// Now unblock flight 1 and verify pre-revoke callers finish AND do not overwrite postSess
	close(firstMintRelease)
	s1 := <-preRes1
	s2 := <-preRes2
	if s1.PrincipalID == postSess.PrincipalID || s2.PrincipalID != s1.PrincipalID {
		t.Fatalf("unexpected flight separation: pre1=%q pre2=%q post=%q", s1.PrincipalID, s2.PrincipalID, postSess.PrincipalID)
	}
	if cRevoke.PrincipalID() != postSess.PrincipalID {
		t.Fatalf("detached revoked flight overwrote newer session: got %q want %q", cRevoke.PrincipalID(), postSess.PrincipalID)
	}

	// 2c. Concurrent storage SetItem vs Reset race MUST serialize atomically under client mutex
	blockingSt := newBlockingSetStorage()
	blockingSt.shouldBlock.Store(true)
	cRace := anonsession.NewClient(anonsession.ClientOptions{
		BaseURL:        srv.URL,
		PublishableKey: "pk_test",
		Storage:        blockingSt,
	})
	ensureDone := make(chan struct{})
	go func() {
		defer close(ensureDone)
		_, _ = cRace.EnsureSession(context.Background())
	}()
	<-blockingSt.setEntered

	resetDone := make(chan struct{})
	go func() {
		defer close(resetDone)
		cRace.Reset()
	}()
	time.Sleep(15 * time.Millisecond)
	close(blockingSt.releaseSet)
	<-ensureDone
	<-resetDone

	if cRace.PrincipalID() != "" {
		t.Fatalf("expected empty principal after Reset(), got %q", cRace.PrincipalID())
	}
	if rt, ok := blockingSt.GetItem("anonsession.refresh_token"); ok && rt != "" {
		t.Fatalf("delayed SetItem survived Reset(): got %q", rt)
	}

	// 2d. Stale cookie-mode mint finishing after Reset MUST NOT commit as_refresh cookie
	firstMintRelease = make(chan struct{})
	mu.Lock()
	blockFirstMint = true
	failRefresh401 = true
	mu.Unlock()
	cCookieRace := anonsession.NewClient(anonsession.ClientOptions{
		BaseURL:        srv.URL,
		PublishableKey: "pk_test",
		Transport:      anonsession.TransportCookie,
	})
	cookieMintDone := make(chan struct{})
	go func() {
		defer close(cookieMintDone)
		_, _ = cCookieRace.EnsureSession(context.Background())
	}()
	<-firstMintEntered
	cCookieRace.Reset()
	close(firstMintRelease)
	<-cookieMintDone
	if cCookieRace.PrincipalID() != "" {
		t.Fatalf("stale cookie mint overwrote principal after Reset(): %q", cCookieRace.PrincipalID())
	}
	mu.Lock()
	failRefresh401 = false
	mu.Unlock()

	// 2e. Internal commit changing principal MUST invalidate prior handoffGenerations
	cHandoff := anonsession.NewClient(anonsession.ClientOptions{
		BaseURL:        srv.URL,
		PublishableKey: "pk_test",
	})
	sessOrig, err := cHandoff.EnsureSession(context.Background())
	if err != nil {
		t.Fatalf("EnsureSession orig failed: %v", err)
	}
	hOrig, err := cHandoff.StartHandoff(context.Background())
	if err != nil {
		t.Fatalf("StartHandoff orig failed: %v", err)
	}
	// Refresh returns PrincipalID "prn_ref" != sessOrig.PrincipalID -> internal commit changes principal!
	refChanged, err := cHandoff.Refresh(context.Background())
	if err != nil || refChanged.PrincipalID == sessOrig.PrincipalID {
		t.Fatalf("expected Refresh to change principal from %q, got %+v err=%v", sessOrig.PrincipalID, refChanged, err)
	}
	if _, err := cHandoff.PollHandoff(context.Background(), *hOrig); err != nil {
		t.Fatalf("PollHandoff failed: %v", err)
	}
	if cHandoff.IsClaimed() {
		t.Fatal("stale handoff from previous principal hijacked newly committed principal after principal change")
	}
	if cHandoff.PrincipalID() != refChanged.PrincipalID {
		t.Fatalf("expected principal %q to remain intact, got %q", refChanged.PrincipalID, cHandoff.PrincipalID())
	}
}

func TestClientDelayedRevokePreservesNewerSessionAndStaleEnsureSkipsRefresh(t *testing.T) {
	var mu sync.Mutex
	var mintSeq int
	var blockRevoke bool
	revokeEntered := make(chan struct{}, 4)
	revokeRelease := make(chan struct{})
	var seenRevokedTokens []string
	var seenRevokedCookies []string
	var seenRefreshTokens []string
	var seenRefreshCookies []string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)

		switch r.URL.Path {
		case "/v1/sessions":
			mu.Lock()
			mintSeq++
			n := mintSeq
			mu.Unlock()
			rt := fmt.Sprintf("asr_minted_%d", n)
			http.SetCookie(w, &http.Cookie{
				Name:     "as_refresh",
				Value:    fmt.Sprintf("asr_cookie_%d", n),
				Path:     "/",
				HttpOnly: true,
			})
			_ = json.NewEncoder(w).Encode(anonsession.MintSessionResponse{
				PrincipalID:  fmt.Sprintf("prn_minted_%d", n),
				AccessToken:  fmt.Sprintf("jwt_minted_%d", n),
				RefreshToken: &rt,
				ExpiresAt:    time.Now().Unix() + 600,
			})
		case "/v1/sessions/refresh":
			rt, _ := body["refresh_token"].(string)
			cookieHdr := r.Header.Get("Cookie")
			mu.Lock()
			if rt != "" {
				seenRefreshTokens = append(seenRefreshTokens, rt)
			}
			if cookieHdr != "" {
				seenRefreshCookies = append(seenRefreshCookies, cookieHdr)
			}
			mu.Unlock()
			if body["transport"] == "cookie" && cookieHdr == "" {
				w.WriteHeader(http.StatusUnauthorized)
				_ = json.NewEncoder(w).Encode(map[string]any{
					"error": map[string]any{"code": "missing_refresh_token", "message": "missing cookie"},
				})
				return
			}
			outRT := "asr_ref_out"
			_ = json.NewEncoder(w).Encode(anonsession.RefreshSessionResponse{
				PrincipalID:  "prn_refreshed",
				AccessToken:  "jwt_ref_" + cookieHdr,
				RefreshToken: &outRT,
				ExpiresAt:    time.Now().Unix() + 600,
			})
		case "/v1/sessions/revoke":
			rt, _ := body["refresh_token"].(string)
			cookieHdr := r.Header.Get("Cookie")
			mu.Lock()
			seenRevokedTokens = append(seenRevokedTokens, rt)
			seenRevokedCookies = append(seenRevokedCookies, cookieHdr)
			shouldBlock := blockRevoke
			rel := revokeRelease
			mu.Unlock()
			if shouldBlock {
				revokeEntered <- struct{}{}
				<-rel
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	// 1a. Delayed Revoke (bearer) must NOT wipe a newer session hydrated while /v1/sessions/revoke is in flight
	stBearer := anonsession.NewMemoryStorage()
	cBearer := anonsession.NewClient(anonsession.ClientOptions{
		BaseURL:        srv.URL,
		PublishableKey: "pk_test",
		Storage:        stBearer,
	})
	cBearer.Hydrate("prn_old", "jwt_old", "asr_old", time.Now().Unix()+600)

	mu.Lock()
	blockRevoke = true
	revokeRelease = make(chan struct{})
	mu.Unlock()

	revokeErrCh := make(chan error, 1)
	go func() {
		revokeErrCh <- cBearer.Revoke(context.Background())
	}()
	<-revokeEntered

	// Hydrate newer session while revoke HTTP call is still blocked in flight
	cBearer.Hydrate("prn_hydrated_newer", "jwt_hydrated_newer", "asr_hydrated_newer", time.Now().Unix()+600)
	close(revokeRelease)
	if err := <-revokeErrCh; err != nil {
		t.Fatalf("delayed bearer Revoke failed: %v", err)
	}
	if cBearer.PrincipalID() != "prn_hydrated_newer" {
		t.Fatalf("delayed Revoke wiped hydrated principal: got %q", cBearer.PrincipalID())
	}
	if rt, _ := stBearer.GetItem("anonsession.refresh_token"); rt != "asr_hydrated_newer" {
		t.Fatalf("delayed Revoke wiped hydrated refresh token: got %q", rt)
	}
	sess, err := cBearer.EnsureSession(context.Background())
	if err != nil || sess.AccessToken != "jwt_hydrated_newer" {
		t.Fatalf("expected hydrated session to remain active, got %+v err=%v", sess, err)
	}

	// 1b. Delayed Revoke (bearer) must NOT wipe a newer session minted while /v1/sessions/revoke is in flight
	mu.Lock()
	revokeRelease = make(chan struct{})
	mu.Unlock()

	go func() {
		revokeErrCh <- cBearer.Revoke(context.Background())
	}()
	<-revokeEntered

	mintedNewer, err := cBearer.EnsureSession(context.Background())
	if err != nil {
		t.Fatalf("EnsureSession during in-flight Revoke failed: %v", err)
	}
	close(revokeRelease)
	if err := <-revokeErrCh; err != nil {
		t.Fatalf("second delayed bearer Revoke failed: %v", err)
	}
	if cBearer.PrincipalID() != mintedNewer.PrincipalID {
		t.Fatalf("delayed Revoke wiped newly minted principal: got %q want %q", cBearer.PrincipalID(), mintedNewer.PrincipalID)
	}
	if rt, _ := stBearer.GetItem("anonsession.refresh_token"); rt != "asr_minted_1" {
		t.Fatalf("delayed Revoke wiped newly minted refresh token: got %q", rt)
	}

	// 1c. Delayed Revoke (cookie) must NOT wipe a newer cookie session minted while /v1/sessions/revoke is in flight
	cCookie := anonsession.NewClient(anonsession.ClientOptions{
		BaseURL:        srv.URL,
		PublishableKey: "pk_test",
		Transport:      anonsession.TransportCookie,
	})
	if _, err := cCookie.EnsureSession(context.Background()); err != nil {
		t.Fatalf("initial cookie EnsureSession failed: %v", err)
	}
	mu.Lock()
	revokeRelease = make(chan struct{})
	mu.Unlock()

	go func() {
		revokeErrCh <- cCookie.Revoke(context.Background())
	}()
	<-revokeEntered

	newerCookieSess, err := cCookie.EnsureSession(context.Background())
	if err != nil {
		t.Fatalf("newer cookie EnsureSession during Revoke failed: %v", err)
	}
	close(revokeRelease)
	if err := <-revokeErrCh; err != nil {
		t.Fatalf("delayed cookie Revoke failed: %v", err)
	}
	if cCookie.PrincipalID() != newerCookieSess.PrincipalID {
		t.Fatalf("delayed cookie Revoke wiped newer principal: got %q want %q", cCookie.PrincipalID(), newerCookieSess.PrincipalID)
	}
	refCookie, err := cCookie.Refresh(context.Background())
	if err != nil || refCookie.AccessToken != "jwt_ref_as_refresh=asr_cookie_3" {
		t.Fatalf("delayed cookie Revoke cleared newer session cookie: ref=%+v err=%v", refCookie, err)
	}

	mu.Lock()
	if len(seenRevokedTokens) < 2 || seenRevokedTokens[0] != "asr_old" || seenRevokedTokens[1] != "asr_hydrated_newer" {
		t.Fatalf("unexpected revoked bearer tokens: %+v", seenRevokedTokens)
	}
	if len(seenRevokedCookies) < 3 || seenRevokedCookies[2] != "as_refresh=asr_cookie_2" {
		t.Fatalf("unexpected revoked cookies: %+v", seenRevokedCookies)
	}
	blockRevoke = false
	seenRefreshTokens = nil
	mu.Unlock()

	// 2. Concurrent EnsureSession racing against Hydrate must NEVER send the newly hydrated refresh token to /v1/sessions/refresh
	stRace := anonsession.NewMemoryStorage()
	cRace := anonsession.NewClient(anonsession.ClientOptions{
		BaseURL:        srv.URL,
		PublishableKey: "pk_test",
		Storage:        stRace,
	})
	for i := 0; i < 60; i++ {
		cRace.Hydrate(
			fmt.Sprintf("prn_old_%d", i),
			"jwt_expired",
			fmt.Sprintf("asr_old_%d", i),
			time.Now().Unix()-10,
		)
		start := make(chan struct{})
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			<-start
			_, _ = cRace.EnsureSession(context.Background())
		}()
		go func(iter int) {
			defer wg.Done()
			<-start
			cRace.Hydrate(
				fmt.Sprintf("prn_new_%d", iter),
				fmt.Sprintf("jwt_new_%d", iter),
				fmt.Sprintf("asr_new_%d", iter),
				time.Now().Unix()+600,
			)
		}(i)
		close(start)
		wg.Wait()

		if cRace.PrincipalID() != fmt.Sprintf("prn_new_%d", i) {
			t.Fatalf("iter %d: expected hydrated principal, got %q", i, cRace.PrincipalID())
		}
		if rt, _ := stRace.GetItem("anonsession.refresh_token"); rt != fmt.Sprintf("asr_new_%d", i) {
			t.Fatalf("iter %d: expected hydrated refresh token, got %q", i, rt)
		}
	}

	mu.Lock()
	for _, rt := range seenRefreshTokens {
		if strings.HasPrefix(rt, "asr_new_") {
			mu.Unlock()
			t.Fatalf("stale EnsureSession sent newly hydrated refresh token %q to /v1/sessions/refresh", rt)
		}
	}
	mu.Unlock()
}

func TestClientLeaderCancelDoesNotFailWaitingCaller(t *testing.T) {
	var mintCalls atomic.Int32
	var reqCanceled atomic.Bool
	enteredMint := make(chan struct{}, 2)
	releaseMint := make(chan struct{})

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/sessions" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		n := mintCalls.Add(1)
		enteredMint <- struct{}{}
		select {
		case <-r.Context().Done():
			reqCanceled.Store(true)
			return
		case <-releaseMint:
		}
		rt := fmt.Sprintf("asr_live_%d", n)
		_ = json.NewEncoder(w).Encode(anonsession.MintSessionResponse{
			PrincipalID:  fmt.Sprintf("prn_live_%d", n),
			AccessToken:  fmt.Sprintf("jwt_live_%d", n),
			RefreshToken: &rt,
			ExpiresAt:    time.Now().Unix() + 900,
		})
	}))
	defer srv.Close()

	client := anonsession.NewClient(anonsession.ClientOptions{
		BaseURL:        srv.URL,
		PublishableKey: "pk_test",
	})

	leaderCtx, cancelLeader := context.WithCancel(context.Background())
	leaderErr := make(chan error, 1)
	followerRes := make(chan struct {
		sess anonsession.ActiveAnonSession
		err  error
	}, 1)

	go func() {
		_, err := client.EnsureSession(leaderCtx)
		leaderErr <- err
	}()
	<-enteredMint

	go func() {
		sess, err := client.EnsureSession(context.Background())
		followerRes <- struct {
			sess anonsession.ActiveAnonSession
			err  error
		}{sess: sess, err: err}
	}()
	time.Sleep(25 * time.Millisecond)
	cancelLeader()

	select {
	case err := <-leaderErr:
		var apiErr *anonsession.AnonSessionError
		if !errors.As(err, &apiErr) || apiErr.Status != 499 || apiErr.Code != "canceled" {
			t.Fatalf("expected 499 canceled for leader, got %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("canceled leader did not return promptly")
	}

	close(releaseMint)
	fol := <-followerRes
	if fol.err != nil {
		t.Fatalf("waiting follower with live context failed after leader canceled: %v", fol.err)
	}
	if fol.sess.PrincipalID != "prn_live_1" || fol.sess.AccessToken != "jwt_live_1" {
		t.Fatalf("unexpected follower session: %+v", fol.sess)
	}
	if reqCanceled.Load() {
		t.Fatal("leader cancellation aborted shared /v1/sessions request")
	}
	if mintCalls.Load() != 1 {
		t.Fatalf("expected exactly 1 /v1/sessions call, got %d", mintCalls.Load())
	}
}

func TestSessionTypeClientPowRetryServerPrincipalAndExport(t *testing.T) {
	var mu sync.Mutex
	var seenBodies []map[string]any
	var powRequired atomic.Bool
	powRequired.Store(true)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		switch r.URL.Path {
		case "/v1/challenges/pow":
			_ = json.NewEncoder(w).Encode(anonsession.PowChallengeResponse{
				Challenge:  "go-st-pow",
				Difficulty: 4,
				ExpiresAt:  time.Now().Unix() + 120,
			})
		case "/v1/sessions":
			mu.Lock()
			seenBodies = append(seenBodies, body)
			mu.Unlock()
			if body["session_type"] == "agent" && body["pow_nonce"] == nil && powRequired.Swap(false) {
				w.WriteHeader(http.StatusForbidden)
				_ = json.NewEncoder(w).Encode(map[string]any{
					"error": map[string]any{"code": "pow_required", "message": "PoW required"},
				})
				return
			}
			var stPtr *anonsession.SessionType
			if raw, ok := body["session_type"].(string); ok {
				st := anonsession.SessionType(raw)
				stPtr = &st
			}
			rt := "asr_st_1"
			_ = json.NewEncoder(w).Encode(anonsession.MintSessionResponse{
				PrincipalID:  "prn_st_1",
				AccessToken:  "jwt_st_1",
				RefreshToken: &rt,
				ExpiresAt:    time.Now().Unix() + 600,
				SessionType:  stPtr,
			})
		case "/v1/principals/prn_st_1":
			st := anonsession.SessionTypeHuman
			_ = json.NewEncoder(w).Encode(anonsession.PrincipalInfo{
				ID:          "prn_st_1",
				ProjectID:   "prj_1",
				Status:      anonsession.PrincipalStatusActive,
				ContextJSON: "{}",
				SessionType: &st,
			})
		case "/v1/principals/export":
			st := anonsession.SessionTypeAgent
			_ = json.NewEncoder(w).Encode(anonsession.PrincipalExportResult{
				ProjectID:  "prj_1",
				ExportedAt: 1000,
				Principals: []anonsession.ExportedPrincipal{{
					ID:          "prn_st_1",
					State:       anonsession.ExportedPrincipalAnonymous,
					Context:     anonsession.JsonObject{},
					SessionType: &st,
					Identities:  []anonsession.ExportedIdentity{},
				}},
			})
		case "/api/proxy-st":
			mu.Lock()
			seenBodies = append(seenBodies, body)
			mu.Unlock()
			st := anonsession.SessionTypeHuman
			rt := "asr_proxy_1"
			_ = json.NewEncoder(w).Encode(anonsession.MintSessionResponse{
				PrincipalID:  "prn_proxy_st",
				AccessToken:  "jwt_proxy_st",
				RefreshToken: &rt,
				ExpiresAt:    time.Now().Unix() + 600,
				SessionType:  &st,
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	client := anonsession.NewClient(anonsession.ClientOptions{
		BaseURL:        srv.URL,
		PublishableKey: "pk_test",
		SessionType:    anonsession.SessionTypeAgent,
	})
	if _, err := client.EnsureSession(context.Background()); err != nil {
		t.Fatalf("client EnsureSession failed: %v", err)
	}

	proxyClient := anonsession.NewClient(anonsession.ClientOptions{
		BaseURL:        srv.URL,
		PublishableKey: "pk_test",
		MintEndpoint:   srv.URL + "/api/proxy-st",
		SessionType:    anonsession.SessionTypeHuman,
	})
	if sess, err := proxyClient.EnsureSession(context.Background()); err != nil || sess.PrincipalID != "prn_proxy_st" {
		t.Fatalf("proxyClient EnsureSession failed: sess=%+v err=%v", sess, err)
	}

	server := anonsession.NewServer(anonsession.ServerOptions{
		BaseURL:   srv.URL,
		ProjectID: "prj_1",
		SecretKey: "sk_test",
	})
	minted, err := server.MintSession(context.Background(), anonsession.ServerMintSessionOptions{
		SessionType: anonsession.SessionTypeHuman,
	})
	if err != nil {
		t.Fatalf("server MintSession failed: %v", err)
	}
	if minted.Session.SessionType == nil || *minted.Session.SessionType != anonsession.SessionTypeHuman {
		t.Fatalf("expected human session_type, got %+v", minted.Session.SessionType)
	}

	mintedUnset, err := server.MintSession(context.Background(), anonsession.ServerMintSessionOptions{})
	if err != nil {
		t.Fatalf("server MintSession unset failed: %v", err)
	}
	if mintedUnset.Session.SessionType != nil {
		t.Fatalf("expected nil session_type, got %+v", mintedUnset.Session.SessionType)
	}

	info, err := server.GetPrincipal(context.Background(), "prn_st_1")
	if err != nil || info.SessionType == nil || *info.SessionType != anonsession.SessionTypeHuman {
		t.Fatalf("unexpected GetPrincipal session_type: %+v err=%v", info, err)
	}

	exp, err := server.ExportPrincipals(context.Background(), anonsession.ExportPrincipalsOptions{})
	if err != nil || len(exp.Principals) != 1 || exp.Principals[0].SessionType == nil || *exp.Principals[0].SessionType != anonsession.SessionTypeAgent {
		t.Fatalf("unexpected ExportPrincipals session_type: %+v err=%v", exp, err)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(seenBodies) != 5 {
		t.Fatalf("expected 5 mint calls, got %d", len(seenBodies))
	}
	if seenBodies[0]["session_type"] != "agent" || seenBodies[1]["session_type"] != "agent" {
		t.Fatalf("expected agent on initial + PoW retry mint: %+v", seenBodies[:2])
	}
	if seenBodies[1]["pow_nonce"] == nil {
		t.Fatalf("expected pow_nonce on retry: %+v", seenBodies[1])
	}
	if seenBodies[2]["session_type"] != "human" {
		t.Fatalf("expected human on mintEndpoint: %+v", seenBodies[2])
	}
	if seenBodies[3]["session_type"] != "human" {
		t.Fatalf("expected human on server mint: %+v", seenBodies[3])
	}
	if _, present := seenBodies[4]["session_type"]; present {
		t.Fatalf("expected session_type omitted when unset: %+v", seenBodies[4])
	}
}
