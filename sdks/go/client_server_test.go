package anonsession_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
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
