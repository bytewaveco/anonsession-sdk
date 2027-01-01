package anonsession_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"sync/atomic"
	"testing"
	"time"

	anonsession "github.com/bytewaveco/anonsession-sdk/sdks/go"
)

// fakeAPI is a local stand-in for the AnonSession API.
type fakeAPI struct {
	t            *testing.T
	jwk          anonsession.JwkKey
	sign         func([]byte) []byte
	srv          *httptest.Server
	jwksStatus   atomic.Int32
	jwksCalls    atomic.Int32
	resolveCalls atomic.Int32
	claimStatus  atomic.Int32
	onResolve    func()
}

func newFakeAPI(t *testing.T) *fakeAPI {
	t.Helper()
	f := &fakeAPI{t: t}
	f.jwk, f.sign = newES256Key(t, "kid-1")
	f.jwksStatus.Store(http.StatusOK)
	f.claimStatus.Store(http.StatusOK)
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/projects/prj_1/.well-known/jwks.json":
			f.jwksCalls.Add(1)
			w.WriteHeader(int(f.jwksStatus.Load()))
			_ = json.NewEncoder(w).Encode(anonsession.JwksDocument{Keys: []anonsession.JwkKey{f.jwk}})
		case "/v1/principals/resolve":
			f.resolveCalls.Add(1)
			if f.onResolve != nil {
				f.onResolve()
			}
			_, _ = w.Write([]byte(`{"found":false,"principal_id":null,"external_id_synced":false}`))
		case "/v1/claims/complete":
			w.WriteHeader(int(f.claimStatus.Load()))
			_, _ = w.Write([]byte(`{"outcome":"promoted","principal_id":"prn_guest","merged_from_principal_id":null,
				"provider":"workos","provider_user_id":"user_1","context_json":"{}"}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeAPI) server(edit func(*anonsession.ServerOptions)) *anonsession.AnonSessionServer {
	opts := anonsession.ServerOptions{BaseURL: f.srv.URL, ProjectID: "prj_1", SecretKey: "sk_test"}
	if edit != nil {
		edit(&opts)
	}
	return anonsession.NewServer(opts)
}

func (f *fakeAPI) token(kid string, expiresIn time.Duration) string {
	return makeJWT(f.t,
		map[string]any{"alg": "ES256", "kid": kid},
		map[string]any{
			"iss": f.srv.URL + "/v1/projects/prj_1", "aud": "prj_1", "sub": "prn_guest",
			"exp": time.Now().Add(expiresIn).Unix(), "anon": true,
		},
		f.sign)
}

func bearerRequest(token string) *http.Request {
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	if token != "" {
		r.Header.Set("Authorization", "Bearer "+token)
	}
	return r
}

var unlinkedUser = &anonsession.AuthenticatedUserInput{Provider: "workos", UserID: "user_1"}

func mustResolve(t *testing.T, s *anonsession.AnonSessionServer) *anonsession.AuthenticatedSession {
	t.Helper()
	actor, err := s.Resolve(bearerRequest(""), unlinkedUser)
	if err != nil || actor == nil || actor.Authenticated == nil {
		t.Fatalf("Resolve = %+v, %v", actor, err)
	}
	return actor.Authenticated
}

func claimUser(s *anonsession.AnonSessionServer) error {
	_, err := s.Claim(context.Background(), nil, anonsession.ClaimOptions{
		Provider: "workos", UserID: "user_1", ClaimCode: "K7M2-9P4Q",
	})
	return err
}

func TestResolveCachesNotFoundUntilClaim(t *testing.T) {
	api := newFakeAPI(t)
	server := api.server(nil)

	for range 3 {
		if got := mustResolve(t, server); got.PrincipalLinked || got.PrincipalID != "user_1" {
			t.Fatalf("expected unlinked user, got %+v", got)
		}
	}
	if n := api.resolveCalls.Load(); n != 1 {
		t.Fatalf("expected one lookup, got %d", n)
	}

	if err := claimUser(server); err != nil {
		t.Fatal(err)
	}
	if got := mustResolve(t, server); !got.PrincipalLinked || got.PrincipalID != "prn_guest" {
		t.Fatalf("expected the claimed principal at once, got %+v", got)
	}
}

func TestResolveNotFoundCacheTTL(t *testing.T) {
	for name, ttl := range map[string]time.Duration{"expires": time.Millisecond, "disabled": -1} {
		t.Run(name, func(t *testing.T) {
			api := newFakeAPI(t)
			server := api.server(func(o *anonsession.ServerOptions) { o.ResolveNotFoundCacheTTL = ttl })
			for range 2 {
				mustResolve(t, server)
				time.Sleep(5 * time.Millisecond)
			}
			if n := api.resolveCalls.Load(); n != 2 {
				t.Fatalf("expected two lookups, got %d", n)
			}
		})
	}
}

func TestFailedClaimClearsNotFound(t *testing.T) {
	api := newFakeAPI(t)
	server := api.server(nil)
	mustResolve(t, server)

	api.claimStatus.Store(http.StatusBadGateway)
	if err := claimUser(server); err == nil {
		t.Fatal("expected claim to fail")
	}
	mustResolve(t, server)
	if n := api.resolveCalls.Load(); n != 2 {
		t.Fatalf("expected a fresh lookup after an uncertain claim, got %d lookups", n)
	}
}

func TestClaimDuringLookupWinsOverNotFound(t *testing.T) {
	api := newFakeAPI(t)
	server := api.server(nil)
	// The API answers "not found", but the claim completes before that answer arrives.
	api.onResolve = func() {
		if err := claimUser(server); err != nil {
			t.Error(err)
		}
	}
	if got := mustResolve(t, server); got.PrincipalID != "prn_guest" {
		t.Fatalf("stale lookup overrode the claim: %+v", got)
	}
}

func TestVerifyRequestWithError(t *testing.T) {
	ctx := context.Background()
	api := newFakeAPI(t)
	valid, expired := api.token("kid-1", time.Hour), api.token("kid-1", -time.Hour)
	server := api.server(nil)

	if got, err := server.VerifyRequestWithError(ctx, bearerRequest("")); got != nil || err != nil {
		t.Fatalf("no token: got %v, %v", got, err)
	}
	if got, err := server.VerifyRequestWithError(ctx, bearerRequest(valid)); err != nil || got.PrincipalID != "prn_guest" {
		t.Fatalf("valid token: got %v, %v", got, err)
	}

	for code, token := range map[string]string{
		"token_expired": expired,
		"malformed_jwt": "nonsense",
		"unknown_kid":   api.token("kid-other", time.Hour),
	} {
		_, err := server.VerifyRequestWithError(ctx, bearerRequest(token))
		var sdkErr *anonsession.AnonSessionError
		if !errors.Is(err, anonsession.ErrInvalidToken) || errors.Is(err, anonsession.ErrJWKSUnavailable) ||
			!errors.As(err, &sdkErr) || sdkErr.Code != code {
			t.Errorf("%s: got %v", code, err)
		}
	}
}

func TestVerifyRequestWithErrorReportsOutage(t *testing.T) {
	ctx := context.Background()
	api := newFakeAPI(t)
	valid := api.token("kid-1", time.Hour)

	// A JWKS endpoint answering 401 is an outage for us, not a bad guest token.
	for _, status := range []int32{http.StatusServiceUnavailable, http.StatusUnauthorized} {
		api.jwksStatus.Store(status)
		cold := api.server(nil)
		_, err := cold.VerifyRequestWithError(ctx, bearerRequest(valid))
		if !errors.Is(err, anonsession.ErrJWKSUnavailable) || errors.Is(err, anonsession.ErrInvalidToken) {
			t.Errorf("status %d: got %v", status, err)
		}
		if cold.VerifyRequest(bearerRequest(valid)) != nil {
			t.Errorf("status %d: VerifyRequest must keep returning nil", status)
		}
	}

	// Warm cache, then an outage: known keys still verify, and a rotated key cannot be judged.
	api.jwksStatus.Store(http.StatusOK)
	warm := api.server(nil)
	if err := warm.RefreshJWKS(ctx); err != nil {
		t.Fatal(err)
	}
	api.jwksStatus.Store(http.StatusServiceUnavailable)
	if _, err := warm.VerifyRequestWithError(ctx, bearerRequest(api.token("kid-rotated", time.Hour))); !errors.Is(err, anonsession.ErrJWKSUnavailable) {
		t.Errorf("rotated key during outage: got %v", err)
	}
	if _, err := warm.VerifyRequestWithError(ctx, bearerRequest(valid)); err != nil {
		t.Errorf("cached key during outage: got %v", err)
	}

	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := api.server(nil).VerifyRequestWithError(canceled, bearerRequest(valid)); !errors.Is(err, context.Canceled) {
		t.Errorf("canceled request: got %v", err)
	}
}

func TestVerifyRequestWithErrorPassesThroughCustomVerifierErrors(t *testing.T) {
	api := newFakeAPI(t)
	kmsDown := errors.New("kms down")
	server := api.server(func(o *anonsession.ServerOptions) {
		o.VerifyAlgorithm = func(string, anonsession.JwkKey, []byte, []byte) (bool, error) { return false, kmsDown }
	})
	_, err := server.VerifyRequestWithError(context.Background(), bearerRequest(api.token("kid-1", time.Hour)))
	if !errors.Is(err, kmsDown) || errors.Is(err, anonsession.ErrInvalidToken) || errors.Is(err, anonsession.ErrJWKSUnavailable) {
		t.Fatalf("got %v", err)
	}
}

func TestServerJWKSOptions(t *testing.T) {
	ctx := context.Background()

	t.Run("cache TTL and manual refresh", func(t *testing.T) {
		api := newFakeAPI(t)
		token := api.token("kid-1", time.Hour)
		cached := api.server(nil)
		uncached := api.server(func(o *anonsession.ServerOptions) { o.JWKSCacheTTL = -1 })
		for server, want := range map[*anonsession.AnonSessionServer]int32{cached: 1, uncached: 3} {
			api.jwksCalls.Store(0)
			for range 3 {
				if _, err := server.VerifyToken(ctx, token); err != nil {
					t.Fatal(err)
				}
			}
			if n := api.jwksCalls.Load(); n != want {
				t.Errorf("expected %d fetches, got %d", want, n)
			}
		}

		api.jwksCalls.Store(0)
		if err := cached.RefreshJWKS(ctx); err != nil || api.jwksCalls.Load() != 1 {
			t.Errorf("RefreshJWKS = %v after %d fetches", err, api.jwksCalls.Load())
		}
		api.jwksStatus.Store(http.StatusServiceUnavailable)
		if err := cached.RefreshJWKS(ctx); err == nil {
			t.Error("RefreshJWKS must report a failed fetch")
		}
		if _, err := cached.VerifyToken(ctx, token); err != nil {
			t.Errorf("failed refresh dropped the cached keys: %v", err)
		}
	})

	t.Run("stale if error", func(t *testing.T) {
		api := newFakeAPI(t)
		token := api.token("kid-1", time.Hour)
		for stale, wantOK := range map[time.Duration]bool{0: true, -1: false} {
			api.jwksStatus.Store(http.StatusOK)
			server := api.server(func(o *anonsession.ServerOptions) {
				o.JWKSCacheTTL, o.JWKSStaleIfError = -1, stale
			})
			if err := server.RefreshJWKS(ctx); err != nil {
				t.Fatal(err)
			}
			api.jwksStatus.Store(http.StatusServiceUnavailable)
			if _, err := server.VerifyToken(ctx, token); (err == nil) != wantOK {
				t.Errorf("JWKSStaleIfError %v: got %v", stale, err)
			}
		}
	})

	t.Run("clock skew", func(t *testing.T) {
		api := newFakeAPI(t)
		token := api.token("kid-1", -10*time.Second)
		for skew, wantOK := range map[time.Duration]bool{0: true, 5 * time.Second: false, time.Minute: true, -1: false} {
			server := api.server(func(o *anonsession.ServerOptions) { o.ClockSkew = skew })
			if _, err := server.VerifyToken(ctx, token); (err == nil) != wantOK {
				t.Errorf("ClockSkew %v: got %v", skew, err)
			}
		}
	})
}

func TestPreviewHandoff(t *testing.T) {
	status := http.StatusOK
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		if r.Method != http.MethodPost || r.URL.Path != "/v1/claims/handoff/preview" ||
			r.Header.Get("Authorization") != "Bearer sk_test" ||
			!reflect.DeepEqual(body, map[string]any{"claim_code": "K7M2-9P4Q"}) {
			t.Errorf("unexpected request %s %s %v", r.Method, r.URL, body)
		}
		w.WriteHeader(status)
		if status != http.StatusOK {
			_, _ = w.Write([]byte(`{"error":{"code":"claim_code_not_found","message":"no such code"}}`))
			return
		}
		_, _ = w.Write([]byte(`{"handoff_id":"clm_1","principal_id":"prn_1","context":{"orgId":"org_1"},
			"expires_at":1767070900,"status":"pending"}`))
	}))
	defer srv.Close()
	server := anonsession.NewServer(anonsession.ServerOptions{BaseURL: srv.URL, ProjectID: "prj_1", SecretKey: "sk_test"})

	got, err := server.PreviewHandoff(context.Background(), "K7M2-9P4Q")
	want := &anonsession.HandoffPreviewResult{
		HandoffID: "clm_1", PrincipalID: "prn_1", Context: anonsession.JsonObject{"orgId": "org_1"},
		ExpiresAt: 1767070900, Status: anonsession.HandoffStatusPending,
	}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v, %v", got, err)
	}

	status = http.StatusNotFound
	_, err = server.PreviewHandoff(context.Background(), "K7M2-9P4Q")
	var sdkErr *anonsession.AnonSessionError
	if !errors.As(err, &sdkErr) || sdkErr.Status != 404 || sdkErr.Code != "claim_code_not_found" {
		t.Fatalf("got %v", err)
	}
}

func TestExportPrincipals(t *testing.T) {
	var gotURIs []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.Header.Get("Authorization") != "Bearer sk_test" {
			t.Errorf("unexpected request %s %v", r.Method, r.Header)
		}
		gotURIs = append(gotURIs, r.URL.RequestURI())
		if r.URL.Query().Get("cursor") == "" {
			_, _ = w.Write([]byte(`{"project_id":"prj_1","exported_at":5,"principals":[
				{"id":"prn_1","state":"claimed","merged_into_id":null,"created_at":1,"expires_at":9,"claimed_at":2,
				 "context":{"plan":"pro"},"identities":[{"provider":"workos","external_id":"user_1","linked_at":2}]}],
				"next_cursor":"prn_1&x","has_more":true}`))
			return
		}
		_, _ = w.Write([]byte(`{"project_id":"prj_1","exported_at":6,"principals":[
			{"id":"prn_2","state":"merged","merged_into_id":"prn_1","created_at":1,"expires_at":9,"claimed_at":null,
			 "identities":[]}],"next_cursor":null,"has_more":false}`))
	}))
	defer srv.Close()
	server := anonsession.NewServer(anonsession.ServerOptions{BaseURL: srv.URL, ProjectID: "prj_1", SecretKey: "sk_test"})

	first, err := server.ExportPrincipals(context.Background(), anonsession.ExportPrincipalsOptions{})
	if err != nil {
		t.Fatal(err)
	}
	p := first.Principals[0]
	if first.ProjectID != "prj_1" || first.ExportedAt != 5 || !first.HasMore ||
		p.State != anonsession.ExportedPrincipalClaimed || p.MergedIntoID != nil || *p.ClaimedAt != 2 ||
		!reflect.DeepEqual(p.Context, anonsession.JsonObject{"plan": "pro"}) ||
		p.Identities[0] != (anonsession.ExportedIdentity{Provider: "workos", ExternalID: "user_1", LinkedAt: 2}) {
		t.Fatalf("first page = %+v", first)
	}

	last, err := server.ExportPrincipals(context.Background(), anonsession.ExportPrincipalsOptions{
		Limit: 500, Cursor: *first.NextCursor, State: anonsession.PrincipalExportAll,
	})
	if err != nil {
		t.Fatal(err)
	}
	p = last.Principals[0]
	if last.HasMore || last.NextCursor != nil || p.State != anonsession.ExportedPrincipalMerged ||
		*p.MergedIntoID != "prn_1" || p.ClaimedAt != nil || len(p.Identities) != 0 {
		t.Fatalf("last page = %+v", last)
	}

	want := []string{"/v1/principals/export", "/v1/principals/export?cursor=prn_1%26x&limit=500&state=all"}
	if !reflect.DeepEqual(gotURIs, want) {
		t.Fatalf("requests = %v", gotURIs)
	}
}
