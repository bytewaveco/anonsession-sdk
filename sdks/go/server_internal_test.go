package anonsession

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strconv"
	"testing"
	"time"
)

func TestLinkCacheIsBounded(t *testing.T) {
	now := time.Now()
	s := NewServer(ServerOptions{ProjectID: "prj_1", SecretKey: "sk_test"})
	for i := range maxLinkEntries {
		s.resolvedLinkCache["old:"+strconv.Itoa(i)] = cachedLink{principalID: "prn_old", cachedAt: now}
	}
	expired := s.resolvedLinkCache["old:0"]
	expired.cachedAt = now.Add(-linkCacheTTL)
	s.resolvedLinkCache["old:0"] = expired

	// One expired entry makes room without touching live ones.
	s.rememberLinkLocked("new:0", "prn_new")
	if _, ok := s.resolvedLinkCache["old:0"]; ok || len(s.resolvedLinkCache) != maxLinkEntries {
		t.Fatalf("expected only the expired entry to go, have %d entries", len(s.resolvedLinkCache))
	}
	for i := range 2 * maxLinkEntries {
		key := "new:" + strconv.Itoa(i)
		s.rememberLinkLocked(key, "prn_new")
		if len(s.resolvedLinkCache) > maxLinkEntries || s.resolvedLinkCache[key].principalID != "prn_new" {
			t.Fatalf("after %s: %d entries", key, len(s.resolvedLinkCache))
		}
	}
}

func TestExpiredLinkIsNotReusedWhenLookupFails(t *testing.T) {
	status := http.StatusOK
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(status)
		_, _ = w.Write([]byte(`{"found":true,"principal_id":"prn_1"}`))
	}))
	defer srv.Close()
	s := NewServer(ServerOptions{BaseURL: srv.URL, ProjectID: "prj_1", SecretKey: "sk_test"})
	user := &AuthenticatedUserInput{Provider: "workos", UserID: "user_1"}
	resolve := func() (string, error) {
		actor, err := s.Resolve(nil, user)
		if err != nil {
			return "", err
		}
		return actor.PrincipalID, nil
	}

	if got, err := resolve(); got != "prn_1" || err != nil {
		t.Fatalf("first lookup = %q, %v", got, err)
	}
	status = http.StatusServiceUnavailable
	if got, err := resolve(); got != "prn_1" || err != nil {
		t.Fatalf("live entry during an outage = %q, %v", got, err)
	}

	link := s.resolvedLinkCache["workos:user_1"]
	link.cachedAt = time.Now().Add(-linkCacheTTL)
	s.resolvedLinkCache["workos:user_1"] = link
	var apiErr *AnonSessionError
	if got, err := resolve(); !errors.As(err, &apiErr) || apiErr.Status != http.StatusServiceUnavailable {
		t.Fatalf("expired entry during an outage = %q, %v", got, err)
	}
	status = http.StatusOK
	if got, err := resolve(); got != "prn_1" || err != nil {
		t.Fatalf("after the outage = %q, %v", got, err)
	}
}

func TestDeletePrincipalForgetsItsLinks(t *testing.T) {
	var got []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = append(got, r.Method+" "+r.URL.EscapedPath()+" "+r.Header.Get("Authorization"))
		if len(got) > 1 {
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"code":"principal_not_found","message":"principal not found"}`))
			return
		}
		_, _ = w.Write([]byte(`{"deleted":true,"principal_id":"prn_1"}`))
	}))
	defer srv.Close()
	s := NewServer(ServerOptions{BaseURL: srv.URL, ProjectID: "prj_1", SecretKey: "sk_test"})
	s.rememberLinkLocked("workos:user_1", "prn_1")
	s.rememberLinkLocked("workos:user_2", "prn_2")

	if err := s.DeletePrincipal(context.Background(), "prn_1"); err != nil {
		t.Fatal(err)
	}
	if _, ok := s.resolvedLinkCache["workos:user_1"]; ok || len(s.resolvedLinkCache) != 1 {
		t.Fatalf("cache after delete = %v", s.resolvedLinkCache)
	}
	var apiErr *AnonSessionError
	if err := s.DeletePrincipal(context.Background(), "a/b"); !errors.As(err, &apiErr) || apiErr.Code != "principal_not_found" {
		t.Fatalf("second delete = %v", err)
	}
	want := []string{"DELETE /v1/principals/prn_1 Bearer sk_test", "DELETE /v1/principals/a%2Fb Bearer sk_test"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("requests = %v", got)
	}
}

func TestDeletePrincipalBlocksStaleLookupRestore(t *testing.T) {
	started := make(chan struct{})
	release := make(chan struct{})
	var lookups int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodDelete {
			_, _ = w.Write([]byte(`{"deleted":true,"principal_id":"prn_1"}`))
			return
		}
		lookups++
		if lookups == 1 {
			close(started)
			<-release
			_, _ = w.Write([]byte(`{"found":true,"principal_id":"prn_1"}`))
			return
		}
		_, _ = w.Write([]byte(`{"found":false,"principal_id":null}`))
	}))
	defer srv.Close()

	s := NewServer(ServerOptions{BaseURL: srv.URL, ProjectID: "prj_1", SecretKey: "sk_test"})
	user := &AuthenticatedUserInput{Provider: "workos", UserID: "user_1"}
	done := make(chan *AppSession, 1)
	go func() {
		actor, _ := s.Resolve(nil, user)
		done <- actor
	}()

	<-started
	if err := s.DeletePrincipal(context.Background(), "prn_1"); err != nil {
		t.Fatal(err)
	}
	close(release)
	actor := <-done
	if actor == nil || actor.Authenticated == nil || actor.Authenticated.PrincipalLinked || actor.PrincipalID != "user_1" {
		t.Fatalf("raced resolve = %+v", actor)
	}
	if _, cached := s.resolvedLinkCache["workos:user_1"]; cached {
		t.Fatalf("deleted principal was restored into cache")
	}
}

func TestEvictedClaimStillBlocksStaleNotFound(t *testing.T) {
	started := make(chan struct{})
	release := make(chan struct{})
	var lookups int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/claims/complete" {
			_, _ = w.Write([]byte(`{"outcome":"promoted","principal_id":"prn_claimed","provider":"workos","provider_user_id":"user_1","context_json":"{}"}`))
			return
		}
		lookups++
		if lookups == 1 {
			close(started)
			<-release
			_, _ = w.Write([]byte(`{"found":false,"principal_id":null}`))
			return
		}
		_, _ = w.Write([]byte(`{"found":true,"principal_id":"prn_claimed"}`))
	}))
	defer srv.Close()

	s := NewServer(ServerOptions{BaseURL: srv.URL, ProjectID: "prj_1", SecretKey: "sk_test"})
	user := &AuthenticatedUserInput{Provider: "workos", UserID: "user_1"}
	done := make(chan *AppSession, 1)
	go func() {
		actor, _ := s.Resolve(nil, user)
		done <- actor
	}()

	<-started
	if _, err := s.Claim(context.Background(), nil, ClaimOptions{
		Provider:  "workos",
		UserID:    "user_1",
		ClaimCode: "K7M2-9P4Q",
	}); err != nil {
		t.Fatal(err)
	}
	// Simulate capacity eviction removing the claimed link while the older lookup is still pending.
	s.cacheMu.Lock()
	delete(s.resolvedLinkCache, "workos:user_1")
	s.cacheMu.Unlock()

	close(release)
	actor := <-done
	if actor == nil || actor.Authenticated == nil || !actor.Authenticated.PrincipalLinked || actor.PrincipalID != "prn_claimed" {
		t.Fatalf("raced resolve after evicted claim = %+v", actor)
	}
	if _, cachedMiss := s.notFoundCache["workos:user_1"]; cachedMiss {
		t.Fatalf("stale miss should not be cached after concurrent claim")
	}
}

func TestHandoffEmailBinding(t *testing.T) {
	bodies := map[string]map[string]any{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		bodies[r.URL.Path] = body
		_, _ = w.Write([]byte(`{"principal_id":"prn_1","access_token":"jwt","refresh_token":"asr_1","expires_at":4102444800,
			"handoff_id":"clm_1","claim_code":"K7M2-9P4Q","outcome":"promoted","context_json":"{}"}`))
	}))
	defer srv.Close()
	ctx := context.Background()
	client := NewClient(ClientOptions{BaseURL: srv.URL, PublishableKey: "pk_test", Storage: NewMemoryStorage()})

	if _, err := client.StartHandoff(ctx); err != nil {
		t.Fatal(err)
	}
	if email, sent := bodies["/v1/claims/handoff"]["expected_email"]; sent {
		t.Fatalf("StartHandoff sent expected_email %v", email)
	}
	if _, err := client.StartHandoffWithOptions(ctx, StartHandoffOptions{ExpectedEmail: "ada@example.com"}); err != nil {
		t.Fatal(err)
	}
	if got := bodies["/v1/claims/handoff"]["expected_email"]; got != "ada@example.com" {
		t.Fatalf("expected_email = %v", got)
	}

	server := NewServer(ServerOptions{BaseURL: srv.URL, ProjectID: "prj_1", SecretKey: "sk_test"})
	claim := ClaimOptions{Provider: "workos", UserID: "user_1", ClaimCode: "K7M2-9P4Q", Email: "ada@example.com"}
	for _, verified := range []bool{false, true} {
		claim.EmailVerified = verified
		if _, err := server.Claim(ctx, nil, claim); err != nil {
			t.Fatal(err)
		}
		if got, sent := bodies["/v1/claims/complete"]["verified_email"]; sent != verified || (sent && got != "ada@example.com") {
			t.Fatalf("EmailVerified=%t sent verified_email %v", verified, got)
		}
	}
}
