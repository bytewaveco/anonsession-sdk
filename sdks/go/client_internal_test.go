package anonsession

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync/atomic"
	"testing"
	"time"
)

func TestStaleGenerationAbortsRefreshAndAcquireWithoutHTTP(t *testing.T) {
	var refreshCalls atomic.Int32
	var mintCalls atomic.Int32

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/sessions/refresh":
			refreshCalls.Add(1)
		case "/v1/sessions":
			mintCalls.Add(1)
		}
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(map[string]any{})
	}))
	defer srv.Close()

	storage := NewMemoryStorage()
	client := NewClient(ClientOptions{
		BaseURL:        srv.URL,
		PublishableKey: "pk_test",
		Storage:        storage,
	})

	// Capture generation before Hydrate replaces credentials with a newer session
	client.Hydrate("prn_old", "jwt_expired", "asr_old", time.Now().Unix()-10)
	client.mu.Lock()
	staleGen := client.generation
	client.mu.Unlock()

	client.Hydrate("prn_new", "jwt_new", "asr_new", time.Now().Unix()+600)

	// Stale refreshForGeneration MUST abort with 409 stale_session_operation without hitting /v1/sessions/refresh
	_, err := client.refreshForGeneration(context.Background(), staleGen)
	var apiErr *AnonSessionError
	if !errors.As(err, &apiErr) || apiErr.Status != 409 || apiErr.Code != "stale_session_operation" {
		t.Fatalf("expected 409 stale_session_operation from refreshForGeneration, got %v", err)
	}

	// Stale acquireSession MUST abort with 409 stale_session_operation without refreshing or minting
	_, err = client.acquireSession(context.Background(), staleGen)
	if !errors.As(err, &apiErr) || apiErr.Status != 409 || apiErr.Code != "stale_session_operation" {
		t.Fatalf("expected 409 stale_session_operation from acquireSession, got %v", err)
	}

	// Claimed client MUST abort with 409 session_already_claimed without refreshing or minting
	client.mu.Lock()
	claimedGen := client.generation
	client.claimed = true
	client.mu.Unlock()

	_, err = client.refreshForGeneration(context.Background(), claimedGen)
	if !errors.As(err, &apiErr) || apiErr.Status != 409 || apiErr.Code != "session_already_claimed" {
		t.Fatalf("expected 409 session_already_claimed from refreshForGeneration, got %v", err)
	}
	_, err = client.acquireSession(context.Background(), claimedGen)
	if !errors.As(err, &apiErr) || apiErr.Status != 409 || apiErr.Code != "session_already_claimed" {
		t.Fatalf("expected 409 session_already_claimed from acquireSession, got %v", err)
	}

	if refreshCalls.Load() != 0 || mintCalls.Load() != 0 {
		t.Fatalf("expected 0 HTTP calls for stale/claimed operations, got refresh=%d mint=%d", refreshCalls.Load(), mintCalls.Load())
	}
	if rt, _ := storage.GetItem("anonsession.refresh_token"); rt != "asr_new" {
		t.Fatalf("newer refresh token must remain untouched, got %q", rt)
	}
}

func TestNotFoundCacheIsBounded(t *testing.T) {
	s := NewServer(ServerOptions{ProjectID: "prj_1", SecretKey: "sk_test"})
	for i := range maxNotFoundEntries + 10 {
		s.rememberNotFoundLocked(strconv.Itoa(i))
		if len(s.notFoundCache) > maxNotFoundEntries {
			t.Fatalf("cache grew to %d entries", len(s.notFoundCache))
		}
	}
	if _, ok := s.notFoundCache[strconv.Itoa(maxNotFoundEntries+9)]; !ok {
		t.Fatal("newest entry was not stored")
	}
}
