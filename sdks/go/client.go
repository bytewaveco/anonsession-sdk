package anonsession

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sync"
	"time"
)

// TokenStorage is a thread-safe persistence adapter for opaque refresh tokens in bearer mode.
type TokenStorage interface {
	// GetItem returns the stored value for key, or ("", false) when absent.
	GetItem(key string) (string, bool)
	// SetItem persists value under key.
	SetItem(key, value string)
	// RemoveItem deletes any stored value under key.
	RemoveItem(key string)
}

// MemoryStorage is a thread-safe in-memory TokenStorage implementation.
type MemoryStorage struct {
	mu sync.RWMutex
	m  map[string]string
}

// NewMemoryStorage creates an empty in-memory TokenStorage.
func NewMemoryStorage() *MemoryStorage {
	return &MemoryStorage{m: make(map[string]string)}
}

// GetItem returns the stored value for key, or ("", false) when absent.
func (s *MemoryStorage) GetItem(key string) (string, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	v, ok := s.m[key]
	return v, ok
}

// SetItem persists value under key.
func (s *MemoryStorage) SetItem(key, value string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.m[key] = value
}

// RemoveItem deletes any stored value under key.
func (s *MemoryStorage) RemoveItem(key string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.m, key)
}

// ClientOptions configures an AnonSessionClient.
type ClientOptions struct {
	// BaseURL is the AnonSession API base URL (default: DefaultBaseURL).
	BaseURL string
	// PublishableKey is the project publishable key (pk_...).
	PublishableKey string
	// Transport selects refresh-token transport (default: TransportBearer).
	Transport SessionTransport
	// Storage persists opaque refresh tokens in bearer mode (defaults to NewMemoryStorage()).
	Storage TokenStorage
	// StorageKey is the storage key name for the opaque refresh token (default: "anonsession.refresh_token").
	StorageKey string
	// RefreshLeewaySec refreshes access tokens this many seconds before expiry (default: 45).
	RefreshLeewaySec int64
	// GetTurnstileToken is an optional Cloudflare Turnstile token provider callback.
	GetTurnstileToken func(ctx context.Context) (string, error)
	// DisableAutoPow disables automatic SHA-256 Proof-of-Work solving on 403 pow_required/challenge_required.
	// By default (false), automatic PoW solving is enabled.
	DisableAutoPow bool
	// MintEndpoint is an optional host-backend proxy URL that mints sessions server-side with sk_...
	// and returns a MintSessionResponse JSON body.
	MintEndpoint string
	// HTTPClient is an optional custom *http.Client.
	// When nil, TransportCookie creates a per-client cookie jar and finite timeouts;
	// TransportBearer creates an isolated client without a cookie jar and with finite timeouts.
	HTTPClient *http.Client
}

// ActiveHandoff holds an active PKCE cross-context handoff returned by StartHandoff.
type ActiveHandoff struct {
	// HandoffID is the handoff ticket identifier (clm_...).
	HandoffID string
	// ClaimCode is the human-enterable claim code (XXXX-YYYY) for browser confirmation.
	ClaimCode string
	// HandoffSecret is the high-entropy client-side PKCE secret retained locally for polling.
	HandoffSecret string
	// ExpiresAt is the handoff expiry Unix timestamp in seconds.
	ExpiresAt int64
}

// ActiveAnonSession holds active anonymous session credentials returned by EnsureSession.
type ActiveAnonSession struct {
	// PrincipalID is the stable canonical principal identifier (prn_...).
	PrincipalID string
	// AccessToken is the short-lived signed Bearer JWT.
	AccessToken string
	// ExpiresAt is the access token expiry Unix timestamp in seconds.
	ExpiresAt int64
}

// WaitForHandoffOptions configures WaitForHandoff polling.
type WaitForHandoffOptions struct {
	// Interval is the delay between poll requests (default: 1500ms).
	Interval time.Duration
}

type inflightSession struct {
	done    chan struct{}
	session ActiveAnonSession
	err     error
}

// AnonSessionClient is a thread-safe CLI, desktop, worker, and autonomous-agent client for AnonSession.
//
// It coalesces concurrent refreshes, preserves visitor identities across transient 5xx/429/network
// failures, automatically solves SHA-256 Proof-of-Work challenges, and supports PKCE human claim handoffs.
type AnonSessionClient struct {
	http              *AnonHttpClient
	transport         SessionTransport
	storage           TokenStorage
	storageKey        string
	refreshLeewaySec  int64
	getTurnstileToken func(ctx context.Context) (string, error)
	autoPow           bool
	mintEndpoint      string

	mu                 sync.Mutex
	principalID        string
	accessToken        string
	expiresAt          int64
	claimed            bool
	claimOutcome       *ClaimOutcome
	generation         uint64
	handoffGenerations map[string]uint64
	inflight           *inflightSession
}

// NewClient creates a configured AnonSessionClient.
func NewClient(opts ClientOptions) *AnonSessionClient {
	transport := opts.Transport
	if transport == "" {
		transport = TransportBearer
	}
	storage := opts.Storage
	if storage == nil {
		storage = NewMemoryStorage()
	}
	storageKey := opts.StorageKey
	if storageKey == "" {
		storageKey = "anonsession.refresh_token"
	}
	leeway := opts.RefreshLeewaySec
	if leeway == 0 {
		leeway = 45
	}

	return &AnonSessionClient{
		http:               NewHttpClient(opts.BaseURL, opts.PublishableKey, opts.HTTPClient, transport == TransportCookie),
		transport:          transport,
		storage:            storage,
		storageKey:         storageKey,
		refreshLeewaySec:   leeway,
		getTurnstileToken:  opts.GetTurnstileToken,
		autoPow:            !opts.DisableAutoPow,
		mintEndpoint:       opts.MintEndpoint,
		handoffGenerations: make(map[string]uint64),
	}
}

// PrincipalID returns the currently active or claimed canonical prn_... identifier, or "".
func (c *AnonSessionClient) PrincipalID() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.principalID
}

// IsClaimed reports whether this client's anonymous session has transitioned to a terminal claimed state.
func (c *AnonSessionClient) IsClaimed() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.claimed
}

// ClaimOutcome returns a copy of the completed ClaimOutcome if redeemed via handoff, or nil.
func (c *AnonSessionClient) ClaimOutcome() *ClaimOutcome {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.claimOutcome == nil {
		return nil
	}
	cp := *c.claimOutcome
	return &cp
}

// Reset clears all local in-memory and persisted credentials (including terminal claimed state)
// so a fresh anonymous session may be started explicitly.
func (c *AnonSessionClient) Reset() {
	c.mu.Lock()
	c.generation++
	c.handoffGenerations = make(map[string]uint64)
	c.principalID = ""
	c.accessToken = ""
	c.expiresAt = 0
	c.claimed = false
	c.claimOutcome = nil
	c.inflight = nil
	c.mu.Unlock()

	if c.transport == TransportBearer {
		c.storage.RemoveItem(c.storageKey)
	}
}

// RequestPowChallenge requests a stateless SHA-256 Proof-of-Work challenge (POST /v1/challenges/pow).
func (c *AnonSessionClient) RequestPowChallenge(ctx context.Context) (*PowChallengeResponse, error) {
	var out PowChallengeResponse
	if _, err := c.http.Request(ctx, http.MethodPost, "/v1/challenges/pow", nil, &out, nil); err != nil {
		return nil, err
	}
	return &out, nil
}

// Hydrate loads an externally minted or refreshed session into the client.
//
// When switching to a different principalID with an empty refreshToken in bearer mode,
// any previously stored refresh token is removed so the old principal cannot overwrite the new one.
func (c *AnonSessionClient) Hydrate(principalID, accessToken, refreshToken string, expiresAt int64) {
	c.mu.Lock()
	principalChanged := c.principalID != "" && c.principalID != principalID
	if principalChanged || c.claimed {
		c.generation++
		c.handoffGenerations = make(map[string]uint64)
	}
	c.principalID = principalID
	c.accessToken = accessToken
	c.expiresAt = expiresAt
	c.claimed = false
	c.claimOutcome = nil
	c.mu.Unlock()

	if c.transport == TransportBearer {
		if refreshToken != "" {
			c.storage.SetItem(c.storageKey, refreshToken)
		} else if principalChanged {
			c.storage.RemoveItem(c.storageKey)
		}
	}
}

func (c *AnonSessionClient) commitIfCurrent(
	startGen uint64,
	principalID, accessToken, refreshToken string,
	expiresAt int64,
) error {
	c.mu.Lock()
	if c.claimed {
		c.mu.Unlock()
		return NewError(
			409,
			"session_already_claimed",
			"Anonymous session has already been claimed; authenticate with your full account provider or call Reset()",
		)
	}
	if c.generation != startGen {
		c.mu.Unlock()
		return nil
	}
	principalChanged := c.principalID != "" && c.principalID != principalID
	c.principalID = principalID
	c.accessToken = accessToken
	c.expiresAt = expiresAt
	c.mu.Unlock()

	if c.transport == TransportBearer {
		if refreshToken != "" {
			c.storage.SetItem(c.storageKey, refreshToken)
		} else if principalChanged {
			c.storage.RemoveItem(c.storageKey)
		}
	}
	return nil
}

func (c *AnonSessionClient) mintFreshSession(ctx context.Context) (*MintSessionResponse, error) {
	if c.mintEndpoint != "" {
		payload, _ := json.Marshal(map[string]any{"transport": c.transport})
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.mintEndpoint, bytes.NewReader(payload))
		if err != nil {
			return nil, NewError(400, "invalid_request", fmt.Sprintf("Invalid mintEndpoint: %v", err))
		}
		req.Header.Set("Content-Type", "application/json")
		res, err := c.http.RawClient().Do(req)
		if err != nil {
			return nil, NewError(503, "network_error", fmt.Sprintf("mintEndpoint failed: %v", err))
		}
		defer res.Body.Close()
		raw, _ := io.ReadAll(res.Body)
		if res.StatusCode < 200 || res.StatusCode >= 300 {
			msg := string(raw)
			if msg == "" {
				msg = fmt.Sprintf("mintEndpoint failed (%d)", res.StatusCode)
			}
			return nil, NewError(res.StatusCode, fmt.Sprintf("mint_endpoint_%d", res.StatusCode), msg)
		}
		var out MintSessionResponse
		if err := json.Unmarshal(raw, &out); err != nil {
			return nil, NewError(502, "invalid_response", fmt.Sprintf("Invalid mintEndpoint JSON: %v", err))
		}
		return &out, nil
	}

	var turnstileToken string
	if c.getTurnstileToken != nil {
		tok, err := c.getTurnstileToken(ctx)
		if err != nil {
			return nil, err
		}
		turnstileToken = tok
	}

	body := map[string]any{"transport": c.transport}
	if turnstileToken != "" {
		body["turnstile_token"] = turnstileToken
	}

	var out MintSessionResponse
	_, err := c.http.Request(ctx, http.MethodPost, "/v1/sessions", body, &out, nil)
	if err == nil {
		return &out, nil
	}

	var apiErr *AnonSessionError
	if errors.As(err, &apiErr) && ShouldRetryWithPow(AutoPowRetryContext{
		AutoPow:           c.autoPow,
		HasTurnstileToken: turnstileToken != "",
		Status:            apiErr.Status,
		ErrorCode:         apiErr.Code,
	}) {
		pow, err := c.RequestPowChallenge(ctx)
		if err != nil {
			return nil, err
		}
		nonce, err := SolvePowChallenge(ctx, pow.Challenge, pow.Difficulty)
		if err != nil {
			return nil, err
		}
		retryBody := map[string]any{
			"transport":     c.transport,
			"pow_challenge": pow.Challenge,
			"pow_nonce":     nonce,
		}
		var retryOut MintSessionResponse
		if _, err := c.http.Request(ctx, http.MethodPost, "/v1/sessions", retryBody, &retryOut, nil); err != nil {
			return nil, err
		}
		return &retryOut, nil
	}

	return nil, err
}

// EnsureSession ensures an active anonymous session exists, coalescing concurrent calls and
// refreshing or minting as needed.
//
// Only falls through from refresh to mint on definitive 401 refresh-token authentication errors;
// transient 5xx, 429, and network failures are returned without replacing existing visitor identities.
func (c *AnonSessionClient) EnsureSession(ctx context.Context) (ActiveAnonSession, error) {
	c.mu.Lock()
	if c.claimed {
		c.mu.Unlock()
		return ActiveAnonSession{}, NewError(
			409,
			"session_already_claimed",
			"Anonymous session has already been claimed; authenticate with your full account provider or call Reset()",
		)
	}
	nowSec := time.Now().Unix()
	if !ShouldRefreshAccessToken(c.accessToken != "" && c.principalID != "", c.expiresAt, nowSec, c.refreshLeewaySec) {
		sess := ActiveAnonSession{
			PrincipalID: c.principalID,
			AccessToken: c.accessToken,
			ExpiresAt:   c.expiresAt,
		}
		c.mu.Unlock()
		return sess, nil
	}
	if c.inflight != nil {
		flight := c.inflight
		c.mu.Unlock()
		select {
		case <-flight.done:
			return flight.session, flight.err
		case <-ctx.Done():
			return ActiveAnonSession{}, NewError(499, "canceled", ctx.Err().Error())
		}
	}

	startGen := c.generation
	flight := &inflightSession{done: make(chan struct{})}
	c.inflight = flight
	c.mu.Unlock()

	sess, err := c.acquireSession(ctx, startGen)

	c.mu.Lock()
	flight.session = sess
	flight.err = err
	if c.inflight == flight {
		c.inflight = nil
	}
	close(flight.done)
	c.mu.Unlock()

	return sess, err
}

func (c *AnonSessionClient) acquireSession(ctx context.Context, startGen uint64) (ActiveAnonSession, error) {
	var storedRefresh string
	if c.transport == TransportBearer {
		storedRefresh, _ = c.storage.GetItem(c.storageKey)
	}

	if c.transport == TransportCookie || storedRefresh != "" {
		refreshed, err := c.refreshForGeneration(ctx, startGen)
		if err == nil {
			return ActiveAnonSession{
				PrincipalID: refreshed.PrincipalID,
				AccessToken: refreshed.AccessToken,
				ExpiresAt:   refreshed.ExpiresAt,
			}, nil
		}
		var apiErr *AnonSessionError
		if !errors.As(err, &apiErr) || !IsDefinitiveRefreshAuthError(apiErr.Status, apiErr.Code) {
			return ActiveAnonSession{}, err
		}

		c.mu.Lock()
		claimed := c.claimed
		genMatches := c.generation == startGen
		c.mu.Unlock()
		if claimed {
			return ActiveAnonSession{}, NewError(
				409,
				"session_already_claimed",
				"Anonymous session has already been claimed; authenticate with your full account provider or call Reset()",
			)
		}
		if !genMatches {
			return ActiveAnonSession{}, err
		}
		if c.transport == TransportBearer {
			c.storage.RemoveItem(c.storageKey)
		}
	}

	minted, err := c.mintFreshSession(ctx)
	if err != nil {
		return ActiveAnonSession{}, err
	}
	rt := ""
	if minted.RefreshToken != nil {
		rt = *minted.RefreshToken
	}
	if err := c.commitIfCurrent(startGen, minted.PrincipalID, minted.AccessToken, rt, minted.ExpiresAt); err != nil {
		return ActiveAnonSession{}, err
	}
	return ActiveAnonSession{
		PrincipalID: minted.PrincipalID,
		AccessToken: minted.AccessToken,
		ExpiresAt:   minted.ExpiresAt,
	}, nil
}

// GetAccessToken returns a valid short-lived Bearer JWT, coalescing concurrent refreshes.
func (c *AnonSessionClient) GetAccessToken(ctx context.Context) (string, error) {
	sess, err := c.EnsureSession(ctx)
	if err != nil {
		return "", err
	}
	return sess.AccessToken, nil
}

// Refresh rotates the opaque refresh token and updates the cached Bearer JWT.
func (c *AnonSessionClient) Refresh(ctx context.Context) (*RefreshSessionResponse, error) {
	c.mu.Lock()
	if c.claimed {
		c.mu.Unlock()
		return nil, NewError(
			409,
			"session_already_claimed",
			"Anonymous session has already been claimed; authenticate with your full account provider or call Reset()",
		)
	}
	startGen := c.generation
	c.mu.Unlock()

	return c.refreshForGeneration(ctx, startGen)
}

func (c *AnonSessionClient) refreshForGeneration(ctx context.Context, startGen uint64) (*RefreshSessionResponse, error) {
	body := map[string]any{"transport": c.transport}
	if c.transport == TransportBearer {
		if rt, ok := c.storage.GetItem(c.storageKey); ok && rt != "" {
			body["refresh_token"] = rt
		}
	}
	var out RefreshSessionResponse
	if _, err := c.http.Request(ctx, http.MethodPost, "/v1/sessions/refresh", body, &out, nil); err != nil {
		return nil, err
	}
	rt := ""
	if out.RefreshToken != nil {
		rt = *out.RefreshToken
	}
	if err := c.commitIfCurrent(startGen, out.PrincipalID, out.AccessToken, rt, out.ExpiresAt); err != nil {
		return nil, err
	}
	return &out, nil
}

// Revoke revokes the active anonymous refresh-token family on the server and clears local credentials.
func (c *AnonSessionClient) Revoke(ctx context.Context) error {
	body := map[string]any{}
	if c.transport == TransportBearer {
		if rt, ok := c.storage.GetItem(c.storageKey); ok && rt != "" {
			body["refresh_token"] = rt
		}
	}
	_, err := c.http.Request(ctx, http.MethodPost, "/v1/sessions/revoke", body, nil, nil)

	c.mu.Lock()
	c.generation++
	c.handoffGenerations = make(map[string]uint64)
	c.principalID = ""
	c.accessToken = ""
	c.expiresAt = 0
	c.mu.Unlock()
	if c.transport == TransportBearer {
		c.storage.RemoveItem(c.storageKey)
	}
	return err
}

// StartRedirectUpgrade starts a same-browser OAuth redirect upgrade intent bound to the current anonymous session.
func (c *AnonSessionClient) StartRedirectUpgrade(ctx context.Context) (*RedirectClaimStarted, error) {
	if _, err := c.EnsureSession(ctx); err != nil {
		return nil, err
	}
	body := map[string]any{}
	if c.transport == TransportBearer {
		if rt, ok := c.storage.GetItem(c.storageKey); ok && rt != "" {
			body["refresh_token"] = rt
		}
	}
	var out RedirectClaimStarted
	if _, err := c.http.Request(ctx, http.MethodPost, "/v1/claims/redirect", body, &out, nil); err != nil {
		return nil, err
	}
	return &out, nil
}

func generatePKCEPair() (secret, challengeHex string, err error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", "", NewError(500, "rng_error", fmt.Sprintf("Failed to generate PKCE secret: %v", err))
	}
	secret = hex.EncodeToString(raw)
	sum := sha256.Sum256([]byte(secret))
	return secret, hex.EncodeToString(sum[:]), nil
}

// StartHandoff starts a PKCE cross-context handoff for CLIs, extensions, desktop apps, and AI agents.
func (c *AnonSessionClient) StartHandoff(ctx context.Context) (*ActiveHandoff, error) {
	if _, err := c.EnsureSession(ctx); err != nil {
		return nil, err
	}
	c.mu.Lock()
	startGen := c.generation
	c.mu.Unlock()

	secret, challengeHex, err := generatePKCEPair()
	if err != nil {
		return nil, err
	}

	body := map[string]any{"code_challenge": challengeHex}
	if c.transport == TransportBearer {
		if rt, ok := c.storage.GetItem(c.storageKey); ok && rt != "" {
			body["refresh_token"] = rt
		}
	}

	var started HandoffClaimStarted
	if _, err := c.http.Request(ctx, http.MethodPost, "/v1/claims/handoff", body, &started, nil); err != nil {
		return nil, err
	}

	c.mu.Lock()
	if c.generation == startGen {
		c.handoffGenerations[started.HandoffID] = startGen
	}
	c.mu.Unlock()

	return &ActiveHandoff{
		HandoffID:     started.HandoffID,
		ClaimCode:     started.ClaimCode,
		HandoffSecret: secret,
		ExpiresAt:     started.ExpiresAt,
	}, nil
}

// PollHandoff polls a PKCE cross-context handoff using the locally retained HandoffSecret.
//
// When Status == HandoffStatusRedeemed and the handoff still belongs to the active session generation,
// transitions this client into its terminal claimed state and clears anonymous credentials.
func (c *AnonSessionClient) PollHandoff(ctx context.Context, handoff ActiveHandoff) (*HandoffPollResponse, error) {
	c.mu.Lock()
	expectedGen, hasGen := c.handoffGenerations[handoff.HandoffID]
	c.mu.Unlock()

	body := map[string]any{
		"handoff_id":     handoff.HandoffID,
		"handoff_secret": handoff.HandoffSecret,
	}
	var out HandoffPollResponse
	if _, err := c.http.Request(ctx, http.MethodPost, "/v1/claims/handoff/poll", body, &out, nil); err != nil {
		return nil, err
	}

	if out.Status == HandoffStatusRedeemed && out.Claim != nil {
		clearStorage := false
		c.mu.Lock()
		if hasGen && c.generation == expectedGen {
			c.generation++
			c.handoffGenerations = make(map[string]uint64)
			c.principalID = out.Claim.PrincipalID
			c.accessToken = ""
			c.expiresAt = 0
			c.claimed = true
			cp := *out.Claim
			c.claimOutcome = &cp
			clearStorage = c.transport == TransportBearer
		}
		c.mu.Unlock()
		if clearStorage {
			c.storage.RemoveItem(c.storageKey)
		}
	}

	return &out, nil
}

// WaitForHandoff polls a PKCE handoff until redeemed, expired, or ctx is canceled.
// Returns (outcome, nil) when redeemed, or (nil, nil) if expired or canceled.
func (c *AnonSessionClient) WaitForHandoff(
	ctx context.Context,
	handoff ActiveHandoff,
	opts WaitForHandoffOptions,
) (*ClaimOutcome, error) {
	interval := opts.Interval
	if interval <= 0 {
		interval = 1500 * time.Millisecond
	}

	for {
		if ctx.Err() != nil {
			return nil, nil
		}
		res, err := c.PollHandoff(ctx, handoff)
		if err != nil {
			return nil, err
		}
		switch res.Status {
		case HandoffStatusRedeemed:
			return res.Claim, nil
		case HandoffStatusExpired:
			return nil, nil
		}

		timer := time.NewTimer(interval)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil, nil
		case <-timer.C:
		}
	}
}
