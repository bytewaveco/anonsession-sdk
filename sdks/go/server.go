package anonsession

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"
)

// PromoteHookEvent is passed to ServerOptions.OnPromote when a new account adopts a guest principal.
type PromoteHookEvent struct {
	// PrincipalID is the canonical principal identifier promoted onto the new account (prn_...).
	PrincipalID string
	// Provider is the provider slug supplied during the claim.
	Provider string
	// UserID is the user identifier in your auth system.
	UserID string
	// Context is the server-controlled JSON context originally attached to the anonymous principal.
	Context JsonObject
	// ShouldWriteExternalID is true when the host app may persist PrincipalID to the provider's external_id.
	ShouldWriteExternalID bool
	// Outcome is the full ClaimOutcome returned by AnonSession.
	Outcome ClaimOutcome
}

// MergeHookEvent is passed to ServerOptions.OnMerge when a guest merges into an existing account.
type MergeHookEvent struct {
	// FromPrincipalID is the guest principal identifier whose rows should be re-parented (prn_...).
	FromPrincipalID string
	// ToPrincipalID is the existing account's canonical surviving principal identifier (prn_...).
	ToPrincipalID string
	// Provider is the provider slug supplied during the claim.
	Provider string
	// UserID is the user identifier in your auth system.
	UserID string
	// Context is the server-controlled JSON context originally attached to the merged guest principal.
	Context JsonObject
	// Outcome is the full ClaimOutcome returned by AnonSession.
	Outcome ClaimOutcome
}

// ServerOptions configures an AnonSessionServer.
type ServerOptions struct {
	// BaseURL is the AnonSession API base URL (default: DefaultBaseURL).
	BaseURL string
	// ProjectID is the project identifier (prj_...) used for JWKS discovery and JWT aud validation.
	ProjectID string
	// SecretKey is the project secret key (sk_...) used for privileged server-side calls.
	SecretKey string
	// ExpectedIssuer overrides the expected JWT iss claim (default: "{BaseURL}/v1/projects/{ProjectID}").
	ExpectedIssuer string
	// WebhookSecret is the optional default webhook signing secret (whsec_...) for VerifyWebhook / HandleWebhook.
	WebhookSecret string
	// OnPromote is an optional hook invoked when a new account adopts an anonymous principal.
	OnPromote func(context.Context, PromoteHookEvent) error
	// OnMerge is an optional hook invoked when a guest merges into an existing account.
	OnMerge func(context.Context, MergeHookEvent) error
	// SkipHooksOnReplay disables invoking OnPromote/OnMerge on idempotent claim replays.
	// By default (false), hooks run on replay so transient DB failures recover cleanly on retry.
	SkipHooksOnReplay bool
	// HTTPClient is an optional custom *http.Client (any CookieJar on it is ignored to prevent cross-visitor cookie leakage).
	HTTPClient *http.Client
	// VerifyAlgorithm is an optional custom signature verifier callback.
	VerifyAlgorithm CustomVerifyFunc
}

// ServerMintSessionOptions configures AnonSessionServer.MintSession.
type ServerMintSessionOptions struct {
	// Transport selects refresh-token transport (default: TransportBearer).
	Transport SessionTransport
	// Context is trusted server-controlled JSON context stamped into the signed JWT ctx claim (max 512 bytes serialized).
	Context JsonObject
	// DedupeKey is an optional deterministic deduplication key returning the same active principal across reconnects.
	DedupeKey string
}

// MintedSession pairs a server-minted MintSessionResponse with any Set-Cookie header to forward to the browser.
type MintedSession struct {
	// Session is the minted session credentials.
	Session MintSessionResponse
	// SetCookie is the Set-Cookie header returned by AnonSession (for example in cookie transport), or "".
	SetCookie string
}

// StartRedirectClaimOptions configures AnonSessionServer.StartRedirectClaim.
type StartRedirectClaimOptions struct {
	// RefreshToken is an explicit opaque refresh token override when not read from the as_refresh cookie.
	RefreshToken string
}

// CreateDeferredClaimOptions configures AnonSessionServer.CreateDeferredClaim.
type CreateDeferredClaimOptions struct {
	// TTLSeconds overrides the deferred claim token lifetime in seconds when positive.
	TTLSeconds int64
	// ExpectedEmail enforces that the claiming account has a matching verified email address.
	ExpectedEmail string
}

// ClaimOptions holds inputs for AnonSessionServer.Claim across all four claim flows.
type ClaimOptions struct {
	// Provider is the auth provider slug (for example "workos", "clerk", "twitch").
	Provider string
	// UserID is the user identifier assigned by your auth system.
	UserID string
	// ExternalID is an optional canonical prn_... ID already stored on your provider's external_id field.
	ExternalID string
	// Email is an optional user email address.
	Email string
	// EmailVerified reports whether your auth provider verified ownership of Email.
	EmailVerified bool
	// State is the Flow A (redirect) opaque OAuth state parameter.
	State string
	// ClaimCode is the Flow C (handoff) human-entered claim code (XXXX-YYYY).
	ClaimCode string
	// DeferredToken is the Flow D (deferred) one-time claim token (dct_...).
	DeferredToken string
	// SkipEmailCheck bypasses the deferred expected_email guard when true.
	SkipEmailCheck bool
	// RefreshToken is an explicit opaque refresh token override for Flow A/B when not read from as_refresh cookie.
	RefreshToken string
}

// ClaimResult is the normalized result returned by AnonSessionServer.Claim.
type ClaimResult struct {
	// Outcome is ClaimOutcomePromoted or ClaimOutcomeMerged.
	Outcome ClaimOutcomeKind
	// PrincipalID is the canonical surviving principal identifier (prn_...).
	PrincipalID string
	// MergedFromPrincipalID is the guest principal identifier whose rows should be re-parented on merge, or "".
	MergedFromPrincipalID string
	// Provider is the auth provider slug.
	Provider string
	// UserID is the user identifier in your auth system.
	UserID string
	// Context is the parsed server-controlled JSON context originally attached to the claimed principal.
	Context JsonObject
	// ShouldWriteExternalID is true when the host app may persist PrincipalID to the provider's external_id.
	ShouldWriteExternalID bool
	// IdempotentReplay is true when this response is an idempotent replay of an already-completed claim.
	IdempotentReplay bool
	// ClearCookieHeader is the Set-Cookie header clearing as_refresh on browser claims, or "".
	ClearCookieHeader string
	// Raw is the underlying API ClaimOutcome payload.
	Raw ClaimOutcome
}

// ServerWebhookOptions overrides webhook verification defaults on AnonSessionServer.
type ServerWebhookOptions struct {
	// Secret overrides ServerOptions.WebhookSecret when non-empty.
	Secret string
	// ToleranceSec overrides the default 300-second replay window when non-zero.
	ToleranceSec int64
	// NowSec overrides the current Unix timestamp when non-zero.
	NowSec int64
}

type cachedLink struct {
	principalID string
	cachedAt    time.Time
}

// AnonSessionServer is the non-invasive, provider-agnostic server SDK for AnonSession.
//
// It verifies anonymous JWTs locally with zero network hops, pairs with any existing auth
// library (or no auth at all) via Resolve, runs all four atomic claim flows via Claim,
// and verifies signed webhook events via VerifyWebhook / HandleWebhook.
type AnonSessionServer struct {
	http             *AnonHttpClient
	jwks             *JwksVerifier
	webhookSecret    string
	onPromote        func(context.Context, PromoteHookEvent) error
	onMerge          func(context.Context, MergeHookEvent) error
	runHooksOnReplay bool

	cacheMu           sync.RWMutex
	resolvedLinkCache map[string]cachedLink
}

// NewServer creates a provider-agnostic AnonSessionServer bound to your project.
func NewServer(opts ServerOptions) *AnonSessionServer {
	baseURL := opts.BaseURL
	if baseURL == "" {
		baseURL = DefaultBaseURL
	}
	baseURL = strings.TrimRight(baseURL, "/")

	expectedIssuer := opts.ExpectedIssuer
	if expectedIssuer == "" {
		expectedIssuer = fmt.Sprintf("%s/v1/projects/%s", baseURL, opts.ProjectID)
	}

	isolatedClient := cloneWithoutCookieJar(opts.HTTPClient)
	httpClient := NewHttpClient(baseURL, opts.SecretKey, isolatedClient, false)
	jwks := NewJwksVerifier(JwksVerifierOptions{
		JwksURL:          fmt.Sprintf("%s/v1/projects/%s/.well-known/jwks.json", baseURL, opts.ProjectID),
		ExpectedIssuer:   expectedIssuer,
		ExpectedAudience: opts.ProjectID,
		HTTPClient:       isolatedClient,
		VerifyAlgorithm:  opts.VerifyAlgorithm,
	})

	return &AnonSessionServer{
		http:              httpClient,
		jwks:              jwks,
		webhookSecret:     opts.WebhookSecret,
		onPromote:         opts.OnPromote,
		onMerge:           opts.OnMerge,
		runHooksOnReplay:  !opts.SkipHooksOnReplay,
		resolvedLinkCache: make(map[string]cachedLink),
	}
}

// VerifyToken verifies an anonymous Bearer JWT locally against the cached project JWKS,
// enforcing anon == true, exp, iss, and aud.
func (s *AnonSessionServer) VerifyToken(ctx context.Context, token string) (*AnonJwtClaims, error) {
	return s.jwks.VerifyAnonToken(ctx, token)
}

// VerifyHeaders extracts and locally verifies an anonymous Authorization: Bearer JWT from headers.
// Returns nil when the header is missing or invalid.
func (s *AnonSessionServer) VerifyHeaders(ctx context.Context, headers http.Header) *AnonymousSession {
	bearer := ExtractBearerFromHeaders(headers)
	if bearer == "" {
		return nil
	}
	claims, err := s.VerifyToken(ctx, bearer)
	if err != nil {
		return nil
	}
	return &AnonymousSession{
		PrincipalID: claims.Sub,
		Context:     claims.Ctx,
		ExpiresAt:   claims.Exp,
		Claims:      *claims,
	}
}

// VerifyRequest extracts and locally verifies an anonymous Authorization: Bearer JWT from an *http.Request.
// Returns nil when absent or invalid.
func (s *AnonSessionServer) VerifyRequest(req *http.Request) *AnonymousSession {
	if req == nil {
		return nil
	}
	return s.VerifyHeaders(req.Context(), req.Header)
}

// ResolveHeaders resolves a single canonical AppSession by pairing an optional authenticated user
// with AnonSession's local JWKS verification and provider_links graph.
//
// Authenticated users always take precedence over anonymous tokens. Pass nil authenticatedUser
// for guest-only routes.
func (s *AnonSessionServer) ResolveHeaders(
	ctx context.Context,
	headers http.Header,
	authenticatedUser *AuthenticatedUserInput,
) (*AppSession, error) {
	if authenticatedUser != nil && SelectSessionKind(true, false) == SessionKindAuthenticated {
		canonicalExt := ""
		if IsCanonicalPrincipalID(authenticatedUser.ExternalID) {
			canonicalExt = authenticatedUser.ExternalID
		}

		resolvedLink := ""
		if canonicalExt == "" {
			var err error
			resolvedLink, err = s.resolveCanonicalPrincipalID(ctx, authenticatedUser.Provider, authenticatedUser.UserID)
			if err != nil {
				return nil, err
			}
		}

		principalID := ResolveAuthenticatedPrincipalID(canonicalExt, resolvedLink, authenticatedUser.UserID)
		authSession := &AuthenticatedSession{
			PrincipalID:     principalID,
			PrincipalLinked: canonicalExt != "" || resolvedLink != "",
			Provider:        authenticatedUser.Provider,
			UserID:          authenticatedUser.UserID,
			OrgID:           authenticatedUser.OrgID,
			Email:           authenticatedUser.Email,
		}
		return &AppSession{
			Kind:          SessionKindAuthenticated,
			PrincipalID:   principalID,
			IsAnonymous:   false,
			Authenticated: authSession,
		}, nil
	}

	guest := s.VerifyHeaders(ctx, headers)
	if guest == nil {
		return nil, nil
	}
	return &AppSession{
		Kind:        SessionKindAnonymous,
		PrincipalID: guest.PrincipalID,
		IsAnonymous: true,
		Anonymous:   guest,
	}, nil
}

// Resolve resolves a single canonical AppSession from an *http.Request and optional authenticated user.
func (s *AnonSessionServer) Resolve(req *http.Request, authenticatedUser *AuthenticatedUserInput) (*AppSession, error) {
	ctx := context.Background()
	var headers http.Header
	if req != nil {
		ctx = req.Context()
		headers = req.Header
	}
	return s.ResolveHeaders(ctx, headers, authenticatedUser)
}

// MintSession mints an anonymous session from a trusted backend using sk_... (bypasses Turnstile, PoW, and IP rate limits).
func (s *AnonSessionServer) MintSession(ctx context.Context, opts ServerMintSessionOptions) (*MintedSession, error) {
	transport := opts.Transport
	if transport == "" {
		transport = TransportBearer
	}
	body := map[string]any{"transport": transport}
	if opts.Context != nil {
		serialized, err := json.Marshal(opts.Context)
		if err != nil {
			return nil, NewError(400, "invalid_context", fmt.Sprintf("Failed to serialize context: %v", err))
		}
		body["context_json"] = string(serialized)
	}
	if opts.DedupeKey != "" {
		body["dedupe_key"] = opts.DedupeKey
	}

	var session MintSessionResponse
	headers, err := s.http.Request(ctx, http.MethodPost, "/v1/sessions", body, &session, nil)
	if err != nil {
		return nil, err
	}
	return &MintedSession{
		Session:   session,
		SetCookie: headers.Get("Set-Cookie"),
	}, nil
}

// UpdateContext shallow-merges server-controlled context_json on an active anonymous principal.
func (s *AnonSessionServer) UpdateContext(ctx context.Context, principalID string, patch JsonObject) (*PrincipalInfo, error) {
	serialized, err := json.Marshal(patch)
	if err != nil {
		return nil, NewError(400, "invalid_context", fmt.Sprintf("Failed to serialize context: %v", err))
	}
	var out PrincipalInfo
	if _, err := s.http.Request(
		ctx,
		http.MethodPatch,
		fmt.Sprintf("/v1/principals/%s/context", principalID),
		map[string]any{"context_json": string(serialized)},
		&out,
		nil,
	); err != nil {
		return nil, err
	}
	return &out, nil
}

// GetPrincipal fetches status, merge pointer, and metadata for a principal.
func (s *AnonSessionServer) GetPrincipal(ctx context.Context, principalID string) (*PrincipalInfo, error) {
	var out PrincipalInfo
	if _, err := s.http.Request(ctx, http.MethodGet, fmt.Sprintf("/v1/principals/%s", principalID), nil, &out, nil); err != nil {
		return nil, err
	}
	return &out, nil
}

// RevokePrincipal revokes a principal and all of its active refresh-token families.
func (s *AnonSessionServer) RevokePrincipal(ctx context.Context, principalID string) error {
	_, err := s.http.Request(ctx, http.MethodPost, fmt.Sprintf("/v1/principals/%s/revoke", principalID), nil, nil, nil)
	return err
}

// ResolveProviderUser resolves a (provider, userID) pair to its canonical AnonSession principal_id.
func (s *AnonSessionServer) ResolveProviderUser(ctx context.Context, provider, userID string) (*ResolveProviderResponse, error) {
	var out ResolveProviderResponse
	_, err := s.http.Request(
		ctx,
		http.MethodPost,
		"/v1/principals/resolve",
		map[string]any{
			"provider":         provider,
			"provider_user_id": userID,
		},
		&out,
		nil,
	)
	if err != nil {
		return nil, err
	}
	return &out, nil
}

// StartRedirectClaim starts a Flow A redirect claim intent bound to the visitor's anonymous session.
// Extracts only as_refresh from headers and never forwards unrelated application cookies.
func (s *AnonSessionServer) StartRedirectClaim(
	ctx context.Context,
	headers http.Header,
	opts StartRedirectClaimOptions,
) (*RedirectClaimStarted, error) {
	refreshToken := opts.RefreshToken
	if refreshToken == "" {
		refreshToken = ExtractCookieFromHeaders(headers, "as_refresh")
	}
	body := map[string]any{}
	if refreshToken != "" {
		body["refresh_token"] = refreshToken
	}
	var out RedirectClaimStarted
	if _, err := s.http.Request(ctx, http.MethodPost, "/v1/claims/redirect", body, &out, nil); err != nil {
		return nil, err
	}
	return &out, nil
}

// CreateDeferredClaim creates a Flow D long-lived deferred claim token (dct_...) for receipt emails or SMS links.
func (s *AnonSessionServer) CreateDeferredClaim(
	ctx context.Context,
	principalID string,
	opts CreateDeferredClaimOptions,
) (*DeferredClaimCreated, error) {
	body := map[string]any{"principal_id": principalID}
	if opts.TTLSeconds > 0 {
		body["ttl_seconds"] = opts.TTLSeconds
	}
	if opts.ExpectedEmail != "" {
		body["expected_email"] = opts.ExpectedEmail
	}
	var out DeferredClaimCreated
	if _, err := s.http.Request(ctx, http.MethodPost, "/v1/claims/deferred", body, &out, nil); err != nil {
		return nil, err
	}
	return &out, nil
}

// Claim atomically claims an anonymous principal across any of the four claim flows:
//   - Set opts.State for Flow A (redirect).
//   - Set opts.ClaimCode for Flow C (handoff).
//   - Set opts.DeferredToken for Flow D (deferred).
//   - Leave all three empty for Flow B (embedded), reading as_refresh from headers or opts.RefreshToken.
func (s *AnonSessionServer) Claim(ctx context.Context, headers http.Header, opts ClaimOptions) (*ClaimResult, error) {
	refreshToken := opts.RefreshToken
	if refreshToken == "" {
		refreshToken = ExtractCookieFromHeaders(headers, "as_refresh")
	}
	providerHadExternalID := IsCanonicalPrincipalID(opts.ExternalID)

	body := map[string]any{
		"provider":                 opts.Provider,
		"provider_user_id":         opts.UserID,
		"provider_had_external_id": providerHadExternalID,
	}

	switch {
	case opts.State != "":
		body["mode"] = ClaimModeRedirect
		body["state"] = opts.State
		if refreshToken != "" {
			body["refresh_token"] = refreshToken
		}
	case opts.ClaimCode != "":
		body["mode"] = ClaimModeHandoff
		body["claim_code"] = opts.ClaimCode
	case opts.DeferredToken != "":
		body["mode"] = ClaimModeDeferred
		body["deferred_token"] = opts.DeferredToken
		body["skip_email_check"] = opts.SkipEmailCheck
		if verified := ExtractVerifiedEmail(opts.Email, opts.EmailVerified); verified != "" {
			body["verified_email"] = verified
		}
	default:
		body["mode"] = ClaimModeEmbedded
		if refreshToken != "" {
			body["refresh_token"] = refreshToken
		}
	}

	var outcome ClaimOutcome
	respHeaders, err := s.http.Request(ctx, http.MethodPost, "/v1/claims/complete", body, &outcome, nil)
	if err != nil {
		return nil, err
	}

	parsedCtx := parseContextJSON(outcome.ContextJSON)
	s.cacheMu.Lock()
	s.resolvedLinkCache[opts.Provider+":"+opts.UserID] = cachedLink{
		principalID: outcome.PrincipalID,
		cachedAt:    time.Now(),
	}
	s.cacheMu.Unlock()

	if !outcome.IdempotentReplay || s.runHooksOnReplay {
		switch outcome.Outcome {
		case ClaimOutcomePromoted:
			if s.onPromote != nil {
				if err := s.onPromote(ctx, PromoteHookEvent{
					PrincipalID:           outcome.PrincipalID,
					Provider:              opts.Provider,
					UserID:                opts.UserID,
					Context:               parsedCtx,
					ShouldWriteExternalID: outcome.ShouldWriteExternalID,
					Outcome:               outcome,
				}); err != nil {
					return nil, err
				}
			}
		case ClaimOutcomeMerged:
			if outcome.MergedFromPrincipalID != nil && s.onMerge != nil {
				if err := s.onMerge(ctx, MergeHookEvent{
					FromPrincipalID: *outcome.MergedFromPrincipalID,
					ToPrincipalID:   outcome.PrincipalID,
					Provider:        opts.Provider,
					UserID:          opts.UserID,
					Context:         parsedCtx,
					Outcome:         outcome,
				}); err != nil {
					return nil, err
				}
			}
		}
	}

	mergedFrom := ""
	if outcome.MergedFromPrincipalID != nil {
		mergedFrom = *outcome.MergedFromPrincipalID
	}

	return &ClaimResult{
		Outcome:               outcome.Outcome,
		PrincipalID:           outcome.PrincipalID,
		MergedFromPrincipalID: mergedFrom,
		Provider:              outcome.Provider,
		UserID:                outcome.ProviderUserID,
		Context:               parsedCtx,
		ShouldWriteExternalID: outcome.ShouldWriteExternalID,
		IdempotentReplay:      outcome.IdempotentReplay,
		ClearCookieHeader:     respHeaders.Get("Set-Cookie"),
		Raw:                   outcome,
	}, nil
}

// VerifyWebhook verifies an incoming webhook request using the configured WebhookSecret (or opts.Secret).
func (s *AnonSessionServer) VerifyWebhook(
	headers http.Header,
	rawBody []byte,
	opts ServerWebhookOptions,
) (*WebhookEvent, error) {
	secret := opts.Secret
	if secret == "" {
		secret = s.webhookSecret
	}
	if secret == "" {
		return nil, NewError(500, "missing_webhook_secret", "Set WebhookSecret in ServerOptions or pass opts.Secret")
	}
	return VerifyWebhookRequest(headers, rawBody, VerifyWebhookRequestOptions{
		Secret:       secret,
		ToleranceSec: opts.ToleranceSec,
		NowSec:       opts.NowSec,
	})
}

// HandleWebhook verifies an incoming webhook request and dispatches it to typed WebhookHandlers.
func (s *AnonSessionServer) HandleWebhook(
	headers http.Header,
	rawBody []byte,
	opts ServerWebhookOptions,
	handlers WebhookHandlers,
) (*WebhookEvent, error) {
	secret := opts.Secret
	if secret == "" {
		secret = s.webhookSecret
	}
	if secret == "" {
		return nil, NewError(500, "missing_webhook_secret", "Set WebhookSecret in ServerOptions or pass opts.Secret")
	}
	return HandleWebhook(headers, rawBody, VerifyWebhookRequestOptions{
		Secret:       secret,
		ToleranceSec: opts.ToleranceSec,
		NowSec:       opts.NowSec,
	}, handlers)
}

func (s *AnonSessionServer) resolveCanonicalPrincipalID(ctx context.Context, provider, userID string) (string, error) {
	key := provider + ":" + userID
	s.cacheMu.RLock()
	hit, hasHit := s.resolvedLinkCache[key]
	s.cacheMu.RUnlock()

	if hasHit && time.Since(hit.cachedAt) < time.Minute {
		return hit.principalID, nil
	}

	res, err := s.ResolveProviderUser(ctx, provider, userID)
	if err != nil {
		if hasHit {
			return hit.principalID, nil
		}
		return "", err
	}

	if res.Found && res.PrincipalID != nil && *res.PrincipalID != "" {
		s.cacheMu.Lock()
		s.resolvedLinkCache[key] = cachedLink{
			principalID: *res.PrincipalID,
			cachedAt:    time.Now(),
		}
		s.cacheMu.Unlock()
		return *res.PrincipalID, nil
	}

	return "", nil
}
