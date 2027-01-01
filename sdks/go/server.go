package anonsession

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	// DefaultResolveNotFoundCacheTTL is the default ServerOptions.ResolveNotFoundCacheTTL.
	DefaultResolveNotFoundCacheTTL = 5 * time.Second

	// linkCacheTTL is how long Resolve reuses a linked user's principal.
	linkCacheTTL = time.Minute

	// maxLinkEntries bounds the memory used to remember linked users.
	maxLinkEntries = 10_000

	// maxNotFoundEntries bounds the memory used to remember users without a linked guest.
	maxNotFoundEntries = 10_000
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
	// JWKSCacheTTL is how long signing keys are used before they are fetched again (default: 5 minutes).
	// A negative value fetches them on every verification.
	JWKSCacheTTL time.Duration
	// JWKSStaleIfError is the maximum age of cached signing keys that may still be used while they cannot
	// be refreshed (default: 1 hour). Age counts from the last successful fetch, so a value at or below
	// JWKSCacheTTL has no effect. A negative value never uses stale keys.
	JWKSStaleIfError time.Duration
	// ClockSkew is the leeway, in whole seconds, for token exp and nbf checks (default: 30 seconds).
	// A negative value allows none.
	ClockSkew time.Duration
	// ResolveNotFoundCacheTTL is how long Resolve remembers that a user has no linked guest
	// (default: DefaultResolveNotFoundCacheTTL). A negative value looks the user up on every request.
	//
	// Claim clears the entry on this server only. If you run several instances, the others can keep
	// reporting PrincipalLinked == false for a newly linked user until the TTL passes. Shorten or disable
	// it if that matters, or pass a trusted AuthenticatedUserInput.ExternalID.
	ResolveNotFoundCacheTTL time.Duration
}

// ExportPrincipalsOptions selects one page of AnonSessionServer.ExportPrincipals.
type ExportPrincipalsOptions struct {
	// Limit is the number of principals per page, from 1 to 500. Zero uses the API default of 100.
	Limit int
	// Cursor is PrincipalExportResult.NextCursor from the previous page, or "" for the first page.
	Cursor string
	// State filters the export. Empty uses PrincipalExportAll.
	State PrincipalExportFilter
}

// ServerMintSessionOptions configures AnonSessionServer.MintSession.
type ServerMintSessionOptions struct {
	// Transport selects refresh-token transport (default: TransportBearer).
	Transport SessionTransport
	// SessionType is an optional session type ("human" or "agent") recorded on the minted principal.
	SessionType SessionType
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
	// Read it only from an immutable, server-controlled store or claim, never from user-editable attributes.
	ExternalID string
	// Email is an optional user email address. Claims started with an expected email need it, together with
	// EmailVerified.
	Email string
	// EmailVerified reports whether your auth provider verified ownership of Email.
	EmailVerified bool
	// State is the Flow A (redirect) opaque OAuth state parameter.
	State string
	// ClaimCode is the Flow C (handoff) human-entered claim code (XXXX-YYYY).
	ClaimCode string
	// DeferredToken is the Flow D (deferred) one-time claim token (dct_...).
	DeferredToken string
	// SkipEmailCheck bypasses the expected_email guard of a handoff or deferred claim when true.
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

	notFoundCacheTTL time.Duration

	cacheMu           sync.RWMutex
	resolvedLinkCache map[string]cachedLink
	notFoundCache     map[string]time.Time
	deletionGen       uint64
	claimGen          uint64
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
		CacheTTL:         opts.JWKSCacheTTL,
		MaxStale:         opts.JWKSStaleIfError,
		HTTPClient:       isolatedClient,
		VerifyAlgorithm:  opts.VerifyAlgorithm,
	})
	if opts.ClockSkew != 0 {
		// Set directly because JwksVerifierOptions reads zero seconds as "use the default".
		jwks.clockToleranceSec = max(int64(opts.ClockSkew/time.Second), 0)
	}

	notFoundCacheTTL := opts.ResolveNotFoundCacheTTL
	if notFoundCacheTTL == 0 {
		notFoundCacheTTL = DefaultResolveNotFoundCacheTTL
	}

	return &AnonSessionServer{
		http:              httpClient,
		jwks:              jwks,
		webhookSecret:     opts.WebhookSecret,
		onPromote:         opts.OnPromote,
		onMerge:           opts.OnMerge,
		runHooksOnReplay:  !opts.SkipHooksOnReplay,
		notFoundCacheTTL:  notFoundCacheTTL,
		resolvedLinkCache: make(map[string]cachedLink),
		notFoundCache:     make(map[string]time.Time),
	}
}

// RefreshJWKS fetches the project signing keys now, for example to warm the cache at startup or after a
// key rotation. Concurrent refreshes share one request. On failure it returns an error and keeps the
// cached keys.
func (s *AnonSessionServer) RefreshJWKS(ctx context.Context) error {
	return s.jwks.RefreshKeys(ctx)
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
	session, err := s.verifySession(ctx, bearer)
	if err != nil {
		return nil
	}
	return session
}

func (s *AnonSessionServer) verifySession(ctx context.Context, bearer string) (*AnonymousSession, error) {
	claims, err := s.VerifyToken(ctx, bearer)
	if err != nil {
		return nil, err
	}
	return &AnonymousSession{
		PrincipalID: claims.Sub,
		Context:     claims.Ctx,
		ExpiresAt:   claims.Exp,
		Claims:      *claims,
	}, nil
}

// VerifyRequest extracts and locally verifies an anonymous Authorization: Bearer JWT from an *http.Request.
// Returns nil when absent or invalid, and also when the signing keys cannot be loaded. Use
// VerifyRequestWithError to tell these apart.
func (s *AnonSessionServer) VerifyRequest(req *http.Request) *AnonymousSession {
	if req == nil {
		return nil
	}
	return s.VerifyHeaders(req.Context(), req.Header)
}

// VerifyRequestWithError is VerifyRequest with the reason for a failure:
//   - nil, nil when the request has no Bearer token.
//   - An error matching ErrInvalidToken when the token is not a valid guest token.
//   - An error matching ErrJWKSUnavailable when the signing keys could not be loaded, including for a
//     token signed by a key that is not cached yet. If ctx ended first, it also matches ctx.Err(), so
//     check errors.Is(err, context.Canceled) to leave client disconnects out of alerts.
//   - Any error from a custom ServerOptions.VerifyAlgorithm, unchanged.
//
// Use errors.As with *AnonSessionError to read the exact code, such as "token_expired". Cached keys keep
// verifying tokens during an outage, up to ServerOptions.JWKSStaleIfError.
func (s *AnonSessionServer) VerifyRequestWithError(ctx context.Context, req *http.Request) (*AnonymousSession, error) {
	bearer := ExtractBearerFromRequest(req)
	if bearer == "" {
		return nil, nil
	}
	session, err := s.verifySession(ctx, bearer)
	if err == nil {
		return session, nil
	}

	var sdkErr *AnonSessionError
	if !errors.As(err, &sdkErr) {
		return nil, err
	}
	// An unknown kid proves nothing about the token if the refresh that should have found it failed.
	if sdkErr.Code == "jwks_fetch_failed" || (sdkErr.Code == "unknown_kid" && s.jwks.lastRefreshFailed()) {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, fmt.Errorf("%w: %w: %w", ErrJWKSUnavailable, ctxErr, err)
		}
		return nil, fmt.Errorf("%w: %w", ErrJWKSUnavailable, err)
	}
	if sdkErr.Status == http.StatusUnauthorized {
		return nil, fmt.Errorf("%w: %w", ErrInvalidToken, err)
	}
	return nil, err
}

// ResolveHeaders resolves a single canonical AppSession by pairing an optional authenticated user
// with AnonSession's local JWKS verification and provider_links graph.
//
// Authenticated users always take precedence over anonymous tokens. Pass nil authenticatedUser
// for guest-only routes.
//
// WARNING: a prn_... authenticatedUser.ExternalID is trusted as the user's identity without any check.
// Read it only from an immutable, server-controlled store or claim. See AuthenticatedUserInput.ExternalID.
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
//
// WARNING: a prn_... authenticatedUser.ExternalID is trusted as the user's identity without any check.
// Read it only from an immutable, server-controlled store or claim. A user who can edit it can take over
// another user's principal. Leave it empty if unsure, and Resolve looks the user up instead.
//
// Lookups are cached: linked users for one minute, and users without a linked guest for
// ServerOptions.ResolveNotFoundCacheTTL. When an entry has expired and the lookup fails, Resolve returns
// the error instead of the old answer.
//
// A guest token issued before a claim stays valid until it expires, so check AppSession.Kind or
// AppSession.IsAnonymous, not PrincipalID, to decide whether someone is signed in.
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
	if opts.SessionType != "" {
		body["session_type"] = opts.SessionType
	}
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

// ExportPrincipals returns one page of the project's principals and the provider users linked to them, in
// ascending ID order. Use it for backups or to move off AnonSession. To read everything, pass NextCursor
// back as Cursor until HasMore is false. Pages read live data, so a principal claimed after its page was
// read keeps its earlier state.
func (s *AnonSessionServer) ExportPrincipals(ctx context.Context, opts ExportPrincipalsOptions) (*PrincipalExportResult, error) {
	query := url.Values{}
	if opts.Limit != 0 {
		query.Set("limit", strconv.Itoa(opts.Limit))
	}
	if opts.Cursor != "" {
		query.Set("cursor", opts.Cursor)
	}
	if opts.State != "" {
		query.Set("state", string(opts.State))
	}
	path := "/v1/principals/export"
	if len(query) > 0 {
		path += "?" + query.Encode()
	}
	var out PrincipalExportResult
	if _, err := s.http.Request(ctx, http.MethodGet, path, nil, &out, nil); err != nil {
		return nil, err
	}
	return &out, nil
}

// RevokePrincipal revokes a principal and all of its active refresh-token families.
func (s *AnonSessionServer) RevokePrincipal(ctx context.Context, principalID string) error {
	_, err := s.http.Request(ctx, http.MethodPost, fmt.Sprintf("/v1/principals/%s/revoke", principalID), nil, nil, nil)
	return err
}

// DeletePrincipal permanently deletes a principal with its refresh tokens, claim tickets, and provider
// links, plus any guests merged into it. Use it for erasure requests such as GDPR. It cannot be undone.
//
// Unknown or already deleted principals return 404 "principal_not_found". Access tokens already issued stay
// valid until they expire. Cached provider lookups on other servers can keep resolving the user to the
// deleted principal for up to one minute. Callers must also stop supplying the deleted principal through
// AuthenticatedUserInput.ExternalID, provider metadata, application mappings, or existing auth claims,
// because a trusted canonical ExternalID bypasses provider lookup.
func (s *AnonSessionServer) DeletePrincipal(ctx context.Context, principalID string) error {
	_, err := s.http.Request(ctx, http.MethodDelete, "/v1/principals/"+url.PathEscape(principalID), nil, nil, nil)
	s.cacheMu.Lock()
	// Also on failure: the delete may have committed before the response was lost.
	s.deletionGen++
	for key, link := range s.resolvedLinkCache {
		if link.principalID == principalID {
			delete(s.resolvedLinkCache, key)
		}
	}
	s.cacheMu.Unlock()
	return err
}

// ResolveProviderUser resolves a (provider, userID) pair to its canonical AnonSession principal_id.
// It always calls the API. Resolve caches the result.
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

// PreviewHandoff looks up a pending Flow C claim code without using or changing it, so you can show the
// signed-in person what they are about to claim. Call Claim with the same code only after they confirm.
//
// Unknown codes return 404 "claim_code_not_found". Expired or used codes return 409. Previews and handoff
// claims of one code share a rate limit, and all codes share a higher limit per project and server IP, so
// also limit attempts per user in your app.
func (s *AnonSessionServer) PreviewHandoff(ctx context.Context, claimCode string) (*HandoffPreviewResult, error) {
	var out HandoffPreviewResult
	if _, err := s.http.Request(
		ctx,
		http.MethodPost,
		"/v1/claims/handoff/preview",
		map[string]any{"claim_code": claimCode},
		&out,
		nil,
	); err != nil {
		return nil, err
	}
	return &out, nil
}

// Claim atomically claims an anonymous principal across any of the four claim flows:
//   - Set opts.State for Flow A (redirect).
//   - Set opts.ClaimCode for Flow C (handoff).
//   - Set opts.DeferredToken for Flow D (deferred).
//   - Leave all three empty for Flow B (embedded), reading as_refresh from headers or opts.RefreshToken.
//
// If OnPromote or OnMerge fails, Claim returns that error although the claim itself is complete. Repeating a
// handoff or deferred claim for the same user replays the outcome and runs the hook again. A claim revokes
// the guest's refresh token, so an embedded claim cannot be repeated, and a redirect claim only for a short
// time. Handle the principal.promoted and principal.merged webhooks to recover in every flow.
//
// Guest tokens issued before the claim stay valid until they expire, and a promoted account keeps the
// guest's PrincipalID. Never treat a matching PrincipalID as proof of sign-in.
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
		addEmailProof(body, opts)
	case opts.DeferredToken != "":
		body["mode"] = ClaimModeDeferred
		body["deferred_token"] = opts.DeferredToken
		addEmailProof(body, opts)
	default:
		body["mode"] = ClaimModeEmbedded
		if refreshToken != "" {
			body["refresh_token"] = refreshToken
		}
	}

	s.cacheMu.RLock()
	claimDeletionGen := s.deletionGen
	s.cacheMu.RUnlock()

	var outcome ClaimOutcome
	respHeaders, err := s.http.Request(ctx, http.MethodPost, "/v1/claims/complete", body, &outcome, nil)
	cacheKey := opts.Provider + ":" + opts.UserID
	s.cacheMu.Lock()
	// Clear on failure too: the claim may have committed before the response was lost.
	s.claimGen++
	delete(s.notFoundCache, cacheKey)
	if err == nil && s.deletionGen == claimDeletionGen {
		s.rememberLinkLocked(cacheKey, outcome.PrincipalID)
	}
	s.cacheMu.Unlock()
	if err != nil {
		return nil, err
	}

	parsedCtx := parseContextJSON(outcome.ContextJSON)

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

// addEmailProof adds the fields that satisfy a claim started with an expected email.
func addEmailProof(body map[string]any, opts ClaimOptions) {
	body["skip_email_check"] = opts.SkipEmailCheck
	if verified := ExtractVerifiedEmail(opts.Email, opts.EmailVerified); verified != "" {
		body["verified_email"] = verified
	}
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
	notFoundAt, knownNotFound := s.notFoundCache[key]
	lookupDeletionGen := s.deletionGen
	lookupClaimGen := s.claimGen
	s.cacheMu.RUnlock()

	if hasHit && time.Since(hit.cachedAt) < linkCacheTTL {
		return hit.principalID, nil
	}
	if knownNotFound && time.Since(notFoundAt) < s.notFoundCacheTTL {
		return "", nil
	}

	lookupStarted := time.Now()
	res, err := s.ResolveProviderUser(ctx, provider, userID)
	if err != nil {
		return "", err
	}

	if res.Found && res.PrincipalID != nil && *res.PrincipalID != "" {
		s.cacheMu.Lock()
		deletionRaced := s.deletionGen != lookupDeletionGen
		if !deletionRaced {
			s.rememberLinkLocked(key, *res.PrincipalID)
			delete(s.notFoundCache, key)
		}
		s.cacheMu.Unlock()
		if deletionRaced {
			// Recheck once without caching so a lookup started before deletion cannot restore it.
			fresh, freshErr := s.ResolveProviderUser(ctx, provider, userID)
			if freshErr != nil {
				return "", freshErr
			}
			if fresh.Found && fresh.PrincipalID != nil {
				return *fresh.PrincipalID, nil
			}
			return "", nil
		}
		return *res.PrincipalID, nil
	}

	s.cacheMu.Lock()
	// A claim that finished during the lookup is newer than this answer.
	if link, ok := s.resolvedLinkCache[key]; ok && !link.cachedAt.Before(lookupStarted) {
		pid := link.principalID
		s.cacheMu.Unlock()
		return pid, nil
	}
	if s.claimGen != lookupClaimGen {
		s.cacheMu.Unlock()
		// A claim completed while this lookup was pending and may have been evicted from cache.
		fresh, freshErr := s.ResolveProviderUser(ctx, provider, userID)
		if freshErr != nil {
			return "", freshErr
		}
		if fresh.Found && fresh.PrincipalID != nil {
			return *fresh.PrincipalID, nil
		}
		return "", nil
	}
	delete(s.resolvedLinkCache, key)
	if s.notFoundCacheTTL > 0 {
		s.rememberNotFoundLocked(key)
	}
	s.cacheMu.Unlock()
	return "", nil
}

func (s *AnonSessionServer) rememberLinkLocked(key, principalID string) {
	now := time.Now()
	if _, known := s.resolvedLinkCache[key]; !known && len(s.resolvedLinkCache) >= maxLinkEntries {
		for k, link := range s.resolvedLinkCache {
			if now.Sub(link.cachedAt) >= linkCacheTTL {
				delete(s.resolvedLinkCache, k)
			}
		}
		// Still full of live entries: drop a tenth, so the next inserts need no scan.
		if len(s.resolvedLinkCache) >= maxLinkEntries {
			for k := range s.resolvedLinkCache {
				delete(s.resolvedLinkCache, k)
				if len(s.resolvedLinkCache) <= maxLinkEntries*9/10 {
					break
				}
			}
		}
	}
	s.resolvedLinkCache[key] = cachedLink{principalID: principalID, cachedAt: now}
}

func (s *AnonSessionServer) rememberNotFoundLocked(key string) {
	now := time.Now()
	if len(s.notFoundCache) >= maxNotFoundEntries {
		for k, at := range s.notFoundCache {
			if now.Sub(at) >= s.notFoundCacheTTL {
				delete(s.notFoundCache, k)
			}
		}
		// Still full of live entries: start over, which only costs extra lookups.
		if len(s.notFoundCache) >= maxNotFoundEntries {
			clear(s.notFoundCache)
		}
	}
	s.notFoundCache[key] = now
}
