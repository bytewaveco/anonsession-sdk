package anonsession

import (
	"bytes"
	"encoding/json"
	"fmt"
)

// JsonObject represents a JSON object map used for JWT claims (ctx) and principal context payloads.
type JsonObject map[string]any

// JwtAudience represents a JWT aud claim, which RFC 7519 allows to be either a single
// string ("prj_1") or an array of strings (["prj_1", "extra"]).
type JwtAudience []string

// Contains reports whether a contains target.
func (a JwtAudience) Contains(target string) bool {
	for _, v := range a {
		if v == target {
			return true
		}
	}
	return false
}

// String returns the first audience string in a, or "" when empty.
func (a JwtAudience) String() string {
	if len(a) == 0 {
		return ""
	}
	return a[0]
}

// UnmarshalJSON decodes either a JSON string or a JSON array of strings into JwtAudience.
func (a *JwtAudience) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if bytes.Equal(trimmed, []byte("null")) {
		*a = nil
		return nil
	}
	var single string
	if err := json.Unmarshal(trimmed, &single); err == nil {
		*a = JwtAudience{single}
		return nil
	}
	var list []string
	if err := json.Unmarshal(trimmed, &list); err == nil {
		*a = JwtAudience(list)
		return nil
	}
	return fmt.Errorf("jwt aud claim must be a string or array of strings")
}

// MarshalJSON encodes a single-element JwtAudience as a JSON string, or a multi-element/empty slice as a JSON array.
func (a JwtAudience) MarshalJSON() ([]byte, error) {
	if a == nil {
		return []byte("null"), nil
	}
	if len(a) == 1 {
		return json.Marshal(a[0])
	}
	return json.Marshal([]string(a))
}

// SigningAlg identifies a JWT signing algorithm supported by AnonSession JWKS verification and key rotation.
type SigningAlg string

const (
	// SigningAlgES256 is ECDSA over P-256 with SHA-256.
	SigningAlgES256 SigningAlg = "ES256"
	// SigningAlgMLDSA44 is Post-Quantum FIPS 204 ML-DSA-44 (RFC 9964).
	SigningAlgMLDSA44 SigningAlg = "ML-DSA-44"
	// SigningAlgMLDSA65 is Post-Quantum FIPS 204 ML-DSA-65 (RFC 9964).
	SigningAlgMLDSA65 SigningAlg = "ML-DSA-65"
	// SigningAlgRS256 is RSASSA-PKCS1-v1_5 with SHA-256.
	SigningAlgRS256 SigningAlg = "RS256"
)

// SessionTransport selects how rotating opaque refresh tokens are transported.
type SessionTransport string

const (
	// TransportBearer returns the opaque refresh token in JSON for CLIs, extensions, mobile apps, and agents.
	TransportBearer SessionTransport = "bearer"
	// TransportCookie stores the 32-byte opaque refresh token exclusively in an HttpOnly as_refresh cookie.
	TransportCookie SessionTransport = "cookie"
)

// SessionType identifies whether a guest session is a human visitor or an autonomous AI agent.
// Treat this as a self-reported/inferred display label rather than an authorization signal.
type SessionType string

const (
	// SessionTypeHuman identifies a human guest session.
	SessionTypeHuman SessionType = "human"
	// SessionTypeAgent identifies an AI agent guest session.
	SessionTypeAgent SessionType = "agent"
)

// AbuseMode describes the per-project abuse-protection policy enforced on public POST /v1/sessions requests.
type AbuseMode string

const (
	// AbuseModeNone disables mint challenges.
	AbuseModeNone AbuseMode = "none"
	// AbuseModeAdaptive enables adaptive risk-based challenges.
	AbuseModeAdaptive AbuseMode = "adaptive"
	// AbuseModeTurnstile requires a Cloudflare Turnstile token.
	AbuseModeTurnstile AbuseMode = "turnstile"
	// AbuseModePow requires a stateless SHA-256 Proof-of-Work solution.
	AbuseModePow AbuseMode = "pow"
	// AbuseModeChallenge accepts either Turnstile or Proof-of-Work.
	AbuseModeChallenge AbuseMode = "challenge"
)

// ClaimMode identifies the account-upgrade claim ceremony mode supported by POST /v1/claims/complete.
type ClaimMode string

const (
	// ClaimModeRedirect is the same-browser OAuth redirect flow.
	ClaimModeRedirect ClaimMode = "redirect"
	// ClaimModeEmbedded is the in-page modal / embedded signup flow.
	ClaimModeEmbedded ClaimMode = "embedded"
	// ClaimModeHandoff is the cross-context PKCE handoff flow (CLIs, extensions, agents, mobile).
	ClaimModeHandoff ClaimMode = "handoff"
	// ClaimModeDeferred is the long-lived receipt email / SMS deferred claim flow.
	ClaimModeDeferred ClaimMode = "deferred"
)

// PrincipalStatus describes the lifecycle state of an AnonSession principal (prn_...).
type PrincipalStatus string

const (
	// PrincipalStatusActive is an active unclaimed anonymous principal.
	PrincipalStatusActive PrincipalStatus = "active"
	// PrincipalStatusClaimed was promoted onto a newly registered account.
	PrincipalStatusClaimed PrincipalStatus = "claimed"
	// PrincipalStatusMerged was merged into an existing canonical account principal.
	PrincipalStatusMerged PrincipalStatus = "merged"
	// PrincipalStatusExpired passed its TTL without being claimed.
	PrincipalStatusExpired PrincipalStatus = "expired"
	// PrincipalStatusRevoked was explicitly revoked.
	PrincipalStatusRevoked PrincipalStatus = "revoked"
)

// PowChallengeResponse is the stateless SHA-256 Proof-of-Work challenge returned by POST /v1/challenges/pow.
type PowChallengeResponse struct {
	// Challenge is the HMAC-signed challenge string bound to project, difficulty, and expiry.
	Challenge string `json:"challenge"`
	// Difficulty is the required number of leading zero bits in SHA-256("<challenge>:<nonce>").
	Difficulty int `json:"difficulty"`
	// Algorithm is the Proof-of-Work algorithm identifier ("sha256-leading-zero-bits").
	Algorithm string `json:"algorithm"`
	// ExpiresAt is the Unix timestamp (seconds) after which this challenge expires.
	ExpiresAt int64 `json:"expires_at"`
}

// AnonJwtClaims holds the signed claims embedded inside an AnonSession anonymous access JWT.
type AnonJwtClaims struct {
	// Iss is the project issuer URL (https://<host>/v1/projects/<project_id>).
	Iss string `json:"iss"`
	// Sub is the stable canonical principal identifier (prn_..., 36-char UUIDv7).
	Sub string `json:"sub"`
	// Aud is the target project identifier(s) (prj_...), decoded from a JSON string or array of strings.
	Aud JwtAudience `json:"aud"`
	// Iat is the issued-at Unix timestamp in seconds.
	Iat int64 `json:"iat"`
	// Exp is the expiration Unix timestamp in seconds.
	Exp int64 `json:"exp"`
	// Jti is the unique JWT identifier (tok_...).
	Jti string `json:"jti"`
	// Anon is the discriminator marking this JWT as an anonymous session token (always true).
	Anon bool `json:"anon"`
	// Sid is the refresh-token family/session identifier (rfs_...).
	Sid string `json:"sid"`
	// Ctx is the server-controlled immutable context object stamped into the JWT (max 512 bytes).
	Ctx JsonObject `json:"ctx"`
}

// MintSessionResponse is the response payload returned by POST /v1/sessions.
type MintSessionResponse struct {
	// PrincipalID is the canonical principal identifier (prn_...).
	PrincipalID string `json:"principal_id"`
	// AccessToken is the short-lived signed Bearer JWT.
	AccessToken string `json:"access_token"`
	// RefreshToken is the rotating 32-byte opaque refresh token (asr_...), present in bearer mode and nil in cookie mode.
	RefreshToken *string `json:"refresh_token"`
	// TokenType is the token scheme (always "Bearer").
	TokenType string `json:"token_type"`
	// ExpiresIn is the access token lifetime in seconds.
	ExpiresIn int64 `json:"expires_in"`
	// ExpiresAt is the access token expiry Unix timestamp in seconds.
	ExpiresAt int64 `json:"expires_at"`
	// Alg is the algorithm used to sign AccessToken.
	Alg SigningAlg `json:"alg"`
	// Deduped is true when an existing active principal was returned via dedupe_key.
	Deduped bool `json:"deduped"`
	// SessionType is the recorded session type ("human" or "agent"), or nil when unknown.
	SessionType *SessionType `json:"session_type"`
}

// RefreshSessionResponse is the response payload returned by POST /v1/sessions/refresh.
type RefreshSessionResponse struct {
	// PrincipalID is the canonical principal identifier (prn_...).
	PrincipalID string `json:"principal_id"`
	// AccessToken is the newly minted short-lived Bearer JWT.
	AccessToken string `json:"access_token"`
	// RefreshToken is the newly rotated opaque refresh token (asr_...), present in bearer mode and nil in cookie mode.
	RefreshToken *string `json:"refresh_token"`
	// TokenType is the token scheme (always "Bearer").
	TokenType string `json:"token_type"`
	// ExpiresIn is the access token lifetime in seconds.
	ExpiresIn int64 `json:"expires_in"`
	// ExpiresAt is the access token expiry Unix timestamp in seconds.
	ExpiresAt int64 `json:"expires_at"`
	// Alg is the algorithm used to sign AccessToken.
	Alg SigningAlg `json:"alg"`
}

// RedirectClaimStarted is the response payload returned by POST /v1/claims/redirect.
type RedirectClaimStarted struct {
	// TicketID is the claim ticket identifier (clm_...).
	TicketID string `json:"ticket_id"`
	// State is the opaque OAuth state parameter bound to the caller's anonymous refresh session.
	State string `json:"state"`
	// ExpiresAt is the ticket expiry Unix timestamp in seconds.
	ExpiresAt int64 `json:"expires_at"`
}

// HandoffClaimStarted is the response payload returned by POST /v1/claims/handoff.
type HandoffClaimStarted struct {
	// HandoffID is the claim ticket identifier (clm_...) passed to /v1/claims/handoff/poll.
	HandoffID string `json:"handoff_id"`
	// ClaimCode is the short human-enterable claim code (XXXX-YYYY) for browser confirmation.
	ClaimCode string `json:"claim_code"`
	// ExpiresAt is the handoff expiry Unix timestamp in seconds.
	ExpiresAt int64 `json:"expires_at"`
}

// ClaimOutcomeKind identifies whether a claim promoted a new account or merged into an existing account.
type ClaimOutcomeKind string

const (
	// ClaimOutcomePromoted means a brand-new account adopted the guest principal_id with zero row migration.
	ClaimOutcomePromoted ClaimOutcomeKind = "promoted"
	// ClaimOutcomeMerged means a guest session linked into an existing account and rows should be re-parented.
	ClaimOutcomeMerged ClaimOutcomeKind = "merged"
)

// ClaimOutcome is the result of atomically claiming an anonymous principal into a full auth provider account.
type ClaimOutcome struct {
	// Outcome is "promoted" or "merged".
	Outcome ClaimOutcomeKind `json:"outcome"`
	// PrincipalID is the canonical surviving principal identifier (prn_...).
	PrincipalID string `json:"principal_id"`
	// MergedFromPrincipalID is the previous anonymous principal identifier when Outcome == "merged", or nil.
	MergedFromPrincipalID *string `json:"merged_from_principal_id"`
	// Provider is the auth provider slug (for example "workos", "clerk", "twitch").
	Provider string `json:"provider"`
	// ProviderUserID is the user identifier assigned by the upstream auth provider.
	ProviderUserID string `json:"provider_user_id"`
	// ContextJSON is the raw JSON string of server-controlled context attached to the claimed principal.
	ContextJSON string `json:"context_json"`
	// ShouldWriteExternalID is true when the host backend may persist PrincipalID to the provider's external_id.
	ShouldWriteExternalID bool `json:"should_write_external_id"`
	// IdempotentReplay is true when this response is an idempotent replay of an already-completed claim.
	IdempotentReplay bool `json:"idempotent_replay"`
}

// HandoffStatus describes the state of a PKCE cross-context handoff ticket.
type HandoffStatus string

const (
	// HandoffStatusPending indicates waiting for human confirmation.
	HandoffStatusPending HandoffStatus = "pending"
	// HandoffStatusRedeemed indicates the handoff has been claimed into an account.
	HandoffStatusRedeemed HandoffStatus = "redeemed"
	// HandoffStatusExpired indicates the handoff expired before redemption.
	HandoffStatusExpired HandoffStatus = "expired"
)

// HandoffPollResponse is the response payload returned by POST /v1/claims/handoff/poll.
type HandoffPollResponse struct {
	// Status is "pending", "redeemed", or "expired".
	Status HandoffStatus `json:"status"`
	// Claim is the completed ClaimOutcome once Status == "redeemed", otherwise nil.
	Claim *ClaimOutcome `json:"claim"`
}

// HandoffPreviewResult is the response payload returned by POST /v1/claims/handoff/preview.
type HandoffPreviewResult struct {
	// HandoffID is the claim ticket identifier (clm_...).
	HandoffID string `json:"handoff_id"`
	// PrincipalID is the guest principal identifier (prn_...). Look up the guest's work by this ID.
	PrincipalID string `json:"principal_id"`
	// Context is the server-controlled JSON context attached to the guest.
	Context JsonObject `json:"context"`
	// ExpiresAt is the claim code expiry Unix timestamp in seconds.
	ExpiresAt int64 `json:"expires_at"`
	// Status is always HandoffStatusPending. Codes in any other state return an error.
	Status HandoffStatus `json:"status"`
}

// DeferredClaimCreated is the response payload returned by POST /v1/claims/deferred.
type DeferredClaimCreated struct {
	// TicketID is the claim ticket identifier (clm_...).
	TicketID string `json:"ticket_id"`
	// DeferredToken is the one-time deferred claim token (dct_...) suitable for receipt emails or SMS links.
	DeferredToken string `json:"deferred_token"`
	// ExpiresAt is the token expiry Unix timestamp in seconds.
	ExpiresAt int64 `json:"expires_at"`
}

// PrincipalInfo is the server-side principal record returned by GET /v1/principals/:id.
type PrincipalInfo struct {
	// ID is the principal identifier (prn_...).
	ID string `json:"id"`
	// ProjectID is the owning project identifier (prj_...).
	ProjectID string `json:"project_id"`
	// Status is the current principal lifecycle status.
	Status PrincipalStatus `json:"status"`
	// MergedIntoID is the target canonical principal identifier if Status == "merged", otherwise nil.
	MergedIntoID *string `json:"merged_into_id"`
	// ContextJSON is the raw JSON string of server-controlled context.
	ContextJSON string `json:"context_json"`
	// CreatedAt is the creation Unix timestamp in seconds.
	CreatedAt int64 `json:"created_at"`
	// LastSeenAt is the last-seen Unix timestamp in seconds.
	LastSeenAt int64 `json:"last_seen_at"`
	// ExpiresAt is the expiry Unix timestamp in seconds for unclaimed anonymous principals.
	ExpiresAt int64 `json:"expires_at"`
	// ClaimedAt is the claim Unix timestamp in seconds, or nil if unclaimed.
	ClaimedAt *int64 `json:"claimed_at"`
	// SessionType is the recorded session type ("human" or "agent"), or nil when unknown.
	SessionType *SessionType `json:"session_type"`
}

// PrincipalExportFilter selects which principals AnonSessionServer.ExportPrincipals returns.
type PrincipalExportFilter string

const (
	// PrincipalExportAll includes every principal, also merged, expired, and revoked ones.
	PrincipalExportAll PrincipalExportFilter = "all"
	// PrincipalExportAnonymous includes only unclaimed guests.
	PrincipalExportAnonymous PrincipalExportFilter = "anonymous"
	// PrincipalExportClaimed includes only principals linked to an account.
	PrincipalExportClaimed PrincipalExportFilter = "claimed"
)

// ExportedPrincipalState is the lifecycle state of an ExportedPrincipal.
type ExportedPrincipalState string

const (
	// ExportedPrincipalAnonymous is an unclaimed guest (PrincipalInfo reports it as "active").
	ExportedPrincipalAnonymous ExportedPrincipalState = "anonymous"
	// ExportedPrincipalClaimed is linked to an account.
	ExportedPrincipalClaimed ExportedPrincipalState = "claimed"
	// ExportedPrincipalMerged was merged into another principal. See ExportedPrincipal.MergedIntoID.
	ExportedPrincipalMerged ExportedPrincipalState = "merged"
	// ExportedPrincipalExpired passed its expiry without being claimed.
	ExportedPrincipalExpired ExportedPrincipalState = "expired"
	// ExportedPrincipalRevoked was revoked.
	ExportedPrincipalRevoked ExportedPrincipalState = "revoked"
)

// ExportedIdentity is a provider user linked to an ExportedPrincipal.
type ExportedIdentity struct {
	// Provider is the auth provider slug (for example "workos", "clerk", "twitch").
	Provider string `json:"provider"`
	// ExternalID is the provider's user ID, as passed in ClaimOptions.UserID. It is not a prn_... ID.
	ExternalID string `json:"external_id"`
	// LinkedAt is the link Unix timestamp in seconds.
	LinkedAt int64 `json:"linked_at"`
}

// ExportedPrincipal is one principal in a PrincipalExportResult.
type ExportedPrincipal struct {
	// ID is the principal identifier (prn_...).
	ID string `json:"id"`
	// State is the lifecycle state of the principal.
	State ExportedPrincipalState `json:"state"`
	// MergedIntoID is the surviving principal identifier when State is "merged", otherwise nil.
	// The linked identities are listed on that principal.
	MergedIntoID *string `json:"merged_into_id"`
	// CreatedAt is the creation Unix timestamp in seconds.
	CreatedAt int64 `json:"created_at"`
	// ExpiresAt is the expiry Unix timestamp in seconds of an unclaimed guest. Ignore it once claimed or merged.
	ExpiresAt int64 `json:"expires_at"`
	// ClaimedAt is the claim Unix timestamp in seconds, or nil if never claimed.
	ClaimedAt *int64 `json:"claimed_at"`
	// Context is the server-controlled JSON context attached to the principal.
	Context JsonObject `json:"context"`
	// SessionType is the recorded session type ("human" or "agent"), or nil when unknown.
	SessionType *SessionType `json:"session_type"`
	// Identities lists the provider users linked to this principal.
	Identities []ExportedIdentity `json:"identities"`
}

// PrincipalExportResult is one page returned by GET /v1/principals/export.
type PrincipalExportResult struct {
	// ProjectID is the exported project identifier (prj_...).
	ProjectID string `json:"project_id"`
	// ExportedAt is the Unix timestamp in seconds at which this page was read.
	ExportedAt int64 `json:"exported_at"`
	// Principals lists this page's principals in ascending ID order.
	Principals []ExportedPrincipal `json:"principals"`
	// NextCursor is the ExportPrincipalsOptions.Cursor of the next page, or nil on the last page.
	NextCursor *string `json:"next_cursor"`
	// HasMore is true when another page exists.
	HasMore bool `json:"has_more"`
}

// ResolveProviderResponse is the response payload returned by POST /v1/principals/resolve.
type ResolveProviderResponse struct {
	// Found is true when a provider_links mapping exists for (provider, provider_user_id).
	Found bool `json:"found"`
	// PrincipalID is the canonical principal identifier (prn_...) when Found is true, otherwise nil.
	PrincipalID *string `json:"principal_id"`
	// ExternalIDSynced indicates whether external_id write-back has been recorded as synced.
	ExternalIDSynced bool `json:"external_id_synced"`
}

// AuthenticatedUserInput holds authenticated user details supplied by your existing auth library.
type AuthenticatedUserInput struct {
	// Provider is the stable provider slug stored in provider_links (for example "workos", "clerk", "auth0").
	Provider string
	// UserID is the user identifier assigned by your auth system.
	UserID string
	// ExternalID is an optional canonical prn_... ID already stored on your provider's external_id field.
	// When prefixed with "prn_", Resolve skips /v1/principals/resolve completely.
	//
	// WARNING: Resolve trusts this value as the user's identity. Set it only from an immutable,
	// server-controlled source: your own database, or a verified provider claim that only your backend can
	// write. Never use a user-editable attribute (such as Clerk unsafeMetadata or an Auth0 user_metadata
	// field) or anything from the request, because a user could enter another user's prn_... ID.
	ExternalID string
	// Email is an optional user email address used for deferred claim receipt verification when EmailVerified is true.
	Email string
	// EmailVerified reports whether your auth provider verified ownership of Email.
	EmailVerified bool
	// OrgID is an optional active organization identifier carried through on the resolved session.
	OrgID string
}

// AnonymousSession is a verified anonymous session resolved locally from a Bearer JWT via cached JWKS.
type AnonymousSession struct {
	// PrincipalID is the stable canonical principal identifier (prn_...).
	PrincipalID string
	// Context is the server-controlled immutable context object embedded in the JWT (ctx).
	Context JsonObject
	// ExpiresAt is the token expiration Unix timestamp in seconds.
	ExpiresAt int64
	// Claims holds the full verified anonymous JWT claims.
	Claims AnonJwtClaims
}

// AuthenticatedSession is an authenticated user session paired with its canonical AnonSession principal ID.
type AuthenticatedSession struct {
	// PrincipalID is the canonical surviving principal identifier (prn_... when linked, or UserID when unlinked).
	PrincipalID string
	// PrincipalLinked is true when PrincipalID resolved to a linked AnonSession prn_... principal.
	PrincipalLinked bool
	// Provider is the provider slug supplied by your auth system.
	Provider string
	// UserID is the user identifier supplied by your auth system.
	UserID string
	// OrgID is the active organization identifier, if supplied.
	OrgID string
	// Email is the user email address, if supplied.
	Email string
}

// AppSession is the unified session returned by AnonSessionServer.Resolve.
// Exactly one of Anonymous or Authenticated is non-nil.
type AppSession struct {
	// Kind is "anonymous" or "authenticated".
	Kind SessionKind
	// PrincipalID is the canonical surviving principal ID for either session kind.
	PrincipalID string
	// IsAnonymous is true when Kind == SessionKindAnonymous. It stays true for guest tokens issued before a
	// claim, even if PrincipalID now belongs to an account.
	IsAnonymous bool
	// Anonymous is populated when Kind == SessionKindAnonymous.
	Anonymous *AnonymousSession
	// Authenticated is populated when Kind == SessionKindAuthenticated.
	Authenticated *AuthenticatedSession
}

// WebhookEventType identifies the event type delivered in the X-AnonSession-Event header.
type WebhookEventType string

const (
	// WebhookEventPromoted is emitted when a new account adopts a guest principal.
	WebhookEventPromoted WebhookEventType = "principal.promoted"
	// WebhookEventMerged is emitted when a guest principal merges into an existing account.
	WebhookEventMerged WebhookEventType = "principal.merged"
	// WebhookEventExpired is emitted when unclaimed anonymous principals pass their TTL.
	WebhookEventExpired WebhookEventType = "principal.expired"
)

// PrincipalPromotedWebhookEvent is a verified principal.promoted webhook event.
type PrincipalPromotedWebhookEvent struct {
	// DeliveryID is the unique delivery identifier from X-AnonSession-Delivery (evt_...), if present.
	DeliveryID string
	// PrincipalID is the canonical promoted principal identifier (prn_...).
	PrincipalID string
	// Provider is the auth provider slug.
	Provider string
	// UserID is the upstream provider user identifier.
	UserID string
	// Context is the parsed server-controlled JSON context attached to the promoted principal.
	Context JsonObject
	// ShouldWriteExternalID is true when the host app may persist PrincipalID to the provider's external_id.
	ShouldWriteExternalID bool
	// Raw is the underlying ClaimOutcome payload delivered by AnonSession.
	Raw ClaimOutcome
}

// PrincipalMergedWebhookEvent is a verified principal.merged webhook event.
type PrincipalMergedWebhookEvent struct {
	// DeliveryID is the unique delivery identifier from X-AnonSession-Delivery (evt_...), if present.
	DeliveryID string
	// PrincipalID is the surviving canonical principal identifier (prn_...).
	PrincipalID string
	// MergedFromPrincipalID is the guest principal identifier whose rows should be re-parented (prn_...).
	MergedFromPrincipalID string
	// Provider is the auth provider slug.
	Provider string
	// UserID is the upstream provider user identifier.
	UserID string
	// Context is the parsed server-controlled JSON context attached to the merged guest principal.
	Context JsonObject
	// Raw is the underlying ClaimOutcome payload delivered by AnonSession.
	Raw ClaimOutcome
}

// PrincipalExpiredWebhookEvent is a verified principal.expired webhook event.
type PrincipalExpiredWebhookEvent struct {
	// DeliveryID is the unique delivery identifier from X-AnonSession-Delivery (evt_...), if present.
	DeliveryID string
	// PrincipalIDs lists expired anonymous principal identifiers (prn_...) eligible for cleanup.
	PrincipalIDs []string
}

// WebhookEvent is the unified verified webhook event returned by VerifyWebhookRequest and HandleWebhook.
// Exactly one of Promoted, Merged, or Expired is non-nil matching Type.
type WebhookEvent struct {
	// Type is the verified event type ("principal.promoted", "principal.merged", or "principal.expired").
	Type WebhookEventType
	// DeliveryID is the delivery ID from X-AnonSession-Delivery, if present.
	DeliveryID string
	// Promoted is populated when Type == WebhookEventPromoted.
	Promoted *PrincipalPromotedWebhookEvent
	// Merged is populated when Type == WebhookEventMerged.
	Merged *PrincipalMergedWebhookEvent
	// Expired is populated when Type == WebhookEventExpired.
	Expired *PrincipalExpiredWebhookEvent
}
