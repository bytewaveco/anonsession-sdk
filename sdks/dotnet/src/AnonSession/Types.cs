using System.Text.Json;
using System.Text.Json.Serialization;

namespace AnonSession;

/// <summary>
/// Signing algorithms accepted by AnonSession JWKS verification and key rotation.
/// </summary>
public static class SigningAlgorithm
{
    /// <summary>
    /// ECDSA over NIST P-256 with SHA-256.
    /// </summary>
    public const string ES256 = "ES256";

    /// <summary>
    /// Post-Quantum FIPS 204 ML-DSA-44 (RFC 9964).
    /// </summary>
    public const string MLDsa44 = "ML-DSA-44";

    /// <summary>
    /// Post-Quantum FIPS 204 ML-DSA-65 (RFC 9964).
    /// </summary>
    public const string MLDsa65 = "ML-DSA-65";

    /// <summary>
    /// RSASSA-PKCS1-v1_5 with SHA-256.
    /// </summary>
    public const string RS256 = "RS256";
}

/// <summary>
/// Refresh token transport modes supported by anonymous sessions.
/// </summary>
public static class SessionTransport
{
    /// <summary>
    /// Returns the opaque refresh token in JSON for cookie-hostile contexts (CLIs, extensions, mobile apps, agents).
    /// </summary>
    public const string Bearer = "bearer";

    /// <summary>
    /// Stores the 32-byte opaque refresh token exclusively in an <c>HttpOnly</c> <c>as_refresh</c> cookie.
    /// </summary>
    public const string Cookie = "cookie";
}

/// <summary>
/// Self-reported or inferred session type labels (<c>"human"</c> or <c>"agent"</c>).
/// Treat this as a display/analytics label rather than an authorization signal.
/// </summary>
public static class SessionType
{
    /// <summary>
    /// Human visitor session.
    /// </summary>
    public const string Human = "human";

    /// <summary>
    /// Autonomous AI agent session.
    /// </summary>
    public const string Agent = "agent";
}

/// <summary>
/// Per-project abuse-protection policy modes enforced on public (<c>pk_...</c>) <c>POST /v1/sessions</c> requests.
/// </summary>
public static class AbuseMode
{
    /// <summary>
    /// Disables mint challenges.
    /// </summary>
    public const string None = "none";

    /// <summary>
    /// Enables adaptive risk-based challenges.
    /// </summary>
    public const string Adaptive = "adaptive";

    /// <summary>
    /// Requires a Cloudflare Turnstile token.
    /// </summary>
    public const string Turnstile = "turnstile";

    /// <summary>
    /// Requires a stateless SHA-256 Proof-of-Work solution.
    /// </summary>
    public const string Pow = "pow";

    /// <summary>
    /// Accepts either Cloudflare Turnstile or Proof-of-Work.
    /// </summary>
    public const string Challenge = "challenge";
}

/// <summary>
/// Account-upgrade claim ceremony modes supported by <c>POST /v1/claims/complete</c>.
/// </summary>
public static class ClaimMode
{
    /// <summary>
    /// Flow A: same-browser OAuth redirect flow.
    /// </summary>
    public const string Redirect = "redirect";

    /// <summary>
    /// Flow B: in-page modal or embedded signup flow.
    /// </summary>
    public const string Embedded = "embedded";

    /// <summary>
    /// Flow C: cross-context PKCE handoff flow (CLIs, extensions, agents, mobile).
    /// </summary>
    public const string Handoff = "handoff";

    /// <summary>
    /// Flow D: long-lived receipt email or SMS deferred claim flow.
    /// </summary>
    public const string Deferred = "deferred";
}

/// <summary>
/// Lifecycle states of an AnonSession principal (<c>prn_...</c>).
/// </summary>
public static class PrincipalStatus
{
    /// <summary>
    /// Active unclaimed anonymous principal.
    /// </summary>
    public const string Active = "active";

    /// <summary>
    /// Promoted onto a newly registered account.
    /// </summary>
    public const string Claimed = "claimed";

    /// <summary>
    /// Merged into an existing canonical account principal.
    /// </summary>
    public const string Merged = "merged";

    /// <summary>
    /// Passed its TTL without being claimed.
    /// </summary>
    public const string Expired = "expired";

    /// <summary>
    /// Explicitly revoked.
    /// </summary>
    public const string Revoked = "revoked";
}

/// <summary>
/// Claim outcome discriminators indicating whether a claim promoted a new account or merged into an existing one.
/// </summary>
public static class ClaimOutcomeKind
{
    /// <summary>
    /// Brand-new account adopted the guest <c>principal_id</c> with zero row migration.
    /// </summary>
    public const string Promoted = "promoted";

    /// <summary>
    /// Guest principal linked into an existing account; application rows should be re-parented.
    /// </summary>
    public const string Merged = "merged";
}

/// <summary>
/// Lifecycle states of a PKCE cross-context handoff ticket.
/// </summary>
public static class HandoffStatus
{
    /// <summary>
    /// Waiting for human browser confirmation.
    /// </summary>
    public const string Pending = "pending";

    /// <summary>
    /// Redeemed into an authenticated account.
    /// </summary>
    public const string Redeemed = "redeemed";

    /// <summary>
    /// Expired before redemption.
    /// </summary>
    public const string Expired = "expired";
}

/// <summary>
/// Session precedence classifications returned by <see cref="AnonSessionPolicy.SelectSessionKind"/> and <see cref="AppSession"/>.
/// </summary>
public static class SessionKind
{
    /// <summary>
    /// Authenticated provider user session.
    /// </summary>
    public const string Authenticated = "authenticated";

    /// <summary>
    /// Locally verified anonymous session.
    /// </summary>
    public const string Anonymous = "anonymous";

    /// <summary>
    /// Neither an authenticated nor anonymous session is present.
    /// </summary>
    public const string None = "none";
}

/// <summary>
/// Webhook event types delivered in the <c>X-AnonSession-Event</c> header.
/// </summary>
public static class WebhookEventType
{
    /// <summary>
    /// Emitted when a new account adopts a guest principal.
    /// </summary>
    public const string PrincipalPromoted = "principal.promoted";

    /// <summary>
    /// Emitted when a guest principal merges into an existing account.
    /// </summary>
    public const string PrincipalMerged = "principal.merged";

    /// <summary>
    /// Emitted when unclaimed anonymous principals pass their TTL.
    /// </summary>
    public const string PrincipalExpired = "principal.expired";
}

/// <summary>
/// Stateless SHA-256 Proof-of-Work challenge returned by <c>POST /v1/challenges/pow</c>.
/// </summary>
public sealed record PowChallengeResponse
{
    /// <summary>
    /// HMAC-signed challenge string bound to project, difficulty, and expiry.
    /// </summary>
    [JsonPropertyName("challenge")]
    public string Challenge { get; init; } = string.Empty;

    /// <summary>
    /// Required number of leading zero bits in <c>SHA-256("{challenge}:{nonce}")</c>.
    /// </summary>
    [JsonPropertyName("difficulty")]
    public int Difficulty { get; init; }

    /// <summary>
    /// Proof-of-Work algorithm identifier (<c>"sha256-leading-zero-bits"</c>).
    /// </summary>
    [JsonPropertyName("algorithm")]
    public string Algorithm { get; init; } = string.Empty;

    /// <summary>
    /// Unix timestamp in seconds after which this challenge expires.
    /// </summary>
    [JsonPropertyName("expires_at")]
    public long ExpiresAt { get; init; }
}

/// <summary>
/// Signed claims embedded inside an AnonSession anonymous access JWT.
/// </summary>
public sealed record AnonJwtClaims
{
    /// <summary>
    /// Project issuer URL (<c>https://&lt;host&gt;/v1/projects/&lt;project_id&gt;</c>).
    /// </summary>
    [JsonPropertyName("iss")]
    public string Iss { get; init; } = string.Empty;

    /// <summary>
    /// Stable canonical principal identifier (<c>prn_...</c>, 36-char UUIDv7).
    /// </summary>
    [JsonPropertyName("sub")]
    public string Sub { get; init; } = string.Empty;

    /// <summary>
    /// Target project identifier (<c>prj_...</c>).
    /// </summary>
    [JsonPropertyName("aud")]
    public string Aud { get; init; } = string.Empty;

    /// <summary>
    /// Issued-at Unix timestamp in seconds.
    /// </summary>
    [JsonPropertyName("iat")]
    public long Iat { get; init; }

    /// <summary>
    /// Expiration Unix timestamp in seconds.
    /// </summary>
    [JsonPropertyName("exp")]
    public long Exp { get; init; }

    /// <summary>
    /// Optional not-before Unix timestamp in seconds.
    /// </summary>
    [JsonPropertyName("nbf")]
    public long? Nbf { get; init; }

    /// <summary>
    /// Unique JWT identifier (<c>tok_...</c>).
    /// </summary>
    [JsonPropertyName("jti")]
    public string Jti { get; init; } = string.Empty;

    /// <summary>
    /// Discriminator marking this JWT as an anonymous session token (<c>true</c>).
    /// </summary>
    [JsonPropertyName("anon")]
    public bool Anon { get; init; }

    /// <summary>
    /// Refresh-token family/session identifier (<c>rfs_...</c>).
    /// </summary>
    [JsonPropertyName("sid")]
    public string Sid { get; init; } = string.Empty;

    /// <summary>
    /// Server-controlled immutable context object stamped into the JWT (max 512 bytes).
    /// </summary>
    [JsonPropertyName("ctx")]
    public IReadOnlyDictionary<string, JsonElement>? Ctx { get; init; }
}

/// <summary>
/// Response payload returned by <c>POST /v1/sessions</c>.
/// </summary>
public sealed record MintSessionResponse
{
    /// <summary>
    /// Canonical principal identifier (<c>prn_...</c>).
    /// </summary>
    [JsonPropertyName("principal_id")]
    public string PrincipalId { get; init; } = string.Empty;

    /// <summary>
    /// Short-lived signed Bearer JWT (<c>ES256</c>, <c>RS256</c>, <c>ML-DSA-44</c>, or <c>ML-DSA-65</c>).
    /// </summary>
    [JsonPropertyName("access_token")]
    public string AccessToken { get; init; } = string.Empty;

    /// <summary>
    /// Rotating 32-byte opaque refresh token (<c>asr_...</c>), present in <c>bearer</c> mode and <c>null</c> in <c>cookie</c> mode.
    /// </summary>
    [JsonPropertyName("refresh_token")]
    public string? RefreshToken { get; init; }

    /// <summary>
    /// Token scheme (always <c>"Bearer"</c>).
    /// </summary>
    [JsonPropertyName("token_type")]
    public string TokenType { get; init; } = "Bearer";

    /// <summary>
    /// Access token lifetime in seconds.
    /// </summary>
    [JsonPropertyName("expires_in")]
    public long ExpiresIn { get; init; }

    /// <summary>
    /// Access token expiry Unix timestamp in seconds.
    /// </summary>
    [JsonPropertyName("expires_at")]
    public long ExpiresAt { get; init; }

    /// <summary>
    /// Algorithm used to sign <see cref="AccessToken"/>.
    /// </summary>
    [JsonPropertyName("alg")]
    public string Alg { get; init; } = string.Empty;

    /// <summary>
    /// <c>true</c> when an existing active principal was returned via <c>dedupe_key</c>.
    /// </summary>
    [JsonPropertyName("deduped")]
    public bool Deduped { get; init; }

    /// <summary>
    /// Recorded session type (<see cref="SessionType.Human"/> or <see cref="SessionType.Agent"/>), or <c>null</c> when unknown.
    /// </summary>
    [JsonPropertyName("session_type")]
    public string? SessionType { get; init; }
}

/// <summary>
/// Response payload returned by <c>POST /v1/sessions/refresh</c>.
/// </summary>
public sealed record RefreshSessionResponse
{
    /// <summary>
    /// Canonical principal identifier (<c>prn_...</c>).
    /// </summary>
    [JsonPropertyName("principal_id")]
    public string PrincipalId { get; init; } = string.Empty;

    /// <summary>
    /// Newly minted short-lived Bearer JWT.
    /// </summary>
    [JsonPropertyName("access_token")]
    public string AccessToken { get; init; } = string.Empty;

    /// <summary>
    /// Newly rotated opaque refresh token (<c>asr_...</c>), present in <c>bearer</c> mode and <c>null</c> in <c>cookie</c> mode.
    /// </summary>
    [JsonPropertyName("refresh_token")]
    public string? RefreshToken { get; init; }

    /// <summary>
    /// Token scheme (always <c>"Bearer"</c>).
    /// </summary>
    [JsonPropertyName("token_type")]
    public string TokenType { get; init; } = "Bearer";

    /// <summary>
    /// Access token lifetime in seconds.
    /// </summary>
    [JsonPropertyName("expires_in")]
    public long ExpiresIn { get; init; }

    /// <summary>
    /// Access token expiry Unix timestamp in seconds.
    /// </summary>
    [JsonPropertyName("expires_at")]
    public long ExpiresAt { get; init; }

    /// <summary>
    /// Algorithm used to sign <see cref="AccessToken"/>.
    /// </summary>
    [JsonPropertyName("alg")]
    public string Alg { get; init; } = string.Empty;
}

/// <summary>
/// Response payload returned by <c>POST /v1/claims/redirect</c>.
/// </summary>
public sealed record RedirectClaimStarted
{
    /// <summary>
    /// Claim ticket identifier (<c>clm_...</c>).
    /// </summary>
    [JsonPropertyName("ticket_id")]
    public string TicketId { get; init; } = string.Empty;

    /// <summary>
    /// Opaque OAuth <c>state</c> parameter bound to the caller's anonymous refresh session.
    /// </summary>
    [JsonPropertyName("state")]
    public string State { get; init; } = string.Empty;

    /// <summary>
    /// Ticket expiry Unix timestamp in seconds.
    /// </summary>
    [JsonPropertyName("expires_at")]
    public long ExpiresAt { get; init; }
}

/// <summary>
/// Response payload returned by <c>POST /v1/claims/handoff</c>.
/// </summary>
public sealed record HandoffClaimStarted
{
    /// <summary>
    /// Claim ticket identifier (<c>clm_...</c>) passed to <c>/v1/claims/handoff/poll</c>.
    /// </summary>
    [JsonPropertyName("handoff_id")]
    public string HandoffId { get; init; } = string.Empty;

    /// <summary>
    /// Short human-enterable claim code (<c>XXXX-YYYY</c>) for cross-context browser confirmation.
    /// </summary>
    [JsonPropertyName("claim_code")]
    public string ClaimCode { get; init; } = string.Empty;

    /// <summary>
    /// Handoff expiry Unix timestamp in seconds.
    /// </summary>
    [JsonPropertyName("expires_at")]
    public long ExpiresAt { get; init; }
}

/// <summary>
/// Result of atomically claiming an anonymous principal into a full auth provider account.
/// </summary>
public sealed record ClaimOutcome
{
    /// <summary>
    /// <see cref="ClaimOutcomeKind.Promoted"/> when a brand-new account adopts the guest principal;
    /// <see cref="ClaimOutcomeKind.Merged"/> when linking into an existing account.
    /// </summary>
    [JsonPropertyName("outcome")]
    public string Outcome { get; init; } = string.Empty;

    /// <summary>
    /// Canonical surviving principal identifier (<c>prn_...</c>).
    /// </summary>
    [JsonPropertyName("principal_id")]
    public string PrincipalId { get; init; } = string.Empty;

    /// <summary>
    /// Previous anonymous principal identifier when <see cref="Outcome"/> is <c>"merged"</c>, or <c>null</c> when promoted.
    /// </summary>
    [JsonPropertyName("merged_from_principal_id")]
    public string? MergedFromPrincipalId { get; init; }

    /// <summary>
    /// Auth provider identifier (for example <c>"workos"</c>, <c>"clerk"</c>, or <c>"twitch"</c>).
    /// </summary>
    [JsonPropertyName("provider")]
    public string Provider { get; init; } = string.Empty;

    /// <summary>
    /// User identifier assigned by the upstream auth provider.
    /// </summary>
    [JsonPropertyName("provider_user_id")]
    public string ProviderUserId { get; init; } = string.Empty;

    /// <summary>
    /// Raw JSON string of server-controlled context attached to the claimed principal.
    /// </summary>
    [JsonPropertyName("context_json")]
    public string ContextJson { get; init; } = "{}";

    /// <summary>
    /// <c>true</c> when the host backend may persist <see cref="PrincipalId"/> to the provider's <c>external_id</c>.
    /// </summary>
    [JsonPropertyName("should_write_external_id")]
    public bool ShouldWriteExternalId { get; init; }

    /// <summary>
    /// <c>true</c> when this response is an idempotent replay of an already-completed claim.
    /// </summary>
    [JsonPropertyName("idempotent_replay")]
    public bool IdempotentReplay { get; init; }
}

/// <summary>
/// Response payload returned by <c>POST /v1/claims/handoff/poll</c>.
/// </summary>
public sealed record HandoffPollResponse
{
    /// <summary>
    /// Current status of the PKCE handoff ticket (<c>"pending"</c>, <c>"redeemed"</c>, or <c>"expired"</c>).
    /// </summary>
    [JsonPropertyName("status")]
    public string Status { get; init; } = string.Empty;

    /// <summary>
    /// Completed <see cref="ClaimOutcome"/> once <see cref="Status"/> is <c>"redeemed"</c>, otherwise <c>null</c>.
    /// </summary>
    [JsonPropertyName("claim")]
    public ClaimOutcome? Claim { get; init; }
}

/// <summary>
/// Response payload returned by <c>POST /v1/claims/deferred</c>.
/// </summary>
public sealed record DeferredClaimCreated
{
    /// <summary>
    /// Claim ticket identifier (<c>clm_...</c>).
    /// </summary>
    [JsonPropertyName("ticket_id")]
    public string TicketId { get; init; } = string.Empty;

    /// <summary>
    /// One-time deferred claim token (<c>dct_...</c>) suitable for receipt emails or SMS links.
    /// </summary>
    [JsonPropertyName("deferred_token")]
    public string DeferredToken { get; init; } = string.Empty;

    /// <summary>
    /// Token expiry Unix timestamp in seconds.
    /// </summary>
    [JsonPropertyName("expires_at")]
    public long ExpiresAt { get; init; }
}

/// <summary>
/// Server-side principal record returned by <c>GET /v1/principals/:id</c> and <c>PATCH /v1/principals/:id/context</c>.
/// </summary>
public sealed record PrincipalInfo
{
    /// <summary>
    /// Principal identifier (<c>prn_...</c>).
    /// </summary>
    [JsonPropertyName("id")]
    public string Id { get; init; } = string.Empty;

    /// <summary>
    /// Owning project identifier (<c>prj_...</c>).
    /// </summary>
    [JsonPropertyName("project_id")]
    public string ProjectId { get; init; } = string.Empty;

    /// <summary>
    /// Current principal lifecycle status.
    /// </summary>
    [JsonPropertyName("status")]
    public string Status { get; init; } = string.Empty;

    /// <summary>
    /// Target canonical principal identifier if <see cref="Status"/> is <c>"merged"</c>, otherwise <c>null</c>.
    /// </summary>
    [JsonPropertyName("merged_into_id")]
    public string? MergedIntoId { get; init; }

    /// <summary>
    /// Raw JSON string of server-controlled context.
    /// </summary>
    [JsonPropertyName("context_json")]
    public string ContextJson { get; init; } = "{}";

    /// <summary>
    /// Creation Unix timestamp in seconds.
    /// </summary>
    [JsonPropertyName("created_at")]
    public long CreatedAt { get; init; }

    /// <summary>
    /// Last-seen Unix timestamp in seconds.
    /// </summary>
    [JsonPropertyName("last_seen_at")]
    public long LastSeenAt { get; init; }

    /// <summary>
    /// Expiry Unix timestamp in seconds for unclaimed anonymous principals.
    /// </summary>
    [JsonPropertyName("expires_at")]
    public long ExpiresAt { get; init; }

    /// <summary>
    /// Claim Unix timestamp in seconds, or <c>null</c> if unclaimed.
    /// </summary>
    [JsonPropertyName("claimed_at")]
    public long? ClaimedAt { get; init; }

    /// <summary>
    /// Recorded session type (<see cref="SessionType.Human"/> or <see cref="SessionType.Agent"/>), or <c>null</c> when unknown.
    /// </summary>
    [JsonPropertyName("session_type")]
    public string? SessionType { get; init; }
}

/// <summary>
/// Response payload returned by <c>POST /v1/principals/resolve</c>.
/// </summary>
public sealed record ResolveProviderResponse
{
    /// <summary>
    /// <c>true</c> when a <c>provider_links</c> mapping exists for <c>(provider, provider_user_id)</c>.
    /// </summary>
    [JsonPropertyName("found")]
    public bool Found { get; init; }

    /// <summary>
    /// Canonical principal identifier (<c>prn_...</c>) when found, otherwise <c>null</c>.
    /// </summary>
    [JsonPropertyName("principal_id")]
    public string? PrincipalId { get; init; }

    /// <summary>
    /// Whether <c>external_id</c> write-back has been recorded as synced.
    /// </summary>
    [JsonPropertyName("external_id_synced")]
    public bool ExternalIdSynced { get; init; }
}

/// <summary>
/// Authenticated user details supplied by your existing auth library (WorkOS, Clerk, Auth0, ASP.NET Identity, custom auth, etc.).
/// </summary>
public sealed record AuthenticatedUserInput
{
    /// <summary>
    /// Stable provider slug stored in <c>provider_links</c> (for example <c>"workos"</c>, <c>"clerk"</c>, or <c>"auth0"</c>).
    /// </summary>
    public required string Provider { get; init; }

    /// <summary>
    /// User identifier assigned by your auth system.
    /// </summary>
    public required string UserId { get; init; }

    /// <summary>
    /// Optional canonical <c>prn_...</c> identifier already stored on your provider's <c>external_id</c> field.
    /// When prefixed with <c>prn_</c>, <c>Resolve</c> skips <c>/v1/principals/resolve</c> completely.
    /// </summary>
    public string? ExternalId { get; init; }

    /// <summary>
    /// Optional user email address used for deferred claim receipt verification when <see cref="EmailVerified"/> is <c>true</c>.
    /// </summary>
    public string? Email { get; init; }

    /// <summary>
    /// Whether your auth provider verified ownership of <see cref="Email"/>.
    /// </summary>
    public bool EmailVerified { get; init; }

    /// <summary>
    /// Optional active organization identifier carried through on the resolved session.
    /// </summary>
    public string? OrgId { get; init; }
}

/// <summary>
/// Verified anonymous session resolved locally from a Bearer JWT via cached JWKS.
/// </summary>
public sealed record AnonymousSession
{
    /// <summary>
    /// Session discriminator (<see cref="SessionKind.Anonymous"/>).
    /// </summary>
    public string Kind => SessionKind.Anonymous;

    /// <summary>
    /// Stable canonical principal identifier (<c>prn_...</c>).
    /// </summary>
    public required string PrincipalId { get; init; }

    /// <summary>
    /// Always <c>true</c> for anonymous sessions.
    /// </summary>
    public bool IsAnonymous => true;

    /// <summary>
    /// Server-controlled immutable context object embedded in the JWT (<c>ctx</c>).
    /// </summary>
    public required IReadOnlyDictionary<string, JsonElement> Context { get; init; }

    /// <summary>
    /// Token expiration Unix timestamp in seconds.
    /// </summary>
    public required long ExpiresAt { get; init; }

    /// <summary>
    /// Full verified anonymous JWT claims.
    /// </summary>
    public required AnonJwtClaims Claims { get; init; }
}

/// <summary>
/// Authenticated session resolved by pairing your existing auth user with its canonical AnonSession <see cref="PrincipalId"/>.
/// </summary>
public sealed record AuthenticatedSession
{
    /// <summary>
    /// Session discriminator (<see cref="SessionKind.Authenticated"/>).
    /// </summary>
    public string Kind => SessionKind.Authenticated;

    /// <summary>
    /// Canonical surviving principal identifier (<c>prn_...</c> when linked, or <see cref="UserId"/> when unlinked).
    /// </summary>
    public required string PrincipalId { get; init; }

    /// <summary>
    /// <c>true</c> when <see cref="PrincipalId"/> resolved to a linked AnonSession <c>prn_...</c> principal.
    /// </summary>
    public required bool PrincipalLinked { get; init; }

    /// <summary>
    /// Always <c>false</c> for authenticated sessions.
    /// </summary>
    public bool IsAnonymous => false;

    /// <summary>
    /// Provider slug supplied by your auth system.
    /// </summary>
    public required string Provider { get; init; }

    /// <summary>
    /// User identifier supplied by your auth system.
    /// </summary>
    public required string UserId { get; init; }

    /// <summary>
    /// Active organization identifier, if supplied.
    /// </summary>
    public string? OrgId { get; init; }

    /// <summary>
    /// User email address, if supplied.
    /// </summary>
    public string? Email { get; init; }
}

/// <summary>
/// Unified session returned by <see cref="AnonSessionServer.ResolveAsync"/> and <see cref="AnonSessionServer.ResolveHeadersAsync"/>.
/// Exactly one of <see cref="Anonymous"/> or <see cref="Authenticated"/> is non-null.
/// </summary>
public sealed record AppSession
{
    /// <summary>
    /// Session kind (<see cref="SessionKind.Anonymous"/> or <see cref="SessionKind.Authenticated"/>).
    /// </summary>
    public required string Kind { get; init; }

    /// <summary>
    /// Canonical surviving principal identifier for either session kind.
    /// </summary>
    public required string PrincipalId { get; init; }

    /// <summary>
    /// <c>true</c> when <see cref="Kind"/> is <see cref="SessionKind.Anonymous"/>.
    /// </summary>
    public required bool IsAnonymous { get; init; }

    /// <summary>
    /// Populated when <see cref="Kind"/> is <see cref="SessionKind.Anonymous"/>.
    /// </summary>
    public AnonymousSession? Anonymous { get; init; }

    /// <summary>
    /// Populated when <see cref="Kind"/> is <see cref="SessionKind.Authenticated"/>.
    /// </summary>
    public AuthenticatedSession? Authenticated { get; init; }
}

/// <summary>
/// Verified <c>principal.promoted</c> webhook event emitted when a new account adopts a guest principal.
/// </summary>
public sealed record PrincipalPromotedWebhookEvent
{
    /// <summary>
    /// Event type discriminator (<see cref="WebhookEventType.PrincipalPromoted"/>).
    /// </summary>
    public string Type => WebhookEventType.PrincipalPromoted;

    /// <summary>
    /// Unique delivery identifier from <c>X-AnonSession-Delivery</c> (<c>evt_...</c>), if present.
    /// </summary>
    public string? DeliveryId { get; init; }

    /// <summary>
    /// Canonical promoted principal identifier (<c>prn_...</c>).
    /// </summary>
    public required string PrincipalId { get; init; }

    /// <summary>
    /// Auth provider slug.
    /// </summary>
    public required string Provider { get; init; }

    /// <summary>
    /// Upstream provider user identifier.
    /// </summary>
    public required string UserId { get; init; }

    /// <summary>
    /// Parsed server-controlled JSON context attached to the promoted principal.
    /// </summary>
    public required IReadOnlyDictionary<string, JsonElement> Context { get; init; }

    /// <summary>
    /// <c>true</c> when the host app may persist <see cref="PrincipalId"/> to the provider's <c>external_id</c>.
    /// </summary>
    public required bool ShouldWriteExternalId { get; init; }

    /// <summary>
    /// Raw <see cref="ClaimOutcome"/> payload delivered by AnonSession.
    /// </summary>
    public required ClaimOutcome Raw { get; init; }
}

/// <summary>
/// Verified <c>principal.merged</c> webhook event emitted when a guest principal merges into an existing account.
/// </summary>
public sealed record PrincipalMergedWebhookEvent
{
    /// <summary>
    /// Event type discriminator (<see cref="WebhookEventType.PrincipalMerged"/>).
    /// </summary>
    public string Type => WebhookEventType.PrincipalMerged;

    /// <summary>
    /// Unique delivery identifier from <c>X-AnonSession-Delivery</c> (<c>evt_...</c>), if present.
    /// </summary>
    public string? DeliveryId { get; init; }

    /// <summary>
    /// Surviving canonical principal identifier (<c>prn_...</c>).
    /// </summary>
    public required string PrincipalId { get; init; }

    /// <summary>
    /// Guest principal identifier whose application rows should be re-parented (<c>prn_...</c>).
    /// </summary>
    public required string MergedFromPrincipalId { get; init; }

    /// <summary>
    /// Auth provider slug.
    /// </summary>
    public required string Provider { get; init; }

    /// <summary>
    /// Upstream provider user identifier.
    /// </summary>
    public required string UserId { get; init; }

    /// <summary>
    /// Parsed server-controlled JSON context attached to the merged guest principal.
    /// </summary>
    public required IReadOnlyDictionary<string, JsonElement> Context { get; init; }

    /// <summary>
    /// Raw <see cref="ClaimOutcome"/> payload delivered by AnonSession.
    /// </summary>
    public required ClaimOutcome Raw { get; init; }
}

/// <summary>
/// Verified <c>principal.expired</c> webhook event emitted when unclaimed anonymous principals pass their TTL.
/// </summary>
public sealed record PrincipalExpiredWebhookEvent
{
    /// <summary>
    /// Event type discriminator (<see cref="WebhookEventType.PrincipalExpired"/>).
    /// </summary>
    public string Type => WebhookEventType.PrincipalExpired;

    /// <summary>
    /// Unique delivery identifier from <c>X-AnonSession-Delivery</c> (<c>evt_...</c>), if present.
    /// </summary>
    public string? DeliveryId { get; init; }

    /// <summary>
    /// Expired anonymous principal identifiers (<c>prn_...</c>) eligible for application data cleanup.
    /// </summary>
    public required IReadOnlyList<string> PrincipalIds { get; init; }
}

/// <summary>
/// Unified verified webhook event returned by <see cref="Webhooks.VerifyWebhookRequest(IEnumerable{KeyValuePair{string, string}}, byte[], VerifyWebhookRequestOptions)"/>
/// and <see cref="Webhooks.HandleWebhookAsync(IEnumerable{KeyValuePair{string, string}}, byte[], VerifyWebhookRequestOptions, WebhookHandlers, CancellationToken)"/>.
/// Exactly one of <see cref="Promoted"/>, <see cref="Merged"/>, or <see cref="Expired"/> is non-null matching <see cref="Type"/>.
/// </summary>
public sealed record AnonSessionWebhookEvent
{
    /// <summary>
    /// Verified event type (<see cref="WebhookEventType.PrincipalPromoted"/>, <see cref="WebhookEventType.PrincipalMerged"/>, or <see cref="WebhookEventType.PrincipalExpired"/>).
    /// </summary>
    public required string Type { get; init; }

    /// <summary>
    /// Delivery identifier from <c>X-AnonSession-Delivery</c>, if present.
    /// </summary>
    public string? DeliveryId { get; init; }

    /// <summary>
    /// Populated when <see cref="Type"/> is <see cref="WebhookEventType.PrincipalPromoted"/>.
    /// </summary>
    public PrincipalPromotedWebhookEvent? Promoted { get; init; }

    /// <summary>
    /// Populated when <see cref="Type"/> is <see cref="WebhookEventType.PrincipalMerged"/>.
    /// </summary>
    public PrincipalMergedWebhookEvent? Merged { get; init; }

    /// <summary>
    /// Populated when <see cref="Type"/> is <see cref="WebhookEventType.PrincipalExpired"/>.
    /// </summary>
    public PrincipalExpiredWebhookEvent? Expired { get; init; }
}
