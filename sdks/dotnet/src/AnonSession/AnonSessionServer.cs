using System.Text.Json;

namespace AnonSession;

/// <summary>
/// Event payload passed to <see cref="AnonSessionServerOptions.OnPromote"/> when a new account adopts a guest principal.
/// </summary>
public sealed record PromoteHookEvent
{
    /// <summary>
    /// Canonical principal identifier promoted onto the new account (<c>prn_...</c>).
    /// </summary>
    public required string PrincipalId { get; init; }

    /// <summary>
    /// Auth provider slug supplied during the claim.
    /// </summary>
    public required string Provider { get; init; }

    /// <summary>
    /// User identifier in your auth system.
    /// </summary>
    public required string UserId { get; init; }

    /// <summary>
    /// Server-controlled JSON context originally attached to the anonymous principal.
    /// </summary>
    public required IReadOnlyDictionary<string, JsonElement> Context { get; init; }

    /// <summary>
    /// <c>true</c> when the host app may persist <see cref="PrincipalId"/> to the provider's <c>external_id</c>.
    /// </summary>
    public required bool ShouldWriteExternalId { get; init; }

    /// <summary>
    /// Full <see cref="ClaimOutcome"/> returned by AnonSession.
    /// </summary>
    public required ClaimOutcome Outcome { get; init; }
}

/// <summary>
/// Event payload passed to <see cref="AnonSessionServerOptions.OnMerge"/> when a guest merges into an existing account.
/// </summary>
public sealed record MergeHookEvent
{
    /// <summary>
    /// Guest principal identifier whose application rows should be re-parented (<c>prn_...</c>).
    /// </summary>
    public required string FromPrincipalId { get; init; }

    /// <summary>
    /// Existing account's canonical surviving principal identifier (<c>prn_...</c>).
    /// </summary>
    public required string ToPrincipalId { get; init; }

    /// <summary>
    /// Auth provider slug supplied during the claim.
    /// </summary>
    public required string Provider { get; init; }

    /// <summary>
    /// User identifier in your auth system.
    /// </summary>
    public required string UserId { get; init; }

    /// <summary>
    /// Server-controlled JSON context originally attached to the merged guest principal.
    /// </summary>
    public required IReadOnlyDictionary<string, JsonElement> Context { get; init; }

    /// <summary>
    /// Full <see cref="ClaimOutcome"/> returned by AnonSession.
    /// </summary>
    public required ClaimOutcome Outcome { get; init; }
}

/// <summary>
/// Configuration options for <see cref="AnonSessionServer"/>.
/// Plugs cleanly into ASP.NET Core, WorkOS, Clerk, Auth0, ASP.NET Identity, custom auth, or guest-only APIs.
/// </summary>
public sealed record AnonSessionServerOptions
{
    /// <summary>
    /// Base URL of the AnonSession API (default: <see cref="AnonHttpClient.DefaultBaseUrl"/>).
    /// </summary>
    public string? BaseUrl { get; init; }

    /// <summary>
    /// Project identifier (<c>prj_...</c>) used for JWKS discovery and JWT <c>aud</c> validation.
    /// </summary>
    public required string ProjectId { get; init; }

    /// <summary>
    /// Project secret key (<c>sk_...</c>) used for privileged server-side calls. Keep strictly on the server.
    /// </summary>
    public required string SecretKey { get; init; }

    /// <summary>
    /// Optional expected JWT <c>iss</c> claim override (default: <c>"{BaseUrl}/v1/projects/{ProjectId}"</c>).
    /// </summary>
    public string? ExpectedIssuer { get; init; }

    /// <summary>
    /// Optional default webhook signing secret (<c>whsec_...</c>) used by <see cref="AnonSessionServer.VerifyWebhook(IEnumerable{KeyValuePair{string, string}}, byte[], ServerWebhookOptions)"/>
    /// and <see cref="AnonSessionServer.HandleWebhookAsync(IEnumerable{KeyValuePair{string, string}}, byte[], WebhookHandlers, ServerWebhookOptions, CancellationToken)"/>.
    /// </summary>
    public string? WebhookSecret { get; init; }

    /// <summary>
    /// Optional hook invoked when a new account promotes an anonymous principal.
    /// </summary>
    public Func<PromoteHookEvent, CancellationToken, Task>? OnPromote { get; init; }

    /// <summary>
    /// Optional hook invoked when a guest merges into an existing account so application rows can be re-parented.
    /// </summary>
    public Func<MergeHookEvent, CancellationToken, Task>? OnMerge { get; init; }

    /// <summary>
    /// Whether to invoke <see cref="OnPromote"/> and <see cref="OnMerge"/> on idempotent claim replays
    /// (default: <c>true</c>, so transient database failures recover cleanly on retry).
    /// </summary>
    public bool RunHooksOnReplay { get; init; } = true;

    /// <summary>
    /// Optional caller-managed <see cref="HttpMessageHandler"/> used for outbound API and JWKS requests.
    /// Never disposed by <see cref="AnonSessionServer"/>.
    /// Accepting <see cref="HttpMessageHandler"/> (rather than an opaque <see cref="HttpClient"/>) lets the SDK
    /// enforce verifiable cookie isolation (<c>UseCookies = false</c>) and finite timeouts across visitors.
    /// Passing an <see cref="HttpClientHandler"/> or <see cref="SocketsHttpHandler"/> with <c>UseCookies = true</c>
    /// throws <see cref="ArgumentException"/>.
    /// </summary>
    public HttpMessageHandler? HttpMessageHandler { get; init; }

    /// <summary>
    /// Optional custom signature verification callback forwarded to the internal <see cref="JwksVerifier"/>.
    /// </summary>
    public VerifyAlgorithmDelegate? VerifyAlgorithm { get; init; }

    /// <summary>
    /// Optional <see cref="TimeProvider"/> for deterministic clock control in tests (defaults to <see cref="TimeProvider.System"/>).
    /// </summary>
    public TimeProvider? TimeProvider { get; init; }
}

/// <summary>
/// Options for server-side anonymous session minting via <see cref="AnonSessionServer.MintSessionAsync"/>.
/// </summary>
public sealed record ServerMintSessionOptions
{
    /// <summary>
    /// Refresh token transport mode (default: <see cref="SessionTransport.Bearer"/>).
    /// </summary>
    public string Transport { get; init; } = SessionTransport.Bearer;

    /// <summary>
    /// Trusted server-controlled context stamped into the signed JWT <c>ctx</c> claim (max 512 bytes serialized).
    /// </summary>
    public IReadOnlyDictionary<string, object?>? Context { get; init; }

    /// <summary>
    /// Optional deterministic deduplication key returning the same active principal across reconnects.
    /// </summary>
    public string? DedupeKey { get; init; }

    /// <summary>
    /// Optional session type (<see cref="SessionType.Human"/> or <see cref="SessionType.Agent"/>) recorded on the minted principal.
    /// </summary>
    public string? SessionType { get; init; }
}

/// <summary>
/// Pairs a server-minted <see cref="MintSessionResponse"/> with any <c>Set-Cookie</c> header to forward to the browser.
/// </summary>
public sealed record MintedSession
{
    /// <summary>
    /// Minted session credentials.
    /// </summary>
    public required MintSessionResponse Session { get; init; }

    /// <summary>
    /// <c>Set-Cookie</c> response header returned by AnonSession (for example in cookie transport), or <c>null</c>.
    /// </summary>
    public string? SetCookie { get; init; }
}

/// <summary>
/// Options for starting a Flow A redirect claim intent via <see cref="AnonSessionServer.StartRedirectClaimAsync"/>.
/// </summary>
public sealed record StartRedirectClaimOptions
{
    /// <summary>
    /// Explicit opaque refresh token override when not read from the <c>as_refresh</c> cookie.
    /// </summary>
    public string? RefreshToken { get; init; }
}

/// <summary>
/// Options for creating a Flow D deferred claim token via <see cref="AnonSessionServer.CreateDeferredClaimAsync"/>.
/// </summary>
public sealed record CreateDeferredClaimOptions
{
    /// <summary>
    /// Optional token lifetime in seconds (defaults to project TTL, typically 30 days).
    /// </summary>
    public long? TtlSeconds { get; init; }

    /// <summary>
    /// Optional expected email address enforced when the deferred receipt link is redeemed.
    /// </summary>
    public string? ExpectedEmail { get; init; }
}

/// <summary>
/// Options passed to <see cref="AnonSessionServer.ClaimAsync"/> across all four claim flows
/// (<c>redirect</c>, <c>embedded</c>, <c>handoff</c>, and <c>deferred</c>).
/// </summary>
public sealed record ClaimOptions
{
    /// <summary>
    /// Stable provider slug stored in <c>provider_links</c> (for example <c>"workos"</c>, <c>"clerk"</c>, or <c>"twitch"</c>).
    /// </summary>
    public required string Provider { get; init; }

    /// <summary>
    /// User identifier assigned by your auth system.
    /// </summary>
    public required string UserId { get; init; }

    /// <summary>
    /// Optional canonical <c>prn_...</c> identifier already stored on your provider's <c>external_id</c> field.
    /// </summary>
    public string? ExternalId { get; init; }

    /// <summary>
    /// Optional user email address (sent as <c>verified_email</c> on deferred claims only when <see cref="EmailVerified"/> is <c>true</c>).
    /// </summary>
    public string? Email { get; init; }

    /// <summary>
    /// Whether your auth provider verified ownership of <see cref="Email"/>.
    /// </summary>
    public bool EmailVerified { get; init; }

    /// <summary>
    /// Flow A (<c>redirect</c>): opaque OAuth <c>state</c> returned by <see cref="AnonSessionServer.StartRedirectClaimAsync"/>.
    /// </summary>
    public string? State { get; init; }

    /// <summary>
    /// Flow C (<c>handoff</c>): human-entered claim code (<c>XXXX-YYYY</c>) created by <see cref="AnonSessionClient.StartHandoffAsync"/>.
    /// </summary>
    public string? ClaimCode { get; init; }

    /// <summary>
    /// Flow D (<c>deferred</c>): one-time deferred claim token (<c>dct_...</c>) from <see cref="AnonSessionServer.CreateDeferredClaimAsync"/>.
    /// </summary>
    public string? DeferredToken { get; init; }

    /// <summary>
    /// Flow D (<c>deferred</c>): set <c>true</c> to bypass the <c>expected_email</c> guard on redemption.
    /// </summary>
    public bool SkipEmailCheck { get; init; }

    /// <summary>
    /// Flows A &amp; B (<c>redirect</c>, <c>embedded</c>): explicit opaque refresh token override when not read from the <c>as_refresh</c> cookie.
    /// </summary>
    public string? RefreshToken { get; init; }
}

/// <summary>
/// Normalized result returned by <see cref="AnonSessionServer.ClaimAsync"/>.
/// </summary>
public sealed record ClaimResult
{
    /// <summary>
    /// <see cref="ClaimOutcomeKind.Promoted"/> or <see cref="ClaimOutcomeKind.Merged"/>.
    /// </summary>
    public required string Outcome { get; init; }

    /// <summary>
    /// Canonical surviving principal identifier (<c>prn_...</c>).
    /// </summary>
    public required string PrincipalId { get; init; }

    /// <summary>
    /// Guest principal identifier whose rows should be re-parented when <see cref="Outcome"/> is <c>"merged"</c>, otherwise <c>null</c>.
    /// </summary>
    public string? MergedFromPrincipalId { get; init; }

    /// <summary>
    /// Auth provider slug.
    /// </summary>
    public required string Provider { get; init; }

    /// <summary>
    /// User identifier in your auth system.
    /// </summary>
    public required string UserId { get; init; }

    /// <summary>
    /// Parsed server-controlled JSON context originally attached to the claimed principal.
    /// </summary>
    public required IReadOnlyDictionary<string, JsonElement> Context { get; init; }

    /// <summary>
    /// <c>true</c> when the host app may persist <see cref="PrincipalId"/> to the provider's <c>external_id</c>.
    /// </summary>
    public required bool ShouldWriteExternalId { get; init; }

    /// <summary>
    /// <c>true</c> when this response is an idempotent replay of an already-completed claim.
    /// </summary>
    public required bool IdempotentReplay { get; init; }

    /// <summary>
    /// <c>Set-Cookie</c> header clearing <c>as_refresh</c> on browser redirect/embedded claims, or <c>null</c>.
    /// </summary>
    public string? ClearCookieHeader { get; init; }

    /// <summary>
    /// Raw API <see cref="ClaimOutcome"/> payload.
    /// </summary>
    public required ClaimOutcome Raw { get; init; }
}

/// <summary>
/// Optional overrides for <see cref="AnonSessionServer.VerifyWebhook(IEnumerable{KeyValuePair{string, string}}, byte[], ServerWebhookOptions)"/>
/// and <see cref="AnonSessionServer.HandleWebhookAsync(IEnumerable{KeyValuePair{string, string}}, byte[], WebhookHandlers, ServerWebhookOptions, CancellationToken)"/>.
/// </summary>
public sealed record ServerWebhookOptions
{
    /// <summary>
    /// Optional webhook secret override (defaults to <see cref="AnonSessionServerOptions.WebhookSecret"/>).
    /// </summary>
    public string? Secret { get; init; }

    /// <summary>
    /// Maximum allowed timestamp drift in seconds (default: <c>300</c>).
    /// </summary>
    public long ToleranceSeconds { get; init; } = 300;

    /// <summary>
    /// Optional current Unix timestamp override in seconds (primarily for deterministic tests).
    /// </summary>
    public long? NowSec { get; init; }
}

/// <summary>
/// Non-invasive, provider-agnostic server SDK for AnonSession.
/// Verifies anonymous JWTs locally with zero network hops, pairs with any auth library via <see cref="ResolveAsync"/> / <see cref="ResolveHeadersAsync"/>,
/// executes all four atomic claim flows via <see cref="ClaimAsync"/>, and verifies signed webhooks.
/// </summary>
public sealed class AnonSessionServer : IDisposable
{
    private static readonly TimeSpan LinkCacheTtl = TimeSpan.FromSeconds(60);

    private readonly AnonHttpClient _http;
    private readonly JwksVerifier _jwks;
    private readonly HttpClient? _ownedHttpClient;
    private readonly string? _webhookSecret;
    private readonly Func<PromoteHookEvent, CancellationToken, Task>? _onPromote;
    private readonly Func<MergeHookEvent, CancellationToken, Task>? _onMerge;
    private readonly bool _runHooksOnReplay;
    private readonly TimeProvider _timeProvider;

    private readonly object _cacheSync = new();
    private readonly Dictionary<string, (string PrincipalId, DateTimeOffset CachedAt)> _resolvedLinkCache =
        new(StringComparer.Ordinal);

    /// <summary>
    /// Creates a provider-agnostic <see cref="AnonSessionServer"/> bound to your project.
    /// </summary>
    /// <param name="options">Project ID, secret key, optional API URL, webhook secret, and promote/merge hooks.</param>
    public AnonSessionServer(AnonSessionServerOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(options.ProjectId);
        ArgumentNullException.ThrowIfNull(options.SecretKey);

        var baseUrl = (string.IsNullOrWhiteSpace(options.BaseUrl)
            ? AnonHttpClient.DefaultBaseUrl
            : options.BaseUrl).TrimEnd('/');
        var expectedIssuer = string.IsNullOrEmpty(options.ExpectedIssuer)
            ? $"{baseUrl}/v1/projects/{options.ProjectId}"
            : options.ExpectedIssuer;

        var sharedClient = AnonHttpClient.CreateIsolatedHttpClient(options.HttpMessageHandler);
        _ownedHttpClient = sharedClient;

        _timeProvider = options.TimeProvider ?? TimeProvider.System;
        _http = AnonHttpClient.CreateBorrowed(baseUrl, options.SecretKey, sharedClient);
        _jwks = new JwksVerifier(
            new JwksVerifierOptions
            {
                JwksUrl = $"{baseUrl}/v1/projects/{options.ProjectId}/.well-known/jwks.json",
                ExpectedIssuer = expectedIssuer,
                ExpectedAudience = options.ProjectId,
                VerifyAlgorithm = options.VerifyAlgorithm,
                TimeProvider = _timeProvider,
            },
            sharedClient,
            ownsHttpClient: false);

        _webhookSecret = options.WebhookSecret;
        _onPromote = options.OnPromote;
        _onMerge = options.OnMerge;
        _runHooksOnReplay = options.RunHooksOnReplay;
    }

    /// <summary>
    /// Verifies an anonymous Bearer JWT locally against the cached project JWKS, enforcing <c>anon == true</c>, <c>exp</c>, <c>iss</c>, and <c>aud</c>.
    /// </summary>
    /// <param name="token">Compact anonymous JWT string.</param>
    /// <param name="cancellationToken">Optional cancellation token.</param>
    /// <returns>Verified <see cref="AnonJwtClaims"/>.</returns>
    /// <exception cref="AnonSessionException">Thrown when the token is malformed, expired, not anonymous, or fails signature/claim checks.</exception>
    public Task<AnonJwtClaims> VerifyTokenAsync(string token, CancellationToken cancellationToken = default)
    {
        return _jwks.VerifyAnonTokenAsync(token, cancellationToken: cancellationToken);
    }

    /// <summary>
    /// Extracts and locally verifies an anonymous <c>Authorization: Bearer</c> JWT from incoming HTTP headers with zero upstream hops.
    /// </summary>
    /// <param name="headers">Incoming HTTP request headers.</param>
    /// <param name="cancellationToken">Optional cancellation token.</param>
    /// <returns>Verified <see cref="AnonymousSession"/>, or <c>null</c> when absent or invalid.</returns>
    public async Task<AnonymousSession?> VerifyHeadersAsync(
        IEnumerable<KeyValuePair<string, string>>? headers,
        CancellationToken cancellationToken = default)
    {
        var bearer = AnonHttpClient.ExtractBearer(headers);
        if (string.IsNullOrEmpty(bearer))
        {
            return null;
        }

        try
        {
            var claims = await VerifyTokenAsync(bearer, cancellationToken).ConfigureAwait(false);
            return new AnonymousSession
            {
                PrincipalId = claims.Sub,
                Context = claims.Ctx ?? new Dictionary<string, JsonElement>(StringComparer.Ordinal),
                ExpiresAt = claims.Exp,
                Claims = claims,
            };
        }
        catch (AnonSessionException)
        {
            return null;
        }
    }

    /// <summary>
    /// Extracts and locally verifies an anonymous <c>Authorization: Bearer</c> JWT from an <see cref="HttpRequestMessage"/>.
    /// </summary>
    /// <param name="request">Incoming HTTP request message.</param>
    /// <param name="cancellationToken">Optional cancellation token.</param>
    /// <returns>Verified <see cref="AnonymousSession"/>, or <c>null</c> when absent or invalid.</returns>
    public Task<AnonymousSession?> VerifyRequestAsync(
        HttpRequestMessage? request,
        CancellationToken cancellationToken = default)
    {
        if (request is null)
        {
            return Task.FromResult<AnonymousSession?>(null);
        }

        return VerifyHeadersAsync(AnonHttpClient.FlattenHeaders(request.Headers), cancellationToken);
    }

    /// <summary>
    /// Resolves a single canonical <see cref="AppSession"/> (<c>authenticated</c> or <c>anonymous</c>) by combining an optional
    /// authenticated user from your auth stack with local JWKS verification and the <c>provider_links</c> graph.
    /// Authenticated users always take precedence over anonymous tokens; a canonical <c>prn_...</c> <see cref="AuthenticatedUserInput.ExternalId"/>
    /// skips <c>/v1/principals/resolve</c> completely.
    /// </summary>
    /// <param name="headers">Incoming HTTP request headers.</param>
    /// <param name="authenticatedUser">Optional authenticated user resolved by your existing auth stack.</param>
    /// <param name="cancellationToken">Optional cancellation token.</param>
    /// <returns>Unified <see cref="AppSession"/>, or <c>null</c> when neither authenticated nor anonymous session is present.</returns>
    public async Task<AppSession?> ResolveHeadersAsync(
        IEnumerable<KeyValuePair<string, string>>? headers,
        AuthenticatedUserInput? authenticatedUser = null,
        CancellationToken cancellationToken = default)
    {
        if (authenticatedUser is not null &&
            string.Equals(
                AnonSessionPolicy.SelectSessionKind(hasProviderUser: true, hasValidAnonClaims: false),
                SessionKind.Authenticated,
                StringComparison.Ordinal))
        {
            var canonicalExt = AnonSessionPolicy.IsCanonicalPrincipalId(authenticatedUser.ExternalId)
                ? authenticatedUser.ExternalId
                : null;

            string? resolvedLink = null;
            if (canonicalExt is null)
            {
                resolvedLink = await ResolveCanonicalPrincipalIdAsync(
                        authenticatedUser.Provider,
                        authenticatedUser.UserId,
                        cancellationToken)
                    .ConfigureAwait(false);
            }

            var principalId = AnonSessionPolicy.ResolveAuthenticatedPrincipalId(
                canonicalExt,
                resolvedLink,
                authenticatedUser.UserId);

            var authSession = new AuthenticatedSession
            {
                PrincipalId = principalId,
                PrincipalLinked = canonicalExt is not null || !string.IsNullOrEmpty(resolvedLink),
                Provider = authenticatedUser.Provider,
                UserId = authenticatedUser.UserId,
                OrgId = authenticatedUser.OrgId,
                Email = authenticatedUser.Email,
            };

            return new AppSession
            {
                Kind = SessionKind.Authenticated,
                PrincipalId = principalId,
                IsAnonymous = false,
                Authenticated = authSession,
            };
        }

        var guest = await VerifyHeadersAsync(headers, cancellationToken).ConfigureAwait(false);
        if (guest is null)
        {
            return null;
        }

        return new AppSession
        {
            Kind = SessionKind.Anonymous,
            PrincipalId = guest.PrincipalId,
            IsAnonymous = true,
            Anonymous = guest,
        };
    }

    /// <summary>
    /// Resolves a single canonical <see cref="AppSession"/> from an <see cref="HttpRequestMessage"/> and optional authenticated user.
    /// </summary>
    /// <param name="request">Incoming HTTP request message.</param>
    /// <param name="authenticatedUser">Optional authenticated user resolved by your existing auth stack.</param>
    /// <param name="cancellationToken">Optional cancellation token.</param>
    /// <returns>Unified <see cref="AppSession"/>, or <c>null</c> when neither session is present.</returns>
    public Task<AppSession?> ResolveAsync(
        HttpRequestMessage? request,
        AuthenticatedUserInput? authenticatedUser = null,
        CancellationToken cancellationToken = default)
    {
        var headers = request is null ? null : AnonHttpClient.FlattenHeaders(request.Headers);
        return ResolveHeadersAsync(headers, authenticatedUser, cancellationToken);
    }

    /// <summary>
    /// Mints an anonymous session from a trusted backend using <c>sk_...</c> (bypasses Turnstile, PoW, and IP rate limits).
    /// </summary>
    /// <param name="options">Optional transport, server-controlled context, and deterministic deduplication key.</param>
    /// <param name="cancellationToken">Optional cancellation token.</param>
    /// <returns>Minted session credentials paired with any <c>Set-Cookie</c> header to forward to the browser.</returns>
    public async Task<MintedSession> MintSessionAsync(
        ServerMintSessionOptions? options = null,
        CancellationToken cancellationToken = default)
    {
        var transport = string.IsNullOrEmpty(options?.Transport)
            ? SessionTransport.Bearer
            : options.Transport;

        var body = new Dictionary<string, object?>
        {
            ["transport"] = transport,
        };

        if (!string.IsNullOrEmpty(options?.SessionType))
        {
            body["session_type"] = options.SessionType;
        }

        if (options?.Context is not null)
        {
            body["context_json"] = JsonSerializer.Serialize(options.Context, AnonHttpClient.JsonOptions);
        }

        if (!string.IsNullOrEmpty(options?.DedupeKey))
        {
            body["dedupe_key"] = options.DedupeKey;
        }

        var result = await _http.RequestAsync<MintSessionResponse>(
                HttpMethod.Post,
                "/v1/sessions",
                body,
                cancellationToken: cancellationToken)
            .ConfigureAwait(false);

        return new MintedSession
        {
            Session = result.Data,
            SetCookie = result.SetCookie,
        };
    }

    /// <summary>
    /// Shallow-merges server-controlled <c>context_json</c> stored on an active anonymous principal.
    /// </summary>
    /// <param name="principalId">Target anonymous principal identifier (<c>prn_...</c>).</param>
    /// <param name="context">JSON context patch to merge (max 512 bytes serialized result).</param>
    /// <param name="cancellationToken">Optional cancellation token.</param>
    /// <returns>Updated <see cref="PrincipalInfo"/> metadata.</returns>
    public async Task<PrincipalInfo> UpdateContextAsync(
        string principalId,
        IReadOnlyDictionary<string, object?> context,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(principalId);
        ArgumentNullException.ThrowIfNull(context);

        var body = new Dictionary<string, object?>
        {
            ["context_json"] = JsonSerializer.Serialize(context, AnonHttpClient.JsonOptions),
        };

        var result = await _http.RequestAsync<PrincipalInfo>(
                HttpMethod.Patch,
                $"/v1/principals/{Uri.EscapeDataString(principalId)}/context",
                body,
                cancellationToken: cancellationToken)
            .ConfigureAwait(false);

        return result.Data;
    }

    /// <summary>
    /// Fetches status, merge pointer, and metadata for a principal (<c>GET /v1/principals/:id</c>).
    /// </summary>
    /// <param name="principalId">Target principal identifier (<c>prn_...</c>).</param>
    /// <param name="cancellationToken">Optional cancellation token.</param>
    /// <returns>Principal record from AnonSession.</returns>
    public async Task<PrincipalInfo> GetPrincipalAsync(
        string principalId,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(principalId);

        var result = await _http.RequestAsync<PrincipalInfo>(
                HttpMethod.Get,
                $"/v1/principals/{Uri.EscapeDataString(principalId)}",
                cancellationToken: cancellationToken)
            .ConfigureAwait(false);

        return result.Data;
    }

    /// <summary>
    /// Revokes a principal and all of its active refresh-token families (<c>POST /v1/principals/:id/revoke</c>).
    /// </summary>
    /// <param name="principalId">Target principal identifier (<c>prn_...</c>).</param>
    /// <param name="cancellationToken">Optional cancellation token.</param>
    public Task RevokePrincipalAsync(string principalId, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(principalId);

        return _http.RequestNoContentAsync(
            HttpMethod.Post,
            $"/v1/principals/{Uri.EscapeDataString(principalId)}/revoke",
            cancellationToken: cancellationToken);
    }

    /// <summary>
    /// Resolves a <c>(provider, userId)</c> pair to its canonical AnonSession <c>principal_id</c> via <c>POST /v1/principals/resolve</c>.
    /// </summary>
    /// <param name="provider">Auth provider slug (for example <c>"workos"</c>, <c>"clerk"</c>, or <c>"twitch"</c>).</param>
    /// <param name="userId">User identifier in your auth system.</param>
    /// <param name="cancellationToken">Optional cancellation token.</param>
    /// <returns>Resolution result indicating whether a mapping exists and its canonical principal ID.</returns>
    public async Task<ResolveProviderResponse> ResolveProviderUserAsync(
        string provider,
        string userId,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(provider);
        ArgumentNullException.ThrowIfNull(userId);

        var body = new Dictionary<string, object?>
        {
            ["provider"] = provider,
            ["provider_user_id"] = userId,
        };

        var result = await _http.RequestAsync<ResolveProviderResponse>(
                HttpMethod.Post,
                "/v1/principals/resolve",
                body,
                cancellationToken: cancellationToken)
            .ConfigureAwait(false);

        return result.Data;
    }

    /// <summary>
    /// Starts a Flow A redirect claim intent bound to the visitor's anonymous session family and returns an opaque <c>state</c>.
    /// Never forwards unrelated incoming <c>Cookie</c> headers; extracts only <c>as_refresh</c> into JSON <c>refresh_token</c>.
    /// </summary>
    /// <param name="headers">Optional incoming HTTP headers carrying the <c>as_refresh</c> cookie.</param>
    /// <param name="options">Optional explicit refresh token override.</param>
    /// <param name="cancellationToken">Optional cancellation token.</param>
    /// <returns>Created redirect claim ticket and opaque OAuth <c>state</c> parameter.</returns>
    public async Task<RedirectClaimStarted> StartRedirectClaimAsync(
        IEnumerable<KeyValuePair<string, string>>? headers = null,
        StartRedirectClaimOptions? options = null,
        CancellationToken cancellationToken = default)
    {
        var refreshToken = !string.IsNullOrEmpty(options?.RefreshToken)
            ? options.RefreshToken
            : AnonHttpClient.ExtractCookie(headers, "as_refresh");

        var body = new Dictionary<string, object?>();
        if (!string.IsNullOrEmpty(refreshToken))
        {
            body["refresh_token"] = refreshToken;
        }

        var result = await _http.RequestAsync<RedirectClaimStarted>(
                HttpMethod.Post,
                "/v1/claims/redirect",
                body,
                cancellationToken: cancellationToken)
            .ConfigureAwait(false);

        return result.Data;
    }

    /// <summary>
    /// Creates a Flow D long-lived deferred claim token (<c>dct_...</c>) suitable for receipt emails or SMS links.
    /// </summary>
    /// <param name="principalId">Active anonymous principal identifier (<c>prn_...</c>).</param>
    /// <param name="options">Optional custom TTL and expected-email verification guard.</param>
    /// <param name="cancellationToken">Optional cancellation token.</param>
    /// <returns>Ticket identifier, one-time <c>deferred_token</c>, and expiry timestamp.</returns>
    public async Task<DeferredClaimCreated> CreateDeferredClaimAsync(
        string principalId,
        CreateDeferredClaimOptions? options = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(principalId);

        var body = new Dictionary<string, object?>
        {
            ["principal_id"] = principalId,
        };

        if (options?.TtlSeconds is > 0)
        {
            body["ttl_seconds"] = options.TtlSeconds.Value;
        }

        if (!string.IsNullOrEmpty(options?.ExpectedEmail))
        {
            body["expected_email"] = options.ExpectedEmail;
        }

        var result = await _http.RequestAsync<DeferredClaimCreated>(
                HttpMethod.Post,
                "/v1/claims/deferred",
                body,
                cancellationToken: cancellationToken)
            .ConfigureAwait(false);

        return result.Data;
    }

    /// <summary>
    /// Atomically claims an anonymous principal into your authenticated user account across all four claim flows
    /// (<c>redirect</c>, <c>embedded</c>, <c>handoff</c>, and <c>deferred</c>).
    /// Never forwards unrelated incoming <c>Cookie</c> headers; extracts only <c>as_refresh</c> into JSON <c>refresh_token</c>.
    /// </summary>
    /// <param name="options">Authenticated user details plus flow-specific claim proof.</param>
    /// <param name="headers">Optional incoming HTTP headers used to extract <c>as_refresh</c> on redirect/embedded flows.</param>
    /// <param name="cancellationToken">Optional cancellation token.</param>
    /// <returns>Normalized <see cref="ClaimResult"/> including outcome, canonical principal ID, parsed context, and clear-cookie header.</returns>
    public async Task<ClaimResult> ClaimAsync(
        ClaimOptions options,
        IEnumerable<KeyValuePair<string, string>>? headers = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(options.Provider);
        ArgumentNullException.ThrowIfNull(options.UserId);

        var refreshToken = !string.IsNullOrEmpty(options.RefreshToken)
            ? options.RefreshToken
            : AnonHttpClient.ExtractCookie(headers, "as_refresh");
        var providerHadExternalId = AnonSessionPolicy.IsCanonicalPrincipalId(options.ExternalId);

        var body = new Dictionary<string, object?>
        {
            ["provider"] = options.Provider,
            ["provider_user_id"] = options.UserId,
            ["provider_had_external_id"] = providerHadExternalId,
        };

        if (!string.IsNullOrEmpty(options.State))
        {
            body["mode"] = ClaimMode.Redirect;
            body["state"] = options.State;
            if (!string.IsNullOrEmpty(refreshToken))
            {
                body["refresh_token"] = refreshToken;
            }
        }
        else if (!string.IsNullOrEmpty(options.ClaimCode))
        {
            body["mode"] = ClaimMode.Handoff;
            body["claim_code"] = options.ClaimCode;
        }
        else if (!string.IsNullOrEmpty(options.DeferredToken))
        {
            body["mode"] = ClaimMode.Deferred;
            body["deferred_token"] = options.DeferredToken;
            body["skip_email_check"] = options.SkipEmailCheck;
            if (AnonSessionPolicy.CanSendVerifiedEmail(options.Email, options.EmailVerified))
            {
                body["verified_email"] = options.Email;
            }
        }
        else
        {
            body["mode"] = ClaimMode.Embedded;
            if (!string.IsNullOrEmpty(refreshToken))
            {
                body["refresh_token"] = refreshToken;
            }
        }

        var response = await _http.RequestAsync<ClaimOutcome>(
                HttpMethod.Post,
                "/v1/claims/complete",
                body,
                cancellationToken: cancellationToken)
            .ConfigureAwait(false);

        var outcome = response.Data;
        var parsedContext = Webhooks.ParseContextJson(outcome.ContextJson);

        lock (_cacheSync)
        {
            _resolvedLinkCache[$"{options.Provider}:{options.UserId}"] =
                (outcome.PrincipalId, _timeProvider.GetUtcNow());
        }

        if (!outcome.IdempotentReplay || _runHooksOnReplay)
        {
            if (string.Equals(outcome.Outcome, ClaimOutcomeKind.Promoted, StringComparison.Ordinal) &&
                _onPromote is not null)
            {
                await _onPromote(
                        new PromoteHookEvent
                        {
                            PrincipalId = outcome.PrincipalId,
                            Provider = options.Provider,
                            UserId = options.UserId,
                            Context = parsedContext,
                            ShouldWriteExternalId = outcome.ShouldWriteExternalId,
                            Outcome = outcome,
                        },
                        cancellationToken)
                    .ConfigureAwait(false);
            }
            else if (string.Equals(outcome.Outcome, ClaimOutcomeKind.Merged, StringComparison.Ordinal) &&
                     !string.IsNullOrEmpty(outcome.MergedFromPrincipalId) &&
                     _onMerge is not null)
            {
                await _onMerge(
                        new MergeHookEvent
                        {
                            FromPrincipalId = outcome.MergedFromPrincipalId,
                            ToPrincipalId = outcome.PrincipalId,
                            Provider = options.Provider,
                            UserId = options.UserId,
                            Context = parsedContext,
                            Outcome = outcome,
                        },
                        cancellationToken)
                    .ConfigureAwait(false);
            }
        }

        return new ClaimResult
        {
            Outcome = outcome.Outcome,
            PrincipalId = outcome.PrincipalId,
            MergedFromPrincipalId = outcome.MergedFromPrincipalId,
            Provider = outcome.Provider,
            UserId = outcome.ProviderUserId,
            Context = parsedContext,
            ShouldWriteExternalId = outcome.ShouldWriteExternalId,
            IdempotentReplay = outcome.IdempotentReplay,
            ClearCookieHeader = response.SetCookie,
            Raw = outcome,
        };
    }

    /// <summary>
    /// Verifies an incoming webhook request using the configured <see cref="AnonSessionServerOptions.WebhookSecret"/> (or <paramref name="options"/> override).
    /// </summary>
    /// <param name="headers">Incoming HTTP request headers.</param>
    /// <param name="rawBody">Exact raw request body bytes received over the wire.</param>
    /// <param name="options">Optional secret and replay-window overrides.</param>
    /// <returns>Verified <see cref="AnonSessionWebhookEvent"/>.</returns>
    public AnonSessionWebhookEvent VerifyWebhook(
        IEnumerable<KeyValuePair<string, string>> headers,
        byte[] rawBody,
        ServerWebhookOptions? options = null)
    {
        var secret = ResolveWebhookSecret(options);
        return Webhooks.VerifyWebhookRequest(headers, rawBody, new VerifyWebhookRequestOptions
        {
            Secret = secret,
            ToleranceSeconds = options?.ToleranceSeconds ?? 300,
            NowSec = options?.NowSec,
        });
    }

    /// <summary>
    /// Verifies an incoming webhook request using the configured <see cref="AnonSessionServerOptions.WebhookSecret"/> (or <paramref name="options"/> override).
    /// </summary>
    /// <param name="headers">Incoming HTTP request headers.</param>
    /// <param name="rawBody">Exact raw UTF-8 request body string received over the wire.</param>
    /// <param name="options">Optional secret and replay-window overrides.</param>
    /// <returns>Verified <see cref="AnonSessionWebhookEvent"/>.</returns>
    public AnonSessionWebhookEvent VerifyWebhook(
        IEnumerable<KeyValuePair<string, string>> headers,
        string rawBody,
        ServerWebhookOptions? options = null)
    {
        var secret = ResolveWebhookSecret(options);
        return Webhooks.VerifyWebhookRequest(headers, rawBody, new VerifyWebhookRequestOptions
        {
            Secret = secret,
            ToleranceSeconds = options?.ToleranceSeconds ?? 300,
            NowSec = options?.NowSec,
        });
    }

    /// <summary>
    /// Verifies an incoming webhook request and dispatches it to typed <see cref="WebhookHandlers"/>.
    /// </summary>
    /// <param name="headers">Incoming HTTP request headers.</param>
    /// <param name="rawBody">Exact raw request body bytes received over the wire.</param>
    /// <param name="handlers">Typed event handler callbacks.</param>
    /// <param name="options">Optional secret and replay-window overrides.</param>
    /// <param name="cancellationToken">Optional cancellation token passed to callbacks.</param>
    /// <returns>Verified <see cref="AnonSessionWebhookEvent"/> after handlers finish.</returns>
    public Task<AnonSessionWebhookEvent> HandleWebhookAsync(
        IEnumerable<KeyValuePair<string, string>> headers,
        byte[] rawBody,
        WebhookHandlers handlers,
        ServerWebhookOptions? options = null,
        CancellationToken cancellationToken = default)
    {
        var secret = ResolveWebhookSecret(options);
        return Webhooks.HandleWebhookAsync(
            headers,
            rawBody,
            new VerifyWebhookRequestOptions
            {
                Secret = secret,
                ToleranceSeconds = options?.ToleranceSeconds ?? 300,
                NowSec = options?.NowSec,
            },
            handlers,
            cancellationToken);
    }

    /// <summary>
    /// Verifies an incoming webhook request and dispatches it to typed <see cref="WebhookHandlers"/>.
    /// </summary>
    /// <param name="headers">Incoming HTTP request headers.</param>
    /// <param name="rawBody">Exact raw UTF-8 request body string received over the wire.</param>
    /// <param name="handlers">Typed event handler callbacks.</param>
    /// <param name="options">Optional secret and replay-window overrides.</param>
    /// <param name="cancellationToken">Optional cancellation token passed to callbacks.</param>
    /// <returns>Verified <see cref="AnonSessionWebhookEvent"/> after handlers finish.</returns>
    public Task<AnonSessionWebhookEvent> HandleWebhookAsync(
        IEnumerable<KeyValuePair<string, string>> headers,
        string rawBody,
        WebhookHandlers handlers,
        ServerWebhookOptions? options = null,
        CancellationToken cancellationToken = default)
    {
        var secret = ResolveWebhookSecret(options);
        return Webhooks.HandleWebhookAsync(
            headers,
            rawBody,
            new VerifyWebhookRequestOptions
            {
                Secret = secret,
                ToleranceSeconds = options?.ToleranceSeconds ?? 300,
                NowSec = options?.NowSec,
            },
            handlers,
            cancellationToken);
    }

    private string ResolveWebhookSecret(ServerWebhookOptions? options)
    {
        var secret = !string.IsNullOrEmpty(options?.Secret) ? options.Secret : _webhookSecret;
        if (string.IsNullOrEmpty(secret))
        {
            throw new AnonSessionException(
                500,
                "missing_webhook_secret",
                "Set WebhookSecret in AnonSessionServerOptions or pass ServerWebhookOptions.Secret");
        }

        return secret;
    }

    private async Task<string?> ResolveCanonicalPrincipalIdAsync(
        string provider,
        string userId,
        CancellationToken cancellationToken)
    {
        var cacheKey = $"{provider}:{userId}";
        (string PrincipalId, DateTimeOffset CachedAt) hit;
        bool hasHit;

        lock (_cacheSync)
        {
            hasHit = _resolvedLinkCache.TryGetValue(cacheKey, out hit);
        }

        if (hasHit && (_timeProvider.GetUtcNow() - hit.CachedAt) < LinkCacheTtl)
        {
            return hit.PrincipalId;
        }

        try
        {
            var res = await ResolveProviderUserAsync(provider, userId, cancellationToken)
                .ConfigureAwait(false);
            if (res.Found && !string.IsNullOrEmpty(res.PrincipalId))
            {
                lock (_cacheSync)
                {
                    _resolvedLinkCache[cacheKey] = (res.PrincipalId, _timeProvider.GetUtcNow());
                }

                return res.PrincipalId;
            }

            return null;
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            if (hasHit)
            {
                return hit.PrincipalId;
            }

            throw;
        }
    }

    /// <summary>
    /// Disposes internally created HTTP resources. Caller-provided <see cref="HttpMessageHandler"/> instances are never disposed.
    /// </summary>
    public void Dispose()
    {
        _jwks.Dispose();
        _http.Dispose();
        _ownedHttpClient?.Dispose();
    }
}
