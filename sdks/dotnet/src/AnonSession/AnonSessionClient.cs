using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace AnonSession;

/// <summary>
/// Thread-safe persistence adapter for opaque refresh tokens when <see cref="AnonSessionClientOptions.Transport"/> is <see cref="SessionTransport.Bearer"/>.
/// </summary>
public interface ITokenStorage
{
    /// <summary>
    /// Reads a stored value by key.
    /// </summary>
    /// <param name="key">Storage key name.</param>
    /// <param name="cancellationToken">Optional cancellation token.</param>
    /// <returns>The stored value, or <c>null</c> when absent.</returns>
    ValueTask<string?> GetItemAsync(string key, CancellationToken cancellationToken = default);

    /// <summary>
    /// Persists a string value under <paramref name="key"/>.
    /// </summary>
    /// <param name="key">Storage key name.</param>
    /// <param name="value">Value to store.</param>
    /// <param name="cancellationToken">Optional cancellation token.</param>
    ValueTask SetItemAsync(string key, string value, CancellationToken cancellationToken = default);

    /// <summary>
    /// Removes any stored value under <paramref name="key"/>.
    /// </summary>
    /// <param name="key">Storage key name.</param>
    /// <param name="cancellationToken">Optional cancellation token.</param>
    ValueTask RemoveItemAsync(string key, CancellationToken cancellationToken = default);
}

/// <summary>
/// Default thread-safe in-memory <see cref="ITokenStorage"/> implementation.
/// </summary>
public sealed class MemoryTokenStorage : ITokenStorage
{
    private readonly ConcurrentDictionary<string, string> _items = new(StringComparer.Ordinal);

    /// <inheritdoc />
    public ValueTask<string?> GetItemAsync(string key, CancellationToken cancellationToken = default)
    {
        return ValueTask.FromResult(_items.TryGetValue(key, out var value) ? value : null);
    }

    /// <inheritdoc />
    public ValueTask SetItemAsync(string key, string value, CancellationToken cancellationToken = default)
    {
        _items[key] = value;
        return ValueTask.CompletedTask;
    }

    /// <inheritdoc />
    public ValueTask RemoveItemAsync(string key, CancellationToken cancellationToken = default)
    {
        _items.TryRemove(key, out _);
        return ValueTask.CompletedTask;
    }
}

/// <summary>
/// Configuration options for <see cref="AnonSessionClient"/>.
/// </summary>
public sealed record AnonSessionClientOptions
{
    /// <summary>
    /// Base URL of the AnonSession API (default: <see cref="AnonHttpClient.DefaultBaseUrl"/>).
    /// </summary>
    public string? BaseUrl { get; init; }

    /// <summary>
    /// Project publishable key (<c>pk_...</c>).
    /// </summary>
    public required string PublishableKey { get; init; }

    /// <summary>
    /// Refresh token transport mode (default: <see cref="SessionTransport.Bearer"/>).
    /// </summary>
    public string Transport { get; init; } = SessionTransport.Bearer;

    /// <summary>
    /// Optional session type (<see cref="SessionType.Human"/> or <see cref="SessionType.Agent"/>) sent on <c>POST /v1/sessions</c>.
    /// </summary>
    public string? SessionType { get; init; }

    /// <summary>
    /// Persistence backend used when <see cref="Transport"/> is <see cref="SessionTransport.Bearer"/> (defaults to <see cref="MemoryTokenStorage"/>).
    /// </summary>
    public ITokenStorage? Storage { get; init; }

    /// <summary>
    /// Storage key name used for the opaque refresh token (default: <c>"anonsession.refresh_token"</c>).
    /// </summary>
    public string StorageKey { get; init; } = "anonsession.refresh_token";

    /// <summary>
    /// Refresh access tokens this many seconds before expiry (default: <c>45</c>).
    /// </summary>
    public long RefreshLeewaySeconds { get; init; } = 45;

    /// <summary>
    /// Optional Cloudflare Turnstile token provider callback when project <c>abuse_mode</c> is <c>turnstile</c> or <c>challenge</c>.
    /// </summary>
    public Func<CancellationToken, Task<string?>>? GetTurnstileToken { get; init; }

    /// <summary>
    /// Automatically request and solve <c>POST /v1/challenges/pow</c> when <c>POST /v1/sessions</c> returns
    /// <c>403 pow_required</c> or <c>403 challenge_required</c> (default: <c>true</c>).
    /// </summary>
    public bool AutoPow { get; init; } = true;

    /// <summary>
    /// Optional host-backend proxy URL (for example <c>"https://app.example.com/api/anon/session"</c>)
    /// that mints sessions server-side with <c>sk_...</c> and returns a <see cref="MintSessionResponse"/> JSON body.
    /// </summary>
    public string? MintEndpoint { get; init; }

    /// <summary>
    /// Optional caller-managed <see cref="HttpMessageHandler"/>. Never disposed by <see cref="AnonSessionClient"/>.
    /// Accepting <see cref="HttpMessageHandler"/> enforces verifiable cookie isolation (<c>UseCookies = false</c>)
    /// so automatic handler cookie jars cannot bypass generation checks or survive <see cref="AnonSessionClient.ResetAsync"/>.
    /// Passing an <see cref="HttpClientHandler"/> or <see cref="SocketsHttpHandler"/> with <c>UseCookies = true</c>
    /// throws <see cref="ArgumentException"/>.
    /// </summary>
    public HttpMessageHandler? HttpMessageHandler { get; init; }

    /// <summary>
    /// Optional <see cref="TimeProvider"/> for deterministic clock control in tests (defaults to <see cref="TimeProvider.System"/>).
    /// </summary>
    public TimeProvider? TimeProvider { get; init; }
}

/// <summary>
/// Active PKCE cross-context handoff returned by <see cref="AnonSessionClient.StartHandoffAsync"/>.
/// </summary>
public sealed record ActiveHandoff
{
    /// <summary>
    /// Handoff ticket identifier (<c>clm_...</c>).
    /// </summary>
    public required string HandoffId { get; init; }

    /// <summary>
    /// Human-enterable claim code (<c>XXXX-YYYY</c>) displayed or passed to the browser claim URL.
    /// </summary>
    public required string ClaimCode { get; init; }

    /// <summary>
    /// High-entropy client-side PKCE secret retained locally for polling <c>/v1/claims/handoff/poll</c>.
    /// </summary>
    public required string HandoffSecret { get; init; }

    /// <summary>
    /// Handoff expiry Unix timestamp in seconds.
    /// </summary>
    public required long ExpiresAt { get; init; }
}

/// <summary>
/// Active anonymous session credentials returned by <see cref="AnonSessionClient.EnsureSessionAsync"/>.
/// </summary>
public sealed record ActiveAnonSession
{
    /// <summary>
    /// Stable canonical principal identifier (<c>prn_...</c>).
    /// </summary>
    public required string PrincipalId { get; init; }

    /// <summary>
    /// Short-lived signed Bearer JWT.
    /// </summary>
    public required string AccessToken { get; init; }

    /// <summary>
    /// Access token expiry Unix timestamp in seconds.
    /// </summary>
    public required long ExpiresAt { get; init; }
}

/// <summary>
/// Options for <see cref="AnonSessionClient.WaitForHandoffAsync"/>.
/// </summary>
public sealed record WaitForHandoffOptions
{
    /// <summary>
    /// Polling interval between handoff status requests (default: 1500 milliseconds).
    /// </summary>
    public TimeSpan Interval { get; init; } = TimeSpan.FromMilliseconds(1500);
}

/// <summary>
/// Thread-safe CLI, desktop, worker, mobile, and autonomous-agent client for AnonSession.
/// Coalesces concurrent refreshes, guards against generation races across <see cref="ResetAsync"/> / <see cref="RevokeAsync"/> / <see cref="HydrateAsync"/>,
/// preserves visitor identities across transient failures, solves SHA-256 Proof-of-Work challenges, and supports PKCE human claim handoffs.
/// </summary>
public sealed class AnonSessionClient : IDisposable
{
    private readonly AnonHttpClient _http;
    private readonly string _transport;
    private readonly string? _sessionType;
    private readonly ITokenStorage _storage;
    private readonly string _storageKey;
    private readonly long _refreshLeewaySeconds;
    private readonly Func<CancellationToken, Task<string?>>? _getTurnstileToken;
    private readonly bool _autoPow;
    private readonly string? _mintEndpoint;
    private readonly TimeProvider _timeProvider;

    private readonly SemaphoreSlim _lifecycleLock = new(1, 1);
    private readonly object _sync = new();
    private string? _principalId;
    private string? _accessToken;
    private long _expiresAt;
    private bool _claimed;
    private ClaimOutcome? _claimOutcome;
    private ulong _generation;
    private Dictionary<string, ulong> _handoffGenerations = new(StringComparer.Ordinal);
    private Task<ActiveAnonSession>? _inflightSession;
    private string? _refreshCookie;

    /// <summary>
    /// Creates a configured <see cref="AnonSessionClient"/> instance.
    /// </summary>
    /// <param name="options">Connection, transport, storage, Turnstile, PoW, and proxy options.</param>
    public AnonSessionClient(AnonSessionClientOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(options.PublishableKey);

        _transport = string.IsNullOrEmpty(options.Transport) ? SessionTransport.Bearer : options.Transport;
        _sessionType = string.IsNullOrEmpty(options.SessionType) ? null : options.SessionType;
        _http = new AnonHttpClient(
            options.BaseUrl,
            options.PublishableKey,
            options.HttpMessageHandler);
        _storage = options.Storage ?? new MemoryTokenStorage();
        _storageKey = string.IsNullOrEmpty(options.StorageKey)
            ? "anonsession.refresh_token"
            : options.StorageKey;
        _refreshLeewaySeconds = options.RefreshLeewaySeconds;
        _getTurnstileToken = options.GetTurnstileToken;
        _autoPow = options.AutoPow;
        _mintEndpoint = options.MintEndpoint;
        _timeProvider = options.TimeProvider ?? TimeProvider.System;
    }

    /// <summary>
    /// Currently active or claimed canonical principal identifier (<c>prn_...</c>), or <c>null</c> if no session is loaded.
    /// </summary>
    public string? PrincipalId
    {
        get
        {
            lock (_sync)
            {
                return _principalId;
            }
        }
    }

    /// <summary>
    /// <c>true</c> once this client's anonymous session has transitioned to a terminal claimed state via handoff redemption.
    /// </summary>
    public bool IsClaimed
    {
        get
        {
            lock (_sync)
            {
                return _claimed;
            }
        }
    }

    /// <summary>
    /// Completed <see cref="ClaimOutcome"/> if this client's session was redeemed via handoff, otherwise <c>null</c>.
    /// </summary>
    public ClaimOutcome? ClaimOutcome
    {
        get
        {
            lock (_sync)
            {
                return _claimOutcome;
            }
        }
    }

    /// <summary>
    /// Clears all local in-memory, cookie, and persisted credentials (including terminal claimed state)
    /// so a fresh anonymous session may be started explicitly.
    /// </summary>
    /// <param name="cancellationToken">Optional cancellation token.</param>
    public async Task ResetAsync(CancellationToken cancellationToken = default)
    {
        await _lifecycleLock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            lock (_sync)
            {
                _generation++;
                _handoffGenerations = new Dictionary<string, ulong>(StringComparer.Ordinal);
                _principalId = null;
                _accessToken = null;
                _expiresAt = 0;
                _claimed = false;
                _claimOutcome = null;
                _inflightSession = null;
                _refreshCookie = null;
            }

            if (IsBearerTransport)
            {
                await _storage.RemoveItemAsync(_storageKey, cancellationToken).ConfigureAwait(false);
            }
        }
        finally
        {
            _lifecycleLock.Release();
        }
    }

    /// <summary>
    /// Requests a stateless SHA-256 Proof-of-Work challenge for this project (<c>POST /v1/challenges/pow</c>).
    /// </summary>
    /// <param name="cancellationToken">Optional cancellation token.</param>
    /// <returns>Signed challenge string, required leading-zero-bit difficulty, algorithm, and expiry.</returns>
    /// <exception cref="AnonSessionException">Thrown when the API rejects the publishable key or origin.</exception>
    public async Task<PowChallengeResponse> RequestPowChallengeAsync(CancellationToken cancellationToken = default)
    {
        var result = await _http.RequestAsync<PowChallengeResponse>(
                HttpMethod.Post,
                "/v1/challenges/pow",
                cancellationToken: cancellationToken)
            .ConfigureAwait(false);
        return result.Data;
    }

    /// <summary>
    /// Hydrates the client with an externally minted or refreshed session.
    /// Always increments the session generation, clears pending handoff bindings, and detaches any in-flight acquisition.
    /// When <paramref name="refreshToken"/> is omitted in bearer mode, removes any stored refresh token unless this client
    /// already holds the exact same non-empty <paramref name="principalId"/> in memory.
    /// </summary>
    /// <param name="principalId">Canonical principal identifier (<c>prn_...</c>).</param>
    /// <param name="accessToken">Signed Bearer access JWT.</param>
    /// <param name="refreshToken">Optional rotating opaque refresh token (<c>asr_...</c>).</param>
    /// <param name="expiresAt">Access token expiry Unix timestamp in seconds.</param>
    /// <param name="cancellationToken">Optional cancellation token.</param>
    public async Task HydrateAsync(
        string principalId,
        string accessToken,
        string? refreshToken,
        long expiresAt,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(principalId);
        ArgumentNullException.ThrowIfNull(accessToken);

        await _lifecycleLock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            bool samePrincipal;
            lock (_sync)
            {
                samePrincipal = !string.IsNullOrEmpty(_principalId) &&
                                string.Equals(_principalId, principalId, StringComparison.Ordinal);

                _generation++;
                _handoffGenerations = new Dictionary<string, ulong>(StringComparer.Ordinal);
                _inflightSession = null;
                _principalId = principalId;
                _accessToken = accessToken;
                _expiresAt = expiresAt;
                _claimed = false;
                _claimOutcome = null;

                if (!IsBearerTransport && !samePrincipal)
                {
                    _refreshCookie = null;
                }
            }

            if (IsBearerTransport)
            {
                if (!string.IsNullOrEmpty(refreshToken))
                {
                    await _storage.SetItemAsync(_storageKey, refreshToken, cancellationToken).ConfigureAwait(false);
                }
                else if (!samePrincipal)
                {
                    await _storage.RemoveItemAsync(_storageKey, cancellationToken).ConfigureAwait(false);
                }
            }
        }
        finally
        {
            _lifecycleLock.Release();
        }
    }

    /// <summary>
    /// Ensures an active anonymous session exists, coalescing concurrent calls and refreshing or minting as needed.
    /// Only falls through from refresh to mint on definitive <c>401</c> refresh-token authentication errors;
    /// transient <c>5xx</c>, <c>429</c>, and network failures are rethrown so visitor identities are never silently replaced.
    /// </summary>
    /// <param name="cancellationToken">Optional cancellation token.</param>
    /// <returns>Active principal identifier, Bearer access JWT, and expiry timestamp.</returns>
    /// <exception cref="AnonSessionException">Thrown when the session is already claimed, refresh encounters a transient error, or minting fails.</exception>
    public Task<ActiveAnonSession> EnsureSessionAsync(CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();

        Task<ActiveAnonSession> flight;
        TaskCompletionSource<ActiveAnonSession>? ownedTcs = null;
        ulong startGen = 0;
        lock (_sync)
        {
            if (_claimed)
            {
                throw CreateClaimedException();
            }

            var nowSec = _timeProvider.GetUtcNow().ToUnixTimeSeconds();
            if (!AnonSessionPolicy.ShouldRefreshAccessToken(
                    !string.IsNullOrEmpty(_accessToken) && !string.IsNullOrEmpty(_principalId),
                    _expiresAt,
                    nowSec,
                    _refreshLeewaySeconds))
            {
                return Task.FromResult(new ActiveAnonSession
                {
                    PrincipalId = _principalId!,
                    AccessToken = _accessToken!,
                    ExpiresAt = _expiresAt,
                });
            }

            if (_inflightSession is not null)
            {
                flight = _inflightSession;
            }
            else
            {
                startGen = _generation;
                ownedTcs = new TaskCompletionSource<ActiveAnonSession>(TaskCreationOptions.RunContinuationsAsynchronously);
                flight = ownedTcs.Task;
                _inflightSession = flight;
                _ = flight.ContinueWith(
                    static t => _ = t.Exception,
                    CancellationToken.None,
                    TaskContinuationOptions.OnlyOnFaulted | TaskContinuationOptions.ExecuteSynchronously,
                    TaskScheduler.Default);
            }
        }

        if (ownedTcs is not null)
        {
            _ = RunAcquireFlightAsync(startGen, ownedTcs);
        }

        return flight.WaitAsync(cancellationToken);
    }

    /// <summary>
    /// Returns a valid short-lived Bearer JWT, coalescing concurrent refresh calls into a single network request.
    /// </summary>
    /// <param name="cancellationToken">Optional cancellation token.</param>
    /// <returns>Signed Bearer access JWT string.</returns>
    public async Task<string> GetAccessTokenAsync(CancellationToken cancellationToken = default)
    {
        var session = await EnsureSessionAsync(cancellationToken).ConfigureAwait(false);
        return session.AccessToken;
    }

    /// <summary>
    /// Rotates the opaque refresh token and updates the cached Bearer JWT.
    /// </summary>
    /// <param name="cancellationToken">Optional cancellation token.</param>
    /// <returns>Freshly rotated session payload from <c>POST /v1/sessions/refresh</c>.</returns>
    public Task<RefreshSessionResponse> RefreshAsync(CancellationToken cancellationToken = default)
    {
        ulong startGen;
        lock (_sync)
        {
            if (_claimed)
            {
                throw CreateClaimedException();
            }

            startGen = _generation;
        }

        return RefreshForGenerationAsync(startGen, cancellationToken);
    }

    /// <summary>
    /// Revokes the active anonymous refresh-token family on the server and clears local credentials and cookie state.
    /// </summary>
    /// <param name="cancellationToken">Optional cancellation token.</param>
    public async Task RevokeAsync(CancellationToken cancellationToken = default)
    {
        var body = new Dictionary<string, object?>();
        IEnumerable<KeyValuePair<string, string>>? cookieHeaders = null;

        await _lifecycleLock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            if (IsBearerTransport)
            {
                var rt = await _storage.GetItemAsync(_storageKey, cancellationToken).ConfigureAwait(false);
                if (!string.IsNullOrEmpty(rt))
                {
                    body["refresh_token"] = rt;
                }
            }

            lock (_sync)
            {
                if (!IsBearerTransport)
                {
                    cookieHeaders = GetCookieHeadersLocked();
                }

                _generation++;
                _handoffGenerations = new Dictionary<string, ulong>(StringComparer.Ordinal);
                _principalId = null;
                _accessToken = null;
                _expiresAt = 0;
                _inflightSession = null;
                _refreshCookie = null;
            }

            if (IsBearerTransport)
            {
                await _storage.RemoveItemAsync(_storageKey, CancellationToken.None).ConfigureAwait(false);
            }
        }
        finally
        {
            _lifecycleLock.Release();
        }

        await _http.RequestNoContentAsync(
                HttpMethod.Post,
                "/v1/sessions/revoke",
                body,
                extraHeaders: cookieHeaders,
                cancellationToken: cancellationToken)
            .ConfigureAwait(false);
    }

    /// <summary>
    /// Starts a same-browser OAuth redirect upgrade intent bound to the current anonymous session.
    /// </summary>
    /// <param name="cancellationToken">Optional cancellation token.</param>
    /// <returns>Redirect claim ticket and opaque OAuth <c>state</c> parameter.</returns>
    public async Task<RedirectClaimStarted> StartRedirectUpgradeAsync(CancellationToken cancellationToken = default)
    {
        await EnsureSessionAsync(cancellationToken).ConfigureAwait(false);

        var body = new Dictionary<string, object?>();
        IEnumerable<KeyValuePair<string, string>>? cookieHeaders = null;

        await _lifecycleLock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            lock (_sync)
            {
                if (_claimed)
                {
                    throw CreateClaimedException();
                }

                cookieHeaders = GetCookieHeadersLocked();
            }

            if (IsBearerTransport)
            {
                var rt = await _storage.GetItemAsync(_storageKey, cancellationToken).ConfigureAwait(false);
                if (!string.IsNullOrEmpty(rt))
                {
                    body["refresh_token"] = rt;
                }
            }
        }
        finally
        {
            _lifecycleLock.Release();
        }

        var result = await _http.RequestAsync<RedirectClaimStarted>(
                HttpMethod.Post,
                "/v1/claims/redirect",
                body,
                extraHeaders: cookieHeaders,
                cancellationToken: cancellationToken)
            .ConfigureAwait(false);
        return result.Data;
    }

    /// <summary>
    /// Starts a PKCE cross-context handoff for CLIs, extensions, desktop apps, mobile apps, and AI agents.
    /// </summary>
    /// <param name="cancellationToken">Optional cancellation token.</param>
    /// <returns>Handoff identifier, short human claim code, client-held PKCE secret, and expiry timestamp.</returns>
    public async Task<ActiveHandoff> StartHandoffAsync(CancellationToken cancellationToken = default)
    {
        await EnsureSessionAsync(cancellationToken).ConfigureAwait(false);

        var (secret, challengeHex) = GeneratePkcePair();
        var body = new Dictionary<string, object?>
        {
            ["code_challenge"] = challengeHex,
        };
        IEnumerable<KeyValuePair<string, string>>? cookieHeaders = null;
        ulong startGen;

        await _lifecycleLock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            lock (_sync)
            {
                if (_claimed)
                {
                    throw CreateClaimedException();
                }

                startGen = _generation;
                cookieHeaders = GetCookieHeadersLocked();
            }

            if (IsBearerTransport)
            {
                var rt = await _storage.GetItemAsync(_storageKey, cancellationToken).ConfigureAwait(false);
                if (!string.IsNullOrEmpty(rt))
                {
                    body["refresh_token"] = rt;
                }
            }
        }
        finally
        {
            _lifecycleLock.Release();
        }

        var result = await _http.RequestAsync<HandoffClaimStarted>(
                HttpMethod.Post,
                "/v1/claims/handoff",
                body,
                extraHeaders: cookieHeaders,
                cancellationToken: cancellationToken)
            .ConfigureAwait(false);

        await _lifecycleLock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            lock (_sync)
            {
                if (!_claimed && _generation == startGen)
                {
                    _handoffGenerations[result.Data.HandoffId] = startGen;
                }
            }
        }
        finally
        {
            _lifecycleLock.Release();
        }

        return new ActiveHandoff
        {
            HandoffId = result.Data.HandoffId,
            ClaimCode = result.Data.ClaimCode,
            HandoffSecret = secret,
            ExpiresAt = result.Data.ExpiresAt,
        };
    }

    /// <summary>
    /// Polls a PKCE cross-context handoff using the locally retained <see cref="ActiveHandoff.HandoffSecret"/>.
    /// Transitions this client into its terminal claimed state and clears anonymous credentials and cookie state when redeemed
    /// for the active session generation.
    /// </summary>
    /// <param name="handoff">Active handoff returned by <see cref="StartHandoffAsync"/>.</param>
    /// <param name="cancellationToken">Optional cancellation token.</param>
    /// <returns>Current handoff status and claim outcome once redeemed.</returns>
    public async Task<HandoffPollResponse> PollHandoffAsync(
        ActiveHandoff handoff,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(handoff);

        ulong expectedGen;
        bool hasGen;
        lock (_sync)
        {
            hasGen = _handoffGenerations.TryGetValue(handoff.HandoffId, out expectedGen);
        }

        var body = new Dictionary<string, object?>
        {
            ["handoff_id"] = handoff.HandoffId,
            ["handoff_secret"] = handoff.HandoffSecret,
        };

        var result = await _http.RequestAsync<HandoffPollResponse>(
                HttpMethod.Post,
                "/v1/claims/handoff/poll",
                body,
                cancellationToken: cancellationToken)
            .ConfigureAwait(false);

        if (string.Equals(result.Data.Status, HandoffStatus.Redeemed, StringComparison.Ordinal) &&
            result.Data.Claim is not null)
        {
            await _lifecycleLock.WaitAsync(cancellationToken).ConfigureAwait(false);
            try
            {
                var clearStorage = false;
                lock (_sync)
                {
                    if (hasGen && _generation == expectedGen)
                    {
                        _generation++;
                        _handoffGenerations = new Dictionary<string, ulong>(StringComparer.Ordinal);
                        _principalId = result.Data.Claim.PrincipalId;
                        _accessToken = null;
                        _expiresAt = 0;
                        _claimed = true;
                        _claimOutcome = result.Data.Claim;
                        _inflightSession = null;
                        _refreshCookie = null;
                        clearStorage = IsBearerTransport;
                    }
                }

                if (clearStorage)
                {
                    await _storage.RemoveItemAsync(_storageKey, cancellationToken).ConfigureAwait(false);
                }
            }
            finally
            {
                _lifecycleLock.Release();
            }
        }

        return result.Data;
    }

    /// <summary>
    /// Polls a PKCE handoff on a timer until a human claims the session, the ticket expires, or <paramref name="cancellationToken"/> cancels.
    /// </summary>
    /// <param name="handoff">Active handoff returned by <see cref="StartHandoffAsync"/>.</param>
    /// <param name="options">Optional polling interval settings.</param>
    /// <param name="cancellationToken">Optional cancellation token.</param>
    /// <returns>The completed <see cref="ClaimOutcome"/> once redeemed, or <c>null</c> if expired or canceled.</returns>
    public async Task<ClaimOutcome?> WaitForHandoffAsync(
        ActiveHandoff handoff,
        WaitForHandoffOptions? options = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(handoff);

        var interval = options?.Interval is { } custom && custom > TimeSpan.Zero
            ? custom
            : TimeSpan.FromMilliseconds(1500);

        while (!cancellationToken.IsCancellationRequested)
        {
            var poll = await PollHandoffAsync(handoff, cancellationToken).ConfigureAwait(false);
            if (string.Equals(poll.Status, HandoffStatus.Redeemed, StringComparison.Ordinal))
            {
                return poll.Claim;
            }

            if (string.Equals(poll.Status, HandoffStatus.Expired, StringComparison.Ordinal))
            {
                return null;
            }

            try
            {
                await Task.Delay(interval, _timeProvider, cancellationToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                return null;
            }
        }

        return null;
    }

    private bool IsBearerTransport => string.Equals(_transport, SessionTransport.Bearer, StringComparison.Ordinal);

    private IEnumerable<KeyValuePair<string, string>>? GetCookieHeadersLocked()
    {
        if (IsBearerTransport || string.IsNullOrEmpty(_refreshCookie))
        {
            return null;
        }

        return [new KeyValuePair<string, string>("Cookie", $"as_refresh={_refreshCookie}")];
    }

    private async Task RunAcquireFlightAsync(ulong startGen, TaskCompletionSource<ActiveAnonSession> tcs)
    {
        try
        {
            var result = await AcquireSessionAsync(startGen, CancellationToken.None).ConfigureAwait(false);
            lock (_sync)
            {
                if (ReferenceEquals(_inflightSession, tcs.Task))
                {
                    _inflightSession = null;
                }
            }

            tcs.TrySetResult(result);
        }
        catch (Exception ex)
        {
            lock (_sync)
            {
                if (ReferenceEquals(_inflightSession, tcs.Task))
                {
                    _inflightSession = null;
                }
            }

            tcs.TrySetException(ex);
        }
    }

    private async Task<ActiveAnonSession> AcquireSessionAsync(ulong startGen, CancellationToken cancellationToken)
    {
        string? storedRefresh = null;
        await _lifecycleLock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            ThrowIfStaleOrClaimed(startGen);

            if (IsBearerTransport)
            {
                storedRefresh = await _storage.GetItemAsync(_storageKey, cancellationToken).ConfigureAwait(false);
            }
        }
        finally
        {
            _lifecycleLock.Release();
        }

        if (!IsBearerTransport || !string.IsNullOrEmpty(storedRefresh))
        {
            try
            {
                var refreshed = await RefreshForGenerationAsync(startGen, cancellationToken)
                    .ConfigureAwait(false);
                return new ActiveAnonSession
                {
                    PrincipalId = refreshed.PrincipalId,
                    AccessToken = refreshed.AccessToken,
                    ExpiresAt = refreshed.ExpiresAt,
                };
            }
            catch (AnonSessionException ex) when (AnonSessionPolicy.IsDefinitiveRefreshAuthError(ex.Status, ex.Code))
            {
                await _lifecycleLock.WaitAsync(cancellationToken).ConfigureAwait(false);
                try
                {
                    bool claimed;
                    bool genMatches;
                    lock (_sync)
                    {
                        claimed = _claimed;
                        genMatches = _generation == startGen;
                        if (!claimed && genMatches && !IsBearerTransport)
                        {
                            _refreshCookie = null;
                        }
                    }

                    if (claimed)
                    {
                        throw CreateClaimedException();
                    }

                    if (!genMatches)
                    {
                        throw;
                    }

                    if (IsBearerTransport)
                    {
                        await _storage.RemoveItemAsync(_storageKey, cancellationToken).ConfigureAwait(false);
                    }
                }
                finally
                {
                    _lifecycleLock.Release();
                }
            }
        }

        await _lifecycleLock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            ThrowIfStaleOrClaimed(startGen);
        }
        finally
        {
            _lifecycleLock.Release();
        }

        var (minted, setCookieRefresh) = await MintFreshSessionAsync(cancellationToken).ConfigureAwait(false);
        await CommitIfCurrentAsync(
                startGen,
                minted.PrincipalId,
                minted.AccessToken,
                minted.RefreshToken,
                minted.ExpiresAt,
                setCookieRefresh,
                cancellationToken)
            .ConfigureAwait(false);

        return new ActiveAnonSession
        {
            PrincipalId = minted.PrincipalId,
            AccessToken = minted.AccessToken,
            ExpiresAt = minted.ExpiresAt,
        };
    }

    private async Task<RefreshSessionResponse> RefreshForGenerationAsync(
        ulong startGen,
        CancellationToken cancellationToken)
    {
        var body = new Dictionary<string, object?>
        {
            ["transport"] = _transport,
        };
        IEnumerable<KeyValuePair<string, string>>? cookieHeaders = null;

        await _lifecycleLock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            lock (_sync)
            {
                ThrowIfStaleOrClaimedLocked(startGen);
                cookieHeaders = GetCookieHeadersLocked();
            }

            if (IsBearerTransport)
            {
                var rt = await _storage.GetItemAsync(_storageKey, cancellationToken).ConfigureAwait(false);
                if (!string.IsNullOrEmpty(rt))
                {
                    body["refresh_token"] = rt;
                }
            }
        }
        finally
        {
            _lifecycleLock.Release();
        }

        var result = await _http.RequestAsync<RefreshSessionResponse>(
                HttpMethod.Post,
                "/v1/sessions/refresh",
                body,
                extraHeaders: cookieHeaders,
                cancellationToken: cancellationToken)
            .ConfigureAwait(false);

        var setCookieRefresh = IsBearerTransport
            ? default
            : AnonHttpClient.ParseRefreshCookieUpdate(result.SetCookies, _timeProvider.GetUtcNow());

        await CommitIfCurrentAsync(
                startGen,
                result.Data.PrincipalId,
                result.Data.AccessToken,
                result.Data.RefreshToken,
                result.Data.ExpiresAt,
                setCookieRefresh,
                cancellationToken)
            .ConfigureAwait(false);

        return result.Data;
    }

    private async Task CommitIfCurrentAsync(
        ulong startGen,
        string principalId,
        string accessToken,
        string? refreshToken,
        long expiresAt,
        SetCookieRefreshUpdate setCookieRefresh,
        CancellationToken cancellationToken)
    {
        await _lifecycleLock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            bool principalChanged;
            lock (_sync)
            {
                if (_claimed)
                {
                    throw CreateClaimedException();
                }

                if (_generation != startGen)
                {
                    return;
                }

                principalChanged = !string.IsNullOrEmpty(_principalId) &&
                                   !string.Equals(_principalId, principalId, StringComparison.Ordinal);
                if (principalChanged)
                {
                    _generation++;
                    _handoffGenerations = new Dictionary<string, ulong>(StringComparer.Ordinal);
                }

                _principalId = principalId;
                _accessToken = accessToken;
                _expiresAt = expiresAt;

                if (!IsBearerTransport)
                {
                    if (setCookieRefresh.Present)
                    {
                        _refreshCookie = setCookieRefresh.Value;
                    }
                    else if (principalChanged)
                    {
                        _refreshCookie = null;
                    }
                }
            }

            if (IsBearerTransport)
            {
                if (!string.IsNullOrEmpty(refreshToken))
                {
                    await _storage.SetItemAsync(_storageKey, refreshToken, cancellationToken).ConfigureAwait(false);
                }
                else if (principalChanged)
                {
                    await _storage.RemoveItemAsync(_storageKey, cancellationToken).ConfigureAwait(false);
                }
            }
        }
        finally
        {
            _lifecycleLock.Release();
        }
    }

    private async Task<(MintSessionResponse Data, SetCookieRefreshUpdate SetCookieRefresh)> MintFreshSessionAsync(
        CancellationToken cancellationToken)
    {
        if (!string.IsNullOrEmpty(_mintEndpoint))
        {
            using var req = new HttpRequestMessage(HttpMethod.Post, _mintEndpoint);
            var epBody = new Dictionary<string, object?> { ["transport"] = _transport };
            if (!string.IsNullOrEmpty(_sessionType))
            {
                epBody["session_type"] = _sessionType;
            }

            var json = JsonSerializer.Serialize(epBody, AnonHttpClient.JsonOptions);
            req.Content = new StringContent(json, Encoding.UTF8, "application/json");

            HttpResponseMessage res;
            try
            {
                res = await _http.RawHttpClient.SendAsync(req, cancellationToken).ConfigureAwait(false);
            }
            catch (HttpRequestException ex)
            {
                throw new AnonSessionException(503, "network_error", $"mintEndpoint failed: {ex.Message}", innerException: ex);
            }
            catch (TaskCanceledException ex) when (!cancellationToken.IsCancellationRequested)
            {
                throw new AnonSessionException(504, "request_timeout", $"mintEndpoint timed out: {ex.Message}", innerException: ex);
            }

            using (res)
            {
                var raw = await res.Content.ReadAsStringAsync(cancellationToken).ConfigureAwait(false);
                if (!res.IsSuccessStatusCode)
                {
                    var status = (int)res.StatusCode;
                    throw new AnonSessionException(
                        status,
                        $"mint_endpoint_{status}",
                        string.IsNullOrEmpty(raw) ? $"mintEndpoint failed ({status})" : raw,
                        AnonHttpClient.ExtractHeaderValue(res.Headers, "X-Request-Id"),
                        AnonHttpClient.ExtractRetryAfterSeconds(res.Headers));
                }

                try
                {
                    var parsed = JsonSerializer.Deserialize<MintSessionResponse>(raw, AnonHttpClient.JsonOptions);
                    if (parsed is null)
                    {
                        throw new AnonSessionException(502, "invalid_response", "Invalid mintEndpoint JSON response");
                    }

                    var cookieUpdate = IsBearerTransport
                        ? default
                        : AnonHttpClient.ParseRefreshCookieUpdate(res.Headers, _timeProvider.GetUtcNow());
                    return (parsed, cookieUpdate);
                }
                catch (JsonException ex)
                {
                    throw new AnonSessionException(502, "invalid_response", $"Invalid mintEndpoint JSON: {ex.Message}", innerException: ex);
                }
            }
        }

        string? turnstileToken = null;
        if (_getTurnstileToken is not null)
        {
            turnstileToken = await _getTurnstileToken(cancellationToken).ConfigureAwait(false);
        }

        var body = new Dictionary<string, object?>
        {
            ["transport"] = _transport,
        };
        if (!string.IsNullOrEmpty(_sessionType))
        {
            body["session_type"] = _sessionType;
        }
        if (!string.IsNullOrEmpty(turnstileToken))
        {
            body["turnstile_token"] = turnstileToken;
        }

        try
        {
            var result = await _http.RequestAsync<MintSessionResponse>(
                    HttpMethod.Post,
                    "/v1/sessions",
                    body,
                    cancellationToken: cancellationToken)
                .ConfigureAwait(false);
            var cookieUpdate = IsBearerTransport
                ? default
                : AnonHttpClient.ParseRefreshCookieUpdate(result.SetCookies, _timeProvider.GetUtcNow());
            return (result.Data, cookieUpdate);
        }
        catch (AnonSessionException ex) when (AnonSessionPolicy.ShouldRetryWithPow(new AutoPowRetryContext
        {
            AutoPow = _autoPow,
            HasTurnstileToken = !string.IsNullOrEmpty(turnstileToken),
            Status = ex.Status,
            ErrorCode = ex.Code,
        }))
        {
            var pow = await RequestPowChallengeAsync(cancellationToken).ConfigureAwait(false);
            var nonce = ProofOfWork.SolveChallenge(
                pow.Challenge,
                pow.Difficulty,
                cancellationToken: cancellationToken);

            var retryBody = new Dictionary<string, object?>
            {
                ["transport"] = _transport,
                ["pow_challenge"] = pow.Challenge,
                ["pow_nonce"] = nonce,
            };
            if (!string.IsNullOrEmpty(_sessionType))
            {
                retryBody["session_type"] = _sessionType;
            }

            var retryResult = await _http.RequestAsync<MintSessionResponse>(
                    HttpMethod.Post,
                    "/v1/sessions",
                    retryBody,
                    cancellationToken: cancellationToken)
                .ConfigureAwait(false);
            var retryCookieUpdate = IsBearerTransport
                ? default
                : AnonHttpClient.ParseRefreshCookieUpdate(retryResult.SetCookies, _timeProvider.GetUtcNow());
            return (retryResult.Data, retryCookieUpdate);
        }
    }

    private static (string Secret, string ChallengeHex) GeneratePkcePair()
    {
        Span<byte> raw = stackalloc byte[32];
        RandomNumberGenerator.Fill(raw);
        var secret = Convert.ToHexString(raw).ToLowerInvariant();
        Span<byte> digest = stackalloc byte[32];
        SHA256.HashData(Encoding.ASCII.GetBytes(secret), digest);
        var challengeHex = Convert.ToHexString(digest).ToLowerInvariant();
        return (secret, challengeHex);
    }

    private void ThrowIfStaleOrClaimedLocked(ulong startGen)
    {
        if (_claimed)
        {
            throw CreateClaimedException();
        }

        if (_generation != startGen)
        {
            throw CreateStaleOperationException();
        }
    }

    private void ThrowIfStaleOrClaimed(ulong startGen)
    {
        lock (_sync)
        {
            ThrowIfStaleOrClaimedLocked(startGen);
        }
    }

    private static AnonSessionException CreateClaimedException()
    {
        return new AnonSessionException(
            409,
            "session_already_claimed",
            "Anonymous session has already been claimed; authenticate with your full account provider or call ResetAsync()");
    }

    private static AnonSessionException CreateStaleOperationException()
    {
        return new AnonSessionException(
            409,
            "stale_session_operation",
            "Anonymous session state changed while this operation was in progress");
    }

    /// <summary>
    /// Disposes internally created HTTP resources. Caller-provided <see cref="HttpMessageHandler"/> instances are never disposed.
    /// </summary>
    public void Dispose()
    {
        _http.Dispose();
    }
}
