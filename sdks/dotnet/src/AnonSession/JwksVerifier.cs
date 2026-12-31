using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;

namespace AnonSession;

/// <summary>
/// Single public key entry inside a JWKS document (supports RFC 7517 EC/RSA and RFC 9964 ML-DSA AKP keys).
/// </summary>
public sealed record JwkKey
{
    /// <summary>
    /// Key type (<c>"EC"</c>, <c>"RSA"</c>, or RFC 9964 <c>"AKP"</c> for ML-DSA).
    /// </summary>
    [JsonPropertyName("kty")]
    public string Kty { get; init; } = string.Empty;

    /// <summary>
    /// Key identifier (<c>kid</c>) matched against the JWT header.
    /// </summary>
    [JsonPropertyName("kid")]
    public string? Kid { get; init; }

    /// <summary>
    /// Intended signing algorithm (<c>"ES256"</c>, <c>"RS256"</c>, <c>"ML-DSA-44"</c>, or <c>"ML-DSA-65"</c>).
    /// </summary>
    [JsonPropertyName("alg")]
    public string? Alg { get; init; }

    /// <summary>
    /// Intended key use (typically <c>"sig"</c>).
    /// </summary>
    [JsonPropertyName("use")]
    public string? Use { get; init; }

    /// <summary>
    /// Elliptic curve name for EC keys (for example <c>"P-256"</c>).
    /// </summary>
    [JsonPropertyName("crv")]
    public string? Crv { get; init; }

    /// <summary>
    /// Base64url-encoded EC <c>x</c> coordinate.
    /// </summary>
    [JsonPropertyName("x")]
    public string? X { get; init; }

    /// <summary>
    /// Base64url-encoded EC <c>y</c> coordinate.
    /// </summary>
    [JsonPropertyName("y")]
    public string? Y { get; init; }

    /// <summary>
    /// Base64url-encoded RSA modulus.
    /// </summary>
    [JsonPropertyName("n")]
    public string? N { get; init; }

    /// <summary>
    /// Base64url-encoded RSA public exponent.
    /// </summary>
    [JsonPropertyName("e")]
    public string? E { get; init; }

    /// <summary>
    /// Base64url-encoded RFC 9964 AKP raw public key for <c>ML-DSA-44</c> (1312 bytes) or <c>ML-DSA-65</c> (1952 bytes).
    /// </summary>
    [JsonPropertyName("pub")]
    public string? Pub { get; init; }
}

/// <summary>
/// JSON Web Key Set (JWKS) response document returned by <c>/.well-known/jwks.json</c>.
/// </summary>
public sealed record JwksDocument
{
    /// <summary>
    /// Active and retiring public keys published for the project.
    /// </summary>
    [JsonPropertyName("keys")]
    public IReadOnlyList<JwkKey> Keys { get; init; } = [];
}

/// <summary>
/// Unverified routing fields peeked from a compact JWT payload strictly before cryptographic verification.
/// Never trust these values for authorization decisions.
/// </summary>
public sealed record UnverifiedJwtPeek
{
    /// <summary>
    /// Unverified <c>iss</c> claim, if present.
    /// </summary>
    public string? Iss { get; init; }

    /// <summary>
    /// Unverified <c>aud</c> claim normalized to a list of strings, if present.
    /// </summary>
    public IReadOnlyList<string>? Aud { get; init; }

    /// <summary>
    /// Unverified <c>anon</c> claim, if present.
    /// </summary>
    public bool? Anon { get; init; }
}

/// <summary>
/// Pluggable signature verification delegate used to override or extend algorithm verification in <see cref="JwksVerifier"/>.
/// </summary>
/// <param name="alg">JWT signing algorithm identifier.</param>
/// <param name="jwk">Matched public JWK entry.</param>
/// <param name="signingInput">ASCII bytes of <c>base64url(header).base64url(payload)</c>.</param>
/// <param name="signature">Decoded raw JWS signature bytes.</param>
/// <param name="cancellationToken">Cancellation token.</param>
/// <returns><c>true</c> if the signature is valid; otherwise <c>false</c>.</returns>
public delegate Task<bool> VerifyAlgorithmDelegate(
    string alg,
    JwkKey jwk,
    byte[] signingInput,
    byte[] signature,
    CancellationToken cancellationToken);

/// <summary>
/// Configuration options for <see cref="JwksVerifier"/>.
/// </summary>
public sealed record JwksVerifierOptions
{
    /// <summary>
    /// Project JWKS endpoint URL (<c>https://&lt;host&gt;/v1/projects/&lt;project_id&gt;/.well-known/jwks.json</c>).
    /// </summary>
    public required string JwksUrl { get; init; }

    /// <summary>
    /// Optional required <c>iss</c> claim value enforced during verification.
    /// </summary>
    public string? ExpectedIssuer { get; init; }

    /// <summary>
    /// Optional required <c>aud</c> claim value (typically the project ID <c>prj_...</c>).
    /// </summary>
    public string? ExpectedAudience { get; init; }

    /// <summary>
    /// In-memory JWKS cache lifetime (default: 5 minutes).
    /// </summary>
    public TimeSpan? CacheTtl { get; init; }

    /// <summary>
    /// Maximum age to keep serving previously cached keys if a JWKS refresh fails during an outage (default: 1 hour).
    /// </summary>
    public TimeSpan? MaxStale { get; init; }

    /// <summary>
    /// Minimum cooldown between forced JWKS refetches triggered by an unknown <c>kid</c> (default: 30 seconds).
    /// Set to <see cref="TimeSpan.Zero"/> to disable cooldown.
    /// </summary>
    public TimeSpan? KidMissCooldown { get; init; }

    /// <summary>
    /// Minimum delay before retrying a failed upstream refresh while serving eligible stale keys (default: 30 seconds).
    /// Set to <see cref="TimeSpan.Zero"/> to disable failure backoff.
    /// </summary>
    public TimeSpan? FailureBackoff { get; init; }

    /// <summary>
    /// Allowed clock-skew tolerance in seconds for <c>exp</c> / <c>nbf</c> checks (default: 30).
    /// </summary>
    public long? ClockToleranceSeconds { get; init; }

    /// <summary>
    /// Optional caller-managed <see cref="HttpMessageHandler"/> used to fetch the project JWKS document.
    /// Never disposed by <see cref="JwksVerifier"/>.
    /// Accepting <see cref="HttpMessageHandler"/> lets the verifier enforce verifiable cookie isolation
    /// (<c>UseCookies = false</c>) and finite timeouts. Passing an <see cref="HttpClientHandler"/> or
    /// <see cref="SocketsHttpHandler"/> with <c>UseCookies = true</c> throws <see cref="ArgumentException"/>.
    /// </summary>
    public HttpMessageHandler? HttpMessageHandler { get; init; }

    /// <summary>
    /// Optional custom signature verification callback.
    /// </summary>
    public VerifyAlgorithmDelegate? VerifyAlgorithm { get; init; }

    /// <summary>
    /// Optional <see cref="TimeProvider"/> for deterministic clock control in tests (defaults to <see cref="TimeProvider.System"/>).
    /// </summary>
    public TimeProvider? TimeProvider { get; init; }
}

/// <summary>
/// Per-call validation options for <see cref="JwksVerifier.VerifyAsync{T}"/>.
/// </summary>
public sealed record VerifyJwtOptions
{
    /// <summary>
    /// Require the verified JWT payload to include <c>anon == true</c>.
    /// </summary>
    public bool RequireAnon { get; init; }

    /// <summary>
    /// Require the verified JWT payload to include a numeric <c>exp</c> claim.
    /// </summary>
    public bool RequireExp { get; init; }

    /// <summary>
    /// Optional current Unix timestamp override in seconds (primarily for deterministic tests).
    /// </summary>
    public long? NowSec { get; init; }
}

/// <summary>
/// Zero-hop local JWKS verifier supporting <c>ES256</c>, <c>RS256</c>, and Post-Quantum FIPS 204 <c>ML-DSA-44</c> / <c>ML-DSA-65</c>.
/// Caches keys in memory, coalesces concurrent refreshes, rate-limits unknown-<c>kid</c> refetches,
/// backs off failed refreshes while serving eligible stale keys, and is safe for concurrent use.
/// </summary>
public sealed class JwksVerifier : IDisposable
{
    private const int MLDsa44PublicKeyBytes = 1312;
    private const int MLDsa65PublicKeyBytes = 1952;

    private readonly string _jwksUrl;
    private readonly string? _expectedIssuer;
    private readonly string? _expectedAudience;
    private readonly TimeSpan _cacheTtl;
    private readonly TimeSpan _maxStale;
    private readonly TimeSpan _kidMissCooldown;
    private readonly TimeSpan _failureBackoff;
    private readonly long _clockToleranceSeconds;
    private readonly HttpClient _httpClient;
    private readonly bool _ownsHttpClient;
    private readonly VerifyAlgorithmDelegate? _customVerify;
    private readonly TimeProvider _timeProvider;

    private readonly object _sync = new();
    private Dictionary<string, JwkKey> _cachedKeys = new(StringComparer.Ordinal);
    private DateTimeOffset _cachedAt = DateTimeOffset.MinValue;
    private DateTimeOffset _lastForcedRefreshAt = DateTimeOffset.MinValue;
    private DateTimeOffset _lastFailedRefreshAt = DateTimeOffset.MinValue;
    private Task? _inflightRefresh;

    /// <summary>
    /// Creates a local JWKS verifier bound to a project's <c>/.well-known/jwks.json</c> endpoint.
    /// </summary>
    /// <param name="options">JWKS endpoint, issuer/audience expectations, cache parameters, and optional verifier delegate.</param>
    public JwksVerifier(JwksVerifierOptions options)
        : this(
            ValidateOptions(options),
            AnonHttpClient.CreateIsolatedHttpClient(options.HttpMessageHandler),
            ownsHttpClient: true)
    {
    }

    private static JwksVerifierOptions ValidateOptions(JwksVerifierOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(options.JwksUrl);
        return options;
    }

    internal JwksVerifier(JwksVerifierOptions options, HttpClient httpClient, bool ownsHttpClient)
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(options.JwksUrl);
        ArgumentNullException.ThrowIfNull(httpClient);

        _jwksUrl = options.JwksUrl;
        _expectedIssuer = options.ExpectedIssuer;
        _expectedAudience = options.ExpectedAudience;
        _cacheTtl = options.CacheTtl ?? TimeSpan.FromMinutes(5);
        _maxStale = options.MaxStale ?? TimeSpan.FromHours(1);
        _kidMissCooldown = options.KidMissCooldown ?? TimeSpan.FromSeconds(30);
        if (_kidMissCooldown < TimeSpan.Zero)
        {
            _kidMissCooldown = TimeSpan.Zero;
        }

        _failureBackoff = options.FailureBackoff ?? TimeSpan.FromSeconds(30);
        if (_failureBackoff < TimeSpan.Zero)
        {
            _failureBackoff = TimeSpan.Zero;
        }

        _clockToleranceSeconds = options.ClockToleranceSeconds ?? 30;
        _httpClient = httpClient;
        _ownsHttpClient = ownsHttpClient;
        _customVerify = options.VerifyAlgorithm;
        _timeProvider = options.TimeProvider ?? TimeProvider.System;
    }

    /// <summary>
    /// Decodes an RFC 4648 base64url string (with or without padding) into raw bytes.
    /// </summary>
    /// <param name="input">Base64url-encoded string.</param>
    /// <returns>Decoded raw byte array.</returns>
    /// <exception cref="AnonSessionException">Thrown with status <c>401</c> (<c>"malformed_jwt"</c>) when decoding fails.</exception>
    public static byte[] Base64UrlDecode(string input)
    {
        if (string.IsNullOrEmpty(input))
        {
            throw new AnonSessionException(401, "malformed_jwt", "Invalid base64url encoding");
        }

        var normalized = input.Replace('-', '+').Replace('_', '/');
        var mod = normalized.Length % 4;
        if (mod == 1)
        {
            throw new AnonSessionException(401, "malformed_jwt", "Invalid base64url length");
        }

        if (mod == 2)
        {
            normalized += "==";
        }
        else if (mod == 3)
        {
            normalized += "=";
        }

        try
        {
            return Convert.FromBase64String(normalized);
        }
        catch (FormatException ex)
        {
            throw new AnonSessionException(401, "malformed_jwt", "Invalid base64url encoding", innerException: ex);
        }
    }

    /// <summary>
    /// Encodes raw bytes into an unpadded RFC 4648 base64url string.
    /// </summary>
    /// <param name="data">Raw bytes to encode.</param>
    /// <returns>Unpadded base64url string.</returns>
    public static string Base64UrlEncode(ReadOnlySpan<byte> data)
    {
        return Convert.ToBase64String(data)
            .Replace('+', '-')
            .Replace('/', '_')
            .TrimEnd('=');
    }

    /// <summary>
    /// Decodes a compact JWT's payload without verifying its signature strictly for pre-verification routing.
    /// Never trust returned values for authorization decisions.
    /// </summary>
    /// <param name="token">Compact three-segment JWT string.</param>
    /// <returns>Minimal unverified routing fields, or <c>null</c> if the string is not a well-formed JWT.</returns>
    public static UnverifiedJwtPeek? PeekUnverifiedJwtClaims(string token)
    {
        if (string.IsNullOrEmpty(token))
        {
            return null;
        }

        var parts = token.Split('.');
        if (parts.Length != 3 || string.IsNullOrEmpty(parts[1]))
        {
            return null;
        }

        try
        {
            var payloadBytes = Base64UrlDecode(parts[1]);
            using var doc = JsonDocument.Parse(payloadBytes);
            if (doc.RootElement.ValueKind != JsonValueKind.Object)
            {
                return null;
            }

            string? iss = null;
            if (doc.RootElement.TryGetProperty("iss", out var issProp) &&
                issProp.ValueKind == JsonValueKind.String)
            {
                iss = issProp.GetString();
            }

            IReadOnlyList<string>? aud = null;
            if (doc.RootElement.TryGetProperty("aud", out var audProp))
            {
                if (audProp.ValueKind == JsonValueKind.String && audProp.GetString() is { } audStr)
                {
                    aud = [audStr];
                }
                else if (audProp.ValueKind == JsonValueKind.Array)
                {
                    var list = new List<string>();
                    var allStrings = true;
                    foreach (var item in audProp.EnumerateArray())
                    {
                        if (item.ValueKind == JsonValueKind.String && item.GetString() is { } s)
                        {
                            list.Add(s);
                        }
                        else
                        {
                            allStrings = false;
                            break;
                        }
                    }

                    if (allStrings)
                    {
                        aud = list;
                    }
                }
            }

            bool? anon = null;
            if (doc.RootElement.TryGetProperty("anon", out var anonProp) &&
                (anonProp.ValueKind == JsonValueKind.True || anonProp.ValueKind == JsonValueKind.False))
            {
                anon = anonProp.GetBoolean();
            }

            return new UnverifiedJwtPeek
            {
                Iss = iss,
                Aud = aud,
                Anon = anon,
            };
        }
        catch
        {
            return null;
        }
    }

    /// <summary>
    /// Verifies a JWS signature against a JWK for <c>ES256</c>, <c>RS256</c>, <c>ML-DSA-44</c>, or <c>ML-DSA-65</c>.
    /// </summary>
    /// <param name="alg">Allowed JWT signing algorithm.</param>
    /// <param name="jwk">Matched public JWK entry.</param>
    /// <param name="signingInput">ASCII bytes of <c>base64url(header).base64url(payload)</c>.</param>
    /// <param name="signature">Decoded raw JWS signature bytes.</param>
    /// <returns><c>true</c> if the cryptographic signature is valid; otherwise <c>false</c>.</returns>
    /// <exception cref="AnonSessionException">
    /// Thrown with status <c>501</c> (<c>"pqc_runtime_unsupported"</c>) if ML-DSA verification is unavailable in the runtime.
    /// </exception>
    public static bool VerifySignatureWithKey(
        string alg,
        JwkKey jwk,
        byte[] signingInput,
        byte[] signature)
    {
        ArgumentNullException.ThrowIfNull(jwk);
        ArgumentNullException.ThrowIfNull(signingInput);
        ArgumentNullException.ThrowIfNull(signature);

        if (string.Equals(alg, SigningAlgorithm.ES256, StringComparison.Ordinal))
        {
            if ((!string.IsNullOrEmpty(jwk.Kty) && !string.Equals(jwk.Kty, "EC", StringComparison.Ordinal)) ||
                (!string.IsNullOrEmpty(jwk.Crv) && !string.Equals(jwk.Crv, "P-256", StringComparison.Ordinal)) ||
                string.IsNullOrEmpty(jwk.X) ||
                string.IsNullOrEmpty(jwk.Y) ||
                signature.Length != 64)
            {
                return false;
            }

            try
            {
                var xRaw = Base64UrlDecode(jwk.X);
                var yRaw = Base64UrlDecode(jwk.Y);
                if (xRaw.Length == 0 || xRaw.Length > 32 || yRaw.Length == 0 || yRaw.Length > 32)
                {
                    return false;
                }

                var x = LeftPad(xRaw, 32);
                var y = LeftPad(yRaw, 32);
                var ecParams = new ECParameters
                {
                    Curve = ECCurve.NamedCurves.nistP256,
                    Q = new ECPoint { X = x, Y = y },
                };

                using var ecdsa = ECDsa.Create(ecParams);
                return ecdsa.VerifyData(
                    signingInput,
                    signature,
                    HashAlgorithmName.SHA256,
                    DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
            }
            catch (Exception ex) when (ex is AnonSessionException or CryptographicException or ArgumentException)
            {
                return false;
            }
        }

        if (string.Equals(alg, SigningAlgorithm.RS256, StringComparison.Ordinal))
        {
            if ((!string.IsNullOrEmpty(jwk.Kty) && !string.Equals(jwk.Kty, "RSA", StringComparison.Ordinal)) ||
                string.IsNullOrEmpty(jwk.N) ||
                string.IsNullOrEmpty(jwk.E))
            {
                return false;
            }

            try
            {
                var nBytes = Base64UrlDecode(jwk.N);
                var eBytes = Base64UrlDecode(jwk.E);
                if (nBytes.Length == 0 || eBytes.Length == 0)
                {
                    return false;
                }

                using var rsa = RSA.Create(new RSAParameters
                {
                    Modulus = nBytes,
                    Exponent = eBytes,
                });
                return rsa.VerifyData(
                    signingInput,
                    signature,
                    HashAlgorithmName.SHA256,
                    RSASignaturePadding.Pkcs1);
            }
            catch (Exception ex) when (ex is AnonSessionException or CryptographicException or ArgumentException)
            {
                return false;
            }
        }

        if (string.Equals(alg, SigningAlgorithm.MLDsa44, StringComparison.Ordinal) ||
            string.Equals(alg, SigningAlgorithm.MLDsa65, StringComparison.Ordinal))
        {
            if ((!string.IsNullOrEmpty(jwk.Kty) && !string.Equals(jwk.Kty, "AKP", StringComparison.Ordinal)) ||
                string.IsNullOrEmpty(jwk.Pub))
            {
                return false;
            }

            byte[] rawPub;
            try
            {
                rawPub = Base64UrlDecode(jwk.Pub);
            }
            catch (AnonSessionException)
            {
                return false;
            }

            var is44 = string.Equals(alg, SigningAlgorithm.MLDsa44, StringComparison.Ordinal);
            var expectedLen = is44 ? MLDsa44PublicKeyBytes : MLDsa65PublicKeyBytes;
            if (rawPub.Length != expectedLen)
            {
                return false;
            }

            try
            {
                var parameters = is44 ? MLDsaParameters.ml_dsa_44 : MLDsaParameters.ml_dsa_65;
                var publicKey = MLDsaPublicKeyParameters.FromEncoding(parameters, rawPub);
                var verifier = new MLDsaSigner(parameters, deterministic: false);
                verifier.Init(false, publicKey);
                verifier.BlockUpdate(signingInput, 0, signingInput.Length);
                return verifier.VerifySignature(signature);
            }
            catch (Exception ex) when (ex is ArgumentException or IndexOutOfRangeException)
            {
                return false;
            }
            catch (Exception ex) when (ex is TypeLoadException or MissingMethodException or PlatformNotSupportedException or NotSupportedException)
            {
                throw new AnonSessionException(
                    501,
                    "pqc_runtime_unsupported",
                    $"Runtime does not support {alg} verification; configure BouncyCastle.Cryptography 2.5+ or provide VerifyAlgorithm",
                    innerException: ex);
            }
        }

        return false;
    }

    private static byte[] LeftPad(byte[] input, int targetLength)
    {
        if (input.Length == targetLength)
        {
            return input;
        }

        var result = new byte[targetLength];
        Buffer.BlockCopy(input, 0, result, targetLength - input.Length, input.Length);
        return result;
    }

    /// <summary>
    /// Fetches and replaces the cached JWKS key map from <c>JwksUrl</c>, coalescing concurrent refreshes into a single request.
    /// </summary>
    /// <param name="cancellationToken">Optional cancellation token for waiting on the refresh.</param>
    /// <exception cref="AnonSessionException">Thrown when the JWKS endpoint fails or returns invalid JSON.</exception>
    public Task RefreshKeysAsync(CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();

        Task flight;
        TaskCompletionSource? ownedTcs = null;
        lock (_sync)
        {
            if (_inflightRefresh is not null)
            {
                flight = _inflightRefresh;
            }
            else
            {
                ownedTcs = CreateInflightRefreshLocked();
                flight = ownedTcs.Task;
            }
        }

        if (ownedTcs is not null)
        {
            _ = RunRefreshCoreAsync(ownedTcs);
        }

        return flight.WaitAsync(cancellationToken);
    }

    private TaskCompletionSource CreateInflightRefreshLocked()
    {
        var tcs = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var flight = tcs.Task;
        _inflightRefresh = flight;
        // Prevent unobserved task exceptions if the initial waiter cancels early.
        _ = flight.ContinueWith(
            static t => _ = t.Exception,
            CancellationToken.None,
            TaskContinuationOptions.OnlyOnFaulted | TaskContinuationOptions.ExecuteSynchronously,
            TaskScheduler.Default);
        return tcs;
    }

    private async Task RunRefreshCoreAsync(TaskCompletionSource tcs)
    {
        try
        {
            var keys = await FetchKeysAsync().ConfigureAwait(false);
            lock (_sync)
            {
                _cachedKeys = keys;
                _cachedAt = _timeProvider.GetUtcNow();
                _lastFailedRefreshAt = DateTimeOffset.MinValue;
                if (ReferenceEquals(_inflightRefresh, tcs.Task))
                {
                    _inflightRefresh = null;
                }
            }

            tcs.TrySetResult();
        }
        catch (Exception ex)
        {
            lock (_sync)
            {
                _lastFailedRefreshAt = _timeProvider.GetUtcNow();
                if (ReferenceEquals(_inflightRefresh, tcs.Task))
                {
                    _inflightRefresh = null;
                }
            }

            tcs.TrySetException(ex);
        }
    }

    private async Task<Dictionary<string, JwkKey>> FetchKeysAsync()
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, _jwksUrl);
        request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/jwk-set+json"));
        request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
        request.Headers.UserAgent.ParseAdd($"anonsession-dotnet/{AnonSessionVersion.Version}");

        HttpResponseMessage response;
        try
        {
            response = await _httpClient.SendAsync(request, CancellationToken.None).ConfigureAwait(false);
        }
        catch (HttpRequestException ex)
        {
            throw new AnonSessionException(
                503,
                "jwks_fetch_failed",
                $"JWKS fetch failed: {ex.Message}",
                innerException: ex);
        }
        catch (TaskCanceledException ex)
        {
            throw new AnonSessionException(
                503,
                "jwks_fetch_failed",
                $"JWKS fetch timed out: {ex.Message}",
                innerException: ex);
        }

        using (response)
        {
            if (!response.IsSuccessStatusCode)
            {
                var status = (int)response.StatusCode;
                throw new AnonSessionException(
                    status,
                    "jwks_fetch_failed",
                    $"JWKS fetch failed ({status})",
                    AnonHttpClient.ExtractHeaderValue(response.Headers, "X-Request-Id"));
            }

            var raw = await response.Content.ReadAsStringAsync(CancellationToken.None).ConfigureAwait(false);
            JwksDocument? doc;
            try
            {
                doc = JsonSerializer.Deserialize<JwksDocument>(raw, AnonHttpClient.JsonOptions);
            }
            catch (JsonException ex)
            {
                throw new AnonSessionException(
                    502,
                    "jwks_fetch_failed",
                    $"JWKS JSON parse failed: {ex.Message}",
                    innerException: ex);
            }

            var next = new Dictionary<string, JwkKey>(StringComparer.Ordinal);
            if (doc?.Keys is not null)
            {
                foreach (var key in doc.Keys)
                {
                    if (!string.IsNullOrEmpty(key.Kid))
                    {
                        next[key.Kid] = key;
                    }
                }
            }

            return next;
        }
    }

    private async Task<JwkKey?> GetKeyAsync(string kid, CancellationToken cancellationToken)
    {
        bool needInitialOrStaleRefresh;

        lock (_sync)
        {
            var now = _timeProvider.GetUtcNow();
            var hasKeys = _cachedKeys.Count > 0;
            var age = _cachedAt == DateTimeOffset.MinValue ? TimeSpan.MaxValue : now - _cachedAt;
            var stale = _cachedAt == DateTimeOffset.MinValue || age > _cacheTtl;
            var inFailureBackoff = hasKeys &&
                                   age <= _maxStale &&
                                   _lastFailedRefreshAt != DateTimeOffset.MinValue &&
                                   (now - _lastFailedRefreshAt) < _failureBackoff;

            if (hasKeys && (!stale || inFailureBackoff) && _cachedKeys.TryGetValue(kid, out var cachedHit))
            {
                return cachedHit;
            }

            needInitialOrStaleRefresh = (!hasKeys || stale) && !inFailureBackoff;
        }

        if (needInitialOrStaleRefresh)
        {
            try
            {
                await RefreshKeysAsync(cancellationToken).ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                bool canServeStale;
                lock (_sync)
                {
                    canServeStale = _cachedKeys.Count > 0 &&
                                    _cachedAt != DateTimeOffset.MinValue &&
                                    (_timeProvider.GetUtcNow() - _cachedAt) <= _maxStale;
                }

                if (!canServeStale)
                {
                    throw;
                }
            }
        }

        // Atomically check cache, join an active inflight refresh, or reserve a forced kid-miss refresh
        // (updating _lastForcedRefreshAt and _inflightRefresh in the same lock acquisition) while
        // respecting both kidMissCooldown and failureBackoff.
        Task? joinedFlight = null;
        Task? forcedFlight = null;
        TaskCompletionSource? ownedForcedTcs = null;

        lock (_sync)
        {
            if (_cachedKeys.TryGetValue(kid, out var afterRefresh))
            {
                return afterRefresh;
            }

            if (_inflightRefresh is not null)
            {
                joinedFlight = _inflightRefresh;
            }
            else if (CanStartForcedKidMissRefreshLocked(out var now))
            {
                _lastForcedRefreshAt = now;
                ownedForcedTcs = CreateInflightRefreshLocked();
                forcedFlight = ownedForcedTcs.Task;
            }
        }

        if (joinedFlight is not null)
        {
            try
            {
                await joinedFlight.WaitAsync(cancellationToken).ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                // Ignore refresh failure here and inspect cache / backoff / cooldown next.
            }

            lock (_sync)
            {
                if (_cachedKeys.TryGetValue(kid, out var afterJoin))
                {
                    return afterJoin;
                }

                if (_inflightRefresh is not null)
                {
                    forcedFlight = _inflightRefresh;
                }
                else if (CanStartForcedKidMissRefreshLocked(out var now))
                {
                    _lastForcedRefreshAt = now;
                    ownedForcedTcs = CreateInflightRefreshLocked();
                    forcedFlight = ownedForcedTcs.Task;
                }
            }
        }

        if (ownedForcedTcs is not null)
        {
            _ = RunRefreshCoreAsync(ownedForcedTcs);
        }

        if (forcedFlight is not null)
        {
            try
            {
                await forcedFlight.WaitAsync(cancellationToken).ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                return null;
            }

            lock (_sync)
            {
                if (_cachedKeys.TryGetValue(kid, out var afterForce))
                {
                    return afterForce;
                }
            }
        }

        return null;
    }

    private bool CanStartForcedKidMissRefreshLocked(out DateTimeOffset now)
    {
        now = _timeProvider.GetUtcNow();
        var hasEligibleStaleKeys = _cachedKeys.Count > 0 &&
                                   _cachedAt != DateTimeOffset.MinValue &&
                                   (now - _cachedAt) <= _maxStale;
        var inFailureBackoff = hasEligibleStaleKeys &&
                               _lastFailedRefreshAt != DateTimeOffset.MinValue &&
                               (now - _lastFailedRefreshAt) < _failureBackoff;
        if (inFailureBackoff)
        {
            return false;
        }

        return _lastForcedRefreshAt == DateTimeOffset.MinValue ||
               (now - _lastForcedRefreshAt) >= _kidMissCooldown;
    }

    /// <summary>
    /// Verifies a compact JWS/JWT signature and validates header, expiry, not-before, issuer, audience, and subject claims.
    /// </summary>
    /// <typeparam name="T">Target claims DTO type to deserialize the verified payload into.</typeparam>
    /// <param name="token">Compact three-segment JWT string (<c>header.payload.signature</c>).</param>
    /// <param name="options">Optional per-call claim enforcement flags (<c>RequireAnon</c>, <c>RequireExp</c>, <c>NowSec</c>).</param>
    /// <param name="cancellationToken">Optional cancellation token.</param>
    /// <returns>Verified and deserialized JWT claims payload.</returns>
    /// <exception cref="AnonSessionException">Thrown with status <c>401</c> (or <c>501</c> for unsupported PQC) on verification failure.</exception>
    public async Task<T> VerifyAsync<T>(
        string token,
        VerifyJwtOptions? options = null,
        CancellationToken cancellationToken = default)
    {
        var payloadBytes = await VerifyAndExtractPayloadAsync(token, options, cancellationToken)
            .ConfigureAwait(false);

        try
        {
            var deserialized = JsonSerializer.Deserialize<T>(payloadBytes, AnonHttpClient.JsonOptions);
            if (deserialized is null)
            {
                throw new AnonSessionException(401, "malformed_jwt", "JWT payload deserialized to null");
            }

            return deserialized;
        }
        catch (JsonException ex)
        {
            throw new AnonSessionException(401, "malformed_jwt", $"JWT claims decode failed: {ex.Message}", innerException: ex);
        }
    }

    /// <summary>
    /// Verifies a compact anonymous JWT (enforcing <c>anon == true</c>, <c>exp</c>, <c>iss</c>, and <c>aud</c>) and returns <see cref="AnonJwtClaims"/>.
    /// </summary>
    /// <param name="token">Compact anonymous JWT string.</param>
    /// <param name="options">Optional per-call overrides (note: <c>RequireAnon</c> and <c>RequireExp</c> are always enforced).</param>
    /// <param name="cancellationToken">Optional cancellation token.</param>
    /// <returns>Verified <see cref="AnonJwtClaims"/>.</returns>
    /// <exception cref="AnonSessionException">Thrown on malformed JWT, unknown key, invalid signature, or policy failure.</exception>
    public async Task<AnonJwtClaims> VerifyAnonTokenAsync(
        string token,
        VerifyJwtOptions? options = null,
        CancellationToken cancellationToken = default)
    {
        var effectiveOpts = new VerifyJwtOptions
        {
            RequireAnon = true,
            RequireExp = true,
            NowSec = options?.NowSec,
        };

        var payloadBytes = await VerifyAndExtractPayloadAsync(token, effectiveOpts, cancellationToken)
            .ConfigureAwait(false);

        using var doc = JsonDocument.Parse(payloadBytes);
        var root = doc.RootElement;

        var audValue = string.Empty;
        if (root.TryGetProperty("aud", out var audProp))
        {
            if (audProp.ValueKind == JsonValueKind.String)
            {
                audValue = audProp.GetString() ?? string.Empty;
            }
            else if (audProp.ValueKind == JsonValueKind.Array)
            {
                foreach (var item in audProp.EnumerateArray())
                {
                    if (item.ValueKind == JsonValueKind.String && item.GetString() is { } s)
                    {
                        if (_expectedAudience is not null && string.Equals(s, _expectedAudience, StringComparison.Ordinal))
                        {
                            audValue = s;
                            break;
                        }

                        if (audValue.Length == 0)
                        {
                            audValue = s;
                        }
                    }
                }
            }
        }

        IReadOnlyDictionary<string, JsonElement> ctx = new Dictionary<string, JsonElement>(StringComparer.Ordinal);
        if (root.TryGetProperty("ctx", out var ctxProp) && ctxProp.ValueKind == JsonValueKind.Object)
        {
            var dict = new Dictionary<string, JsonElement>(StringComparer.Ordinal);
            foreach (var prop in ctxProp.EnumerateObject())
            {
                dict[prop.Name] = prop.Value.Clone();
            }

            ctx = dict;
        }

        return new AnonJwtClaims
        {
            Iss = ReadOptionalString(root, "iss") ?? string.Empty,
            Sub = ReadOptionalString(root, "sub") ?? string.Empty,
            Aud = audValue,
            Iat = ReadOptionalLong(root, "iat") ?? 0,
            Exp = ReadOptionalLong(root, "exp") ?? 0,
            Nbf = ReadOptionalLong(root, "nbf"),
            Jti = ReadOptionalString(root, "jti") ?? string.Empty,
            Anon = ReadOptionalBool(root, "anon") ?? false,
            Sid = ReadOptionalString(root, "sid") ?? string.Empty,
            Ctx = ctx,
        };
    }

    private async Task<byte[]> VerifyAndExtractPayloadAsync(
        string token,
        VerifyJwtOptions? options,
        CancellationToken cancellationToken)
    {
        if (string.IsNullOrEmpty(token))
        {
            throw new AnonSessionException(401, "malformed_jwt", "JWT must have 3 segments");
        }

        var parts = token.Split('.');
        if (parts.Length != 3 ||
            string.IsNullOrEmpty(parts[0]) ||
            string.IsNullOrEmpty(parts[1]) ||
            string.IsNullOrEmpty(parts[2]))
        {
            throw new AnonSessionException(401, "malformed_jwt", "JWT must have 3 segments");
        }

        var headerBytes = Base64UrlDecode(parts[0]);
        string? headerAlg;
        string? headerKid;
        try
        {
            using var headerDoc = JsonDocument.Parse(headerBytes);
            if (headerDoc.RootElement.ValueKind != JsonValueKind.Object)
            {
                throw new AnonSessionException(401, "malformed_jwt", "JWT header is not a JSON object");
            }

            headerAlg = ReadOptionalString(headerDoc.RootElement, "alg");
            headerKid = ReadOptionalString(headerDoc.RootElement, "kid");
        }
        catch (JsonException ex)
        {
            throw new AnonSessionException(401, "malformed_jwt", "JWT header is not valid base64url JSON", innerException: ex);
        }

        var preCheck = AnonSessionPolicy.ValidateJwtHeaderPolicy(headerAlg, headerKid, null);
        if (!preCheck.Ok)
        {
            throw new AnonSessionException(401, preCheck.Code!, $"Invalid JWT header ({preCheck.Code})");
        }

        var alg = headerAlg!;
        var kid = headerKid!;
        var jwk = await GetKeyAsync(kid, cancellationToken).ConfigureAwait(false);
        if (jwk is null)
        {
            throw new AnonSessionException(401, "unknown_kid", $"Unknown signing key: {kid}");
        }

        var jwkCheck = AnonSessionPolicy.ValidateJwtHeaderPolicy(alg, kid, jwk.Alg);
        if (!jwkCheck.Ok)
        {
            throw new AnonSessionException(401, jwkCheck.Code!, "JWT alg does not match JWK alg");
        }

        var signature = Base64UrlDecode(parts[2]);
        var signingInput = Encoding.ASCII.GetBytes($"{parts[0]}.{parts[1]}");

        bool valid;
        if (_customVerify is not null)
        {
            valid = await _customVerify(alg, jwk, signingInput, signature, cancellationToken)
                .ConfigureAwait(false);
        }
        else
        {
            valid = VerifySignatureWithKey(alg, jwk, signingInput, signature);
        }

        if (!valid)
        {
            throw new AnonSessionException(401, "invalid_signature", "JWT signature verification failed");
        }

        var payloadBytes = Base64UrlDecode(parts[1]);
        JsonDocument payloadDoc;
        try
        {
            payloadDoc = JsonDocument.Parse(payloadBytes);
        }
        catch (JsonException ex)
        {
            throw new AnonSessionException(401, "malformed_jwt", "JWT payload is not valid base64url JSON", innerException: ex);
        }

        using (payloadDoc)
        {
            if (payloadDoc.RootElement.ValueKind != JsonValueKind.Object)
            {
                throw new AnonSessionException(401, "malformed_jwt", "JWT payload is not a JSON object");
            }

            var root = payloadDoc.RootElement;
            var audMatch = true;
            if (!string.IsNullOrEmpty(_expectedAudience))
            {
                audMatch = false;
                if (root.TryGetProperty("aud", out var audProp))
                {
                    if (audProp.ValueKind == JsonValueKind.String)
                    {
                        audMatch = string.Equals(audProp.GetString(), _expectedAudience, StringComparison.Ordinal);
                    }
                    else if (audProp.ValueKind == JsonValueKind.Array)
                    {
                        foreach (var item in audProp.EnumerateArray())
                        {
                            if (item.ValueKind == JsonValueKind.String &&
                                string.Equals(item.GetString(), _expectedAudience, StringComparison.Ordinal))
                            {
                                audMatch = true;
                                break;
                            }
                        }
                    }
                }
            }

            var nowSec = options?.NowSec ?? _timeProvider.GetUtcNow().ToUnixTimeSeconds();
            var claimsCheck = AnonSessionPolicy.ValidateJwtClaimsPolicy(
                new JwtClaimsPolicyInput
                {
                    Exp = ReadOptionalLong(root, "exp"),
                    Nbf = ReadOptionalLong(root, "nbf"),
                    Iss = ReadOptionalString(root, "iss"),
                    AudMatch = audMatch,
                    Sub = ReadOptionalString(root, "sub"),
                    Anon = ReadOptionalBool(root, "anon"),
                },
                new JwtClaimsPolicyConfig
                {
                    NowSec = nowSec,
                    ClockToleranceSec = _clockToleranceSeconds,
                    ExpectedIssuer = _expectedIssuer,
                    RequireAudience = !string.IsNullOrEmpty(_expectedAudience),
                    RequireAnon = options?.RequireAnon ?? false,
                    RequireExp = options?.RequireExp ?? false,
                });

            if (!claimsCheck.Ok)
            {
                throw new AnonSessionException(
                    401,
                    claimsCheck.Code!,
                    $"JWT claim validation failed ({claimsCheck.Code})");
            }
        }

        return payloadBytes;
    }

    private static string? ReadOptionalString(JsonElement obj, string name)
    {
        if (obj.TryGetProperty(name, out var prop) && prop.ValueKind == JsonValueKind.String)
        {
            return prop.GetString();
        }

        return null;
    }

    private static long? ReadOptionalLong(JsonElement obj, string name)
    {
        if (obj.TryGetProperty(name, out var prop) && prop.ValueKind == JsonValueKind.Number)
        {
            if (prop.TryGetInt64(out var val))
            {
                return val;
            }

            if (prop.TryGetDouble(out var dbl) && double.IsFinite(dbl))
            {
                return (long)dbl;
            }
        }

        return null;
    }

    private static bool? ReadOptionalBool(JsonElement obj, string name)
    {
        if (obj.TryGetProperty(name, out var prop))
        {
            if (prop.ValueKind == JsonValueKind.True)
            {
                return true;
            }

            if (prop.ValueKind == JsonValueKind.False)
            {
                return false;
            }
        }

        return null;
    }

    /// <summary>
    /// Disposes internally created HTTP resources. Caller-provided <see cref="HttpMessageHandler"/> instances are never disposed.
    /// </summary>
    public void Dispose()
    {
        if (_ownsHttpClient)
        {
            _httpClient.Dispose();
        }
    }
}
