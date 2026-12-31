using System.Net;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;

namespace AnonSession;

/// <summary>
/// Parsed JSON response paired with selected response headers returned by <see cref="AnonHttpClient"/>.
/// </summary>
/// <typeparam name="T">Deserialized response body type.</typeparam>
public sealed record HttpJsonResponse<T>
{
    /// <summary>
    /// Deserialized response payload.
    /// </summary>
    public required T Data { get; init; }

    /// <summary>
    /// First <c>Set-Cookie</c> response header value, if present.
    /// </summary>
    public string? SetCookie { get; init; }

    /// <summary>
    /// All <c>Set-Cookie</c> response header values, if present.
    /// </summary>
    public IReadOnlyList<string> SetCookies { get; init; } = [];

    /// <summary>
    /// Response headers returned by the server.
    /// </summary>
    public required HttpResponseHeaders Headers { get; init; }
}

internal readonly record struct SetCookieRefreshUpdate(bool Present, string? Value);

/// <summary>
/// Authenticated HTTP client used internally by <see cref="AnonSessionClient"/> and <see cref="AnonSessionServer"/>.
/// </summary>
public sealed class AnonHttpClient : IDisposable
{
    /// <summary>
    /// Default hosted AnonSession API base URL (<c>https://api.anonsession.com</c>).
    /// </summary>
    public const string DefaultBaseUrl = "https://api.anonsession.com";

    /// <summary>
    /// Default overall HTTP request timeout applied to SDK-created <see cref="HttpClient"/> instances (30 seconds).
    /// </summary>
    public static readonly TimeSpan DefaultTimeout = TimeSpan.FromSeconds(30);

    /// <summary>
    /// Default TCP connect timeout applied to SDK-created <see cref="HttpClient"/> instances (10 seconds).
    /// </summary>
    public static readonly TimeSpan DefaultConnectTimeout = TimeSpan.FromSeconds(10);

    internal static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNameCaseInsensitive = false,
    };

    private readonly string _apiKey;
    private readonly HttpClient _httpClient;
    private readonly bool _ownsHttpClient;

    /// <summary>
    /// Normalized AnonSession API base URL without a trailing slash.
    /// </summary>
    public string BaseUrl { get; }

    /// <summary>
    /// Underlying <see cref="HttpClient"/> used to execute requests.
    /// </summary>
    internal HttpClient RawHttpClient => _httpClient;

    /// <summary>
    /// Creates an authenticated <see cref="AnonHttpClient"/> with guaranteed cookie isolation (<c>UseCookies = false</c>).
    /// </summary>
    /// <param name="baseUrl">Optional API base URL (defaults to <see cref="DefaultBaseUrl"/>).</param>
    /// <param name="apiKey">Publishable (<c>pk_...</c>) or secret (<c>sk_...</c>) API key.</param>
    /// <param name="httpMessageHandler">
    /// Optional caller-managed <see cref="HttpMessageHandler"/>. Never disposed by this instance.
    /// Must disable automatic cookie handling (<c>UseCookies = false</c>); passing an <see cref="HttpClientHandler"/>
    /// or <see cref="SocketsHttpHandler"/> with <c>UseCookies = true</c> throws <see cref="ArgumentException"/>.
    /// </param>
    public AnonHttpClient(
        string? baseUrl,
        string apiKey,
        HttpMessageHandler? httpMessageHandler = null)
        : this(
            baseUrl,
            apiKey ?? throw new ArgumentNullException(nameof(apiKey)),
            CreateIsolatedHttpClient(httpMessageHandler),
            ownsHttpClient: true,
            borrowedSentinel: 0)
    {
    }

    internal static AnonHttpClient CreateBorrowed(
        string? baseUrl,
        string apiKey,
        HttpClient httpClient) =>
        new(baseUrl, apiKey, httpClient, ownsHttpClient: false, borrowedSentinel: 0);

    private AnonHttpClient(
        string? baseUrl,
        string apiKey,
        HttpClient httpClient,
        bool ownsHttpClient,
        byte borrowedSentinel)
    {
        _ = borrowedSentinel;
        ArgumentNullException.ThrowIfNull(apiKey);
        ArgumentNullException.ThrowIfNull(httpClient);

        BaseUrl = (string.IsNullOrWhiteSpace(baseUrl) ? DefaultBaseUrl : baseUrl).TrimEnd('/');
        _apiKey = apiKey;
        _httpClient = httpClient;
        _ownsHttpClient = ownsHttpClient;
    }

    /// <summary>
    /// Validates that a caller-supplied <see cref="HttpMessageHandler"/> (and any wrapped inner handlers)
    /// disables automatic cookie handling (<c>UseCookies = false</c>).
    /// </summary>
    /// <param name="httpMessageHandler">Handler to validate.</param>
    /// <exception cref="ArgumentNullException">Thrown when <paramref name="httpMessageHandler"/> is <c>null</c>.</exception>
    /// <exception cref="ArgumentException">
    /// Thrown when <paramref name="httpMessageHandler"/> (or an inner handler in a <see cref="DelegatingHandler"/> chain)
    /// is an <see cref="HttpClientHandler"/> or <see cref="SocketsHttpHandler"/> with <c>UseCookies == true</c>.
    /// </exception>
    public static void ValidateIsolatedHandler(HttpMessageHandler httpMessageHandler)
    {
        ArgumentNullException.ThrowIfNull(httpMessageHandler);

        HttpMessageHandler? current = httpMessageHandler;
        var visited = new HashSet<HttpMessageHandler>(ReferenceEqualityComparer.Instance);
        while (current is not null && visited.Add(current))
        {
            if (current is HttpClientHandler { UseCookies: true })
            {
                throw new ArgumentException(
                    "HttpMessageHandler must disable automatic cookie handling (UseCookies = false) to guarantee cross-visitor cookie isolation and generation-safe cookie management.",
                    nameof(httpMessageHandler));
            }

            if (current is SocketsHttpHandler { UseCookies: true })
            {
                throw new ArgumentException(
                    "HttpMessageHandler must disable automatic cookie handling (UseCookies = false) to guarantee cross-visitor cookie isolation and generation-safe cookie management.",
                    nameof(httpMessageHandler));
            }

            current = current is DelegatingHandler delegating ? delegating.InnerHandler : null;
        }
    }

    /// <summary>
    /// Creates a hardened <see cref="HttpClient"/> with finite connect and request timeouts and <c>UseCookies = false</c>.
    /// </summary>
    /// <returns>A configured <see cref="HttpClient"/> instance with automatic cookie handling disabled.</returns>
    public static HttpClient CreateDefaultHttpClient()
    {
        var handler = new SocketsHttpHandler
        {
            ConnectTimeout = DefaultConnectTimeout,
            PooledConnectionLifetime = TimeSpan.FromMinutes(2),
            UseCookies = false,
        };

        return new HttpClient(handler, disposeHandler: true)
        {
            Timeout = DefaultTimeout,
        };
    }

    /// <summary>
    /// Creates a hardened <see cref="HttpClient"/> backed by an optional validated <see cref="HttpMessageHandler"/>
    /// (never disposing the caller-provided handler) or the default cookie-isolated <see cref="SocketsHttpHandler"/>.
    /// </summary>
    /// <param name="httpMessageHandler">Optional caller-managed handler with <c>UseCookies = false</c>.</param>
    /// <returns>A configured <see cref="HttpClient"/> instance.</returns>
    /// <exception cref="ArgumentException">
    /// Thrown when <paramref name="httpMessageHandler"/> enables automatic cookie handling (<c>UseCookies == true</c>).
    /// </exception>
    public static HttpClient CreateIsolatedHttpClient(HttpMessageHandler? httpMessageHandler = null)
    {
        if (httpMessageHandler is null)
        {
            return CreateDefaultHttpClient();
        }

        ValidateIsolatedHandler(httpMessageHandler);
        return new HttpClient(httpMessageHandler, disposeHandler: false)
        {
            Timeout = DefaultTimeout,
        };
    }

    /// <summary>
    /// Sends an authenticated JSON HTTP request and deserializes the response body into <typeparamref name="T"/>.
    /// </summary>
    /// <typeparam name="T">Expected JSON response payload type.</typeparam>
    /// <param name="method">HTTP method.</param>
    /// <param name="path">Request path relative to <see cref="BaseUrl"/> (for example <c>"/v1/sessions"</c>).</param>
    /// <param name="body">Optional request body object to serialize as JSON.</param>
    /// <param name="extraHeaders">Optional extra request headers.</param>
    /// <param name="cancellationToken">Optional cancellation token.</param>
    /// <returns>Deserialized JSON payload paired with response headers.</returns>
    /// <exception cref="AnonSessionException">Thrown on network failure, non-2xx status, or invalid JSON response.</exception>
    public async Task<HttpJsonResponse<T>> RequestAsync<T>(
        HttpMethod method,
        string path,
        object? body = null,
        IEnumerable<KeyValuePair<string, string>>? extraHeaders = null,
        CancellationToken cancellationToken = default)
    {
        using var response = await SendCoreAsync(method, path, body, extraHeaders, cancellationToken)
            .ConfigureAwait(false);
        var rawText = await response.Content.ReadAsStringAsync(cancellationToken).ConfigureAwait(false);

        if (!response.IsSuccessStatusCode)
        {
            throw BuildErrorException(response, rawText);
        }

        T? parsed;
        try
        {
            parsed = JsonSerializer.Deserialize<T>(rawText, JsonOptions);
        }
        catch (JsonException ex)
        {
            throw new AnonSessionException(
                502,
                "invalid_response",
                $"Failed to decode JSON response: {ex.Message}",
                ExtractHeaderValue(response.Headers, "X-Request-Id"),
                innerException: ex);
        }

        if (parsed is null)
        {
            throw new AnonSessionException(
                502,
                "invalid_response",
                "AnonSession API returned an empty or null JSON response",
                ExtractHeaderValue(response.Headers, "X-Request-Id"));
        }

        var setCookies = ExtractHeaderValues(response.Headers, "Set-Cookie");
        return new HttpJsonResponse<T>
        {
            Data = parsed,
            SetCookie = setCookies.Count > 0 ? setCookies[0] : null,
            SetCookies = setCookies,
            Headers = response.Headers,
        };
    }

    /// <summary>
    /// Sends an authenticated JSON HTTP request where no response payload is required.
    /// </summary>
    /// <param name="method">HTTP method.</param>
    /// <param name="path">Request path relative to <see cref="BaseUrl"/>.</param>
    /// <param name="body">Optional request body object to serialize as JSON.</param>
    /// <param name="extraHeaders">Optional extra request headers.</param>
    /// <param name="cancellationToken">Optional cancellation token.</param>
    /// <exception cref="AnonSessionException">Thrown on network failure or non-2xx HTTP status.</exception>
    public async Task RequestNoContentAsync(
        HttpMethod method,
        string path,
        object? body = null,
        IEnumerable<KeyValuePair<string, string>>? extraHeaders = null,
        CancellationToken cancellationToken = default)
    {
        using var response = await SendCoreAsync(method, path, body, extraHeaders, cancellationToken)
            .ConfigureAwait(false);
        var rawText = await response.Content.ReadAsStringAsync(cancellationToken).ConfigureAwait(false);

        if (!response.IsSuccessStatusCode)
        {
            throw BuildErrorException(response, rawText);
        }
    }

    private async Task<HttpResponseMessage> SendCoreAsync(
        HttpMethod method,
        string path,
        object? body,
        IEnumerable<KeyValuePair<string, string>>? extraHeaders,
        CancellationToken cancellationToken)
    {
        using var request = new HttpRequestMessage(method, $"{BaseUrl}{path}");
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", _apiKey);
        request.Headers.UserAgent.ParseAdd($"anonsession-dotnet/{AnonSessionVersion.Version}");

        if (extraHeaders is not null)
        {
            foreach (var header in extraHeaders)
            {
                if (!string.Equals(header.Key, "Authorization", StringComparison.OrdinalIgnoreCase) &&
                    !string.Equals(header.Key, "Content-Type", StringComparison.OrdinalIgnoreCase))
                {
                    request.Headers.TryAddWithoutValidation(header.Key, header.Value);
                }
            }
        }

        if (body is not null)
        {
            var json = JsonSerializer.Serialize(body, JsonOptions);
            request.Content = new StringContent(json, Encoding.UTF8, "application/json");
        }

        try
        {
            return await _httpClient.SendAsync(request, cancellationToken).ConfigureAwait(false);
        }
        catch (HttpRequestException ex)
        {
            throw new AnonSessionException(
                503,
                "network_error",
                $"AnonSession HTTP request failed: {ex.Message}",
                innerException: ex);
        }
        catch (TaskCanceledException ex) when (!cancellationToken.IsCancellationRequested)
        {
            throw new AnonSessionException(
                504,
                "request_timeout",
                $"AnonSession HTTP request timed out: {ex.Message}",
                innerException: ex);
        }
    }

    internal static AnonSessionException BuildErrorException(HttpResponseMessage response, string rawText)
    {
        var status = (int)response.StatusCode;
        var requestId = ExtractHeaderValue(response.Headers, "X-Request-Id");
        var retryAfter = ExtractRetryAfterSeconds(response.Headers);
        var (code, message) = ReadErrorDetails(rawText, status);

        return new AnonSessionException(status, code, message, requestId, retryAfter);
    }

    internal static (string Code, string Message) ReadErrorDetails(string rawText, int status)
    {
        if (!string.IsNullOrWhiteSpace(rawText))
        {
            try
            {
                using var doc = JsonDocument.Parse(rawText);
                if (doc.RootElement.ValueKind == JsonValueKind.Object)
                {
                    string? code = null;
                    string? message = null;

                    if (doc.RootElement.TryGetProperty("code", out var topCode) &&
                        topCode.ValueKind == JsonValueKind.String)
                    {
                        code = topCode.GetString();
                    }

                    if (doc.RootElement.TryGetProperty("message", out var topMsg) &&
                        topMsg.ValueKind == JsonValueKind.String)
                    {
                        message = topMsg.GetString();
                    }

                    if (doc.RootElement.TryGetProperty("error", out var nested) &&
                        nested.ValueKind == JsonValueKind.Object)
                    {
                        if (nested.TryGetProperty("code", out var nestedCode) &&
                            nestedCode.ValueKind == JsonValueKind.String &&
                            !string.IsNullOrEmpty(nestedCode.GetString()))
                        {
                            code = nestedCode.GetString();
                        }

                        if (nested.TryGetProperty("message", out var nestedMsg) &&
                            nestedMsg.ValueKind == JsonValueKind.String &&
                            !string.IsNullOrEmpty(nestedMsg.GetString()))
                        {
                            message = nestedMsg.GetString();
                        }
                    }

                    return (
                        string.IsNullOrEmpty(code) ? $"http_{status}" : code,
                        string.IsNullOrEmpty(message) ? rawText : message);
                }
            }
            catch (JsonException)
            {
                // Fall back to raw text below.
            }
        }

        return (
            $"http_{status}",
            string.IsNullOrEmpty(rawText) ? $"Request failed with status {status}" : rawText);
    }

    internal static string? ExtractHeaderValue(HttpResponseHeaders headers, string name)
    {
        if (headers.TryGetValues(name, out var values))
        {
            foreach (var v in values)
            {
                return v;
            }
        }

        return null;
    }

    internal static IReadOnlyList<string> ExtractHeaderValues(HttpResponseHeaders headers, string name)
    {
        if (headers.TryGetValues(name, out var values))
        {
            return [.. values];
        }

        return [];
    }

    internal static SetCookieRefreshUpdate ParseRefreshCookieUpdate(
        HttpResponseHeaders headers,
        DateTimeOffset now)
    {
        if (!headers.TryGetValues("Set-Cookie", out var setCookies))
        {
            return default;
        }

        return ParseRefreshCookieUpdate(setCookies, now);
    }

    internal static SetCookieRefreshUpdate ParseRefreshCookieUpdate(
        IEnumerable<string> setCookies,
        DateTimeOffset now)
    {
        var found = false;
        string? latestValue = null;

        foreach (var setCookie in setCookies)
        {
            if (string.IsNullOrWhiteSpace(setCookie))
            {
                continue;
            }

            var parts = setCookie.Split(';');
            var pair = parts[0].Trim();
            var eqIdx = pair.IndexOf('=');
            if (eqIdx < 0)
            {
                continue;
            }

            var cookieName = pair[..eqIdx].Trim();
            if (!string.Equals(cookieName, "as_refresh", StringComparison.Ordinal))
            {
                continue;
            }

            var cookieValue = pair[(eqIdx + 1)..].Trim();
            var cleared = cookieValue.Length == 0;

            for (var i = 1; i < parts.Length; i++)
            {
                var attr = parts[i].Trim();
                var attrEq = attr.IndexOf('=');
                if (attrEq < 0)
                {
                    continue;
                }

                var attrName = attr[..attrEq].Trim();
                var attrVal = attr[(attrEq + 1)..].Trim();

                if (string.Equals(attrName, "Max-Age", StringComparison.OrdinalIgnoreCase))
                {
                    if (long.TryParse(
                            attrVal,
                            System.Globalization.NumberStyles.Integer,
                            System.Globalization.CultureInfo.InvariantCulture,
                            out var maxAge) &&
                        maxAge <= 0)
                    {
                        cleared = true;
                    }
                }
                else if (string.Equals(attrName, "Expires", StringComparison.OrdinalIgnoreCase))
                {
                    if (DateTimeOffset.TryParse(
                            attrVal,
                            System.Globalization.CultureInfo.InvariantCulture,
                            System.Globalization.DateTimeStyles.AssumeUniversal | System.Globalization.DateTimeStyles.AdjustToUniversal,
                            out var expiresAt) &&
                        expiresAt <= now)
                    {
                        cleared = true;
                    }
                }
            }

            found = true;
            latestValue = cleared ? null : cookieValue;
        }

        return new SetCookieRefreshUpdate(found, latestValue);
    }

    internal static int? ExtractRetryAfterSeconds(HttpResponseHeaders headers)
    {
        if (headers.RetryAfter?.Delta is { } delta)
        {
            return (int)Math.Ceiling(delta.TotalSeconds);
        }

        var raw = ExtractHeaderValue(headers, "Retry-After");
        if (int.TryParse(raw, out var seconds))
        {
            return seconds;
        }

        return null;
    }

    /// <summary>
    /// Converts multi-value HTTP header collections (such as <see cref="HttpRequestHeaders"/> or ASP.NET Core header dictionaries)
    /// into flat key-value header pairs accepted by AnonSession helpers.
    /// </summary>
    /// <param name="headers">Multi-value header sequence.</param>
    /// <returns>Flattened sequence of header key-value pairs.</returns>
    public static IReadOnlyList<KeyValuePair<string, string>> FlattenHeaders(
        IEnumerable<KeyValuePair<string, IEnumerable<string>>>? headers)
    {
        if (headers is null)
        {
            return [];
        }

        var list = new List<KeyValuePair<string, string>>();
        foreach (var entry in headers)
        {
            foreach (var value in entry.Value)
            {
                list.Add(new KeyValuePair<string, string>(entry.Key, value));
            }
        }

        return list;
    }

    /// <summary>
    /// Extracts a named cookie value from incoming HTTP request headers.
    /// </summary>
    /// <param name="headers">Incoming request headers.</param>
    /// <param name="name">Cookie name to extract (defaults to <c>"as_refresh"</c>).</param>
    /// <returns>The cookie value if found, or <c>null</c> when absent.</returns>
    public static string? ExtractCookie(
        IEnumerable<KeyValuePair<string, string>>? headers,
        string name = "as_refresh")
    {
        if (headers is null)
        {
            return null;
        }

        var cookieName = string.IsNullOrEmpty(name) ? "as_refresh" : name;
        var prefix = $"{cookieName}=";

        foreach (var header in headers)
        {
            if (!string.Equals(header.Key, "Cookie", StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            if (string.IsNullOrEmpty(header.Value))
            {
                continue;
            }

            foreach (var part in header.Value.Split(';'))
            {
                var trimmed = part.Trim();
                if (trimmed.StartsWith(prefix, StringComparison.Ordinal))
                {
                    return trimmed[prefix.Length..];
                }
            }
        }

        return null;
    }

    /// <summary>
    /// Extracts a named cookie value from an <see cref="HttpRequestMessage"/>.
    /// </summary>
    /// <param name="request">Incoming HTTP request message.</param>
    /// <param name="name">Cookie name to extract (defaults to <c>"as_refresh"</c>).</param>
    /// <returns>The cookie value if found, or <c>null</c> when absent.</returns>
    public static string? ExtractCookieFromRequest(HttpRequestMessage? request, string name = "as_refresh")
    {
        if (request is null)
        {
            return null;
        }

        return ExtractCookie(FlattenHeaders(request.Headers), name);
    }

    /// <summary>
    /// Extracts a Bearer token from the <c>Authorization</c> header of incoming HTTP headers.
    /// </summary>
    /// <param name="headers">Incoming request headers.</param>
    /// <returns>Trimmed Bearer token string, or <c>null</c> when missing or not using the Bearer scheme.</returns>
    public static string? ExtractBearer(IEnumerable<KeyValuePair<string, string>>? headers)
    {
        if (headers is null)
        {
            return null;
        }

        foreach (var header in headers)
        {
            if (!string.Equals(header.Key, "Authorization", StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            var auth = header.Value?.Trim();
            if (string.IsNullOrEmpty(auth) || auth.Length <= 7)
            {
                continue;
            }

            if (!auth.StartsWith("Bearer", StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            var sep = auth[6];
            if (sep != ' ' && sep != '\t')
            {
                continue;
            }

            var token = auth[7..].Trim();
            if (!string.IsNullOrEmpty(token))
            {
                return token;
            }
        }

        return null;
    }

    /// <summary>
    /// Extracts a Bearer token from the <c>Authorization</c> header of an <see cref="HttpRequestMessage"/>.
    /// </summary>
    /// <param name="request">Incoming HTTP request message.</param>
    /// <returns>Trimmed Bearer token string, or <c>null</c> when missing or not using the Bearer scheme.</returns>
    public static string? ExtractBearerFromRequest(HttpRequestMessage? request)
    {
        if (request is null)
        {
            return null;
        }

        return ExtractBearer(FlattenHeaders(request.Headers));
    }

    /// <summary>
    /// Disposes the underlying <see cref="HttpClient"/> if owned by this instance.
    /// Caller-provided <see cref="HttpMessageHandler"/> instances are never disposed.
    /// </summary>
    public void Dispose()
    {
        if (_ownsHttpClient)
        {
            _httpClient.Dispose();
        }
    }
}
