using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace AnonSession;

/// <summary>
/// Parameters passed to <see cref="Webhooks.VerifyWebhookSignature"/>.
/// </summary>
public sealed record VerifyWebhookSignatureOptions
{
    /// <summary>
    /// Project webhook signing secret (<c>whsec_...</c>).
    /// </summary>
    public required string Secret { get; init; }

    /// <summary>
    /// Raw value of the incoming <c>X-AnonSession-Signature</c> HTTP header (<c>t=&lt;unix&gt;,v1=&lt;hex&gt;</c>).
    /// </summary>
    public required string Header { get; init; }

    /// <summary>
    /// Exact raw request body bytes received over the wire before JSON parsing.
    /// </summary>
    public required byte[] RawBody { get; init; }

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
/// Verification options passed to <see cref="Webhooks.VerifyWebhookRequest(IEnumerable{KeyValuePair{string, string}}, byte[], VerifyWebhookRequestOptions)"/>
/// and <see cref="Webhooks.HandleWebhookAsync(IEnumerable{KeyValuePair{string, string}}, byte[], VerifyWebhookRequestOptions, WebhookHandlers, CancellationToken)"/>.
/// </summary>
public sealed record VerifyWebhookRequestOptions
{
    /// <summary>
    /// Project webhook signing secret (<c>whsec_...</c>).
    /// </summary>
    public required string Secret { get; init; }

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
/// Optional typed asynchronous callbacks dispatched by <see cref="Webhooks.HandleWebhookAsync(IEnumerable{KeyValuePair{string, string}}, byte[], VerifyWebhookRequestOptions, WebhookHandlers, CancellationToken)"/>.
/// </summary>
public sealed record WebhookHandlers
{
    /// <summary>
    /// Invoked when a new account adopts a guest principal (<c>principal.promoted</c>).
    /// </summary>
    public Func<PrincipalPromotedWebhookEvent, CancellationToken, Task>? OnPromoted { get; init; }

    /// <summary>
    /// Invoked when a guest principal merges into an existing account (<c>principal.merged</c>).
    /// </summary>
    public Func<PrincipalMergedWebhookEvent, CancellationToken, Task>? OnMerged { get; init; }

    /// <summary>
    /// Invoked when unclaimed anonymous principals expire (<c>principal.expired</c>).
    /// </summary>
    public Func<PrincipalExpiredWebhookEvent, CancellationToken, Task>? OnExpired { get; init; }

    /// <summary>
    /// Catch-all callback invoked for every verified webhook event after any specific handler.
    /// </summary>
    public Func<AnonSessionWebhookEvent, CancellationToken, Task>? OnEvent { get; init; }
}

/// <summary>
/// Constant-time HMAC-SHA256 webhook signature verification and typed event dispatch helpers.
/// </summary>
public static class Webhooks
{
    /// <summary>
    /// Verifies an <c>X-AnonSession-Signature: t=&lt;unix&gt;,v1=&lt;hex&gt;</c> header using constant-time HMAC-SHA256
    /// and replay-window validation (default <c>±300</c> seconds).
    /// </summary>
    /// <param name="options">Webhook secret, signature header, raw body bytes, and replay tolerance.</param>
    /// <returns><c>true</c> if the timestamp is within tolerance and the HMAC-SHA256 signature matches; otherwise <c>false</c>.</returns>
    public static bool VerifyWebhookSignature(VerifyWebhookSignatureOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);

        if (string.IsNullOrEmpty(options.Secret) || string.IsNullOrEmpty(options.Header))
        {
            return false;
        }

        var now = options.NowSec ?? DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        long? timestamp = null;
        string? sigHex = null;

        foreach (var part in options.Header.Split(','))
        {
            var trimmed = part.Trim();
            if (trimmed.StartsWith("t=", StringComparison.Ordinal))
            {
                if (long.TryParse(
                        trimmed.AsSpan(2),
                        NumberStyles.Integer,
                        CultureInfo.InvariantCulture,
                        out var parsedTs))
                {
                    timestamp = parsedTs;
                }
            }
            else if (trimmed.StartsWith("v1=", StringComparison.Ordinal))
            {
                sigHex = trimmed[3..];
            }
        }

        if (!timestamp.HasValue || string.IsNullOrEmpty(sigHex))
        {
            return false;
        }

        if (!AnonSessionPolicy.IsWebhookTimestampValid(timestamp.Value, now, options.ToleranceSeconds))
        {
            return false;
        }

        var prefixBytes = Encoding.UTF8.GetBytes($"{timestamp.Value.ToString(CultureInfo.InvariantCulture)}.");
        var signedPayload = new byte[prefixBytes.Length + options.RawBody.Length];
        Buffer.BlockCopy(prefixBytes, 0, signedPayload, 0, prefixBytes.Length);
        Buffer.BlockCopy(options.RawBody, 0, signedPayload, prefixBytes.Length, options.RawBody.Length);

        var keyBytes = Encoding.UTF8.GetBytes(options.Secret);
        var mac = HMACSHA256.HashData(keyBytes, signedPayload);
        var expectedHexBytes = Encoding.ASCII.GetBytes(Convert.ToHexString(mac).ToLowerInvariant());
        var actualHexBytes = Encoding.UTF8.GetBytes(sigHex.ToLowerInvariant());

        return CryptographicOperations.FixedTimeEquals(expectedHexBytes, actualHexBytes);
    }

    /// <summary>
    /// Verifies an incoming webhook request's signature, event header, and JSON body and returns the strongly typed <see cref="AnonSessionWebhookEvent"/>.
    /// </summary>
    /// <param name="headers">Incoming HTTP request headers.</param>
    /// <param name="rawBody">Exact raw UTF-8 request body string received over the wire.</param>
    /// <param name="options">Webhook signing secret and replay-window options.</param>
    /// <returns>Verified and parsed <see cref="AnonSessionWebhookEvent"/>.</returns>
    /// <exception cref="AnonSessionException">Thrown with status <c>401</c> on invalid signature or <c>400</c> on malformed/unknown event payloads.</exception>
    public static AnonSessionWebhookEvent VerifyWebhookRequest(
        IEnumerable<KeyValuePair<string, string>> headers,
        string rawBody,
        VerifyWebhookRequestOptions options)
    {
        ArgumentNullException.ThrowIfNull(rawBody);
        return VerifyWebhookRequest(headers, Encoding.UTF8.GetBytes(rawBody), options);
    }

    /// <summary>
    /// Verifies an incoming webhook request's signature, event header, and JSON body and returns the strongly typed <see cref="AnonSessionWebhookEvent"/>.
    /// </summary>
    /// <param name="headers">Incoming HTTP request headers.</param>
    /// <param name="rawBody">Exact raw request body bytes received over the wire.</param>
    /// <param name="options">Webhook signing secret and replay-window options.</param>
    /// <returns>Verified and parsed <see cref="AnonSessionWebhookEvent"/>.</returns>
    /// <exception cref="AnonSessionException">Thrown with status <c>401</c> on invalid signature or <c>400</c> on malformed/unknown event payloads.</exception>
    public static AnonSessionWebhookEvent VerifyWebhookRequest(
        IEnumerable<KeyValuePair<string, string>> headers,
        byte[] rawBody,
        VerifyWebhookRequestOptions options)
    {
        ArgumentNullException.ThrowIfNull(headers);
        ArgumentNullException.ThrowIfNull(rawBody);
        ArgumentNullException.ThrowIfNull(options);

        var signature = FindHeader(headers, "X-AnonSession-Signature") ?? string.Empty;
        var eventType = FindHeader(headers, "X-AnonSession-Event") ?? string.Empty;
        var deliveryId = FindHeader(headers, "X-AnonSession-Delivery");

        var valid = VerifyWebhookSignature(new VerifyWebhookSignatureOptions
        {
            Secret = options.Secret,
            Header = signature,
            RawBody = rawBody,
            ToleranceSeconds = options.ToleranceSeconds,
            NowSec = options.NowSec,
        });

        if (!valid)
        {
            throw new AnonSessionException(
                401,
                "invalid_webhook_signature",
                "X-AnonSession-Signature verification failed");
        }

        JsonDocument doc;
        try
        {
            doc = JsonDocument.Parse(rawBody);
        }
        catch (JsonException ex)
        {
            throw new AnonSessionException(
                400,
                "invalid_webhook_payload",
                "Webhook body is not valid JSON",
                innerException: ex);
        }

        using (doc)
        {
            if (doc.RootElement.ValueKind != JsonValueKind.Object)
            {
                throw new AnonSessionException(
                    400,
                    "invalid_webhook_payload",
                    "Webhook body must be a JSON object");
            }

            var root = doc.RootElement;

            if (string.Equals(eventType, WebhookEventType.PrincipalExpired, StringComparison.Ordinal))
            {
                var ids = new List<string>();
                if (root.TryGetProperty("principal_ids", out var idsProp) &&
                    idsProp.ValueKind == JsonValueKind.Array)
                {
                    foreach (var item in idsProp.EnumerateArray())
                    {
                        if (item.ValueKind == JsonValueKind.String && item.GetString() is { } id)
                        {
                            ids.Add(id);
                        }
                    }
                }

                var expired = new PrincipalExpiredWebhookEvent
                {
                    DeliveryId = deliveryId,
                    PrincipalIds = ids,
                };

                return new AnonSessionWebhookEvent
                {
                    Type = WebhookEventType.PrincipalExpired,
                    DeliveryId = deliveryId,
                    Expired = expired,
                };
            }

            if (string.Equals(eventType, WebhookEventType.PrincipalPromoted, StringComparison.Ordinal) ||
                string.Equals(eventType, WebhookEventType.PrincipalMerged, StringComparison.Ordinal))
            {
                var principalId = ReadRequiredString(root, "principal_id");
                var provider = ReadRequiredString(root, "provider");
                var providerUserId = ReadRequiredString(root, "provider_user_id");
                if (principalId is null || provider is null || providerUserId is null)
                {
                    throw new AnonSessionException(
                        400,
                        "invalid_webhook_payload",
                        $"Malformed {eventType} webhook payload");
                }

                var contextJson = ReadOptionalString(root, "context_json") ?? "{}";
                var mergedFrom = ReadOptionalString(root, "merged_from_principal_id");
                if (string.IsNullOrEmpty(mergedFrom))
                {
                    mergedFrom = null;
                }

                var shouldWriteExternalId = ReadOptionalBool(root, "should_write_external_id");
                var idempotentReplay = ReadOptionalBool(root, "idempotent_replay");
                var isMerged = string.Equals(eventType, WebhookEventType.PrincipalMerged, StringComparison.Ordinal);

                var rawOutcome = new ClaimOutcome
                {
                    Outcome = isMerged ? ClaimOutcomeKind.Merged : ClaimOutcomeKind.Promoted,
                    PrincipalId = principalId,
                    MergedFromPrincipalId = mergedFrom,
                    Provider = provider,
                    ProviderUserId = providerUserId,
                    ContextJson = contextJson,
                    ShouldWriteExternalId = shouldWriteExternalId,
                    IdempotentReplay = idempotentReplay,
                };

                var parsedContext = ParseContextJson(contextJson);

                if (isMerged)
                {
                    if (mergedFrom is null)
                    {
                        throw new AnonSessionException(
                            400,
                            "invalid_webhook_payload",
                            "principal.merged payload missing merged_from_principal_id");
                    }

                    var merged = new PrincipalMergedWebhookEvent
                    {
                        DeliveryId = deliveryId,
                        PrincipalId = principalId,
                        MergedFromPrincipalId = mergedFrom,
                        Provider = provider,
                        UserId = providerUserId,
                        Context = parsedContext,
                        Raw = rawOutcome,
                    };

                    return new AnonSessionWebhookEvent
                    {
                        Type = WebhookEventType.PrincipalMerged,
                        DeliveryId = deliveryId,
                        Merged = merged,
                    };
                }

                var promoted = new PrincipalPromotedWebhookEvent
                {
                    DeliveryId = deliveryId,
                    PrincipalId = principalId,
                    Provider = provider,
                    UserId = providerUserId,
                    Context = parsedContext,
                    ShouldWriteExternalId = shouldWriteExternalId,
                    Raw = rawOutcome,
                };

                return new AnonSessionWebhookEvent
                {
                    Type = WebhookEventType.PrincipalPromoted,
                    DeliveryId = deliveryId,
                    Promoted = promoted,
                };
            }

            var label = string.IsNullOrEmpty(eventType) ? "(missing)" : eventType;
            throw new AnonSessionException(
                400,
                "unknown_webhook_event",
                $"Unsupported X-AnonSession-Event header: {label}");
        }
    }

    /// <summary>
    /// Verifies an incoming webhook request and dispatches it to matching callbacks on <paramref name="handlers"/>.
    /// </summary>
    /// <param name="headers">Incoming HTTP request headers.</param>
    /// <param name="rawBody">Exact raw UTF-8 request body string received over the wire.</param>
    /// <param name="options">Webhook signing secret and replay-window options.</param>
    /// <param name="handlers">Typed event callbacks to invoke.</param>
    /// <param name="cancellationToken">Optional cancellation token passed to callbacks.</param>
    /// <returns>The verified <see cref="AnonSessionWebhookEvent"/> after handlers complete.</returns>
    public static Task<AnonSessionWebhookEvent> HandleWebhookAsync(
        IEnumerable<KeyValuePair<string, string>> headers,
        string rawBody,
        VerifyWebhookRequestOptions options,
        WebhookHandlers handlers,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(rawBody);
        return HandleWebhookAsync(headers, Encoding.UTF8.GetBytes(rawBody), options, handlers, cancellationToken);
    }

    /// <summary>
    /// Verifies an incoming webhook request and dispatches it to matching callbacks on <paramref name="handlers"/>.
    /// </summary>
    /// <param name="headers">Incoming HTTP request headers.</param>
    /// <param name="rawBody">Exact raw request body bytes received over the wire.</param>
    /// <param name="options">Webhook signing secret and replay-window options.</param>
    /// <param name="handlers">Typed event callbacks to invoke.</param>
    /// <param name="cancellationToken">Optional cancellation token passed to callbacks.</param>
    /// <returns>The verified <see cref="AnonSessionWebhookEvent"/> after handlers complete.</returns>
    public static async Task<AnonSessionWebhookEvent> HandleWebhookAsync(
        IEnumerable<KeyValuePair<string, string>> headers,
        byte[] rawBody,
        VerifyWebhookRequestOptions options,
        WebhookHandlers handlers,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(handlers);

        var ev = VerifyWebhookRequest(headers, rawBody, options);

        if (ev.Promoted is not null && handlers.OnPromoted is not null)
        {
            await handlers.OnPromoted(ev.Promoted, cancellationToken).ConfigureAwait(false);
        }
        else if (ev.Merged is not null && handlers.OnMerged is not null)
        {
            await handlers.OnMerged(ev.Merged, cancellationToken).ConfigureAwait(false);
        }
        else if (ev.Expired is not null && handlers.OnExpired is not null)
        {
            await handlers.OnExpired(ev.Expired, cancellationToken).ConfigureAwait(false);
        }

        if (handlers.OnEvent is not null)
        {
            await handlers.OnEvent(ev, cancellationToken).ConfigureAwait(false);
        }

        return ev;
    }

    internal static IReadOnlyDictionary<string, JsonElement> ParseContextJson(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw))
        {
            return new Dictionary<string, JsonElement>(StringComparer.Ordinal);
        }

        try
        {
            using var doc = JsonDocument.Parse(raw);
            if (doc.RootElement.ValueKind != JsonValueKind.Object)
            {
                return new Dictionary<string, JsonElement>(StringComparer.Ordinal);
            }

            var result = new Dictionary<string, JsonElement>(StringComparer.Ordinal);
            foreach (var prop in doc.RootElement.EnumerateObject())
            {
                result[prop.Name] = prop.Value.Clone();
            }

            return result;
        }
        catch (JsonException)
        {
            return new Dictionary<string, JsonElement>(StringComparer.Ordinal);
        }
    }

    private static string? FindHeader(IEnumerable<KeyValuePair<string, string>> headers, string name)
    {
        foreach (var header in headers)
        {
            if (string.Equals(header.Key, name, StringComparison.OrdinalIgnoreCase))
            {
                return header.Value;
            }
        }

        return null;
    }

    private static string? ReadRequiredString(JsonElement obj, string name)
    {
        if (obj.TryGetProperty(name, out var prop) && prop.ValueKind == JsonValueKind.String)
        {
            var value = prop.GetString();
            if (!string.IsNullOrEmpty(value))
            {
                return value;
            }
        }

        return null;
    }

    private static string? ReadOptionalString(JsonElement obj, string name)
    {
        if (obj.TryGetProperty(name, out var prop) && prop.ValueKind == JsonValueKind.String)
        {
            return prop.GetString();
        }

        return null;
    }

    private static bool ReadOptionalBool(JsonElement obj, string name)
    {
        return obj.TryGetProperty(name, out var prop) && prop.ValueKind == JsonValueKind.True;
    }
}
