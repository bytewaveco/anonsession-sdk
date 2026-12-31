package com.anonsession;

import com.fasterxml.jackson.databind.JsonNode;
import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpHeaders;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;

/**
 * Authenticated HTTP client used internally by {@link AnonSessionClient} and
 * {@link AnonSessionServer}, built on JDK 17 {@link HttpClient}.
 *
 * <p>Applies finite connect ({@code 10s}) and request ({@code 30s}) timeouts by default, and
 * enforces strict cookie isolation: underlying {@link HttpClient} instances never attach a
 * {@link java.net.CookieHandler} (cookie-mode refresh tokens are managed explicitly inside
 * {@link AnonSessionClient}).
 */
public final class AnonHttpClient {

    /**
     * Default hosted AnonSession API base URL ({@code https://api.anonsession.com}).
     */
    public static final String DEFAULT_BASE_URL = "https://api.anonsession.com";

    /**
     * Default TCP connect timeout applied to SDK-created {@link HttpClient} instances ({@code 10s}).
     */
    public static final Duration DEFAULT_CONNECT_TIMEOUT = Duration.ofSeconds(10);

    /**
     * Default per-request timeout applied to HTTP calls ({@code 30s}).
     */
    public static final Duration DEFAULT_REQUEST_TIMEOUT = Duration.ofSeconds(30);

    private final String baseUrl;
    private final String apiKey;
    private final HttpClient httpClient;
    private final Duration requestTimeout;

    /**
     * Decoded response body paired with response headers.
     *
     * @param <T> decoded response payload type.
     * @param data parsed response payload, or {@code null} when no payload was requested or returned.
     * @param headers HTTP response headers returned by the server.
     */
    public record Response<T>(T data, HttpHeaders headers) {
    }

    /**
     * Creates an authenticated {@code AnonHttpClient}.
     *
     * @param baseUrl API base URL (defaults to {@link #DEFAULT_BASE_URL} when {@code null} or blank).
     * @param apiKey publishable ({@code pk_...}) or secret ({@code sk_...}) API key.
     * @param customClient optional caller-supplied {@link HttpClient}; must not have a {@link java.net.CookieHandler} attached.
     * @param persistCookies retained for signature compatibility; underlying HTTP clients are always cookie-isolated.
     * @throws IllegalArgumentException when {@code customClient} has a {@link java.net.CookieHandler} configured.
     */
    public AnonHttpClient(String baseUrl, String apiKey, HttpClient customClient, boolean persistCookies) {
        this(baseUrl, apiKey, customClient, persistCookies, DEFAULT_REQUEST_TIMEOUT);
    }

    /**
     * Creates an authenticated {@code AnonHttpClient} with a custom per-request timeout.
     *
     * @param baseUrl API base URL (defaults to {@link #DEFAULT_BASE_URL} when {@code null} or blank).
     * @param apiKey publishable ({@code pk_...}) or secret ({@code sk_...}) API key.
     * @param customClient optional caller-supplied {@link HttpClient}; must not configure a {@link java.net.CookieHandler}.
     * @param persistCookies retained for signature compatibility; underlying HTTP clients are always cookie-isolated.
     * @param requestTimeout per-request timeout (defaults to {@link #DEFAULT_REQUEST_TIMEOUT} when {@code null} or non-positive).
     * @throws IllegalArgumentException when {@code customClient} has a {@link java.net.CookieHandler} configured.
     */
    public AnonHttpClient(
            String baseUrl,
            String apiKey,
            HttpClient customClient,
            boolean persistCookies,
            Duration requestTimeout) {
        String normalized = (baseUrl == null || baseUrl.isBlank()) ? DEFAULT_BASE_URL : baseUrl.trim();
        while (normalized.endsWith("/")) {
            normalized = normalized.substring(0, normalized.length() - 1);
        }
        this.baseUrl = normalized;
        this.apiKey = Objects.requireNonNull(apiKey, "apiKey");
        this.httpClient = resolveHttpClient(customClient, persistCookies);
        this.requestTimeout = (requestTimeout == null || requestTimeout.isZero() || requestTimeout.isNegative())
                ? DEFAULT_REQUEST_TIMEOUT
                : requestTimeout;
    }

    static HttpClient resolveHttpClient(HttpClient customClient, boolean persistCookies) {
        if (customClient != null) {
            if (customClient.cookieHandler().isPresent()) {
                throw new IllegalArgumentException(
                        "AnonSession HTTP clients must not attach a CookieHandler to prevent unguarded or cross-visitor cookie leakage");
            }
            return customClient;
        }
        return HttpClient.newBuilder()
                .connectTimeout(DEFAULT_CONNECT_TIMEOUT)
                .build();
    }

    /**
     * Returns the normalized API base URL without a trailing slash.
     *
     * @return base URL string.
     */
    public String getBaseUrl() {
        return baseUrl;
    }

    /**
     * Returns the underlying JDK {@link HttpClient}.
     *
     * @return underlying {@link HttpClient}.
     */
    public HttpClient getHttpClient() {
        return httpClient;
    }

    /**
     * Returns the configured per-request timeout.
     *
     * @return per-request timeout duration.
     */
    public Duration getRequestTimeout() {
        return requestTimeout;
    }

    /**
     * Sends an authenticated JSON HTTP request and parses the response into {@code responseType}.
     *
     * @param <T> expected response payload type.
     * @param method HTTP method (for example {@code "GET"}, {@code "POST"}, {@code "PATCH"}).
     * @param path request path relative to {@link #getBaseUrl()} (for example {@code "/v1/sessions"}).
     * @param body optional JSON body object to serialize, or {@code null}.
     * @param responseType class to deserialize the JSON response into, or {@code null} to skip decoding.
     * @param extraHeaders optional additional request headers, or {@code null}.
     * @return parsed response payload and response headers.
     * @throws AnonSessionException on serialization, network, HTTP error status, or JSON decode failure.
     */
    public <T> Response<T> request(
            String method,
            String path,
            Object body,
            Class<T> responseType,
            Map<String, String> extraHeaders) {
        HttpRequest.Builder reqBuilder = HttpRequest.newBuilder()
                .uri(URI.create(baseUrl + path))
                .timeout(requestTimeout)
                .header("Authorization", "Bearer " + apiKey)
                .header("Accept", "application/json");

        if (extraHeaders != null) {
            for (Map.Entry<String, String> entry : extraHeaders.entrySet()) {
                if (entry.getKey() != null && entry.getValue() != null) {
                    reqBuilder.header(entry.getKey(), entry.getValue());
                }
            }
        }

        HttpRequest.BodyPublisher publisher;
        if (body != null) {
            try {
                byte[] encoded = JsonSupport.MAPPER.writeValueAsBytes(body);
                reqBuilder.header("Content-Type", "application/json");
                publisher = HttpRequest.BodyPublishers.ofByteArray(encoded);
            } catch (IOException e) {
                throw new AnonSessionException(400, "invalid_request", "Failed to serialize JSON body", e);
            }
        } else {
            publisher = HttpRequest.BodyPublishers.noBody();
        }
        reqBuilder.method(method, publisher);

        HttpResponse<byte[]> res;
        try {
            res = httpClient.send(reqBuilder.build(), HttpResponse.BodyHandlers.ofByteArray());
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new AnonSessionException(499, "request_interrupted", "AnonSession HTTP request interrupted", e);
        } catch (IOException e) {
            throw new AnonSessionException(503, "network_error", "AnonSession HTTP request failed: " + e.getMessage(), e);
        }

        int status = res.statusCode();
        byte[] raw = res.body() == null ? new byte[0] : res.body();
        if (status < 200 || status >= 300) {
            throw buildHttpError(status, raw, res.headers());
        }

        T decoded = null;
        if (responseType != null && raw.length > 0) {
            try {
                decoded = JsonSupport.MAPPER.readValue(raw, responseType);
            } catch (IOException e) {
                throw new AnonSessionException(
                        502,
                        "invalid_response",
                        "Failed to decode JSON response: " + e.getMessage(),
                        extractRequestId(res.headers()),
                        null,
                        e);
            }
        }

        return new Response<>(decoded, res.headers());
    }

    static AnonSessionException buildHttpError(int status, byte[] raw, HttpHeaders headers) {
        String rawText = raw == null ? "" : new String(raw, StandardCharsets.UTF_8);
        String code = "http_" + status;
        String message = rawText.isEmpty() ? "Request failed with status " + status : rawText;

        if (raw != null && raw.length > 0) {
            try {
                JsonNode root = JsonSupport.MAPPER.readTree(raw);
                if (root != null && root.isObject()) {
                    JsonNode errObj = root.get("error");
                    String parsedCode = null;
                    String parsedMessage = null;
                    if (errObj != null && errObj.isObject()) {
                        if (errObj.hasNonNull("code") && errObj.get("code").isTextual()) {
                            parsedCode = errObj.get("code").asText();
                        }
                        if (errObj.hasNonNull("message") && errObj.get("message").isTextual()) {
                            parsedMessage = errObj.get("message").asText();
                        }
                    }
                    if ((parsedCode == null || parsedCode.isEmpty())
                            && root.hasNonNull("code") && root.get("code").isTextual()) {
                        parsedCode = root.get("code").asText();
                    }
                    if ((parsedMessage == null || parsedMessage.isEmpty())
                            && root.hasNonNull("message") && root.get("message").isTextual()) {
                        parsedMessage = root.get("message").asText();
                    }
                    if (parsedCode != null && !parsedCode.isEmpty()) {
                        code = parsedCode;
                    }
                    if (parsedMessage != null && !parsedMessage.isEmpty()) {
                        message = parsedMessage;
                    }
                }
            } catch (IOException ignored) {
                // Keep fallback HTTP status code and raw text
            }
        }

        String requestId = extractRequestId(headers);
        Long retryAfter = extractRetryAfter(headers);
        return new AnonSessionException(status, code, message, requestId, retryAfter, null);
    }

    private static String extractRequestId(HttpHeaders headers) {
        if (headers == null) {
            return null;
        }
        return headers.firstValue("x-request-id")
                .or(() -> headers.firstValue("request-id"))
                .orElse(null);
    }

    private static Long extractRetryAfter(HttpHeaders headers) {
        if (headers == null) {
            return null;
        }
        String raw = headers.firstValue("retry-after").orElse(null);
        if (raw == null || raw.isBlank()) {
            return null;
        }
        try {
            return Long.parseLong(raw.trim());
        } catch (NumberFormatException ignored) {
            return null;
        }
    }

    /**
     * Converts a single-value HTTP header map into a multi-value header map suitable for server and
     * webhook APIs.
     *
     * @param singleHeaders map of header name to single value, or {@code null}.
     * @return unmodifiable multi-value header map.
     */
    public static Map<String, List<String>> headersOf(Map<String, String> singleHeaders) {
        if (singleHeaders == null || singleHeaders.isEmpty()) {
            return Collections.emptyMap();
        }
        Map<String, List<String>> out = new LinkedHashMap<>();
        for (Map.Entry<String, String> entry : singleHeaders.entrySet()) {
            if (entry.getKey() != null && entry.getValue() != null) {
                out.put(entry.getKey(), List.of(entry.getValue()));
            }
        }
        return Collections.unmodifiableMap(out);
    }

    /**
     * Extracts a named cookie value from incoming HTTP request headers using case-insensitive
     * {@code Cookie} header lookup.
     *
     * @param headers incoming HTTP headers map, or {@code null}.
     * @param name cookie name to look up (defaults to {@code "as_refresh"} when {@code null} or empty).
     * @return the cookie value if found, or {@code null} when absent.
     */
    public static String extractCookieFromHeaders(Map<String, List<String>> headers, String name) {
        if (headers == null || headers.isEmpty()) {
            return null;
        }
        String target = (name == null || name.isEmpty()) ? "as_refresh" : name;
        String prefix = target + "=";

        for (Map.Entry<String, List<String>> entry : headers.entrySet()) {
            if (entry.getKey() == null || !entry.getKey().equalsIgnoreCase("cookie")) {
                continue;
            }
            List<String> values = entry.getValue();
            if (values == null) {
                continue;
            }
            for (String raw : values) {
                if (raw == null) {
                    continue;
                }
                for (String part : raw.split(";")) {
                    String trimmed = part.trim();
                    if (trimmed.startsWith(prefix)) {
                        return trimmed.substring(prefix.length());
                    }
                }
            }
        }
        return null;
    }

    /**
     * Extracts a Bearer token from the {@code Authorization} header of incoming HTTP headers using
     * case-insensitive header lookup.
     *
     * @param headers incoming HTTP headers map, or {@code null}.
     * @return trimmed Bearer token string, or {@code null} when missing or not a Bearer scheme.
     */
    public static String extractBearerFromHeaders(Map<String, List<String>> headers) {
        if (headers == null || headers.isEmpty()) {
            return null;
        }
        String auth = firstHeaderValue(headers, "authorization");
        if (auth == null) {
            return null;
        }
        String trimmed = auth.trim();
        if (trimmed.length() <= 7) {
            return null;
        }
        if (!trimmed.substring(0, 6).toLowerCase(Locale.ROOT).equals("bearer")) {
            return null;
        }
        char sep = trimmed.charAt(6);
        if (sep != ' ' && sep != '\t') {
            return null;
        }
        String token = trimmed.substring(6).trim();
        return token.isEmpty() ? null : token;
    }

    static String extractSetCookieValue(HttpHeaders headers, String name) {
        if (headers == null) {
            return null;
        }
        return extractSetCookieValue(headers.map(), name);
    }

    static String extractSetCookieValue(Map<String, List<String>> headers, String name) {
        if (headers == null || headers.isEmpty()) {
            return null;
        }
        String target = (name == null || name.isEmpty()) ? "as_refresh" : name;
        String matched = null;

        for (Map.Entry<String, List<String>> entry : headers.entrySet()) {
            if (entry.getKey() == null || !entry.getKey().equalsIgnoreCase("set-cookie")) {
                continue;
            }
            List<String> values = entry.getValue();
            if (values == null) {
                continue;
            }
            for (String raw : values) {
                if (raw == null || raw.isBlank()) {
                    continue;
                }
                String[] parts = raw.split(";");
                if (parts.length == 0) {
                    continue;
                }
                String nameVal = parts[0].trim();
                int eq = nameVal.indexOf('=');
                if (eq <= 0) {
                    continue;
                }
                String cookieName = nameVal.substring(0, eq).trim();
                if (!cookieName.equals(target)) {
                    continue;
                }
                String cookieVal = nameVal.substring(eq + 1).trim();
                boolean expired = cookieVal.isEmpty();
                if (!expired) {
                    for (int i = 1; i < parts.length; i++) {
                        String attr = parts[i].trim();
                        if (attr.length() > 8 && attr.regionMatches(true, 0, "max-age=", 0, 8)) {
                            try {
                                long maxAge = Long.parseLong(attr.substring(8).trim());
                                if (maxAge <= 0L) {
                                    expired = true;
                                }
                            } catch (NumberFormatException ignored) {
                                // Ignore unparseable Max-Age attribute
                            }
                        }
                    }
                }
                matched = expired ? "" : cookieVal;
            }
        }
        return matched;
    }

    static String firstHeaderValue(Map<String, List<String>> headers, String targetName) {
        if (headers == null || headers.isEmpty()) {
            return null;
        }
        for (Map.Entry<String, List<String>> entry : headers.entrySet()) {
            if (entry.getKey() != null && entry.getKey().equalsIgnoreCase(targetName)) {
                List<String> vals = entry.getValue();
                if (vals != null) {
                    for (String v : vals) {
                        if (v != null) {
                            return v;
                        }
                    }
                }
            }
        }
        return null;
    }
}
