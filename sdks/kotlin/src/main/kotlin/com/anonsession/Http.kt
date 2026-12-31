package com.anonsession

import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import java.net.URI
import java.net.http.HttpClient
import java.net.http.HttpRequest
import java.net.http.HttpResponse
import java.time.Duration
import java.util.concurrent.CompletableFuture
import java.util.concurrent.CompletionException
import kotlin.coroutines.resume
import kotlin.coroutines.resumeWithException

internal val AnonJson: Json = Json {
    ignoreUnknownKeys = true
    explicitNulls = false
}

/**
 * Default TCP connect timeout applied to SDK-created [HttpClient] instances (`10` seconds).
 */
public val DEFAULT_CONNECT_TIMEOUT: Duration = Duration.ofSeconds(10)

/**
 * Default per-request HTTP timeout applied to SDK-created [HttpClient] instances (`30` seconds).
 */
public val DEFAULT_REQUEST_TIMEOUT: Duration = Duration.ofSeconds(30)

/**
 * Raw HTTP response payload returned internally by [AnonHttpClient].
 *
 * @property statusCode HTTP status code returned by the server.
 * @property body Response body decoded as UTF-8 text.
 * @property headers Multi-value HTTP response headers.
 */
public data class HttpResponseData(
    val statusCode: Int,
    val body: String,
    val headers: Map<String, List<String>>,
)

internal suspend fun <T> CompletableFuture<T>.awaitCancellable(): T =
    suspendCancellableCoroutine { cont ->
        cont.invokeOnCancellation { cancel(true) }
        whenComplete { result, exception ->
            if (exception != null) {
                val unwrapped = if (exception is CompletionException && exception.cause != null) {
                    exception.cause!!
                } else {
                    exception
                }
                if (cont.isActive) {
                    cont.resumeWithException(unwrapped)
                }
            } else if (cont.isActive) {
                cont.resume(result)
            }
        }
    }

internal fun buildDefaultHttpClient(): HttpClient =
    HttpClient.newBuilder()
        .connectTimeout(DEFAULT_CONNECT_TIMEOUT)
        .followRedirects(HttpClient.Redirect.NORMAL)
        .build()

internal fun validateIsolatedHttpClient(httpClient: HttpClient?): HttpClient {
    if (httpClient == null) {
        return buildDefaultHttpClient()
    }
    require(httpClient.cookieHandler().isEmpty) {
        "AnonSession HTTP clients must not attach a CookieHandler to prevent unguarded or cross-visitor cookie leakage"
    }
    return httpClient
}

internal fun parseContextJson(raw: String?): JsonObject {
    if (raw.isNullOrBlank()) return JsonObject(emptyMap())
    return try {
        val parsed = AnonJson.parseToJsonElement(raw)
        parsed as? JsonObject ?: JsonObject(emptyMap())
    } catch (_: Exception) {
        JsonObject(emptyMap())
    }
}

/**
 * Authenticated HTTP client backed by JDK 17 [HttpClient] with finite timeouts,
 * coroutine cancellation support, and strict cookie isolation.
 *
 * @property baseUrl Normalized AnonSession API base URL without a trailing slash.
 * @property rawClient Underlying [HttpClient] instance used for outgoing requests.
 */
public class AnonHttpClient(
    baseUrl: String = DEFAULT_ANONSESSION_BASE_URL,
    private val apiKey: String,
    httpClient: HttpClient? = null,
    @Suppress("UNUSED_PARAMETER")
    persistCookies: Boolean = false,
    private val requestTimeout: Duration = DEFAULT_REQUEST_TIMEOUT,
) {
    public val baseUrl: String = baseUrl.trimEnd('/')

    public val rawClient: HttpClient = validateIsolatedHttpClient(httpClient)

    /**
     * Sends an authenticated JSON HTTP request to the AnonSession API.
     *
     * @param method HTTP method (for example `"GET"`, `"POST"`, `"PATCH"`).
     * @param path Request path relative to [baseUrl] (for example `"/v1/sessions"`).
     * @param body Optional JSON request payload.
     * @param extraHeaders Optional additional HTTP headers merged onto the outgoing request.
     * @return [HttpResponseData] containing status code, UTF-8 body, and response headers.
     * @throws AnonSessionException When the server returns a non-2xx HTTP status or a network error occurs.
     * @throws CancellationException When the calling coroutine is cancelled.
     */
    public suspend fun request(
        method: String,
        path: String,
        body: JsonElement? = null,
        extraHeaders: Map<String, String> = emptyMap(),
    ): HttpResponseData {
        val uri = try {
            URI.create("$baseUrl$path")
        } catch (e: Exception) {
            throw AnonSessionException(
                status = 400,
                code = "invalid_request",
                message = "Invalid request URL: ${e.message}",
                cause = e,
            )
        }

        val bodyPublisher = if (body != null) {
            HttpRequest.BodyPublishers.ofString(AnonJson.encodeToString(JsonElement.serializer(), body), Charsets.UTF_8)
        } else {
            HttpRequest.BodyPublishers.noBody()
        }

        val reqBuilder = HttpRequest.newBuilder(uri)
            .timeout(requestTimeout)
            .method(method, bodyPublisher)
            .header("Authorization", "Bearer $apiKey")
            .header("User-Agent", "anonsession-kotlin/$ANONSESSION_VERSION")

        if (body != null) {
            reqBuilder.header("Content-Type", "application/json")
        }
        for ((k, v) in extraHeaders) {
            if (!k.equals("Authorization", ignoreCase = true) && !k.equals("Content-Type", ignoreCase = true)) {
                reqBuilder.header(k, v)
            }
        }

        val response = try {
            rawClient.sendAsync(reqBuilder.build(), HttpResponse.BodyHandlers.ofString(Charsets.UTF_8))
                .awaitCancellable()
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            throw AnonSessionException(
                status = 503,
                code = "network_error",
                message = "AnonSession HTTP request failed: ${e.message ?: e::class.simpleName}",
                cause = e,
            )
        }

        val headersMap = response.headers().map()
        val text = response.body() ?: ""
        val status = response.statusCode()

        if (status !in 200..299) {
            val (code, message) = readErrorDetails(text, status)
            val requestId = firstHeaderIgnoreCase(headersMap, "x-request-id")
                ?: firstHeaderIgnoreCase(headersMap, "request-id")
            val retryAfter = firstHeaderIgnoreCase(headersMap, "retry-after")?.trim()?.toLongOrNull()
            throw AnonSessionException(
                status = status,
                code = code,
                message = message,
                requestId = requestId,
                retryAfter = retryAfter,
            )
        }

        return HttpResponseData(
            statusCode = status,
            body = text,
            headers = headersMap,
        )
    }

    internal companion object {
        internal fun readErrorDetails(raw: String, status: Int): Pair<String, String> {
            if (raw.isNotBlank()) {
                try {
                    val obj = AnonJson.parseToJsonElement(raw).jsonObject
                    val nested = obj["error"] as? JsonObject
                    val code = nested?.get("code")?.jsonPrimitive?.contentOrNull?.takeIf { it.isNotEmpty() }
                        ?: obj["code"]?.jsonPrimitive?.contentOrNull?.takeIf { it.isNotEmpty() }
                        ?: "http_$status"
                    val message = nested?.get("message")?.jsonPrimitive?.contentOrNull?.takeIf { it.isNotEmpty() }
                        ?: obj["message"]?.jsonPrimitive?.contentOrNull?.takeIf { it.isNotEmpty() }
                        ?: raw
                    return code to message
                } catch (_: Exception) {
                    // Fall through to plain-text fallback
                }
            }
            val fallbackMsg = raw.ifBlank { "Request failed with status $status" }
            return "http_$status" to fallbackMsg
        }
    }
}

/**
 * Looks up the first value of a header by case-insensitive name from a multi-value header map.
 *
 * @param headers HTTP header map.
 * @param name Header name to look up (case-insensitive).
 * @return First header value, or `null` when absent.
 */
public fun firstHeaderIgnoreCase(headers: Map<String, List<String>>?, name: String): String? {
    if (headers == null) return null
    for ((k, values) in headers) {
        if (k.equals(name, ignoreCase = true)) {
            return values.firstOrNull()
        }
    }
    return null
}

/**
 * Converts a single-value HTTP header map into a multi-value header map.
 *
 * @param headers Single-value header map.
 * @return Multi-value header map preserving all entries.
 */
public fun toMultiValueHeaders(headers: Map<String, String>?): Map<String, List<String>> =
    headers?.mapValues { (_, v) -> listOf(v) } ?: emptyMap()

/**
 * Extracts a named cookie value from incoming multi-value HTTP request headers.
 *
 * Only extracts the requested cookie value so unrelated visitor cookies are never forwarded upstream.
 *
 * @param headers Incoming HTTP request headers.
 * @param name Cookie name to look up (defaults to `"as_refresh"`).
 * @return The cookie value if found, or `null` when absent.
 */
public fun extractCookieFromHeaders(
    headers: Map<String, List<String>>?,
    name: String = "as_refresh",
): String? {
    if (headers == null) return null
    val targetName = name.ifEmpty { "as_refresh" }
    val prefix = "$targetName="
    for ((k, values) in headers) {
        if (!k.equals("Cookie", ignoreCase = true)) continue
        for (raw in values) {
            for (part in raw.split(';')) {
                val trimmed = part.trim()
                if (trimmed.startsWith(prefix)) {
                    return trimmed.substring(prefix.length)
                }
            }
        }
    }
    return null
}

/**
 * Extracts a named cookie value from an incoming single-value HTTP header map.
 *
 * @param headers Incoming HTTP request headers.
 * @param name Cookie name to look up (defaults to `"as_refresh"`).
 * @return The cookie value if found, or `null` when absent.
 */
@JvmName("extractCookieFromSingleHeaders")
public fun extractCookieFromHeaders(
    headers: Map<String, String>,
    name: String = "as_refresh",
): String? = extractCookieFromHeaders(toMultiValueHeaders(headers), name)

internal fun extractSetCookieValue(
    headers: Map<String, List<String>>?,
    name: String = "as_refresh",
): String? {
    if (headers == null) return null
    val targetName = name.ifEmpty { "as_refresh" }
    var matched: String? = null
    for ((k, values) in headers) {
        if (!k.equals("Set-Cookie", ignoreCase = true)) continue
        for (raw in values) {
            if (raw.isBlank()) continue
            val parts = raw.split(';')
            if (parts.isEmpty()) continue
            val nameVal = parts[0].trim()
            val eq = nameVal.indexOf('=')
            if (eq <= 0) continue
            val cookieName = nameVal.substring(0, eq).trim()
            if (cookieName != targetName) continue
            val cookieVal = nameVal.substring(eq + 1).trim()
            var expired = cookieVal.isEmpty()
            if (!expired) {
                for (i in 1 until parts.size) {
                    val attr = parts[i].trim()
                    if (attr.length > 8 && attr.regionMatches(0, "max-age=", 0, 8, ignoreCase = true)) {
                        val maxAge = attr.substring(8).trim().toLongOrNull()
                        if (maxAge != null && maxAge <= 0L) {
                            expired = true
                        }
                    }
                }
            }
            matched = if (expired) "" else cookieVal
        }
    }
    return matched
}

/**
 * Extracts a Bearer token from the `Authorization` header of incoming multi-value HTTP headers.
 *
 * @param headers Incoming HTTP request headers.
 * @return The trimmed Bearer token string, or `null` when missing or not using the Bearer scheme.
 */
public fun extractBearerFromHeaders(headers: Map<String, List<String>>?): String? {
    val auth = firstHeaderIgnoreCase(headers, "Authorization")?.trim() ?: return null
    if (auth.length <= 7) return null
    if (!auth.regionMatches(0, "Bearer", 0, 6, ignoreCase = true)) return null
    val sep = auth[6]
    if (sep != ' ' && sep != '\t') return null
    val token = auth.substring(7).trim()
    return token.ifEmpty { null }
}

/**
 * Extracts a Bearer token from the `Authorization` header of an incoming single-value HTTP header map.
 *
 * @param headers Incoming HTTP request headers.
 * @return The trimmed Bearer token string, or `null` when missing or not using the Bearer scheme.
 */
@JvmName("extractBearerFromSingleHeaders")
public fun extractBearerFromHeaders(headers: Map<String, String>): String? =
    extractBearerFromHeaders(toMultiValueHeaders(headers))
