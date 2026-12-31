package com.anonsession

/**
 * Current version of the official AnonSession Kotlin SDK.
 */
public const val ANONSESSION_VERSION: String = "0.3.2"

/**
 * Default hosted AnonSession API base URL (`https://api.anonsession.com`).
 */
public const val DEFAULT_ANONSESSION_BASE_URL: String = "https://api.anonsession.com"

/**
 * Structured exception thrown by AnonSession HTTP clients, JWKS verification,
 * Proof-of-Work solving, and webhook handlers.
 *
 * @property status HTTP status code associated with the failure (for example `401`, `403`, `409`, `429`, `501`).
 * @property code Machine-readable AnonSession error code (for example `"challenge_required"`, `"token_expired"`).
 * @property message Human-readable description of the failure.
 * @property requestId Optional upstream request identifier parsed from `X-Request-Id` / `Request-Id`.
 * @property retryAfter Optional retry delay in seconds parsed from the `Retry-After` response header.
 * @param cause Optional underlying exception cause.
 */
public class AnonSessionException(
    public val status: Int,
    public val code: String,
    override val message: String,
    public val requestId: String? = null,
    public val retryAfter: Long? = null,
    cause: Throwable? = null,
) : RuntimeException(message, cause) {
    override fun toString(): String {
        val extras = buildString {
            if (requestId != null) append(", requestId=$requestId")
            if (retryAfter != null) append(", retryAfter=$retryAfter")
        }
        return "AnonSessionException(status=$status, code=$code$extras): $message"
    }
}
