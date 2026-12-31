package com.anonsession;

import java.util.Objects;

/**
 * Structured exception thrown by AnonSession HTTP clients, JWKS verification, Proof-of-Work
 * solving, and webhook handlers.
 */
public class AnonSessionException extends RuntimeException {

    private static final long serialVersionUID = 1L;

    /** HTTP status code associated with the failure. */
    private final int status;
    /** Machine-readable AnonSession error code. */
    private final String code;
    /** Upstream request identifier from {@code X-Request-Id}, if available. */
    private final String requestId;
    /** Retry delay in seconds parsed from {@code Retry-After}, if available. */
    private final Long retryAfter;

    /**
     * Creates a structured {@code AnonSessionException}.
     *
     * @param status HTTP status code associated with the failure (for example {@code 401}, {@code 403}, {@code 409}, {@code 429}).
     * @param code machine-readable AnonSession error code (for example {@code "challenge_required"}, {@code "token_expired"}).
     * @param message human-readable description of the failure.
     */
    public AnonSessionException(int status, String code, String message) {
        this(status, code, message, null, null, null);
    }

    /**
     * Creates a structured {@code AnonSessionException} with an underlying cause.
     *
     * @param status HTTP status code associated with the failure.
     * @param code machine-readable AnonSession error code.
     * @param message human-readable description of the failure.
     * @param cause underlying exception cause, or {@code null}.
     */
    public AnonSessionException(int status, String code, String message, Throwable cause) {
        this(status, code, message, null, null, cause);
    }

    /**
     * Creates a structured {@code AnonSessionException} with optional request tracing and retry metadata.
     *
     * @param status HTTP status code associated with the failure.
     * @param code machine-readable AnonSession error code.
     * @param message human-readable description of the failure.
     * @param requestId upstream request identifier from {@code X-Request-Id}, or {@code null}.
     * @param retryAfter retry delay in seconds parsed from {@code Retry-After}, or {@code null}.
     * @param cause underlying exception cause, or {@code null}.
     */
    public AnonSessionException(
            int status,
            String code,
            String message,
            String requestId,
            Long retryAfter,
            Throwable cause) {
        super(message, cause);
        this.status = status;
        this.code = Objects.requireNonNull(code, "code");
        this.requestId = requestId;
        this.retryAfter = retryAfter;
    }

    /**
     * Returns the HTTP status code associated with the failure.
     *
     * @return HTTP status code.
     */
    public int getStatus() {
        return status;
    }

    /**
     * Returns the machine-readable AnonSession error code.
     *
     * @return machine-readable error code string.
     */
    public String getCode() {
        return code;
    }

    /**
     * Returns the upstream request identifier if present on the failed response.
     *
     * @return request identifier, or {@code null} when unavailable.
     */
    public String getRequestId() {
        return requestId;
    }

    /**
     * Returns the retry delay in seconds parsed from {@code Retry-After} if present.
     *
     * @return retry delay in seconds, or {@code null} when unavailable.
     */
    public Long getRetryAfter() {
        return retryAfter;
    }
}
