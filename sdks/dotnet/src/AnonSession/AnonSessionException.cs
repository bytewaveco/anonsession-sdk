namespace AnonSession;

/// <summary>
/// Structured exception thrown by AnonSession HTTP clients, JWKS verification, Proof-of-Work solving, and webhook handlers.
/// </summary>
public sealed class AnonSessionException : Exception
{
    /// <summary>
    /// HTTP status code associated with the failure (for example <c>401</c>, <c>403</c>, <c>409</c>, <c>429</c>, or <c>501</c>).
    /// </summary>
    public int Status { get; }

    /// <summary>
    /// Machine-readable AnonSession error code (for example <c>"challenge_required"</c>, <c>"token_expired"</c>, or <c>"unknown_kid"</c>).
    /// </summary>
    public string Code { get; }

    /// <summary>
    /// Optional server request identifier from the <c>X-Request-Id</c> response header, when available.
    /// </summary>
    public string? RequestId { get; }

    /// <summary>
    /// Optional retry delay in seconds parsed from the <c>Retry-After</c> response header, when available.
    /// </summary>
    public int? RetryAfter { get; }

    /// <summary>
    /// Initializes a new instance of <see cref="AnonSessionException"/>.
    /// </summary>
    /// <param name="status">HTTP status code associated with the failure.</param>
    /// <param name="code">Machine-readable AnonSession error code.</param>
    /// <param name="message">Human-readable description of the failure.</param>
    /// <param name="requestId">Optional server request identifier from <c>X-Request-Id</c>.</param>
    /// <param name="retryAfter">Optional retry delay in seconds from <c>Retry-After</c>.</param>
    /// <param name="innerException">Optional underlying exception cause.</param>
    public AnonSessionException(
        int status,
        string code,
        string message,
        string? requestId = null,
        int? retryAfter = null,
        Exception? innerException = null)
        : base(message, innerException)
    {
        Status = status;
        Code = code;
        RequestId = requestId;
        RetryAfter = retryAfter;
    }

    /// <inheritdoc />
    public override string ToString()
    {
        return $"AnonSessionException({Status} {Code}): {Message}";
    }
}
