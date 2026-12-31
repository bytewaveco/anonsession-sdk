/// SDK version constant and structured exception type for AnonSession.
library;

/// Semantic version of the official AnonSession Dart SDK.
const String anonSessionVersion = '0.3.2';

/// Structured exception thrown by AnonSession HTTP clients, JWKS verification,
/// Proof-of-Work solving, and webhook handlers.
final class AnonSessionException implements Exception {
  /// HTTP status code associated with the failure (for example `401`, `403`,
  /// `409`, `429`, `501`, `503`).
  final int status;

  /// Machine-readable AnonSession error code (for example `'token_expired'`,
  /// `'challenge_required'`, `'pqc_runtime_unsupported'`).
  final String code;

  /// Human-readable description of the failure.
  final String message;

  /// Optional server request identifier from the `X-Request-Id` response
  /// header, when available.
  final String? requestId;

  /// Optional retry delay in seconds parsed from the `Retry-After` response
  /// header, when available.
  final int? retryAfter;

  /// Creates a structured [AnonSessionException].
  const AnonSessionException(
    this.status,
    this.code,
    this.message, {
    this.requestId,
    this.retryAfter,
  });

  @override
  String toString() {
    final suffix = requestId != null && requestId!.isNotEmpty
        ? ' [requestId=$requestId]'
        : '';
    return 'AnonSessionException($status $code): $message$suffix';
  }
}
