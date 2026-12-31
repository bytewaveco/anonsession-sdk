/// Pure policy predicates governing JWT validation, webhooks, Proof-of-Work,
/// refresh semantics, and principal resolution.
library;

import 'types.dart';

/// Result of validating a JWT header against allowed algorithms and the matched
/// JWK.
final class JwtHeaderPolicyResult {
  /// `true` when the header passed all policy checks.
  final bool ok;

  /// Machine-readable rejection code when [ok] is `false`
  /// (`'missing_jwt_header'`, `'disallowed_alg'`, or `'alg_mismatch'`).
  final String? code;

  /// Creates a passing [JwtHeaderPolicyResult].
  const JwtHeaderPolicyResult.valid()
      : ok = true,
        code = null;

  /// Creates a failing [JwtHeaderPolicyResult] with rejection [code].
  const JwtHeaderPolicyResult.invalid(String this.code) : ok = false;
}

/// Normalized claim fields evaluated by
/// [AnonSessionPolicy.validateJwtClaimsPolicy].
final class JwtClaimsPolicyInput {
  /// Token expiry Unix timestamp in seconds, if present.
  final int? exp;

  /// Optional not-before Unix timestamp in seconds.
  final int? nbf;

  /// Token issuer (`iss`) claim.
  final String? iss;

  /// Pre-evaluated audience match result (`true` when `aud` contains the
  /// expected project ID).
  final bool audMatch;

  /// Subject (`sub`) claim carrying the principal ID.
  final String? sub;

  /// Anonymous session discriminator (`anon`) claim.
  final bool? anon;

  /// Creates a [JwtClaimsPolicyInput].
  const JwtClaimsPolicyInput({
    required this.audMatch,
    this.exp,
    this.nbf,
    this.iss,
    this.sub,
    this.anon,
  });
}

/// Policy parameters controlling JWT claim validation.
final class JwtClaimsPolicyConfig {
  /// Current wall-clock Unix timestamp in seconds.
  final int nowSec;

  /// Allowed clock-skew leeway in seconds (negative values clamp to `0`).
  final int clockToleranceSec;

  /// Optional required issuer string.
  final String? expectedIssuer;

  /// Whether audience matching (`audMatch`) is required.
  final bool requireAudience;

  /// Whether `claims.anon == true` is required.
  final bool requireAnon;

  /// Whether a finite `exp` claim is required.
  final bool requireExp;

  /// Creates a [JwtClaimsPolicyConfig].
  const JwtClaimsPolicyConfig({
    required this.nowSec,
    required this.clockToleranceSec,
    required this.requireAudience,
    required this.requireAnon,
    this.expectedIssuer,
    this.requireExp = false,
  });
}

/// Result of validating decoded JWT claims against expiry, not-before, issuer,
/// audience, subject, and `anon` rules.
final class JwtClaimsPolicyResult {
  /// `true` when all claim policy checks passed.
  final bool ok;

  /// Machine-readable rejection code for the first failing check, or `null`.
  final String? code;

  /// Creates a passing [JwtClaimsPolicyResult].
  const JwtClaimsPolicyResult.valid()
      : ok = true,
        code = null;

  /// Creates a failing [JwtClaimsPolicyResult] with rejection [code].
  const JwtClaimsPolicyResult.invalid(String this.code) : ok = false;
}

/// Inputs evaluated by [AnonSessionPolicy.shouldRetryWithPow].
final class AutoPowRetryContext {
  /// Whether automatic Proof-of-Work solving is enabled on the client.
  final bool autoPow;

  /// Whether the caller already supplied a Cloudflare Turnstile token on the
  /// failed attempt.
  final bool hasTurnstileToken;

  /// HTTP status code returned by `POST /v1/sessions`.
  final int status;

  /// Machine-readable AnonSession error code from the rejected mint response.
  final String errorCode;

  /// Creates an [AutoPowRetryContext].
  const AutoPowRetryContext({
    required this.autoPow,
    required this.hasTurnstileToken,
    required this.status,
    required this.errorCode,
  });
}

/// Namespace of pure policy predicates shared across AnonSession SDKs.
abstract final class AnonSessionPolicy {
  /// Signing algorithms accepted by AnonSession JWKS verification.
  static const List<String> allowedSigningAlgs = <String>[
    'ES256',
    'ML-DSA-44',
    'ML-DSA-65',
    'RS256',
  ];

  /// Checks whether a JWT header [alg] is in AnonSession's allowlist,
  /// preventing algorithm-confusion attacks (`none`, `HS256`, `EdDSA`, etc.).
  static bool isAllowedSigningAlg(String alg) {
    return alg == 'ES256' ||
        alg == 'ML-DSA-44' ||
        alg == 'ML-DSA-65' ||
        alg == 'RS256';
  }

  /// Validates JWT header `alg` and `kid` presence, allowlist membership, and
  /// JWK algorithm agreement.
  static JwtHeaderPolicyResult validateJwtHeaderPolicy(
    String? headerAlg,
    String? headerKid,
    String? jwkAlg,
  ) {
    if (headerAlg == null ||
        headerAlg.isEmpty ||
        headerKid == null ||
        headerKid.isEmpty) {
      return const JwtHeaderPolicyResult.invalid('missing_jwt_header');
    }

    if (!isAllowedSigningAlg(headerAlg)) {
      return const JwtHeaderPolicyResult.invalid('disallowed_alg');
    }

    if (jwkAlg != null && jwkAlg.isNotEmpty && jwkAlg != headerAlg) {
      return const JwtHeaderPolicyResult.invalid('alg_mismatch');
    }

    return const JwtHeaderPolicyResult.valid();
  }

  /// Evaluates decoded JWT claims against expiry, not-before, issuer,
  /// audience, subject, and anonymous-token rules.
  static JwtClaimsPolicyResult validateJwtClaimsPolicy(
    JwtClaimsPolicyInput claims,
    JwtClaimsPolicyConfig config,
  ) {
    final tolerance =
        config.clockToleranceSec < 0 ? 0 : config.clockToleranceSec;

    if (config.requireExp && claims.exp == null) {
      return const JwtClaimsPolicyResult.invalid('missing_exp');
    }

    if (claims.exp != null && claims.exp! + tolerance < config.nowSec) {
      return const JwtClaimsPolicyResult.invalid('token_expired');
    }

    if (claims.nbf != null && claims.nbf! - tolerance > config.nowSec) {
      return const JwtClaimsPolicyResult.invalid('token_not_yet_valid');
    }

    if (config.expectedIssuer != null && claims.iss != config.expectedIssuer) {
      return const JwtClaimsPolicyResult.invalid('invalid_issuer');
    }

    if (config.requireAudience && !claims.audMatch) {
      return const JwtClaimsPolicyResult.invalid('invalid_audience');
    }

    if (claims.sub == null || claims.sub!.isEmpty) {
      return const JwtClaimsPolicyResult.invalid('missing_subject');
    }

    if (config.requireAnon && claims.anon != true) {
      return const JwtClaimsPolicyResult.invalid('not_anonymous');
    }

    return const JwtClaimsPolicyResult.valid();
  }

  /// Checks whether an `X-AnonSession-Signature` webhook timestamp falls
  /// within the allowed replay window.
  static bool isWebhookTimestampValid(
    int timestamp,
    int nowSec,
    int toleranceSec,
  ) {
    if (timestamp <= 0 || toleranceSec < 0) {
      return false;
    }

    return nowSec - timestamp <= toleranceSec &&
        timestamp - nowSec <= toleranceSec;
  }

  /// Counts the exact number of leading zero bits in a single unsigned byte
  /// (`0..255`).
  static int leadingZeroBitsByte(int byte) {
    final b = byte & 0xff;
    if (b == 0) return 8;
    if (b < 2) return 7;
    if (b < 4) return 6;
    if (b < 8) return 5;
    if (b < 16) return 4;
    if (b < 32) return 3;
    if (b < 64) return 2;
    if (b < 128) return 1;
    return 0;
  }

  /// Counts the exact number of leading zero bits across the first four bytes
  /// of a SHA-256 digest.
  static int leadingZeroBits4(int b0, int b1, int b2, int b3) {
    if ((b0 & 0xff) != 0) return leadingZeroBitsByte(b0);
    if ((b1 & 0xff) != 0) return 8 + leadingZeroBitsByte(b1);
    if ((b2 & 0xff) != 0) return 16 + leadingZeroBitsByte(b2);
    return 24 + leadingZeroBitsByte(b3);
  }

  /// Determines whether the client must refresh or mint a new Bearer access
  /// token before use.
  static bool shouldRefreshAccessToken({
    required bool hasToken,
    required int expiresAt,
    required int nowSec,
    required int leewaySec,
  }) {
    if (!hasToken) {
      return true;
    }
    final safeLeeway = leewaySec < 0 ? 0 : leewaySec;
    return expiresAt - safeLeeway <= nowSec;
  }

  /// Determines whether `AnonSessionClient` should automatically fetch and
  /// solve a Proof-of-Work challenge.
  static bool shouldRetryWithPow(AutoPowRetryContext context) {
    return context.autoPow &&
        !context.hasTurnstileToken &&
        context.status == 403 &&
        (context.errorCode == 'pow_required' ||
            context.errorCode == 'challenge_required');
  }

  /// Resolves unified session precedence so authenticated provider users never
  /// downgrade to anonymous sessions.
  static SessionKind selectSessionKind({
    required bool hasProviderUser,
    required bool hasValidAnonClaims,
  }) {
    if (hasProviderUser) return SessionKind.authenticated;
    if (hasValidAnonClaims) return SessionKind.anonymous;
    return SessionKind.none;
  }

  /// Determines whether a refresh error definitively means the anonymous
  /// session is absent or dead and it is safe to mint a replacement identity
  /// (as opposed to transient 5xx, 429, or network errors).
  static bool isDefinitiveRefreshAuthError(int status, String code) {
    if (status != 401) {
      return false;
    }
    return code == 'missing_refresh_token' ||
        code == 'invalid_refresh_token' ||
        code == 'refresh_token_expired' ||
        code == 'refresh_token_revoked' ||
        code == 'refresh_token_reused' ||
        code == 'principal_not_active';
  }

  /// Reports whether [email] may be sent as `verified_email` for deferred
  /// claim verification.
  static bool canSendVerifiedEmail(String? email, bool? emailVerified) {
    return emailVerified == true && email != null && email.isNotEmpty;
  }

  /// Returns [email] for deferred-claim verification only when
  /// [emailVerified] is `true` and [email] is non-empty; otherwise `null`.
  static String? extractVerifiedEmail(String? email, bool? emailVerified) {
    if (!canSendVerifiedEmail(email, emailVerified)) {
      return null;
    }
    return email;
  }

  /// Checks whether [value] is an AnonSession canonical principal ID
  /// (`prn_...`).
  static bool isCanonicalPrincipalId(String? value) {
    return value != null && value.length > 4 && value.startsWith('prn_');
  }

  /// Resolves the highest-precedence canonical principal ID for an
  /// authenticated provider user (`prn_` [externalId] > [resolvedLinkId] >
  /// [providerUserId]).
  static String resolveAuthenticatedPrincipalId({
    String? externalId,
    String? resolvedLinkId,
    required String providerUserId,
  }) {
    if (isCanonicalPrincipalId(externalId)) {
      return externalId!;
    }
    if (resolvedLinkId != null && resolvedLinkId.isNotEmpty) {
      return resolvedLinkId;
    }
    return providerUserId;
  }
}
