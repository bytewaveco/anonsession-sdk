/// Immutable wire, session, principal, JWK, and webhook types for AnonSession.
library;

import 'dart:convert';

import 'error.dart';

/// JSON object map used for JWT `ctx` claims and principal context payloads.
typedef JsonObject = Map<String, Object?>;

/// Signing algorithm supported by AnonSession JWKS verification and key
/// rotation.
enum SigningAlg {
  /// ECDSA over NIST P-256 with SHA-256.
  es256('ES256'),

  /// Post-Quantum FIPS 204 ML-DSA-44 (RFC 9964).
  mlDsa44('ML-DSA-44'),

  /// Post-Quantum FIPS 204 ML-DSA-65 (RFC 9964).
  mlDsa65('ML-DSA-65'),

  /// RSASSA-PKCS1-v1_5 with SHA-256.
  rs256('RS256');

  /// Canonical wire identifier used in JWT headers and API responses.
  final String wireValue;

  const SigningAlg(this.wireValue);

  /// Parses [value] into a [SigningAlg], returning `null` if unrecognized.
  static SigningAlg? tryParse(String? value) {
    for (final alg in values) {
      if (alg.wireValue == value) {
        return alg;
      }
    }
    return null;
  }

  /// Parses [value] into a [SigningAlg], throwing [AnonSessionException] if
  /// unrecognized.
  static SigningAlg parse(String value) {
    final parsed = tryParse(value);
    if (parsed == null) {
      throw AnonSessionException(
        400,
        'disallowed_alg',
        'Unsupported signing algorithm: $value',
      );
    }
    return parsed;
  }
}

/// Refresh token transport mode for anonymous sessions.
enum SessionTransport {
  /// Returns the opaque refresh token in JSON for mobile apps, desktop apps,
  /// CLIs, extensions, and autonomous agents.
  bearer('bearer'),

  /// Stores the 32-byte opaque refresh token exclusively in an `HttpOnly`
  /// `as_refresh` cookie.
  cookie('cookie');

  /// Canonical wire value sent to the AnonSession API.
  final String wireValue;

  const SessionTransport(this.wireValue);

  /// Parses [value] into a [SessionTransport], returning `null` if unknown.
  static SessionTransport? tryParse(String? value) {
    for (final mode in values) {
      if (mode.wireValue == value) {
        return mode;
      }
    }
    return null;
  }
}

/// Self-reported or inferred session type label (`'human'` or `'agent'`).
///
/// Display metadata only; do not use for authorization decisions.
enum SessionType {
  /// Interactive human session (`'human'`).
  human('human'),

  /// Autonomous AI agent or script session (`'agent'`).
  agent('agent');

  /// Canonical wire value sent to and returned by the AnonSession API.
  final String wireValue;

  const SessionType(this.wireValue);

  /// Parses [value] into a [SessionType], returning `null` if unknown.
  static SessionType? tryParse(String? value) {
    for (final type in values) {
      if (type.wireValue == value) {
        return type;
      }
    }
    return null;
  }
}

/// Per-project abuse-protection policy enforced on public `POST /v1/sessions`
/// requests.
enum AbuseMode {
  /// Disables mint challenges.
  none('none'),

  /// Enables adaptive risk-based challenges.
  adaptive('adaptive'),

  /// Requires a Cloudflare Turnstile token.
  turnstile('turnstile'),

  /// Requires a stateless SHA-256 Proof-of-Work solution.
  pow('pow'),

  /// Accepts either Turnstile or Proof-of-Work.
  challenge('challenge');

  /// Canonical wire value.
  final String wireValue;

  const AbuseMode(this.wireValue);

  /// Parses [value] into an [AbuseMode], returning `null` if unrecognized.
  static AbuseMode? tryParse(String? value) {
    for (final mode in values) {
      if (mode.wireValue == value) {
        return mode;
      }
    }
    return null;
  }
}

/// Account-upgrade claim ceremony mode supported by `POST /v1/claims/complete`.
enum ClaimMode {
  /// Same-browser OAuth redirect flow.
  redirect('redirect'),

  /// In-page modal / embedded signup flow.
  embedded('embedded'),

  /// Cross-context PKCE handoff flow (CLIs, extensions, mobile, agents).
  handoff('handoff'),

  /// Long-lived receipt email / SMS deferred claim flow.
  deferred('deferred');

  /// Canonical wire value.
  final String wireValue;

  const ClaimMode(this.wireValue);

  /// Parses [value] into a [ClaimMode], returning `null` if unrecognized.
  static ClaimMode? tryParse(String? value) {
    for (final mode in values) {
      if (mode.wireValue == value) {
        return mode;
      }
    }
    return null;
  }
}

/// Lifecycle state of an AnonSession principal (`prn_...`).
enum PrincipalStatus {
  /// Active unclaimed anonymous principal.
  active('active'),

  /// Promoted onto a newly registered account.
  claimed('claimed'),

  /// Merged into an existing canonical account principal.
  merged('merged'),

  /// Passed its TTL without being claimed.
  expired('expired'),

  /// Explicitly revoked.
  revoked('revoked');

  /// Canonical wire value.
  final String wireValue;

  const PrincipalStatus(this.wireValue);

  /// Parses [value] into a [PrincipalStatus], returning `null` if unrecognized.
  static PrincipalStatus? tryParse(String? value) {
    for (final status in values) {
      if (status.wireValue == value) {
        return status;
      }
    }
    return null;
  }
}

/// Whether a completed claim promoted a new account or merged into an existing
/// account.
enum ClaimOutcomeKind {
  /// A brand-new account adopted the guest `principal_id` with zero migration.
  promoted('promoted'),

  /// A guest session linked into an existing account and rows should be
  /// re-parented.
  merged('merged');

  /// Canonical wire value.
  final String wireValue;

  const ClaimOutcomeKind(this.wireValue);

  /// Parses [value] into a [ClaimOutcomeKind], returning `null` if unknown.
  static ClaimOutcomeKind? tryParse(String? value) {
    for (final kind in values) {
      if (kind.wireValue == value) {
        return kind;
      }
    }
    return null;
  }
}

/// State of a PKCE cross-context handoff ticket.
enum HandoffStatus {
  /// Waiting for human confirmation in a browser.
  pending('pending'),

  /// Claimed into an authenticated account.
  redeemed('redeemed'),

  /// Expired before redemption.
  expired('expired');

  /// Canonical wire value.
  final String wireValue;

  const HandoffStatus(this.wireValue);

  /// Parses [value] into a [HandoffStatus], returning `null` if unknown.
  static HandoffStatus? tryParse(String? value) {
    for (final status in values) {
      if (status.wireValue == value) {
        return status;
      }
    }
    return null;
  }
}

/// Resolved session precedence classification.
enum SessionKind {
  /// Authenticated upstream provider user session.
  authenticated('authenticated'),

  /// Locally verified anonymous session.
  anonymous('anonymous'),

  /// Neither an authenticated nor an anonymous session is present.
  none('none');

  /// Canonical wire value.
  final String wireValue;

  const SessionKind(this.wireValue);
}

/// Event types delivered in the `X-AnonSession-Event` webhook header.
enum WebhookEventType {
  /// Emitted when a new account adopts a guest principal.
  principalPromoted('principal.promoted'),

  /// Emitted when a guest principal merges into an existing account.
  principalMerged('principal.merged'),

  /// Emitted when unclaimed anonymous principals pass their TTL.
  principalExpired('principal.expired');

  /// Canonical wire header value.
  final String wireValue;

  const WebhookEventType(this.wireValue);

  /// Parses [value] into a [WebhookEventType], returning `null` if unknown.
  static WebhookEventType? tryParse(String? value) {
    for (final type in values) {
      if (type.wireValue == value) {
        return type;
      }
    }
    return null;
  }
}

/// Parses a raw JSON context string into a [JsonObject], falling back to an
/// empty map on malformed or non-object payloads.
JsonObject parseContextJsonString(String? raw) {
  if (raw == null || raw.isEmpty) {
    return const <String, Object?>{};
  }
  try {
    final decoded = jsonDecode(raw);
    if (decoded is Map<String, dynamic>) {
      return Map<String, Object?>.unmodifiable(decoded);
    }
  } catch (_) {
    // Fall through to empty context map.
  }
  return const <String, Object?>{};
}

int _requireInt(Map<String, Object?> json, String key) {
  final value = json[key];
  if (value is int) {
    return value;
  }
  if (value is num) {
    return value.toInt();
  }
  throw AnonSessionException(
    502,
    'invalid_response',
    'Expected integer field "$key"',
  );
}

int? _optionalInt(Map<String, Object?> json, String key) {
  final value = json[key];
  if (value == null) {
    return null;
  }
  if (value is int) {
    return value;
  }
  if (value is num) {
    return value.toInt();
  }
  return null;
}

String _requireString(Map<String, Object?> json, String key) {
  final value = json[key];
  if (value is String) {
    return value;
  }
  throw AnonSessionException(
    502,
    'invalid_response',
    'Expected string field "$key"',
  );
}

String? _optionalString(Map<String, Object?> json, String key) {
  final value = json[key];
  return value is String ? value : null;
}

/// Stateless SHA-256 Proof-of-Work challenge returned by
/// `POST /v1/challenges/pow`.
final class PowChallengeResponse {
  /// HMAC-signed challenge string bound to project, difficulty, and expiry.
  final String challenge;

  /// Required number of leading zero bits in `SHA-256("$challenge:$nonce")`.
  final int difficulty;

  /// Proof-of-Work algorithm identifier (`"sha256-leading-zero-bits"`).
  final String algorithm;

  /// Unix timestamp (seconds) after which this challenge expires.
  final int expiresAt;

  /// Creates an immutable [PowChallengeResponse].
  const PowChallengeResponse({
    required this.challenge,
    required this.difficulty,
    required this.algorithm,
    required this.expiresAt,
  });

  /// Deserializes a [PowChallengeResponse] from a decoded JSON object.
  factory PowChallengeResponse.fromJson(Map<String, Object?> json) {
    return PowChallengeResponse(
      challenge: _requireString(json, 'challenge'),
      difficulty: _requireInt(json, 'difficulty'),
      algorithm:
          _optionalString(json, 'algorithm') ?? 'sha256-leading-zero-bits',
      expiresAt: _requireInt(json, 'expires_at'),
    );
  }

  /// Serializes this challenge to its wire JSON representation.
  JsonObject toJson() => <String, Object?>{
        'challenge': challenge,
        'difficulty': difficulty,
        'algorithm': algorithm,
        'expires_at': expiresAt,
      };
}

/// Signed claims embedded inside an AnonSession anonymous access JWT.
final class AnonJwtClaims {
  /// Project issuer URL (`https://<host>/v1/projects/<project_id>`).
  final String iss;

  /// Stable canonical principal identifier (`prn_...`).
  final String sub;

  /// Primary target project identifier (`prj_...`).
  final String aud;

  /// Full list of audience identifiers (supports both string and list `aud`).
  final List<String> audiences;

  /// Issued-at Unix timestamp in seconds.
  final int iat;

  /// Expiration Unix timestamp in seconds.
  final int exp;

  /// Optional not-before Unix timestamp in seconds.
  final int? nbf;

  /// Unique JWT identifier (`tok_...`).
  final String jti;

  /// Discriminator marking this JWT as an anonymous session token.
  final bool anon;

  /// Refresh-token family/session identifier (`rfs_...`).
  final String sid;

  /// Optional project identifier claim (`pid`), when present.
  final String? pid;

  /// Optional token kind claim (`kind`), when present.
  final String? kind;

  /// Server-controlled immutable context object stamped into the JWT.
  final JsonObject ctx;

  /// Creates an immutable [AnonJwtClaims].
  const AnonJwtClaims({
    required this.iss,
    required this.sub,
    required this.aud,
    required this.audiences,
    required this.iat,
    required this.exp,
    required this.jti,
    required this.anon,
    required this.sid,
    required this.ctx,
    this.nbf,
    this.pid,
    this.kind,
  });

  /// Deserializes [AnonJwtClaims] from a verified JWT payload map.
  factory AnonJwtClaims.fromJson(Map<String, Object?> json) {
    final rawAud = json['aud'];
    final List<String> audiences;
    if (rawAud is String) {
      audiences = List<String>.unmodifiable(<String>[rawAud]);
    } else if (rawAud is List<Object?>) {
      audiences = List<String>.unmodifiable(rawAud.whereType<String>());
    } else {
      audiences = const <String>[];
    }

    final rawCtx = json['ctx'];
    final ctx = rawCtx is Map<String, Object?>
        ? Map<String, Object?>.unmodifiable(rawCtx)
        : const <String, Object?>{};

    return AnonJwtClaims(
      iss: _optionalString(json, 'iss') ?? '',
      sub: _optionalString(json, 'sub') ?? '',
      aud: audiences.isNotEmpty ? audiences.first : '',
      audiences: audiences,
      iat: _optionalInt(json, 'iat') ?? 0,
      exp: _optionalInt(json, 'exp') ?? 0,
      nbf: _optionalInt(json, 'nbf'),
      jti: _optionalString(json, 'jti') ?? '',
      anon: json['anon'] == true,
      sid: _optionalString(json, 'sid') ?? '',
      pid: _optionalString(json, 'pid'),
      kind: _optionalString(json, 'kind'),
      ctx: ctx,
    );
  }
}

/// Response payload returned by `POST /v1/sessions`.
final class MintSessionResponse {
  /// Canonical principal identifier (`prn_...`).
  final String principalId;

  /// Short-lived signed Bearer JWT.
  final String accessToken;

  /// Rotating 32-byte opaque refresh token (`asr_...`), present in bearer mode
  /// and `null` in cookie mode.
  final String? refreshToken;

  /// Token scheme (always `"Bearer"`).
  final String tokenType;

  /// Access token lifetime in seconds.
  final int expiresIn;

  /// Access token expiry Unix timestamp in seconds.
  final int expiresAt;

  /// Algorithm used to sign [accessToken].
  final SigningAlg alg;

  /// `true` when an existing active principal was returned via `dedupe_key`.
  final bool deduped;

  /// Self-reported or inferred session type label (`'human'` or `'agent'`), or
  /// `null` when unset. Display metadata only; not an authorization check.
  final SessionType? sessionType;

  /// Creates an immutable [MintSessionResponse].
  const MintSessionResponse({
    required this.principalId,
    required this.accessToken,
    required this.refreshToken,
    required this.tokenType,
    required this.expiresIn,
    required this.expiresAt,
    required this.alg,
    required this.deduped,
    this.sessionType,
  });

  /// Deserializes a [MintSessionResponse] from a decoded JSON object.
  factory MintSessionResponse.fromJson(Map<String, Object?> json) {
    final algStr = _optionalString(json, 'alg') ?? 'ES256';
    return MintSessionResponse(
      principalId: _requireString(json, 'principal_id'),
      accessToken: _requireString(json, 'access_token'),
      refreshToken: _optionalString(json, 'refresh_token'),
      tokenType: _optionalString(json, 'token_type') ?? 'Bearer',
      expiresIn: _optionalInt(json, 'expires_in') ?? 0,
      expiresAt: _requireInt(json, 'expires_at'),
      alg: SigningAlg.tryParse(algStr) ?? SigningAlg.es256,
      deduped: json['deduped'] == true,
      sessionType: SessionType.tryParse(_optionalString(json, 'session_type')),
    );
  }

  /// Serializes this response to its wire JSON representation.
  JsonObject toJson() => <String, Object?>{
        'principal_id': principalId,
        'access_token': accessToken,
        'refresh_token': refreshToken,
        'token_type': tokenType,
        'expires_in': expiresIn,
        'expires_at': expiresAt,
        'alg': alg.wireValue,
        'deduped': deduped,
        'session_type': sessionType?.wireValue,
      };
}

/// Response payload returned by `POST /v1/sessions/refresh`.
final class RefreshSessionResponse {
  /// Canonical principal identifier (`prn_...`).
  final String principalId;

  /// Newly minted short-lived Bearer JWT.
  final String accessToken;

  /// Newly rotated opaque refresh token (`asr_...`), present in bearer mode
  /// and `null` in cookie mode.
  final String? refreshToken;

  /// Token scheme (always `"Bearer"`).
  final String tokenType;

  /// Access token lifetime in seconds.
  final int expiresIn;

  /// Access token expiry Unix timestamp in seconds.
  final int expiresAt;

  /// Algorithm used to sign [accessToken].
  final SigningAlg alg;

  /// Creates an immutable [RefreshSessionResponse].
  const RefreshSessionResponse({
    required this.principalId,
    required this.accessToken,
    required this.refreshToken,
    required this.tokenType,
    required this.expiresIn,
    required this.expiresAt,
    required this.alg,
  });

  /// Deserializes a [RefreshSessionResponse] from a decoded JSON object.
  factory RefreshSessionResponse.fromJson(Map<String, Object?> json) {
    final algStr = _optionalString(json, 'alg') ?? 'ES256';
    return RefreshSessionResponse(
      principalId: _requireString(json, 'principal_id'),
      accessToken: _requireString(json, 'access_token'),
      refreshToken: _optionalString(json, 'refresh_token'),
      tokenType: _optionalString(json, 'token_type') ?? 'Bearer',
      expiresIn: _optionalInt(json, 'expires_in') ?? 0,
      expiresAt: _requireInt(json, 'expires_at'),
      alg: SigningAlg.tryParse(algStr) ?? SigningAlg.es256,
    );
  }
}

/// Response payload returned by `POST /v1/claims/redirect`.
final class RedirectClaimStarted {
  /// Claim ticket identifier (`clm_...`).
  final String ticketId;

  /// Opaque OAuth `state` parameter bound to the caller's anonymous session.
  final String state;

  /// Ticket expiry Unix timestamp in seconds.
  final int expiresAt;

  /// Creates an immutable [RedirectClaimStarted].
  const RedirectClaimStarted({
    required this.ticketId,
    required this.state,
    required this.expiresAt,
  });

  /// Deserializes a [RedirectClaimStarted] from a decoded JSON object.
  factory RedirectClaimStarted.fromJson(Map<String, Object?> json) {
    return RedirectClaimStarted(
      ticketId: _requireString(json, 'ticket_id'),
      state: _requireString(json, 'state'),
      expiresAt: _requireInt(json, 'expires_at'),
    );
  }
}

/// Response payload returned by `POST /v1/claims/handoff`.
final class HandoffClaimStarted {
  /// Claim ticket identifier (`clm_...`) passed to `/v1/claims/handoff/poll`.
  final String handoffId;

  /// Short human-enterable claim code (`XXXX-YYYY`) for browser confirmation.
  final String claimCode;

  /// Handoff expiry Unix timestamp in seconds.
  final int expiresAt;

  /// Creates an immutable [HandoffClaimStarted].
  const HandoffClaimStarted({
    required this.handoffId,
    required this.claimCode,
    required this.expiresAt,
  });

  /// Deserializes a [HandoffClaimStarted] from a decoded JSON object.
  factory HandoffClaimStarted.fromJson(Map<String, Object?> json) {
    return HandoffClaimStarted(
      handoffId: _requireString(json, 'handoff_id'),
      claimCode: _requireString(json, 'claim_code'),
      expiresAt: _requireInt(json, 'expires_at'),
    );
  }
}

/// Result of atomically claiming an anonymous principal into an authenticated
/// provider account.
final class ClaimOutcome {
  /// Whether a new account was promoted or an existing account was merged.
  final ClaimOutcomeKind outcome;

  /// Canonical surviving principal identifier (`prn_...`).
  final String principalId;

  /// Previous anonymous principal identifier when [outcome] is
  /// [ClaimOutcomeKind.merged], or `null` when promoted.
  final String? mergedFromPrincipalId;

  /// Auth provider slug (for example `'workos'`, `'clerk'`, `'twitch'`).
  final String provider;

  /// User identifier assigned by the upstream auth provider.
  final String providerUserId;

  /// Raw JSON string of server-controlled context attached to the claimed
  /// principal.
  final String contextJson;

  /// `true` when the host backend may persist [principalId] to the provider's
  /// `external_id`.
  final bool shouldWriteExternalId;

  /// `true` when this response is an idempotent replay of an already-completed
  /// claim.
  final bool idempotentReplay;

  /// Creates an immutable [ClaimOutcome].
  const ClaimOutcome({
    required this.outcome,
    required this.principalId,
    required this.mergedFromPrincipalId,
    required this.provider,
    required this.providerUserId,
    required this.contextJson,
    required this.shouldWriteExternalId,
    required this.idempotentReplay,
  });

  /// Deserializes a [ClaimOutcome] from a decoded JSON object.
  factory ClaimOutcome.fromJson(Map<String, Object?> json) {
    final outcomeStr = _requireString(json, 'outcome');
    final outcome = ClaimOutcomeKind.tryParse(outcomeStr);
    if (outcome == null) {
      throw AnonSessionException(
        502,
        'invalid_response',
        'Unknown claim outcome: $outcomeStr',
      );
    }
    final mergedRaw = _optionalString(json, 'merged_from_principal_id');
    return ClaimOutcome(
      outcome: outcome,
      principalId: _requireString(json, 'principal_id'),
      mergedFromPrincipalId:
          mergedRaw != null && mergedRaw.isNotEmpty ? mergedRaw : null,
      provider: _requireString(json, 'provider'),
      providerUserId: _requireString(json, 'provider_user_id'),
      contextJson: _optionalString(json, 'context_json') ?? '{}',
      shouldWriteExternalId: json['should_write_external_id'] == true,
      idempotentReplay: json['idempotent_replay'] == true,
    );
  }
}

/// Response payload returned by `POST /v1/claims/handoff/poll`.
final class HandoffPollResponse {
  /// Current status of the PKCE handoff ticket.
  final HandoffStatus status;

  /// Completed [ClaimOutcome] once [status] is [HandoffStatus.redeemed],
  /// otherwise `null`.
  final ClaimOutcome? claim;

  /// Creates an immutable [HandoffPollResponse].
  const HandoffPollResponse({
    required this.status,
    required this.claim,
  });

  /// Deserializes a [HandoffPollResponse] from a decoded JSON object.
  factory HandoffPollResponse.fromJson(Map<String, Object?> json) {
    final statusStr = _requireString(json, 'status');
    final status = HandoffStatus.tryParse(statusStr);
    if (status == null) {
      throw AnonSessionException(
        502,
        'invalid_response',
        'Unknown handoff status: $statusStr',
      );
    }
    final rawClaim = json['claim'];
    return HandoffPollResponse(
      status: status,
      claim: rawClaim is Map<String, Object?>
          ? ClaimOutcome.fromJson(rawClaim)
          : null,
    );
  }
}

/// Response payload returned by `POST /v1/claims/deferred`.
final class DeferredClaimCreated {
  /// Claim ticket identifier (`clm_...`).
  final String ticketId;

  /// One-time deferred claim token (`dct_...`) suitable for receipt emails or
  /// SMS links.
  final String deferredToken;

  /// Token expiry Unix timestamp in seconds.
  final int expiresAt;

  /// Creates an immutable [DeferredClaimCreated].
  const DeferredClaimCreated({
    required this.ticketId,
    required this.deferredToken,
    required this.expiresAt,
  });

  /// Deserializes a [DeferredClaimCreated] from a decoded JSON object.
  factory DeferredClaimCreated.fromJson(Map<String, Object?> json) {
    return DeferredClaimCreated(
      ticketId: _requireString(json, 'ticket_id'),
      deferredToken: _requireString(json, 'deferred_token'),
      expiresAt: _requireInt(json, 'expires_at'),
    );
  }
}

/// Server-side principal record returned by `GET /v1/principals/:id` and
/// `PATCH /v1/principals/:id/context`.
final class PrincipalInfo {
  /// Principal identifier (`prn_...`).
  final String id;

  /// Owning project identifier (`prj_...`).
  final String projectId;

  /// Current principal lifecycle status.
  final PrincipalStatus status;

  /// Target canonical principal identifier if [status] is
  /// [PrincipalStatus.merged], otherwise `null`.
  final String? mergedIntoId;

  /// Raw JSON string of server-controlled context.
  final String contextJson;

  /// Creation Unix timestamp in seconds.
  final int createdAt;

  /// Last-seen Unix timestamp in seconds.
  final int lastSeenAt;

  /// Expiry Unix timestamp in seconds for unclaimed anonymous principals.
  final int expiresAt;

  /// Claim Unix timestamp in seconds, or `null` if unclaimed.
  final int? claimedAt;

  /// Self-reported or inferred session type label (`'human'` or `'agent'`), or
  /// `null` when unset. Display metadata only; not an authorization check.
  final SessionType? sessionType;

  /// Creates an immutable [PrincipalInfo].
  const PrincipalInfo({
    required this.id,
    required this.projectId,
    required this.status,
    required this.mergedIntoId,
    required this.contextJson,
    required this.createdAt,
    required this.lastSeenAt,
    required this.expiresAt,
    required this.claimedAt,
    this.sessionType,
  });

  /// Deserializes a [PrincipalInfo] from a decoded JSON object.
  factory PrincipalInfo.fromJson(Map<String, Object?> json) {
    final statusStr = _requireString(json, 'status');
    final status =
        PrincipalStatus.tryParse(statusStr) ?? PrincipalStatus.active;
    final mergedRaw = _optionalString(json, 'merged_into_id');
    return PrincipalInfo(
      id: _requireString(json, 'id'),
      projectId: _requireString(json, 'project_id'),
      status: status,
      mergedIntoId:
          mergedRaw != null && mergedRaw.isNotEmpty ? mergedRaw : null,
      contextJson: _optionalString(json, 'context_json') ?? '{}',
      createdAt: _requireInt(json, 'created_at'),
      lastSeenAt: _requireInt(json, 'last_seen_at'),
      expiresAt: _requireInt(json, 'expires_at'),
      claimedAt: _optionalInt(json, 'claimed_at'),
      sessionType: SessionType.tryParse(_optionalString(json, 'session_type')),
    );
  }
}

/// Response payload returned by `POST /v1/principals/resolve`.
final class ResolveProviderResponse {
  /// `true` when a `provider_links` mapping exists for
  /// `(provider, provider_user_id)`.
  final bool found;

  /// Canonical principal identifier (`prn_...`) when [found] is `true`,
  /// otherwise `null`.
  final String? principalId;

  /// Whether `external_id` write-back has been recorded as synced.
  final bool externalIdSynced;

  /// Creates an immutable [ResolveProviderResponse].
  const ResolveProviderResponse({
    required this.found,
    required this.principalId,
    required this.externalIdSynced,
  });

  /// Deserializes a [ResolveProviderResponse] from a decoded JSON object.
  factory ResolveProviderResponse.fromJson(Map<String, Object?> json) {
    final pid = _optionalString(json, 'principal_id');
    return ResolveProviderResponse(
      found: json['found'] == true,
      principalId: pid != null && pid.isNotEmpty ? pid : null,
      externalIdSynced: json['external_id_synced'] == true,
    );
  }
}

/// Authenticated user details supplied by your existing auth library
/// (WorkOS, Clerk, Auth0, Firebase Auth, Supabase, or custom auth).
final class AuthenticatedUserInput {
  /// Stable provider slug stored in `provider_links`.
  final String provider;

  /// User identifier assigned by your auth system.
  final String userId;

  /// Optional canonical AnonSession principal ID (`prn_...`) already stored on
  /// your provider's `external_id` field.
  ///
  /// When prefixed with `prn_`, server resolution skips
  /// `POST /v1/principals/resolve` completely.
  final String? externalId;

  /// Optional user email address used for deferred claim receipt verification
  /// when [emailVerified] is `true`.
  final String? email;

  /// Whether your auth provider has verified ownership of [email].
  final bool emailVerified;

  /// Optional active organization identifier carried through on the resolved
  /// session.
  final String? orgId;

  /// Creates an immutable [AuthenticatedUserInput].
  const AuthenticatedUserInput({
    required this.provider,
    required this.userId,
    this.externalId,
    this.email,
    this.emailVerified = false,
    this.orgId,
  });
}

/// Unified session sealed hierarchy returned by server session resolution.
sealed class AppSession {
  /// Session classification ([SessionKind.anonymous] or
  /// [SessionKind.authenticated]).
  SessionKind get kind;

  /// Canonical surviving principal identifier (`prn_...`, or `userId` when
  /// authenticated and not yet linked to a guest principal).
  String get principalId;

  /// `true` for [AnonymousSession], `false` for [AuthenticatedSession].
  bool get isAnonymous;

  const AppSession();
}

/// Verified anonymous session resolved locally from a Bearer JWT via cached
/// JWKS.
final class AnonymousSession extends AppSession {
  @override
  SessionKind get kind => SessionKind.anonymous;

  @override
  final String principalId;

  @override
  bool get isAnonymous => true;

  /// Server-controlled immutable context object embedded in the JWT (`ctx`).
  final JsonObject context;

  /// Token expiration Unix timestamp in seconds.
  final int expiresAt;

  /// Full verified anonymous JWT claims.
  final AnonJwtClaims claims;

  /// Creates an immutable [AnonymousSession].
  const AnonymousSession({
    required this.principalId,
    required this.context,
    required this.expiresAt,
    required this.claims,
  });
}

/// Authenticated session resolved by pairing an upstream auth user with its
/// canonical AnonSession [principalId].
final class AuthenticatedSession extends AppSession {
  @override
  SessionKind get kind => SessionKind.authenticated;

  @override
  final String principalId;

  @override
  bool get isAnonymous => false;

  /// `true` when [principalId] resolved to a linked AnonSession `prn_...`
  /// principal; `false` when the user has never claimed an anonymous session.
  final bool principalLinked;

  /// Provider slug supplied by your auth system.
  final String provider;

  /// User identifier supplied by your auth system.
  final String userId;

  /// Active organization identifier, if supplied.
  final String? orgId;

  /// User email address, if supplied.
  final String? email;

  /// Creates an immutable [AuthenticatedSession].
  const AuthenticatedSession({
    required this.principalId,
    required this.principalLinked,
    required this.provider,
    required this.userId,
    this.orgId,
    this.email,
  });
}

/// Sealed hierarchy of all verified AnonSession webhook events.
sealed class AnonSessionWebhookEvent {
  /// Event type discriminator.
  WebhookEventType get type;

  /// Unique delivery identifier from `X-AnonSession-Delivery` (`evt_...`), if
  /// present.
  String? get deliveryId;

  const AnonSessionWebhookEvent();
}

/// Verified `principal.promoted` webhook event emitted when a new account
/// adopts a guest principal.
final class PrincipalPromotedWebhookEvent extends AnonSessionWebhookEvent {
  @override
  WebhookEventType get type => WebhookEventType.principalPromoted;

  @override
  final String? deliveryId;

  /// Canonical promoted principal identifier (`prn_...`).
  final String principalId;

  /// Auth provider slug.
  final String provider;

  /// Upstream provider user identifier.
  final String userId;

  /// Parsed server-controlled JSON context attached to the promoted principal.
  final JsonObject context;

  /// `true` when the host app may persist [principalId] to the provider's
  /// `external_id`.
  final bool shouldWriteExternalId;

  /// Raw [ClaimOutcome] payload delivered by AnonSession.
  final ClaimOutcome raw;

  /// Creates an immutable [PrincipalPromotedWebhookEvent].
  const PrincipalPromotedWebhookEvent({
    required this.deliveryId,
    required this.principalId,
    required this.provider,
    required this.userId,
    required this.context,
    required this.shouldWriteExternalId,
    required this.raw,
  });
}

/// Verified `principal.merged` webhook event emitted when a guest principal
/// merges into an existing account.
final class PrincipalMergedWebhookEvent extends AnonSessionWebhookEvent {
  @override
  WebhookEventType get type => WebhookEventType.principalMerged;

  @override
  final String? deliveryId;

  /// Surviving canonical principal identifier (`prn_...`).
  final String principalId;

  /// Guest principal identifier whose application rows should be re-parented.
  final String mergedFromPrincipalId;

  /// Auth provider slug.
  final String provider;

  /// Upstream provider user identifier.
  final String userId;

  /// Parsed server-controlled JSON context attached to the merged guest.
  final JsonObject context;

  /// Raw [ClaimOutcome] payload delivered by AnonSession.
  final ClaimOutcome raw;

  /// Creates an immutable [PrincipalMergedWebhookEvent].
  const PrincipalMergedWebhookEvent({
    required this.deliveryId,
    required this.principalId,
    required this.mergedFromPrincipalId,
    required this.provider,
    required this.userId,
    required this.context,
    required this.raw,
  });
}

/// Verified `principal.expired` webhook event emitted when unclaimed anonymous
/// principals pass their TTL.
final class PrincipalExpiredWebhookEvent extends AnonSessionWebhookEvent {
  @override
  WebhookEventType get type => WebhookEventType.principalExpired;

  @override
  final String? deliveryId;

  /// Expired anonymous principal identifiers (`prn_...`) eligible for cleanup.
  final List<String> principalIds;

  /// Creates an immutable [PrincipalExpiredWebhookEvent].
  const PrincipalExpiredWebhookEvent({
    required this.deliveryId,
    required this.principalIds,
  });
}

/// Single public key entry inside a JWKS document (supports RFC 7517 EC/RSA
/// and RFC 9964 ML-DSA AKP keys).
final class JwkKey {
  /// Key type (`'EC'`, `'RSA'`, or RFC 9964 `'AKP'` for ML-DSA).
  final String kty;

  /// Key identifier (`kid`) matched against the JWT header.
  final String? kid;

  /// Intended signing algorithm (`'ES256'`, `'RS256'`, `'ML-DSA-44'`,
  /// `'ML-DSA-65'`).
  final String? alg;

  /// Intended key use (typically `'sig'`).
  final String? use;

  /// Elliptic curve name for EC keys (for example `'P-256'`).
  final String? crv;

  /// Base64url-encoded EC `x` coordinate.
  final String? x;

  /// Base64url-encoded EC `y` coordinate.
  final String? y;

  /// Base64url-encoded RSA modulus.
  final String? n;

  /// Base64url-encoded RSA public exponent.
  final String? e;

  /// Base64url-encoded RFC 9964 AKP raw public key for `ML-DSA-44` or
  /// `ML-DSA-65`.
  final String? pub;

  /// Creates an immutable [JwkKey].
  const JwkKey({
    required this.kty,
    this.kid,
    this.alg,
    this.use,
    this.crv,
    this.x,
    this.y,
    this.n,
    this.e,
    this.pub,
  });

  /// Deserializes a [JwkKey] from a decoded JSON object.
  factory JwkKey.fromJson(Map<String, Object?> json) {
    return JwkKey(
      kty: _optionalString(json, 'kty') ?? '',
      kid: _optionalString(json, 'kid'),
      alg: _optionalString(json, 'alg'),
      use: _optionalString(json, 'use'),
      crv: _optionalString(json, 'crv'),
      x: _optionalString(json, 'x'),
      y: _optionalString(json, 'y'),
      n: _optionalString(json, 'n'),
      e: _optionalString(json, 'e'),
      pub: _optionalString(json, 'pub'),
    );
  }

  /// Serializes this key to its JSON representation.
  JsonObject toJson() => <String, Object?>{
        'kty': kty,
        if (kid != null) 'kid': kid,
        if (alg != null) 'alg': alg,
        if (use != null) 'use': use,
        if (crv != null) 'crv': crv,
        if (x != null) 'x': x,
        if (y != null) 'y': y,
        if (n != null) 'n': n,
        if (e != null) 'e': e,
        if (pub != null) 'pub': pub,
      };
}

/// JSON Web Key Set (JWKS) response document returned by
/// `/.well-known/jwks.json`.
final class JwksDocument {
  /// Active and retiring public keys published for the project.
  final List<JwkKey> keys;

  /// Creates an immutable [JwksDocument].
  const JwksDocument({required this.keys});

  /// Deserializes a [JwksDocument] from a decoded JSON object.
  factory JwksDocument.fromJson(Map<String, Object?> json) {
    final rawKeys = json['keys'];
    if (rawKeys is! List<Object?>) {
      return const JwksDocument(keys: <JwkKey>[]);
    }
    final parsed = <JwkKey>[];
    for (final entry in rawKeys) {
      if (entry is Map<String, Object?>) {
        parsed.add(JwkKey.fromJson(entry));
      }
    }
    return JwksDocument(keys: List<JwkKey>.unmodifiable(parsed));
  }
}

/// Unverified claims peeked from a compact JWT payload strictly for
/// pre-verification routing.
///
/// Never trust these values for authorization decisions; always verify tokens
/// cryptographically with `JwksVerifier`.
final class UnverifiedJwtPeek {
  /// Unverified `iss` claim, if present.
  final String? iss;

  /// Unverified `aud` claim normalized to a list of strings, if present.
  final List<String>? aud;

  /// Unverified `anon` claim, if present.
  final bool? anon;

  /// Creates an immutable [UnverifiedJwtPeek].
  const UnverifiedJwtPeek({
    this.iss,
    this.aud,
    this.anon,
  });
}
