/// Provider-agnostic AnonSession server SDK for Shelf, Dart Frog, and Dart
/// backends.
library;

import 'dart:async';
import 'dart:convert';

import 'package:http/http.dart' as http;

import 'error.dart';
import 'http.dart';
import 'jwks.dart';
import 'policy.dart';
import 'types.dart';
import 'webhook.dart';

/// Event payload passed to `AnonSessionServer`'s `onPromote` hook when a new
/// account adopts a guest principal.
final class PromoteHookEvent {
  /// Canonical principal identifier promoted onto the new account (`prn_...`).
  final String principalId;

  /// Auth provider slug supplied during the claim.
  final String provider;

  /// User identifier in your auth system.
  final String userId;

  /// Server-controlled JSON context originally attached to the anonymous
  /// principal.
  final JsonObject context;

  /// `true` when the host app may persist [principalId] to the provider's
  /// `external_id`.
  final bool shouldWriteExternalId;

  /// Full [ClaimOutcome] returned by AnonSession.
  final ClaimOutcome outcome;

  /// Creates an immutable [PromoteHookEvent].
  const PromoteHookEvent({
    required this.principalId,
    required this.provider,
    required this.userId,
    required this.context,
    required this.shouldWriteExternalId,
    required this.outcome,
  });
}

/// Event payload passed to `AnonSessionServer`'s `onMerge` hook when a guest
/// merges into an existing account.
final class MergeHookEvent {
  /// Guest principal identifier whose application rows should be re-parented.
  final String fromPrincipalId;

  /// Existing account's canonical surviving principal identifier (`prn_...`).
  final String toPrincipalId;

  /// Auth provider slug supplied during the claim.
  final String provider;

  /// User identifier in your auth system.
  final String userId;

  /// Server-controlled JSON context originally attached to the merged guest.
  final JsonObject context;

  /// Full [ClaimOutcome] returned by AnonSession.
  final ClaimOutcome outcome;

  /// Creates an immutable [MergeHookEvent].
  const MergeHookEvent({
    required this.fromPrincipalId,
    required this.toPrincipalId,
    required this.provider,
    required this.userId,
    required this.context,
    required this.outcome,
  });
}

/// Pairs a server-minted [MintSessionResponse] with any `Set-Cookie` header to
/// forward to the visitor's browser.
final class MintedSession {
  /// Minted session credentials.
  final MintSessionResponse session;

  /// `Set-Cookie` header returned by AnonSession (for example in cookie
  /// transport), or `null`.
  final String? setCookie;

  /// Creates an immutable [MintedSession].
  const MintedSession({
    required this.session,
    required this.setCookie,
  });
}

/// Normalized result returned by [AnonSessionServer.claim].
final class ClaimResult {
  /// Whether a new account was promoted or an existing account was merged.
  final ClaimOutcomeKind outcome;

  /// Canonical surviving principal identifier (`prn_...`).
  final String principalId;

  /// Guest principal identifier whose rows should be re-parented when
  /// [outcome] is [ClaimOutcomeKind.merged], otherwise `null`.
  final String? mergedFromPrincipalId;

  /// Auth provider slug.
  final String provider;

  /// User identifier in your auth system.
  final String userId;

  /// Parsed server-controlled JSON context originally attached to the claimed
  /// principal.
  final JsonObject context;

  /// `true` when the host app may persist [principalId] to the provider's
  /// `external_id`.
  final bool shouldWriteExternalId;

  /// `true` when this response is an idempotent replay of an already-completed
  /// claim.
  final bool idempotentReplay;

  /// `Set-Cookie` header value clearing `as_refresh` on browser claims, or
  /// `null`.
  final String? clearCookieHeader;

  /// Underlying API [ClaimOutcome] payload.
  final ClaimOutcome raw;

  /// Creates an immutable [ClaimResult].
  const ClaimResult({
    required this.outcome,
    required this.principalId,
    required this.mergedFromPrincipalId,
    required this.provider,
    required this.userId,
    required this.context,
    required this.shouldWriteExternalId,
    required this.idempotentReplay,
    required this.clearCookieHeader,
    required this.raw,
  });
}

final class _CachedLink {
  final String principalId;
  final DateTime cachedAt;

  const _CachedLink({
    required this.principalId,
    required this.cachedAt,
  });
}

/// Non-invasive, provider-agnostic server SDK for AnonSession.
///
/// Verifies anonymous JWTs locally with zero network hops via [JwksVerifier],
/// pairs with any existing auth library (or no auth at all) via [resolve] /
/// [resolveHeaders], runs all four atomic claim flows via [claim], and
/// verifies signed webhooks via [verifyWebhook] / [handleWebhook].
final class AnonSessionServer {
  final AnonHttpClient _http;
  final JwksVerifier _jwks;
  final String? _webhookSecret;
  final FutureOr<void> Function(PromoteHookEvent event)? _onPromote;
  final FutureOr<void> Function(MergeHookEvent event)? _onMerge;
  final bool _runHooksOnReplay;
  final DateTime Function() _now;
  final Map<String, _CachedLink> _resolvedLinkCache = <String, _CachedLink>{};

  static const Duration _linkCacheTtl = Duration(seconds: 60);

  /// Creates a provider-agnostic [AnonSessionServer] bound to [projectId].
  AnonSessionServer({
    required String projectId,
    required String secretKey,
    String baseUrl = defaultAnonSessionBaseUrl,
    String? expectedIssuer,
    String? webhookSecret,
    FutureOr<void> Function(PromoteHookEvent event)? onPromote,
    FutureOr<void> Function(MergeHookEvent event)? onMerge,
    bool runHooksOnReplay = true,
    http.Client? httpClient,
    Duration timeout = defaultHttpTimeout,
    CustomVerifyAlgorithm? verifyAlgorithm,
    Duration jwksCacheTtl = const Duration(minutes: 5),
    Duration jwksMaxStale = const Duration(hours: 1),
    Duration jwksKidMissCooldown = const Duration(seconds: 30),
    Duration jwksFailureBackoff = const Duration(seconds: 30),
    int clockToleranceSeconds = 30,
    DateTime Function()? now,
  }) : this._internal(
          projectId: projectId,
          secretKey: secretKey,
          normalizedBaseUrl: _trimTrailingSlashes(baseUrl),
          expectedIssuer: expectedIssuer,
          webhookSecret: webhookSecret,
          onPromote: onPromote,
          onMerge: onMerge,
          runHooksOnReplay: runHooksOnReplay,
          httpClient: httpClient,
          timeout: timeout,
          verifyAlgorithm: verifyAlgorithm,
          jwksCacheTtl: jwksCacheTtl,
          jwksMaxStale: jwksMaxStale,
          jwksKidMissCooldown: jwksKidMissCooldown,
          jwksFailureBackoff: jwksFailureBackoff,
          clockToleranceSeconds: clockToleranceSeconds,
          now: now ?? DateTime.now,
        );

  AnonSessionServer._internal({
    required String projectId,
    required String secretKey,
    required String normalizedBaseUrl,
    required String? expectedIssuer,
    required String? webhookSecret,
    required FutureOr<void> Function(PromoteHookEvent event)? onPromote,
    required FutureOr<void> Function(MergeHookEvent event)? onMerge,
    required bool runHooksOnReplay,
    required http.Client? httpClient,
    required Duration timeout,
    required CustomVerifyAlgorithm? verifyAlgorithm,
    required Duration jwksCacheTtl,
    required Duration jwksMaxStale,
    required Duration jwksKidMissCooldown,
    required Duration jwksFailureBackoff,
    required int clockToleranceSeconds,
    required DateTime Function() now,
  })  : _http = AnonHttpClient(
          baseUrl: normalizedBaseUrl,
          apiKey: secretKey,
          httpClient: httpClient,
          timeout: timeout,
          persistCookies: false,
        ),
        _jwks = JwksVerifier(
          jwksUrl:
              '$normalizedBaseUrl/v1/projects/$projectId/.well-known/jwks.json',
          expectedIssuer:
              expectedIssuer ?? '$normalizedBaseUrl/v1/projects/$projectId',
          expectedAudience: projectId,
          cacheTtl: jwksCacheTtl,
          maxStale: jwksMaxStale,
          kidMissCooldown: jwksKidMissCooldown,
          failureBackoff: jwksFailureBackoff,
          clockToleranceSeconds: clockToleranceSeconds,
          timeout: timeout,
          httpClient: httpClient,
          verifyAlgorithm: verifyAlgorithm,
          now: now,
        ),
        _webhookSecret = webhookSecret,
        _onPromote = onPromote,
        _onMerge = onMerge,
        _runHooksOnReplay = runHooksOnReplay,
        _now = now;

  /// Underlying [JwksVerifier] used for local JWT verification.
  JwksVerifier get jwks => _jwks;

  /// Closes SDK-owned HTTP resources.
  void close() {
    _http.close();
    _jwks.close();
  }

  /// Verifies an anonymous Bearer JWT locally against the cached project JWKS,
  /// enforcing `anon == true`, `exp`, `iss`, and `aud`.
  Future<AnonJwtClaims> verifyToken(String token, {int? nowSeconds}) {
    return _jwks.verifyAnonToken(token, nowSeconds: nowSeconds);
  }

  /// Extracts and locally verifies an anonymous `Authorization: Bearer` JWT
  /// from incoming request [headers].
  ///
  /// Returns `null` when the header is absent or the token is invalid.
  Future<AnonymousSession?> verifyHeaders(
    Map<String, Object?> headers, {
    int? nowSeconds,
  }) async {
    final bearer = extractBearerFromHeaders(headers);
    if (bearer == null) {
      return null;
    }
    try {
      final claims = await verifyToken(bearer, nowSeconds: nowSeconds);
      return AnonymousSession(
        principalId: claims.sub,
        context: claims.ctx,
        expiresAt: claims.exp,
        claims: claims,
      );
    } catch (_) {
      return null;
    }
  }

  /// Resolves a single canonical [AppSession] (`AuthenticatedSession` or
  /// `AnonymousSession`) from incoming HTTP [headers] and an optional
  /// [authenticatedUser].
  ///
  /// Authenticated users always take precedence over anonymous tokens.
  /// When [authenticatedUser] has an `externalId` starting with `prn_`,
  /// `POST /v1/principals/resolve` is skipped completely.
  Future<AppSession?> resolveHeaders(
    Map<String, Object?> headers, {
    AuthenticatedUserInput? authenticatedUser,
    int? nowSeconds,
  }) async {
    if (authenticatedUser != null &&
        AnonSessionPolicy.selectSessionKind(
              hasProviderUser: true,
              hasValidAnonClaims: false,
            ) ==
            SessionKind.authenticated) {
      final canonicalExternalId =
          AnonSessionPolicy.isCanonicalPrincipalId(authenticatedUser.externalId)
              ? authenticatedUser.externalId
              : null;

      final resolvedLinkId = canonicalExternalId != null
          ? null
          : await _resolveCanonicalPrincipalId(
              authenticatedUser.provider,
              authenticatedUser.userId,
            );

      final principalId = AnonSessionPolicy.resolveAuthenticatedPrincipalId(
        externalId: canonicalExternalId,
        resolvedLinkId: resolvedLinkId,
        providerUserId: authenticatedUser.userId,
      );

      return AuthenticatedSession(
        principalId: principalId,
        principalLinked: canonicalExternalId != null ||
            (resolvedLinkId != null && resolvedLinkId.isNotEmpty),
        provider: authenticatedUser.provider,
        userId: authenticatedUser.userId,
        orgId: authenticatedUser.orgId,
        email: authenticatedUser.email,
      );
    }

    return verifyHeaders(headers, nowSeconds: nowSeconds);
  }

  /// Resolves a single canonical [AppSession] from optional [headers] and
  /// [authenticatedUser].
  ///
  /// Convenience wrapper around [resolveHeaders].
  Future<AppSession?> resolve({
    Map<String, Object?> headers = const <String, Object?>{},
    AuthenticatedUserInput? authenticatedUser,
    int? nowSeconds,
  }) {
    return resolveHeaders(
      headers,
      authenticatedUser: authenticatedUser,
      nowSeconds: nowSeconds,
    );
  }

  /// Mints an anonymous session from a trusted backend using `sk_...`
  /// (bypasses Turnstile, PoW, and IP rate limits).
  Future<MintedSession> mintSession({
    SessionTransport transport = SessionTransport.bearer,
    JsonObject? context,
    String? dedupeKey,
    SessionType? sessionType,
  }) async {
    final body = <String, Object?>{
      'transport': transport.wireValue,
      if (context != null) 'context_json': jsonEncode(context),
      if (dedupeKey != null && dedupeKey.isNotEmpty) 'dedupe_key': dedupeKey,
      if (sessionType != null) 'session_type': sessionType.wireValue,
    };

    final res = await _http.requestJson('POST', '/v1/sessions', body: body);
    return MintedSession(
      session: MintSessionResponse.fromJson(res.requireObject()),
      setCookie: res.setCookie,
    );
  }

  /// Shallow-merges server-controlled `context_json` on an active anonymous
  /// principal.
  Future<PrincipalInfo> updateContext(
    String principalId,
    JsonObject patch,
  ) async {
    final res = await _http.requestJson(
      'PATCH',
      '/v1/principals/$principalId/context',
      body: <String, Object?>{'context_json': jsonEncode(patch)},
    );
    return PrincipalInfo.fromJson(res.requireObject());
  }

  /// Fetches status, merge pointer, and metadata for [principalId].
  Future<PrincipalInfo> getPrincipal(String principalId) async {
    final res = await _http.requestJson('GET', '/v1/principals/$principalId');
    return PrincipalInfo.fromJson(res.requireObject());
  }

  /// Revokes [principalId] and all of its active refresh-token families.
  Future<void> revokePrincipal(String principalId) async {
    await _http.requestJson('POST', '/v1/principals/$principalId/revoke');
  }

  /// Resolves a `(provider, userId)` pair to its canonical AnonSession
  /// `principal_id` via `POST /v1/principals/resolve`.
  Future<ResolveProviderResponse> resolveProviderUser(
    String provider,
    String userId,
  ) async {
    final res = await _http.requestJson(
      'POST',
      '/v1/principals/resolve',
      body: <String, Object?>{
        'provider': provider,
        'provider_user_id': userId,
      },
    );
    return ResolveProviderResponse.fromJson(res.requireObject());
  }

  /// Starts a Flow A redirect claim intent bound to the visitor's anonymous
  /// session.
  ///
  /// Extracts only `as_refresh` from [headers] into the JSON body
  /// `refresh_token` and never forwards arbitrary incoming `Cookie` headers.
  Future<RedirectClaimStarted> startRedirectClaim({
    Map<String, Object?>? headers,
    String? refreshToken,
  }) async {
    final token = (refreshToken != null && refreshToken.isNotEmpty)
        ? refreshToken
        : extractCookieFromHeaders(headers);
    final body = <String, Object?>{
      if (token != null && token.isNotEmpty) 'refresh_token': token,
    };
    final res =
        await _http.requestJson('POST', '/v1/claims/redirect', body: body);
    return RedirectClaimStarted.fromJson(res.requireObject());
  }

  /// Creates a Flow D long-lived deferred claim token (`dct_...`) suitable for
  /// receipt emails or SMS links.
  Future<DeferredClaimCreated> createDeferredClaim(
    String principalId, {
    int? ttlSeconds,
    String? expectedEmail,
  }) async {
    final body = <String, Object?>{
      'principal_id': principalId,
      if (ttlSeconds != null && ttlSeconds > 0) 'ttl_seconds': ttlSeconds,
      if (expectedEmail != null && expectedEmail.isNotEmpty)
        'expected_email': expectedEmail,
    };
    final res =
        await _http.requestJson('POST', '/v1/claims/deferred', body: body);
    return DeferredClaimCreated.fromJson(res.requireObject());
  }

  /// Atomically claims an anonymous principal across all four claim modes:
  /// - Provide [state] for Flow A (`redirect`).
  /// - Provide [claimCode] for Flow C (`handoff`).
  /// - Provide [deferredToken] for Flow D (`deferred`).
  /// - Omit all three for Flow B (`embedded`), extracting `as_refresh` from
  ///   [headers] or using [refreshToken].
  ///
  /// Never forwards arbitrary incoming `Cookie` headers; only `as_refresh` is
  /// extracted into the JSON `refresh_token` field.
  Future<ClaimResult> claim({
    Map<String, Object?>? headers,
    required String provider,
    required String userId,
    String? externalId,
    String? email,
    bool emailVerified = false,
    String? state,
    String? claimCode,
    String? deferredToken,
    bool skipEmailCheck = false,
    String? refreshToken,
  }) async {
    final token = (refreshToken != null && refreshToken.isNotEmpty)
        ? refreshToken
        : extractCookieFromHeaders(headers);
    final providerHadExternalId =
        AnonSessionPolicy.isCanonicalPrincipalId(externalId);

    final body = <String, Object?>{
      'provider': provider,
      'provider_user_id': userId,
      'provider_had_external_id': providerHadExternalId,
    };

    if (state != null && state.isNotEmpty) {
      body['mode'] = ClaimMode.redirect.wireValue;
      body['state'] = state;
      if (token != null && token.isNotEmpty) {
        body['refresh_token'] = token;
      }
    } else if (claimCode != null && claimCode.isNotEmpty) {
      body['mode'] = ClaimMode.handoff.wireValue;
      body['claim_code'] = claimCode;
    } else if (deferredToken != null && deferredToken.isNotEmpty) {
      body['mode'] = ClaimMode.deferred.wireValue;
      body['deferred_token'] = deferredToken;
      body['skip_email_check'] = skipEmailCheck;
      if (AnonSessionPolicy.canSendVerifiedEmail(email, emailVerified)) {
        body['verified_email'] =
            AnonSessionPolicy.extractVerifiedEmail(email, emailVerified);
      }
    } else {
      body['mode'] = ClaimMode.embedded.wireValue;
      if (token != null && token.isNotEmpty) {
        body['refresh_token'] = token;
      }
    }

    final res =
        await _http.requestJson('POST', '/v1/claims/complete', body: body);
    final outcome = ClaimOutcome.fromJson(res.requireObject());
    final parsedContext = parseContextJsonString(outcome.contextJson);

    _resolvedLinkCache['$provider:$userId'] = _CachedLink(
      principalId: outcome.principalId,
      cachedAt: _now(),
    );

    if (!outcome.idempotentReplay || _runHooksOnReplay) {
      switch (outcome.outcome) {
        case ClaimOutcomeKind.promoted:
          if (_onPromote != null) {
            await _onPromote(
              PromoteHookEvent(
                principalId: outcome.principalId,
                provider: provider,
                userId: userId,
                context: parsedContext,
                shouldWriteExternalId: outcome.shouldWriteExternalId,
                outcome: outcome,
              ),
            );
          }
        case ClaimOutcomeKind.merged:
          final mergedFrom = outcome.mergedFromPrincipalId;
          if (mergedFrom != null && _onMerge != null) {
            await _onMerge(
              MergeHookEvent(
                fromPrincipalId: mergedFrom,
                toPrincipalId: outcome.principalId,
                provider: provider,
                userId: userId,
                context: parsedContext,
                outcome: outcome,
              ),
            );
          }
      }
    }

    return ClaimResult(
      outcome: outcome.outcome,
      principalId: outcome.principalId,
      mergedFromPrincipalId: outcome.mergedFromPrincipalId,
      provider: outcome.provider,
      userId: outcome.providerUserId,
      context: parsedContext,
      shouldWriteExternalId: outcome.shouldWriteExternalId,
      idempotentReplay: outcome.idempotentReplay,
      clearCookieHeader: res.setCookie,
      raw: outcome,
    );
  }

  /// Verifies an incoming webhook request using the configured webhook secret
  /// (or [secret] override).
  AnonSessionWebhookEvent verifyWebhook({
    required Map<String, Object?> headers,
    required String rawBody,
    String? secret,
    int toleranceSeconds = 300,
    int? nowSeconds,
  }) {
    final resolvedSecret =
        (secret != null && secret.isNotEmpty) ? secret : _webhookSecret;
    if (resolvedSecret == null || resolvedSecret.isEmpty) {
      throw const AnonSessionException(
        500,
        'missing_webhook_secret',
        'Pass webhookSecret to AnonSessionServer or secret to verifyWebhook()',
      );
    }
    return verifyWebhookRequest(
      headers: headers,
      rawBody: rawBody,
      secret: resolvedSecret,
      toleranceSeconds: toleranceSeconds,
      nowSeconds: nowSeconds,
    );
  }

  /// Verifies an incoming webhook request and dispatches it to typed
  /// [handlers].
  Future<AnonSessionWebhookEvent> handleWebhook({
    required Map<String, Object?> headers,
    required String rawBody,
    WebhookHandlers handlers = const WebhookHandlers(),
    String? secret,
    int toleranceSeconds = 300,
    int? nowSeconds,
  }) {
    final resolvedSecret =
        (secret != null && secret.isNotEmpty) ? secret : _webhookSecret;
    if (resolvedSecret == null || resolvedSecret.isEmpty) {
      return Future<AnonSessionWebhookEvent>.error(
        const AnonSessionException(
          500,
          'missing_webhook_secret',
          'Pass webhookSecret to AnonSessionServer or secret to handleWebhook()',
        ),
      );
    }
    return _dispatchWebhook(
      headers: headers,
      rawBody: rawBody,
      secret: resolvedSecret,
      handlers: handlers,
      toleranceSeconds: toleranceSeconds,
      nowSeconds: nowSeconds,
    );
  }

  Future<String?> _resolveCanonicalPrincipalId(
    String provider,
    String userId,
  ) async {
    final cacheKey = '$provider:$userId';
    final hit = _resolvedLinkCache[cacheKey];
    if (hit != null && _now().difference(hit.cachedAt) < _linkCacheTtl) {
      return hit.principalId;
    }

    try {
      final res = await resolveProviderUser(provider, userId);
      if (res.found && res.principalId != null && res.principalId!.isNotEmpty) {
        _resolvedLinkCache[cacheKey] = _CachedLink(
          principalId: res.principalId!,
          cachedAt: _now(),
        );
        return res.principalId;
      }
      return null;
    } catch (_) {
      if (hit != null) {
        return hit.principalId;
      }
      rethrow;
    }
  }
}

Future<AnonSessionWebhookEvent> _dispatchWebhook({
  required Map<String, Object?> headers,
  required String rawBody,
  required String secret,
  WebhookHandlers handlers = const WebhookHandlers(),
  int toleranceSeconds = 300,
  int? nowSeconds,
}) {
  return handleWebhook(
    headers: headers,
    rawBody: rawBody,
    secret: secret,
    handlers: handlers,
    toleranceSeconds: toleranceSeconds,
    nowSeconds: nowSeconds,
  );
}

String _trimTrailingSlashes(String url) {
  var end = url.length;
  while (end > 0 && url.codeUnitAt(end - 1) == 0x2f) {
    end--;
  }
  return url.substring(0, end);
}
