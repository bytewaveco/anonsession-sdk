/// Cross-platform AnonSession client for Flutter, CLIs, and autonomous agents.
library;

import 'dart:async';
import 'dart:convert';
import 'dart:math';

import 'package:crypto/crypto.dart' as crypto;
import 'package:http/http.dart' as http;

import 'error.dart';
import 'http.dart';
import 'policy.dart';
import 'pow.dart';
import 'types.dart';

/// Pluggable persistence adapter for opaque refresh tokens in
/// [SessionTransport.bearer] mode.
///
/// Implement this interface to persist tokens in `flutter_secure_storage`,
/// `shared_preferences`, IndexedDB, or a local file.
abstract interface class SessionStorage {
  /// Reads a stored value by [key], or returns `null` when absent.
  FutureOr<String?> getItem(String key);

  /// Persists [value] under [key].
  FutureOr<void> setItem(String key, String value);

  /// Removes any stored value under [key].
  FutureOr<void> removeItem(String key);
}

/// Default in-memory [SessionStorage] implementation.
final class MemorySessionStorage implements SessionStorage {
  final Map<String, String> _store = <String, String>{};

  /// Creates an empty [MemorySessionStorage].
  MemorySessionStorage();

  @override
  String? getItem(String key) => _store[key];

  @override
  void setItem(String key, String value) {
    _store[key] = value;
  }

  @override
  void removeItem(String key) {
    _store.remove(key);
  }
}

/// Active PKCE cross-context handoff returned by
/// [AnonSessionClient.startHandoff].
final class ActiveHandoff {
  /// Handoff ticket identifier (`clm_...`).
  final String handoffId;

  /// Human-enterable claim code (`XXXX-YYYY`) for browser confirmation.
  final String claimCode;

  /// High-entropy client-side PKCE secret retained locally for polling.
  final String handoffSecret;

  /// Handoff expiry Unix timestamp in seconds.
  final int expiresAt;

  /// Creates an immutable [ActiveHandoff].
  const ActiveHandoff({
    required this.handoffId,
    required this.claimCode,
    required this.handoffSecret,
    required this.expiresAt,
  });
}

/// Active anonymous session credentials returned by
/// [AnonSessionClient.ensureSession].
final class ActiveAnonSession {
  /// Stable canonical principal identifier (`prn_...`).
  final String principalId;

  /// Short-lived signed Bearer JWT.
  final String accessToken;

  /// Access token expiry Unix timestamp in seconds.
  final int expiresAt;

  /// Creates an immutable [ActiveAnonSession].
  const ActiveAnonSession({
    required this.principalId,
    required this.accessToken,
    required this.expiresAt,
  });
}

/// Flutter, mobile, web, desktop, CLI, and autonomous-agent client for
/// AnonSession.
///
/// Manages anonymous session minting, single-flight coalesced refresh-token
/// rotation, generation-guarded state transitions, automatic SHA-256
/// Proof-of-Work solving, Cloudflare Turnstile tokens, and PKCE human claim
/// handoffs.
final class AnonSessionClient {
  /// Refresh token transport mode (`bearer` or `cookie`).
  final SessionTransport transport;

  /// Storage key used to persist the opaque refresh token in bearer mode.
  final String storageKey;

  /// Early-refresh buffer in seconds (default: `45`).
  final int refreshLeewaySeconds;

  /// Whether automatic SHA-256 Proof-of-Work solving is enabled (default:
  /// `true`).
  final bool autoPow;

  /// Optional host-backend proxy URL that mints sessions server-side with
  /// `sk_...` and returns a `MintSessionResponse` JSON body.
  final String? mintEndpoint;

  /// Optional self-reported session type label (`'human'` or `'agent'`) sent
  /// on `POST /v1/sessions`. Display metadata only; not an authorization check.
  final SessionType? sessionType;

  final AnonHttpClient _http;
  final SessionStorage _storage;
  final FutureOr<String?> Function()? _getTurnstileToken;
  final DateTime Function() _now;
  final Random _random;

  String? _principalId;
  String? _accessToken;
  int _expiresAt = 0;
  bool _claimed = false;
  ClaimOutcome? _claimOutcome;
  int _generation = 0;
  final Map<String, int> _handoffGenerations = <String, int>{};
  Future<ActiveAnonSession>? _inflightSession;
  String? _refreshCookie;
  Future<void> _storageChain = Future<void>.value();

  /// Creates a configured [AnonSessionClient].
  AnonSessionClient({
    required String publishableKey,
    String baseUrl = defaultAnonSessionBaseUrl,
    this.transport = SessionTransport.bearer,
    SessionStorage? storage,
    this.storageKey = 'anonsession.refresh_token',
    this.refreshLeewaySeconds = 45,
    FutureOr<String?> Function()? getTurnstileToken,
    this.autoPow = true,
    this.mintEndpoint,
    this.sessionType,
    http.Client? httpClient,
    Duration timeout = defaultHttpTimeout,
    DateTime Function()? now,
  })  : _http = AnonHttpClient(
          baseUrl: baseUrl,
          apiKey: publishableKey,
          httpClient: httpClient,
          timeout: timeout,
          persistCookies: transport == SessionTransport.cookie,
        ),
        _storage = storage ?? MemorySessionStorage(),
        _getTurnstileToken = getTurnstileToken,
        _now = now ?? DateTime.now,
        _random = Random.secure();

  /// Currently active or claimed canonical principal identifier (`prn_...`),
  /// or `null` if no session is loaded.
  String? get principalId => _principalId;

  /// Whether this client's anonymous session has transitioned to a terminal
  /// claimed state.
  bool get isClaimed => _claimed;

  /// Completed [ClaimOutcome] if redeemed via handoff, otherwise `null`.
  ClaimOutcome? get claimOutcome => _claimOutcome;

  /// Closes the underlying [http.Client] if it was created by this client.
  void close() {
    _http.close();
  }

  Future<T> _withStorageLock<T>(FutureOr<T> Function() operation) {
    final prev = _storageChain;
    final nextDone = Completer<void>();
    _storageChain = nextDone.future;

    return prev.then((_) async {
      try {
        return await operation();
      } finally {
        nextDone.complete();
      }
    });
  }

  Map<String, String>? _cookieHeaders({String? overrideCookie}) {
    if (transport != SessionTransport.cookie) {
      return null;
    }
    final cookie = overrideCookie ?? _refreshCookie;
    if (cookie == null || cookie.isEmpty) {
      return null;
    }
    return <String, String>{'cookie': 'as_refresh=$cookie'};
  }

  void _applyRefreshCookieUpdate(
    RefreshCookieUpdate update, {
    required bool principalChanged,
  }) {
    switch (update.kind) {
      case RefreshCookieUpdateKind.set:
        _refreshCookie = update.value;
      case RefreshCookieUpdateKind.cleared:
        _refreshCookie = null;
      case RefreshCookieUpdateKind.unchanged:
        if (principalChanged) {
          _refreshCookie = null;
        }
    }
  }

  /// Clears all local in-memory and persisted credentials (including terminal
  /// claimed state) so a fresh anonymous session may be started explicitly.
  Future<void> reset() async {
    _generation++;
    _handoffGenerations.clear();
    _principalId = null;
    _accessToken = null;
    _expiresAt = 0;
    _claimed = false;
    _claimOutcome = null;
    _inflightSession = null;
    _refreshCookie = null;
    _http.clearCookies();

    if (transport == SessionTransport.bearer) {
      await _withStorageLock(() => _storage.removeItem(storageKey));
    }
  }

  /// Requests a stateless SHA-256 Proof-of-Work challenge
  /// (`POST /v1/challenges/pow`).
  Future<PowChallengeResponse> requestPowChallenge() async {
    final res = await _http.requestJson('POST', '/v1/challenges/pow');
    return PowChallengeResponse.fromJson(res.requireObject());
  }

  /// Loads an externally minted or refreshed session into this client.
  ///
  /// Always increments the session generation, clears pending handoff
  /// bindings, and detaches any in-flight acquisition. In bearer mode, when
  /// [refreshToken] is `null` or empty, any stored refresh token is removed
  /// unless the client already holds that exact same non-empty [principalId]
  /// in memory.
  Future<void> hydrate({
    required String principalId,
    required String accessToken,
    String? refreshToken,
    required int expiresAt,
  }) async {
    final samePrincipal = !_claimed &&
        _principalId != null &&
        _principalId!.isNotEmpty &&
        _principalId == principalId;
    _generation++;
    final myGen = _generation;
    _handoffGenerations.clear();
    _inflightSession = null;
    _principalId = principalId;
    _accessToken = accessToken;
    _expiresAt = expiresAt;
    _claimed = false;
    _claimOutcome = null;

    if (transport == SessionTransport.bearer) {
      if (refreshToken != null && refreshToken.isNotEmpty) {
        await _withStorageLock(() async {
          if (_generation == myGen) {
            await _storage.setItem(storageKey, refreshToken);
          }
        });
      } else if (!samePrincipal) {
        await _withStorageLock(() => _storage.removeItem(storageKey));
      }
    } else if (!samePrincipal) {
      _refreshCookie = null;
      _http.clearCookies();
    }
  }

  Future<void> _commitIfCurrent(
    int startGen, {
    required String principalId,
    required String accessToken,
    required String? refreshToken,
    required RefreshCookieUpdate refreshCookieUpdate,
    required int expiresAt,
  }) {
    return _withStorageLock(() async {
      if (_claimed) {
        throw const AnonSessionException(
          409,
          'session_already_claimed',
          'Anonymous session has already been claimed; authenticate with your '
              'full account provider or call reset()',
        );
      }
      if (_generation != startGen) {
        return;
      }

      final principalChanged = _principalId != null &&
          _principalId!.isNotEmpty &&
          _principalId != principalId;
      if (principalChanged) {
        _generation++;
        _handoffGenerations.clear();
      }
      _principalId = principalId;
      _accessToken = accessToken;
      _expiresAt = expiresAt;

      if (transport == SessionTransport.bearer) {
        if (refreshToken != null && refreshToken.isNotEmpty) {
          await _storage.setItem(storageKey, refreshToken);
        } else if (principalChanged) {
          await _storage.removeItem(storageKey);
        }
      } else {
        _applyRefreshCookieUpdate(
          refreshCookieUpdate,
          principalChanged: principalChanged,
        );
      }
    });
  }

  Future<
      ({
        MintSessionResponse session,
        RefreshCookieUpdate refreshCookieUpdate,
      })> _mintViaEndpoint(String endpoint) async {
    final req = http.Request('POST', Uri.parse(endpoint))
      ..headers['content-type'] = 'application/json'
      ..body = jsonEncode(<String, Object?>{
        'transport': transport.wireValue,
        if (sessionType != null) 'session_type': sessionType!.wireValue,
      });

    final cookieHeaders = _cookieHeaders();
    if (cookieHeaders != null) {
      req.headers.addAll(cookieHeaders);
    }

    final http.Response response;
    try {
      final streamed = await _http.rawClient.send(req).timeout(_http.timeout);
      response =
          await http.Response.fromStream(streamed).timeout(_http.timeout);
    } on TimeoutException catch (err) {
      throw AnonSessionException(
        504,
        'request_timeout',
        'mintEndpoint timed out: ${err.message ?? _http.timeout}',
      );
    } catch (err) {
      throw AnonSessionException(
        503,
        'network_error',
        'mintEndpoint failed: $err',
      );
    }

    final setCookies = extractSetCookieHeaders(response);
    final refreshCookieUpdate = parseRefreshCookieUpdate(setCookies);

    if (response.statusCode < 200 || response.statusCode >= 300) {
      final msg = response.body.isNotEmpty
          ? response.body
          : 'mintEndpoint failed (${response.statusCode})';
      throw AnonSessionException(
        response.statusCode,
        'mint_endpoint_${response.statusCode}',
        msg,
      );
    }

    final Object? decoded;
    try {
      decoded = jsonDecode(response.body);
    } catch (err) {
      throw AnonSessionException(
        502,
        'invalid_response',
        'Invalid mintEndpoint JSON: $err',
      );
    }
    if (decoded is! Map<String, Object?>) {
      throw const AnonSessionException(
        502,
        'invalid_response',
        'mintEndpoint response must be a JSON object',
      );
    }
    return (
      session: MintSessionResponse.fromJson(decoded),
      refreshCookieUpdate: refreshCookieUpdate,
    );
  }

  Future<
      ({
        MintSessionResponse session,
        RefreshCookieUpdate refreshCookieUpdate,
      })> _mintFreshSession() async {
    final endpoint = mintEndpoint;
    if (endpoint != null && endpoint.isNotEmpty) {
      return _mintViaEndpoint(endpoint);
    }

    final turnstileToken =
        _getTurnstileToken != null ? await _getTurnstileToken() : null;
    final hasTurnstile = turnstileToken != null && turnstileToken.isNotEmpty;
    final body = <String, Object?>{
      'transport': transport.wireValue,
      if (hasTurnstile) 'turnstile_token': turnstileToken,
      if (sessionType != null) 'session_type': sessionType!.wireValue,
    };

    try {
      final res = await _http.requestJson(
        'POST',
        '/v1/sessions',
        body: body,
        extraHeaders: _cookieHeaders(),
      );
      return (
        session: MintSessionResponse.fromJson(res.requireObject()),
        refreshCookieUpdate: res.refreshCookieUpdate,
      );
    } on AnonSessionException catch (err) {
      if (AnonSessionPolicy.shouldRetryWithPow(
        AutoPowRetryContext(
          autoPow: autoPow,
          hasTurnstileToken: hasTurnstile,
          status: err.status,
          errorCode: err.code,
        ),
      )) {
        final pow = await requestPowChallenge();
        final nonce = solvePowChallenge(pow.challenge, pow.difficulty);
        final retryRes = await _http.requestJson(
          'POST',
          '/v1/sessions',
          body: <String, Object?>{
            'transport': transport.wireValue,
            'pow_challenge': pow.challenge,
            'pow_nonce': nonce,
            if (sessionType != null) 'session_type': sessionType!.wireValue,
          },
          extraHeaders: _cookieHeaders(),
        );
        return (
          session: MintSessionResponse.fromJson(retryRes.requireObject()),
          refreshCookieUpdate: retryRes.refreshCookieUpdate,
        );
      }
      rethrow;
    }
  }

  /// Ensures an active anonymous session exists, coalescing concurrent calls
  /// into a single refresh or mint request.
  ///
  /// Only falls through from refresh to mint on definitive `401` refresh-token
  /// authentication errors; transient `5xx`, `429`, and network errors are
  /// rethrown without replacing existing visitor identities.
  Future<ActiveAnonSession> ensureSession() {
    if (_claimed) {
      return Future<ActiveAnonSession>.error(
        const AnonSessionException(
          409,
          'session_already_claimed',
          'Anonymous session has already been claimed; authenticate with your '
              'full account provider or call reset()',
        ),
      );
    }

    final nowSec = _now().millisecondsSinceEpoch ~/ 1000;
    if (!AnonSessionPolicy.shouldRefreshAccessToken(
      hasToken: _accessToken != null &&
          _accessToken!.isNotEmpty &&
          _principalId != null &&
          _principalId!.isNotEmpty,
      expiresAt: _expiresAt,
      nowSec: nowSec,
      leewaySec: refreshLeewaySeconds,
    )) {
      return Future<ActiveAnonSession>.value(
        ActiveAnonSession(
          principalId: _principalId!,
          accessToken: _accessToken!,
          expiresAt: _expiresAt,
        ),
      );
    }

    final active = _inflightSession;
    if (active != null) {
      return active;
    }

    final startGen = _generation;
    late final Future<ActiveAnonSession> flight;
    flight = _acquireSession(startGen).whenComplete(() {
      if (identical(_inflightSession, flight)) {
        _inflightSession = null;
      }
    });
    _inflightSession = flight;
    return flight;
  }

  static const AnonSessionException _claimedException = AnonSessionException(
    409,
    'session_already_claimed',
    'Anonymous session has already been claimed; authenticate with your '
        'full account provider or call reset()',
  );

  static const AnonSessionException _staleOperationException =
      AnonSessionException(
    409,
    'stale_session_operation',
    'Session state changed while operation was in progress',
  );

  void _ensureCurrentGeneration(int startGen) {
    if (_claimed) {
      throw _claimedException;
    }
    if (_generation != startGen) {
      throw _staleOperationException;
    }
  }

  Future<ActiveAnonSession> _acquireSession(int startGen) async {
    final String? storedRefresh;
    if (transport == SessionTransport.bearer) {
      storedRefresh = await _withStorageLock(() async {
        _ensureCurrentGeneration(startGen);
        final token = await _storage.getItem(storageKey);
        _ensureCurrentGeneration(startGen);
        return token;
      });
    } else {
      _ensureCurrentGeneration(startGen);
      storedRefresh = null;
    }

    if (transport == SessionTransport.cookie ||
        (storedRefresh != null && storedRefresh.isNotEmpty)) {
      try {
        final refreshed = await _refreshForGeneration(startGen);
        return ActiveAnonSession(
          principalId: refreshed.principalId,
          accessToken: refreshed.accessToken,
          expiresAt: refreshed.expiresAt,
        );
      } on AnonSessionException catch (err) {
        if (!AnonSessionPolicy.isDefinitiveRefreshAuthError(
          err.status,
          err.code,
        )) {
          rethrow;
        }
        if (_claimed) {
          throw _claimedException;
        }
        if (_generation != startGen) {
          rethrow;
        }
        if (transport == SessionTransport.bearer) {
          await _withStorageLock(() async {
            if (_generation == startGen) {
              await _storage.removeItem(storageKey);
            }
          });
        } else {
          _refreshCookie = null;
          _http.clearCookies();
        }
      }
    }

    _ensureCurrentGeneration(startGen);
    final minted = await _mintFreshSession();
    await _commitIfCurrent(
      startGen,
      principalId: minted.session.principalId,
      accessToken: minted.session.accessToken,
      refreshToken: minted.session.refreshToken,
      refreshCookieUpdate: minted.refreshCookieUpdate,
      expiresAt: minted.session.expiresAt,
    );
    return ActiveAnonSession(
      principalId: minted.session.principalId,
      accessToken: minted.session.accessToken,
      expiresAt: minted.session.expiresAt,
    );
  }

  /// Returns a valid short-lived Bearer JWT, coalescing concurrent refreshes.
  Future<String> getAccessToken() async {
    final session = await ensureSession();
    return session.accessToken;
  }

  /// Rotates the opaque refresh token and updates the cached Bearer JWT.
  Future<RefreshSessionResponse> refresh() {
    if (_claimed) {
      return Future<RefreshSessionResponse>.error(_claimedException);
    }
    return _refreshForGeneration(_generation);
  }

  Future<RefreshSessionResponse> _refreshForGeneration(int startGen) async {
    final snapshot = await _withStorageLock(() async {
      _ensureCurrentGeneration(startGen);
      final body = <String, Object?>{'transport': transport.wireValue};
      if (transport == SessionTransport.bearer) {
        final rt = await _storage.getItem(storageKey);
        _ensureCurrentGeneration(startGen);
        if (rt != null && rt.isNotEmpty) {
          body['refresh_token'] = rt;
        }
      }
      return (body: body, headers: _cookieHeaders());
    });

    final res = await _http.requestJson(
      'POST',
      '/v1/sessions/refresh',
      body: snapshot.body,
      extraHeaders: snapshot.headers,
    );
    final refreshed = RefreshSessionResponse.fromJson(res.requireObject());
    await _commitIfCurrent(
      startGen,
      principalId: refreshed.principalId,
      accessToken: refreshed.accessToken,
      refreshToken: refreshed.refreshToken,
      refreshCookieUpdate: res.refreshCookieUpdate,
      expiresAt: refreshed.expiresAt,
    );
    return refreshed;
  }

  /// Revokes the active anonymous refresh-token family on the server and
  /// clears local credentials.
  Future<void> revoke() async {
    final revokeCookieHeaders = _cookieHeaders();
    _generation++;
    _handoffGenerations.clear();
    _inflightSession = null;
    _principalId = null;
    _accessToken = null;
    _expiresAt = 0;
    _refreshCookie = null;
    _http.clearCookies();

    final body = <String, Object?>{};
    if (transport == SessionTransport.bearer) {
      final rt = await _withStorageLock(() async {
        final token = await _storage.getItem(storageKey);
        await _storage.removeItem(storageKey);
        return token;
      });
      if (rt != null && rt.isNotEmpty) {
        body['refresh_token'] = rt;
      }
    }

    await _http.requestJson(
      'POST',
      '/v1/sessions/revoke',
      body: body,
      extraHeaders: revokeCookieHeaders,
    );
  }

  /// Starts a same-browser OAuth redirect upgrade intent bound to the current
  /// anonymous session.
  Future<RedirectClaimStarted> startRedirectUpgrade() async {
    await ensureSession();
    final body = <String, Object?>{};
    if (transport == SessionTransport.bearer) {
      final rt = await _withStorageLock(() => _storage.getItem(storageKey));
      if (rt != null && rt.isNotEmpty) {
        body['refresh_token'] = rt;
      }
    }
    final res = await _http.requestJson(
      'POST',
      '/v1/claims/redirect',
      body: body,
      extraHeaders: _cookieHeaders(),
    );
    return RedirectClaimStarted.fromJson(res.requireObject());
  }

  ({String secret, String challengeHex}) _generatePkcePair() {
    final raw = List<int>.generate(32, (_) => _random.nextInt(256));
    final secret = _bytesToHex(raw);
    final challengeHex = crypto.sha256.convert(utf8.encode(secret)).toString();
    return (secret: secret, challengeHex: challengeHex);
  }

  /// Starts a PKCE cross-context handoff for Flutter mobile/desktop apps,
  /// browser extensions, CLIs, and autonomous agents.
  Future<ActiveHandoff> startHandoff() async {
    await ensureSession();
    final startGen = _generation;
    final pkce = _generatePkcePair();

    final body = <String, Object?>{'code_challenge': pkce.challengeHex};
    if (transport == SessionTransport.bearer) {
      final rt = await _withStorageLock(() => _storage.getItem(storageKey));
      if (rt != null && rt.isNotEmpty) {
        body['refresh_token'] = rt;
      }
    }

    final res = await _http.requestJson(
      'POST',
      '/v1/claims/handoff',
      body: body,
      extraHeaders: _cookieHeaders(),
    );
    final started = HandoffClaimStarted.fromJson(res.requireObject());

    if (_generation == startGen) {
      _handoffGenerations[started.handoffId] = startGen;
    }

    return ActiveHandoff(
      handoffId: started.handoffId,
      claimCode: started.claimCode,
      handoffSecret: pkce.secret,
      expiresAt: started.expiresAt,
    );
  }

  /// Polls a PKCE cross-context handoff using the locally retained
  /// [ActiveHandoff.handoffSecret].
  ///
  /// When the status is [HandoffStatus.redeemed] and the handoff still belongs
  /// to the active session generation, transitions this client into its
  /// terminal claimed state and clears anonymous credentials.
  Future<HandoffPollResponse> pollHandoff(ActiveHandoff handoff) async {
    final expectedGen = _handoffGenerations[handoff.handoffId];
    final res = await _http.requestJson(
      'POST',
      '/v1/claims/handoff/poll',
      body: <String, Object?>{
        'handoff_id': handoff.handoffId,
        'handoff_secret': handoff.handoffSecret,
      },
    );
    final polled = HandoffPollResponse.fromJson(res.requireObject());

    if (polled.status == HandoffStatus.redeemed && polled.claim != null) {
      if (expectedGen != null && _generation == expectedGen) {
        _generation++;
        _handoffGenerations.clear();
        _inflightSession = null;
        _principalId = polled.claim!.principalId;
        _accessToken = null;
        _expiresAt = 0;
        _claimed = true;
        _claimOutcome = polled.claim;
        _refreshCookie = null;
        _http.clearCookies();

        if (transport == SessionTransport.bearer) {
          await _withStorageLock(() => _storage.removeItem(storageKey));
        }
      }
    }

    return polled;
  }

  /// Polls a PKCE handoff on [interval] until redeemed, expired, or cancelled.
  ///
  /// Returns the completed [ClaimOutcome] once redeemed, or `null` if expired
  /// or cancelled via [isCancelled].
  Future<ClaimOutcome?> waitForHandoff(
    ActiveHandoff handoff, {
    Duration interval = const Duration(milliseconds: 1500),
    bool Function()? isCancelled,
  }) async {
    while (!(isCancelled?.call() ?? false)) {
      final res = await pollHandoff(handoff);
      if (res.status == HandoffStatus.redeemed) {
        return res.claim;
      }
      if (res.status == HandoffStatus.expired) {
        return null;
      }
      await Future<void>.delayed(interval);
    }
    return null;
  }
}

String _bytesToHex(List<int> bytes) {
  final buffer = StringBuffer();
  for (final byte in bytes) {
    buffer.write((byte & 0xff).toRadixString(16).padLeft(2, '0'));
  }
  return buffer.toString();
}
