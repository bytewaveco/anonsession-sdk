/// Zero-hop local JWKS verification for ES256, RS256, ML-DSA-44, and ML-DSA-65.
library;

import 'dart:async';
import 'dart:convert';
import 'dart:typed_data';

import 'package:http/http.dart' as http;
import 'package:pointycastle/api.dart';
import 'package:pointycastle/asymmetric/api.dart';
import 'package:pointycastle/digests/sha256.dart';
import 'package:pointycastle/ecc/api.dart';
import 'package:pointycastle/ecc/curves/secp256r1.dart';
import 'package:pointycastle/signers/ecdsa_signer.dart';
import 'package:pointycastle/signers/rsa_signer.dart';

import 'error.dart';
import 'http.dart';
import 'policy.dart';
import 'types.dart';

/// Custom signature verification callback for [JwksVerifier] and
/// `AnonSessionServer`.
///
/// Use this hook to plug in Post-Quantum `ML-DSA-44` / `ML-DSA-65`
/// verification (or custom cryptographic backends).
typedef CustomVerifyAlgorithm = FutureOr<bool> Function(
  String alg,
  JwkKey jwk,
  Uint8List signingInput,
  Uint8List signature,
);

/// ASN.1 DER OID hex encoding for SHA-256 (`2.16.840.1.101.3.4.2.1`) required
/// by PointyCastle's [RSASigner].
const String _sha256DigestIdentifierHex = '0609608648016503040201';

/// Expected raw public key length in bytes for RFC 9964 `ML-DSA-44` AKP keys.
const int mlDsa44PublicKeyBytes = 1312;

/// Expected raw public key length in bytes for RFC 9964 `ML-DSA-65` AKP keys.
const int mlDsa65PublicKeyBytes = 1952;

final BigInt _p256P = BigInt.parse(
  'ffffffff00000001000000000000000000000000ffffffffffffffffffffffff',
  radix: 16,
);
final BigInt _p256A = BigInt.parse(
  'ffffffff00000001000000000000000000000000fffffffffffffffffffffffc',
  radix: 16,
);
final BigInt _p256B = BigInt.parse(
  '5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b',
  radix: 16,
);

/// Decodes an RFC 4648 base64url string (with or without `=` padding) into raw
/// bytes.
///
/// Throws [AnonSessionException] with code `'malformed_jwt'` if [input] is not
/// valid base64url.
Uint8List base64UrlDecode(String input) {
  if (input.isEmpty) {
    return Uint8List(0);
  }
  try {
    final normalized = base64Url.normalize(input);
    return Uint8List.fromList(base64Url.decode(normalized));
  } on FormatException {
    throw const AnonSessionException(
      401,
      'malformed_jwt',
      'Invalid base64url encoding',
    );
  }
}

/// Encodes raw [bytes] into an unpadded RFC 4648 base64url string.
String base64UrlEncode(List<int> bytes) {
  final encoded = base64Url.encode(bytes);
  var end = encoded.length;
  while (end > 0 && encoded.codeUnitAt(end - 1) == 0x3d) {
    end--;
  }
  return encoded.substring(0, end);
}

/// Decodes a compact JWT's payload without verifying its signature strictly
/// for pre-verification routing.
///
/// Never trust returned values for authorization decisions; always verify
/// cryptographically with [JwksVerifier.verify].
UnverifiedJwtPeek? peekUnverifiedJwtClaims(String token) {
  final parts = token.split('.');
  if (parts.length != 3 || parts[1].isEmpty) {
    return null;
  }
  try {
    final raw = jsonDecode(utf8.decode(base64UrlDecode(parts[1])));
    if (raw is! Map<String, Object?>) {
      return null;
    }
    final iss = raw['iss'] is String ? raw['iss']! as String : null;
    List<String>? aud;
    final rawAud = raw['aud'];
    if (rawAud is String) {
      aud = List<String>.unmodifiable(<String>[rawAud]);
    } else if (rawAud is List<Object?> &&
        rawAud.every((item) => item is String)) {
      aud = List<String>.unmodifiable(rawAud.cast<String>());
    }
    final anon = raw['anon'] is bool ? raw['anon']! as bool : null;
    return UnverifiedJwtPeek(iss: iss, aud: aud, anon: anon);
  } catch (_) {
    return null;
  }
}

/// Verifies a JWS [signature] over [signingInput] using [jwk] and [alg].
///
/// Supports pure-Dart `ES256` (NIST P-256 + SHA-256, 64-byte IEEE P1363
/// `(r || s)`) and `RS256` (RSA PKCS#1 v1.5 + SHA-256).
///
/// For `ML-DSA-44` and `ML-DSA-65`, validates the RFC 9964 `AKP` JWK shape and
/// raw public key length (1312 bytes / 1952 bytes) and throws
/// [AnonSessionException] with status `501` and code
/// `'pqc_runtime_unsupported'` because Dart does not ship native ML-DSA yet.
bool verifySignatureWithKey(
  String alg,
  JwkKey jwk,
  Uint8List signingInput,
  Uint8List signature,
) {
  switch (alg) {
    case 'ES256':
      return _verifyEs256(jwk, signingInput, signature);
    case 'RS256':
      return _verifyRs256(jwk, signingInput, signature);
    case 'ML-DSA-44':
      return _verifyMlDsa(alg, jwk, mlDsa44PublicKeyBytes);
    case 'ML-DSA-65':
      return _verifyMlDsa(alg, jwk, mlDsa65PublicKeyBytes);
    default:
      return false;
  }
}

bool _verifyEs256(
  JwkKey jwk,
  Uint8List signingInput,
  Uint8List signature,
) {
  if (jwk.kty != 'EC' ||
      (jwk.crv != null && jwk.crv != 'P-256') ||
      jwk.x == null ||
      jwk.y == null ||
      signature.length != 64) {
    return false;
  }

  final Uint8List xBytes;
  final Uint8List yBytes;
  try {
    xBytes = base64UrlDecode(jwk.x!);
    yBytes = base64UrlDecode(jwk.y!);
  } catch (_) {
    return false;
  }

  if (xBytes.isEmpty ||
      xBytes.length > 32 ||
      yBytes.isEmpty ||
      yBytes.length > 32) {
    return false;
  }

  final x = _bytesToUnsignedBigInt(xBytes);
  final y = _bytesToUnsignedBigInt(yBytes);
  if (x < BigInt.zero || x >= _p256P || y < BigInt.zero || y >= _p256P) {
    return false;
  }

  final lhs = (y * y) % _p256P;
  final rhs = (x * x * x + _p256A * x + _p256B) % _p256P;
  if (lhs != rhs) {
    return false;
  }

  try {
    final domain = ECCurve_secp256r1();
    final point = domain.curve.createPoint(x, y);
    if (point.isInfinity) {
      return false;
    }

    final r = _bytesToUnsignedBigInt(Uint8List.sublistView(signature, 0, 32));
    final s = _bytesToUnsignedBigInt(Uint8List.sublistView(signature, 32, 64));
    if (r < BigInt.one || r >= domain.n || s < BigInt.one || s >= domain.n) {
      return false;
    }

    final pubKey = ECPublicKey(point, domain);
    final signer = ECDSASigner(SHA256Digest())
      ..init(false, PublicKeyParameter<ECPublicKey>(pubKey));
    return signer.verifySignature(signingInput, ECSignature(r, s));
  } catch (_) {
    return false;
  }
}

bool _verifyRs256(
  JwkKey jwk,
  Uint8List signingInput,
  Uint8List signature,
) {
  if (jwk.kty != 'RSA' || jwk.n == null || jwk.e == null || signature.isEmpty) {
    return false;
  }

  final Uint8List nBytes;
  final Uint8List eBytes;
  try {
    nBytes = base64UrlDecode(jwk.n!);
    eBytes = base64UrlDecode(jwk.e!);
  } catch (_) {
    return false;
  }

  if (nBytes.isEmpty || eBytes.isEmpty) {
    return false;
  }

  final n = _bytesToUnsignedBigInt(nBytes);
  final e = _bytesToUnsignedBigInt(eBytes);
  if (n <= BigInt.zero || e < BigInt.two) {
    return false;
  }

  try {
    final pubKey = RSAPublicKey(n, e);
    final signer = RSASigner(SHA256Digest(), _sha256DigestIdentifierHex)
      ..init(false, PublicKeyParameter<RSAPublicKey>(pubKey));
    return signer.verifySignature(signingInput, RSASignature(signature));
  } catch (_) {
    return false;
  }
}

bool _verifyMlDsa(String alg, JwkKey jwk, int expectedPubLength) {
  if (jwk.kty != 'AKP' || jwk.pub == null || jwk.pub!.isEmpty) {
    return false;
  }

  final Uint8List rawPub;
  try {
    rawPub = base64UrlDecode(jwk.pub!);
  } catch (_) {
    return false;
  }

  if (rawPub.length != expectedPubLength) {
    return false;
  }

  throw AnonSessionException(
    501,
    'pqc_runtime_unsupported',
    'Dart runtime does not natively support $alg; provide verifyAlgorithm in '
        'JwksVerifier or AnonSessionServer',
  );
}

BigInt _bytesToUnsignedBigInt(List<int> bytes) {
  var result = BigInt.zero;
  for (var i = 0; i < bytes.length; i++) {
    result = (result << 8) | BigInt.from(bytes[i] & 0xff);
  }
  return result;
}

/// Zero-hop local JWKS verifier supporting `ES256`, `RS256`, and RFC 9964
/// Post-Quantum `ML-DSA-44` / `ML-DSA-65`.
///
/// Caches keys in memory, coalesces concurrent refreshes, joins active
/// refreshes on concurrent unknown `kid` lookups before applying cooldown,
/// serves bounded stale keys during upstream outages, and backs off repeated
/// failed refreshes.
final class JwksVerifier {
  /// Project JWKS endpoint URL
  /// (`https://<host>/v1/projects/<project_id>/.well-known/jwks.json`).
  final String jwksUrl;

  /// Optional expected `iss` claim enforced during verification.
  final String? expectedIssuer;

  /// Optional expected `aud` claim (typically the project ID `prj_...`).
  final String? expectedAudience;

  /// In-memory JWKS cache lifetime (default: 5 minutes).
  final Duration cacheTtl;

  /// Maximum age to keep serving cached keys during upstream outages
  /// (default: 1 hour).
  final Duration maxStale;

  /// Minimum cooldown between forced refetches triggered by an unknown `kid`
  /// (default: 30 seconds).
  final Duration kidMissCooldown;

  /// Minimum delay before retrying a failed upstream refresh while serving
  /// eligible stale keys (default: 30 seconds).
  final Duration failureBackoff;

  /// Allowed clock-skew tolerance in seconds for `exp` / `nbf` checks
  /// (default: `30`).
  final int clockToleranceSeconds;

  /// Finite per-request timeout for JWKS fetches (default: 30 seconds).
  final Duration timeout;

  final http.Client _client;
  final bool _ownsClient;
  final CustomVerifyAlgorithm? _customVerify;
  final DateTime Function() _now;

  Map<String, JwkKey> _cachedKeys = const <String, JwkKey>{};
  DateTime? _cachedAt;
  DateTime? _lastForcedRefresh;
  DateTime? _lastFailedRefresh;
  Future<void>? _inflightRefresh;

  /// Creates a local [JwksVerifier] bound to [jwksUrl].
  JwksVerifier({
    required this.jwksUrl,
    this.expectedIssuer,
    this.expectedAudience,
    this.cacheTtl = const Duration(minutes: 5),
    this.maxStale = const Duration(hours: 1),
    this.kidMissCooldown = const Duration(seconds: 30),
    this.failureBackoff = const Duration(seconds: 30),
    this.clockToleranceSeconds = 30,
    this.timeout = defaultHttpTimeout,
    http.Client? httpClient,
    CustomVerifyAlgorithm? verifyAlgorithm,
    DateTime Function()? now,
  })  : _client = httpClient ?? http.Client(),
        _ownsClient = httpClient == null,
        _customVerify = verifyAlgorithm,
        _now = now ?? DateTime.now;

  /// Closes the underlying [http.Client] if it was created by this verifier.
  void close() {
    if (_ownsClient) {
      _client.close();
    }
  }

  /// Fetches and replaces the cached JWKS key map from [jwksUrl], coalescing
  /// concurrent refresh calls into a single upstream request.
  Future<void> refreshKeys() {
    final active = _inflightRefresh;
    if (active != null) {
      return active;
    }

    late final Future<void> flight;
    flight = _doRefreshKeys().whenComplete(() {
      if (identical(_inflightRefresh, flight)) {
        _inflightRefresh = null;
      }
    });
    _inflightRefresh = flight;
    return flight;
  }

  Future<void> _doRefreshKeys() async {
    try {
      final req = http.Request('GET', Uri.parse(jwksUrl))
        ..headers['accept'] = 'application/jwk-set+json, application/json';

      final http.Response response;
      try {
        final streamed = await _client.send(req).timeout(timeout);
        response = await http.Response.fromStream(streamed).timeout(timeout);
      } on TimeoutException catch (err) {
        throw AnonSessionException(
          504,
          'jwks_fetch_failed',
          'JWKS fetch timed out: ${err.message ?? timeout}',
        );
      } catch (err) {
        throw AnonSessionException(
          503,
          'jwks_fetch_failed',
          'JWKS fetch failed: $err',
        );
      }

      if (response.statusCode < 200 || response.statusCode >= 300) {
        throw AnonSessionException(
          response.statusCode,
          'jwks_fetch_failed',
          'JWKS fetch failed (${response.statusCode})',
        );
      }

      final Object? decoded;
      try {
        decoded = jsonDecode(response.body);
      } catch (err) {
        throw AnonSessionException(
          502,
          'jwks_fetch_failed',
          'JWKS JSON parse failed: $err',
        );
      }

      if (decoded is! Map<String, Object?>) {
        throw const AnonSessionException(
          502,
          'jwks_fetch_failed',
          'JWKS response must be a JSON object',
        );
      }

      final doc = JwksDocument.fromJson(decoded);
      final next = <String, JwkKey>{};
      for (final key in doc.keys) {
        final kid = key.kid;
        if (kid != null && kid.isNotEmpty) {
          next[kid] = key;
        }
      }

      _cachedKeys = Map<String, JwkKey>.unmodifiable(next);
      _cachedAt = _now();
      _lastFailedRefresh = null;
    } catch (_) {
      _lastFailedRefresh = _now();
      rethrow;
    }
  }

  bool _isInFailureBackoff(DateTime now) {
    if (failureBackoff <= Duration.zero ||
        _cachedKeys.isEmpty ||
        _cachedAt == null ||
        _lastFailedRefresh == null) {
      return false;
    }
    return now.difference(_cachedAt!) <= maxStale &&
        now.difference(_lastFailedRefresh!) < failureBackoff;
  }

  Future<JwkKey?> _getKey(String kid) async {
    final now = _now();
    final hasKeys = _cachedKeys.isNotEmpty;
    final age = _cachedAt == null ? null : now.difference(_cachedAt!);
    final stale = age == null || age > cacheTtl;
    final inFailureBackoff = _isInFailureBackoff(now);

    if (hasKeys && (!stale || inFailureBackoff)) {
      final hit = _cachedKeys[kid];
      if (hit != null) {
        return hit;
      }
    }

    if ((!hasKeys || stale) && !inFailureBackoff) {
      final flight = refreshKeys();
      try {
        await flight;
      } catch (err) {
        final stillHasKeys = _cachedKeys.isNotEmpty;
        final cachedAt = _cachedAt;
        final stillWithinMaxStale =
            cachedAt != null && _now().difference(cachedAt) <= maxStale;
        if (!stillHasKeys || !stillWithinMaxStale) {
          rethrow;
        }
      }
      final afterInitial = _cachedKeys[kid];
      if (afterInitial != null) {
        return afterInitial;
      }
    }

    // Missing kid path: first join any active inflightRefresh before checking
    // cooldown or backoff so concurrent callers verifying a newly rotated key
    // do not falsely fail with unknown_kid.
    final activeFlight = _inflightRefresh;
    if (activeFlight != null) {
      try {
        await activeFlight;
      } catch (_) {
        // Handled by cache check below.
      }
      final afterJoin = _cachedKeys[kid];
      if (afterJoin != null) {
        return afterJoin;
      }
    }

    final nowAfter = _now();
    if (_isInFailureBackoff(nowAfter)) {
      return null;
    }

    final forcedAt = _lastForcedRefresh;
    final canForce = kidMissCooldown <= Duration.zero ||
        forcedAt == null ||
        nowAfter.difference(forcedAt) >= kidMissCooldown;
    if (!canForce) {
      return null;
    }

    // Atomically update _lastForcedRefresh and reserve _inflightRefresh before
    // suspending on the network request.
    _lastForcedRefresh = nowAfter;
    final forcedFlight = refreshKeys();
    try {
      await forcedFlight;
    } catch (_) {
      return null;
    }
    return _cachedKeys[kid];
  }

  /// Verifies a compact JWS/JWT [token] signature and validates header,
  /// expiry, not-before, issuer, audience, subject, and optional `anon`
  /// claims.
  ///
  /// Returns the verified raw JWT claims map. Throws [AnonSessionException] on
  /// malformed tokens, disallowed algorithms, algorithm mismatch, unknown
  /// `kid`, invalid signature, or claim policy violation.
  Future<JsonObject> verify(
    String token, {
    bool requireAnon = false,
    bool requireExp = false,
    int? nowSeconds,
  }) async {
    final parts = token.split('.');
    if (parts.length != 3 ||
        parts[0].isEmpty ||
        parts[1].isEmpty ||
        parts[2].isEmpty) {
      throw const AnonSessionException(
        401,
        'malformed_jwt',
        'JWT must have 3 segments',
      );
    }

    final Map<String, Object?> header;
    try {
      final decoded = jsonDecode(utf8.decode(base64UrlDecode(parts[0])));
      if (decoded is! Map<String, Object?>) {
        throw const FormatException('Header is not a JSON object');
      }
      header = decoded;
    } on AnonSessionException {
      rethrow;
    } catch (_) {
      throw const AnonSessionException(
        401,
        'malformed_jwt',
        'JWT header is not valid base64url JSON',
      );
    }

    final headerAlg = header['alg'] is String ? header['alg']! as String : null;
    final headerKid = header['kid'] is String ? header['kid']! as String : null;

    final preCheck =
        AnonSessionPolicy.validateJwtHeaderPolicy(headerAlg, headerKid, null);
    if (!preCheck.ok) {
      throw AnonSessionException(
        401,
        preCheck.code!,
        'Invalid JWT header (${preCheck.code})',
      );
    }

    final alg = headerAlg!;
    final kid = headerKid!;
    final jwk = await _getKey(kid);
    if (jwk == null) {
      throw AnonSessionException(
        401,
        'unknown_kid',
        'Unknown signing key: $kid',
      );
    }

    final jwkCheck =
        AnonSessionPolicy.validateJwtHeaderPolicy(alg, kid, jwk.alg);
    if (!jwkCheck.ok) {
      throw AnonSessionException(
        401,
        jwkCheck.code!,
        'JWT alg does not match JWK alg',
      );
    }

    final Uint8List signature;
    try {
      signature = base64UrlDecode(parts[2]);
    } on AnonSessionException {
      throw const AnonSessionException(
        401,
        'malformed_jwt',
        'JWT signature is not valid base64url',
      );
    }

    final signingInput =
        Uint8List.fromList(utf8.encode('${parts[0]}.${parts[1]}'));
    final bool valid;
    if (_customVerify != null) {
      valid = await _customVerify(alg, jwk, signingInput, signature);
    } else {
      valid = verifySignatureWithKey(alg, jwk, signingInput, signature);
    }

    if (!valid) {
      throw const AnonSessionException(
        401,
        'invalid_signature',
        'JWT signature verification failed',
      );
    }

    final Map<String, Object?> rawClaims;
    try {
      final decoded = jsonDecode(utf8.decode(base64UrlDecode(parts[1])));
      if (decoded is! Map<String, Object?>) {
        throw const FormatException('Payload is not a JSON object');
      }
      rawClaims = decoded;
    } on AnonSessionException {
      rethrow;
    } catch (_) {
      throw const AnonSessionException(
        401,
        'malformed_jwt',
        'JWT payload is not valid base64url JSON',
      );
    }

    var audMatch = true;
    final expAud = expectedAudience;
    if (expAud != null && expAud.isNotEmpty) {
      audMatch = false;
      final rawAud = rawClaims['aud'];
      if (rawAud is String) {
        audMatch = rawAud == expAud;
      } else if (rawAud is List<Object?>) {
        for (final item in rawAud) {
          if (item is String && item == expAud) {
            audMatch = true;
            break;
          }
        }
      }
    }

    final expVal = rawClaims['exp'];
    final nbfVal = rawClaims['nbf'];
    final exp = expVal is num ? expVal.toInt() : null;
    final nbf = nbfVal is num ? nbfVal.toInt() : null;
    final iss = rawClaims['iss'] is String ? rawClaims['iss']! as String : null;
    final sub = rawClaims['sub'] is String ? rawClaims['sub']! as String : null;
    final anon = rawClaims['anon'] is bool ? rawClaims['anon']! as bool : null;

    final nowSec = nowSeconds ?? (_now().millisecondsSinceEpoch ~/ 1000);
    final claimsCheck = AnonSessionPolicy.validateJwtClaimsPolicy(
      JwtClaimsPolicyInput(
        exp: exp,
        nbf: nbf,
        iss: iss,
        audMatch: audMatch,
        sub: sub,
        anon: anon,
      ),
      JwtClaimsPolicyConfig(
        nowSec: nowSec,
        clockToleranceSec: clockToleranceSeconds,
        expectedIssuer: expectedIssuer,
        requireAudience: expAud != null && expAud.isNotEmpty,
        requireAnon: requireAnon,
        requireExp: requireExp,
      ),
    );

    if (!claimsCheck.ok) {
      throw AnonSessionException(
        401,
        claimsCheck.code!,
        'JWT claim validation failed (${claimsCheck.code})',
      );
    }

    return Map<String, Object?>.unmodifiable(rawClaims);
  }

  /// Verifies a compact anonymous JWT (enforcing `anon == true` and `exp`) and
  /// returns typed [AnonJwtClaims].
  Future<AnonJwtClaims> verifyAnonToken(
    String token, {
    int? nowSeconds,
  }) async {
    final claims = await verify(
      token,
      requireAnon: true,
      requireExp: true,
      nowSeconds: nowSeconds,
    );
    return AnonJwtClaims.fromJson(claims);
  }
}
