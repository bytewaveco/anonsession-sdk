import 'dart:async';
import 'dart:convert';
import 'dart:typed_data';

import 'package:anonsession/anonsession.dart';
import 'package:http/http.dart' as http;
import 'package:http/testing.dart';
import 'package:test/test.dart';

import 'test_helpers.dart';

void main() {
  const jwksUrl =
      'https://api.example.com/v1/projects/prj_1/.well-known/jwks.json';
  const issuer = 'https://api.example.com/v1/projects/prj_1';
  const audience = 'prj_1';

  group('JwksVerifier', () {
    late TestEcKeyPair ecKey1;
    late TestEcKeyPair ecKey2;
    late TestRsaKeyPair rsaKey1;

    setUpAll(() {
      ecKey1 = generateTestEcKeyPair(kid: 'ec-1');
      ecKey2 = generateTestEcKeyPair(kid: 'ec-2');
      rsaKey1 = generateTestRsaKeyPair(kid: 'rsa-1');
    });

    Map<String, Object?> validClaims({
      int exp = 2000,
      int? nbf,
      String iss = issuer,
      Object aud = audience,
      String sub = 'prn_01abc',
      bool anon = true,
    }) =>
        <String, Object?>{
          'iss': iss,
          'sub': sub,
          'aud': aud,
          'iat': 1000,
          'exp': exp,
          if (nbf != null) 'nbf': nbf,
          'jti': 'tok_1',
          'anon': anon,
          'sid': 'rfs_1',
          'ctx': <String, Object?>{'tier': 'guest'},
        };

    test(
        'verifies real PointyCastle ES256 and RS256 JWTs and rejects tampering',
        () async {
      final mock = MockClient((_) async {
        return http.Response(
          jsonEncode(<String, Object?>{
            'keys': <JsonObject>[ecKey1.jwk.toJson(), rsaKey1.jwk.toJson()],
          }),
          200,
        );
      });

      final verifier = JwksVerifier(
        jwksUrl: jwksUrl,
        expectedIssuer: issuer,
        expectedAudience: audience,
        httpClient: mock,
        now: () => DateTime.fromMillisecondsSinceEpoch(1500 * 1000),
      );

      final esToken = ecKey1.signJwt(validClaims());
      final esClaims = await verifier.verifyAnonToken(esToken);
      expect(esClaims.sub, 'prn_01abc');
      expect(esClaims.aud, audience);
      expect(esClaims.jti, 'tok_1');
      expect(esClaims.ctx['tier'], 'guest');

      final rsToken = rsaKey1.signJwt(
        validClaims(aud: <String>['other', audience]),
      );
      final rsClaims = await verifier.verifyAnonToken(rsToken);
      expect(rsClaims.sub, 'prn_01abc');
      expect(rsClaims.audiences, <String>['other', audience]);

      // Tamper with payload
      final parts = esToken.split('.');
      final tamperedPayload = base64UrlEncode(
        utf8.encode(jsonEncode(validClaims(sub: 'prn_evil'))),
      );
      final tampered = '${parts[0]}.$tamperedPayload.${parts[2]}';
      await expectLater(
        () => verifier.verifyAnonToken(tampered),
        throwsA(
          isA<AnonSessionException>()
              .having((e) => e.status, 'status', 401)
              .having((e) => e.code, 'code', 'invalid_signature'),
        ),
      );
    });

    test('rejects disallowed algorithms and header.alg != jwk.alg', () async {
      final mock = MockClient((_) async {
        return http.Response(
          jsonEncode(<String, Object?>{
            'keys': <JsonObject>[ecKey1.jwk.toJson()],
          }),
          200,
        );
      });

      final verifier = JwksVerifier(
        jwksUrl: jwksUrl,
        expectedIssuer: issuer,
        expectedAudience: audience,
        httpClient: mock,
        now: () => DateTime.fromMillisecondsSinceEpoch(1500 * 1000),
      );

      for (final alg in <String>['none', 'HS256', 'EdDSA']) {
        final badToken = buildRawJwt(
          <String, Object?>{'alg': alg, 'kid': 'ec-1'},
          validClaims(),
          List<int>.filled(64, 1),
        );
        await expectLater(
          () => verifier.verifyAnonToken(badToken),
          throwsA(
            isA<AnonSessionException>()
                .having((e) => e.status, 'status', 401)
                .having((e) => e.code, 'code', 'disallowed_alg'),
          ),
        );
      }

      // Header claims RS256 while JWK declares ES256
      final mismatch = buildRawJwt(
        <String, Object?>{'alg': 'RS256', 'kid': 'ec-1'},
        validClaims(),
        List<int>.filled(256, 2),
      );
      await expectLater(
        () => verifier.verifyAnonToken(mismatch),
        throwsA(
          isA<AnonSessionException>()
              .having((e) => e.status, 'status', 401)
              .having((e) => e.code, 'code', 'alg_mismatch'),
        ),
      );
    });

    test(
        'handles ML-DSA-44 and ML-DSA-65 (501 without custom verifier, succeeds with verifyAlgorithm)',
        () async {
      final mldsa44Jwk = JwkKey(
        kty: 'AKP',
        kid: 'pq-44',
        alg: 'ML-DSA-44',
        use: 'sig',
        pub: base64UrlEncode(Uint8List(mlDsa44PublicKeyBytes)),
      );
      final mldsa65Jwk = JwkKey(
        kty: 'AKP',
        kid: 'pq-65',
        alg: 'ML-DSA-65',
        use: 'sig',
        pub: base64UrlEncode(Uint8List(mlDsa65PublicKeyBytes)),
      );
      final badLenJwk = JwkKey(
        kty: 'AKP',
        kid: 'pq-bad',
        alg: 'ML-DSA-44',
        use: 'sig',
        pub: base64UrlEncode(Uint8List(100)),
      );

      final mock = MockClient((_) async {
        return http.Response(
          jsonEncode(<String, Object?>{
            'keys': <JsonObject>[
              mldsa44Jwk.toJson(),
              mldsa65Jwk.toJson(),
              badLenJwk.toJson(),
            ],
          }),
          200,
        );
      });

      final noCustom = JwksVerifier(
        jwksUrl: jwksUrl,
        expectedIssuer: issuer,
        expectedAudience: audience,
        httpClient: mock,
        now: () => DateTime.fromMillisecondsSinceEpoch(1500 * 1000),
      );

      final pq44Token = buildRawJwt(
        <String, Object?>{'alg': 'ML-DSA-44', 'kid': 'pq-44'},
        validClaims(),
        List<int>.filled(32, 7),
      );
      final pq65Token = buildRawJwt(
        <String, Object?>{'alg': 'ML-DSA-65', 'kid': 'pq-65'},
        validClaims(),
        List<int>.filled(32, 9),
      );
      final pqBadToken = buildRawJwt(
        <String, Object?>{'alg': 'ML-DSA-44', 'kid': 'pq-bad'},
        validClaims(),
        List<int>.filled(32, 7),
      );

      await expectLater(
        () => noCustom.verifyAnonToken(pq44Token),
        throwsA(
          isA<AnonSessionException>()
              .having((e) => e.status, 'status', 501)
              .having((e) => e.code, 'code', 'pqc_runtime_unsupported'),
        ),
      );
      await expectLater(
        () => noCustom.verifyAnonToken(pq65Token),
        throwsA(
          isA<AnonSessionException>()
              .having((e) => e.status, 'status', 501)
              .having((e) => e.code, 'code', 'pqc_runtime_unsupported'),
        ),
      );
      await expectLater(
        () => noCustom.verifyAnonToken(pqBadToken),
        throwsA(
          isA<AnonSessionException>()
              .having((e) => e.status, 'status', 401)
              .having((e) => e.code, 'code', 'invalid_signature'),
        ),
      );

      String? verifiedAlg;
      final withCustom = JwksVerifier(
        jwksUrl: jwksUrl,
        expectedIssuer: issuer,
        expectedAudience: audience,
        httpClient: mock,
        now: () => DateTime.fromMillisecondsSinceEpoch(1500 * 1000),
        verifyAlgorithm: (alg, jwk, input, sig) {
          verifiedAlg = alg;
          return jwk.kty == 'AKP' && sig.isNotEmpty;
        },
      );

      final verified = await withCustom.verifyAnonToken(pq65Token);
      expect(verifiedAlg, 'ML-DSA-65');
      expect(verified.sub, 'prn_01abc');
    });

    test('validates exp, nbf, clock tolerance, iss, aud, and anon', () async {
      final mock = MockClient((_) async {
        return http.Response(
          jsonEncode(<String, Object?>{
            'keys': <JsonObject>[ecKey1.jwk.toJson()],
          }),
          200,
        );
      });

      final verifier = JwksVerifier(
        jwksUrl: jwksUrl,
        expectedIssuer: issuer,
        expectedAudience: audience,
        clockToleranceSeconds: 30,
        httpClient: mock,
        now: () => DateTime.fromMillisecondsSinceEpoch(1500 * 1000),
      );

      // Within 30s leeway passes
      final edgeValid = ecKey1.signJwt(validClaims(exp: 1470, nbf: 1530));
      expect((await verifier.verifyAnonToken(edgeValid)).sub, 'prn_01abc');

      // Past 30s leeway fails
      final expired = ecKey1.signJwt(validClaims(exp: 1469));
      await expectLater(
        () => verifier.verifyAnonToken(expired),
        throwsA(
          isA<AnonSessionException>()
              .having((e) => e.code, 'code', 'token_expired'),
        ),
      );

      final futureNbf = ecKey1.signJwt(validClaims(nbf: 1531));
      await expectLater(
        () => verifier.verifyAnonToken(futureNbf),
        throwsA(
          isA<AnonSessionException>()
              .having((e) => e.code, 'code', 'token_not_yet_valid'),
        ),
      );

      final notAnon = ecKey1.signJwt(validClaims(anon: false));
      await expectLater(
        () => verifier.verifyAnonToken(notAnon),
        throwsA(
          isA<AnonSessionException>()
              .having((e) => e.code, 'code', 'not_anonymous'),
        ),
      );
    });

    test('coalesces concurrent kid-miss refreshes during key rotation',
        () async {
      var fetchCount = 0;
      final rotationGate = Completer<void>();

      final mock = MockClient((_) async {
        fetchCount++;
        if (fetchCount == 1) {
          return http.Response(
            jsonEncode(<String, Object?>{
              'keys': <JsonObject>[ecKey1.jwk.toJson()],
            }),
            200,
          );
        }
        await rotationGate.future;
        return http.Response(
          jsonEncode(<String, Object?>{
            'keys': <JsonObject>[ecKey1.jwk.toJson(), ecKey2.jwk.toJson()],
          }),
          200,
        );
      });

      final verifier = JwksVerifier(
        jwksUrl: jwksUrl,
        expectedIssuer: issuer,
        expectedAudience: audience,
        kidMissCooldown: const Duration(seconds: 30),
        httpClient: mock,
        now: () => DateTime.fromMillisecondsSinceEpoch(1500 * 1000),
      );

      // Warm cache with key 1
      await verifier.verifyAnonToken(ecKey1.signJwt(validClaims()));
      expect(fetchCount, 1);

      // Two concurrent callers arrive with rotated key 2
      final token2 = ecKey2.signJwt(validClaims());
      final f1 = verifier.verifyAnonToken(token2);
      final f2 = verifier.verifyAnonToken(token2);

      // Allow both calls to reach the in-flight refresh
      await Future<void>.delayed(const Duration(milliseconds: 10));
      rotationGate.complete();

      final results = await Future.wait<AnonJwtClaims>(<Future<AnonJwtClaims>>[
        f1,
        f2,
      ]);
      expect(results[0].sub, 'prn_01abc');
      expect(results[1].sub, 'prn_01abc');
      expect(fetchCount, 2);
    });

    test(
        'serves eligible stale keys and applies failure backoff on upstream errors',
        () async {
      var currentTime = DateTime.fromMillisecondsSinceEpoch(1500 * 1000);
      var fetchCount = 0;
      var failUpstream = false;

      final mock = MockClient((_) async {
        fetchCount++;
        if (failUpstream) {
          return http.Response('upstream down', 503);
        }
        return http.Response(
          jsonEncode(<String, Object?>{
            'keys': <JsonObject>[ecKey1.jwk.toJson()],
          }),
          200,
        );
      });

      final verifier = JwksVerifier(
        jwksUrl: jwksUrl,
        expectedIssuer: issuer,
        expectedAudience: audience,
        cacheTtl: const Duration(minutes: 5),
        maxStale: const Duration(hours: 1),
        failureBackoff: const Duration(seconds: 30),
        httpClient: mock,
        now: () => currentTime,
      );

      final token = ecKey1.signJwt(validClaims(exp: 100000));
      await verifier.verifyAnonToken(token);
      expect(fetchCount, 1);

      // Advance past cacheTtl (6 min) and fail upstream
      failUpstream = true;
      currentTime = currentTime.add(const Duration(minutes: 6));
      await verifier.verifyAnonToken(token);
      expect(fetchCount, 2);

      // Within 30s failure backoff: should NOT hit upstream again
      currentTime = currentTime.add(const Duration(seconds: 10));
      await verifier.verifyAnonToken(token);
      expect(fetchCount, 2);

      // Unknown kid within failure backoff MUST ALSO respect failureBackoff
      // and NOT hit upstream!
      final unknownToken = ecKey2.signJwt(validClaims(exp: 100000));
      await expectLater(
        () => verifier.verifyAnonToken(unknownToken),
        throwsA(
          isA<AnonSessionException>()
              .having((e) => e.status, 'status', 401)
              .having((e) => e.code, 'code', 'unknown_kid'),
        ),
      );
      expect(fetchCount, 2);

      // After 30s failure backoff: retries upstream once
      currentTime = currentTime.add(const Duration(seconds: 25));
      await verifier.verifyAnonToken(token);
      expect(fetchCount, 3);

      // Past maxStale (2 hours): rethrows jwks_fetch_failed
      currentTime = currentTime.add(const Duration(hours: 2));
      await expectLater(
        () => verifier.verifyAnonToken(token),
        throwsA(
          isA<AnonSessionException>()
              .having((e) => e.status, 'status', 503)
              .having((e) => e.code, 'code', 'jwks_fetch_failed'),
        ),
      );
    });

    test(
        'unknown kid during stale upstream outage does not bypass failureBackoff',
        () async {
      var currentTime = DateTime.fromMillisecondsSinceEpoch(1500 * 1000);
      var fetchCount = 0;
      var failUpstream = false;

      final mock = MockClient((_) async {
        fetchCount++;
        if (failUpstream) {
          return http.Response('upstream down', 503);
        }
        return http.Response(
          jsonEncode(<String, Object?>{
            'keys': <JsonObject>[ecKey1.jwk.toJson()],
          }),
          200,
        );
      });

      final verifier = JwksVerifier(
        jwksUrl: jwksUrl,
        expectedIssuer: issuer,
        expectedAudience: audience,
        cacheTtl: const Duration(minutes: 5),
        maxStale: const Duration(hours: 1),
        kidMissCooldown: Duration.zero,
        failureBackoff: const Duration(seconds: 30),
        httpClient: mock,
        now: () => currentTime,
      );

      await verifier.verifyAnonToken(ecKey1.signJwt(validClaims(exp: 100000)));
      expect(fetchCount, 1);

      // Cache is stale and upstream fails: unknown kid should attempt ONE
      // refresh, record failure backoff, and NOT double-fetch even with
      // kidMissCooldown == Duration.zero!
      failUpstream = true;
      currentTime = currentTime.add(const Duration(minutes: 6));
      await expectLater(
        () =>
            verifier.verifyAnonToken(ecKey2.signJwt(validClaims(exp: 100000))),
        throwsA(
          isA<AnonSessionException>()
              .having((e) => e.status, 'status', 401)
              .having((e) => e.code, 'code', 'unknown_kid'),
        ),
      );
      expect(fetchCount, 2);
    });

    test('peekUnverifiedJwtClaims extracts routing hints without verification',
        () {
      final token = ecKey1.signJwt(validClaims());
      final peek = peekUnverifiedJwtClaims(token);
      expect(peek, isNotNull);
      expect(peek!.iss, issuer);
      expect(peek.aud, <String>[audience]);
      expect(peek.anon, isTrue);
      expect(peekUnverifiedJwtClaims('not-a-jwt'), isNull);
    });
  });
}
