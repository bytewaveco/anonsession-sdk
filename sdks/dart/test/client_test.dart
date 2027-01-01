import 'dart:async';
import 'dart:convert';

import 'package:anonsession/client.dart';
import 'package:crypto/crypto.dart' as crypto;
import 'package:http/http.dart' as http;
import 'package:http/testing.dart';
import 'package:test/test.dart';

void main() {
  group('AnonSessionClient', () {
    const baseUrl = 'https://api.example.com';

    Map<String, Object?> sessionJson({
      String principalId = 'prn_1',
      String accessToken = 'jwt_1',
      String? refreshToken = 'asr_1',
      int expiresAt = 2000,
    }) =>
        <String, Object?>{
          'principal_id': principalId,
          'access_token': accessToken,
          'refresh_token': refreshToken,
          'token_type': 'Bearer',
          'expires_in': 900,
          'expires_at': expiresAt,
          'alg': 'ES256',
          'deduped': false,
        };

    test('single-flight ensureSession coalesces concurrent callers', () async {
      var mintCalls = 0;
      final gate = Completer<void>();

      final mock = MockClient((request) async {
        expect(request.url.path, '/v1/sessions');
        expect(request.headers['authorization'], 'Bearer pk_test');
        mintCalls++;
        await gate.future;
        return http.Response(jsonEncode(sessionJson()), 200);
      });

      final client = AnonSessionClient(
        baseUrl: baseUrl,
        publishableKey: 'pk_test',
        httpClient: mock,
        now: () => DateTime.fromMillisecondsSinceEpoch(1000 * 1000),
      );

      final f1 = client.ensureSession();
      final f2 = client.ensureSession();
      final f3 = client.getAccessToken();

      await Future<void>.delayed(const Duration(milliseconds: 10));
      gate.complete();

      final s1 = await f1;
      final s2 = await f2;
      final tok = await f3;

      expect(mintCalls, 1);
      expect(s1.principalId, 'prn_1');
      expect(s2.principalId, 'prn_1');
      expect(tok, 'jwt_1');
    });

    test(
        'refresh falls back to mint ONLY on definitive 401, never on 5xx or 429',
        () async {
      final storage = MemorySessionStorage()
        ..setItem('anonsession.refresh_token', 'asr_existing');

      var mintCalls = 0;
      var refreshStatus = 503;
      var refreshCode = 'service_unavailable';

      final mock = MockClient((request) async {
        if (request.url.path == '/v1/sessions/refresh') {
          return http.Response(
            jsonEncode(<String, Object?>{
              'error': <String, Object?>{
                'code': refreshCode,
                'message': 'failed',
              },
            }),
            refreshStatus,
          );
        }
        if (request.url.path == '/v1/sessions') {
          mintCalls++;
          return http.Response(
            jsonEncode(
              sessionJson(principalId: 'prn_new', refreshToken: 'asr_new'),
            ),
            200,
          );
        }
        return http.Response('not found', 404);
      });

      final client = AnonSessionClient(
        baseUrl: baseUrl,
        publishableKey: 'pk_test',
        storage: storage,
        httpClient: mock,
        now: () => DateTime.fromMillisecondsSinceEpoch(1000 * 1000),
      );

      // 503 must NOT mint replacement identity or wipe stored refresh token
      await expectLater(
        () => client.ensureSession(),
        throwsA(
          isA<AnonSessionException>().having((e) => e.status, 'status', 503),
        ),
      );
      expect(mintCalls, 0);
      expect(storage.getItem('anonsession.refresh_token'), 'asr_existing');

      // 429 must NOT mint replacement identity
      refreshStatus = 429;
      refreshCode = 'rate_limited';
      await expectLater(
        () => client.ensureSession(),
        throwsA(
          isA<AnonSessionException>().having((e) => e.status, 'status', 429),
        ),
      );
      expect(mintCalls, 0);
      expect(storage.getItem('anonsession.refresh_token'), 'asr_existing');

      // Definitive 401 refresh_token_expired clears storage and mints fresh
      refreshStatus = 401;
      refreshCode = 'refresh_token_expired';
      final minted = await client.ensureSession();
      expect(mintCalls, 1);
      expect(minted.principalId, 'prn_new');
      expect(storage.getItem('anonsession.refresh_token'), 'asr_new');
    });

    test('autoPow solves challenge on 403 pow_required and submits nonce',
        () async {
      var attempt = 0;
      String? submittedChallenge;
      String? submittedNonce;

      final mock = MockClient((request) async {
        if (request.url.path == '/v1/challenges/pow') {
          return http.Response(
            jsonEncode(<String, Object?>{
              'challenge': 'ch_dart_auto',
              'difficulty': 8,
              'algorithm': 'sha256-leading-zero-bits',
              'expires_at': 2000,
            }),
            200,
          );
        }
        if (request.url.path == '/v1/sessions') {
          attempt++;
          final body = jsonDecode(request.body) as Map<String, Object?>;
          if (attempt == 1) {
            return http.Response(
              jsonEncode(<String, Object?>{
                'code': 'pow_required',
                'message': 'Solve PoW',
              }),
              403,
            );
          }
          submittedChallenge = body['pow_challenge'] as String?;
          submittedNonce = body['pow_nonce'] as String?;
          return http.Response(jsonEncode(sessionJson()), 200);
        }
        return http.Response('not found', 404);
      });

      final client = AnonSessionClient(
        baseUrl: baseUrl,
        publishableKey: 'pk_test',
        httpClient: mock,
        now: () => DateTime.fromMillisecondsSinceEpoch(1000 * 1000),
      );

      final session = await client.ensureSession();
      expect(session.principalId, 'prn_1');
      expect(attempt, 2);
      expect(submittedChallenge, 'ch_dart_auto');
      expect(submittedNonce, isNotNull);
      final digest = crypto.sha256
          .convert(utf8.encode('$submittedChallenge:$submittedNonce'))
          .bytes;
      expect(countLeadingZeroBits(digest), greaterThanOrEqualTo(8));
    });

    test('supports getTurnstileToken and mintEndpoint', () async {
      String? seenTurnstile;
      final turnstileMock = MockClient((request) async {
        final body = jsonDecode(request.body) as Map<String, Object?>;
        seenTurnstile = body['turnstile_token'] as String?;
        return http.Response(jsonEncode(sessionJson()), 200);
      });

      final turnstileClient = AnonSessionClient(
        baseUrl: baseUrl,
        publishableKey: 'pk_test',
        getTurnstileToken: () async => 'cf_turnstile_tok',
        httpClient: turnstileMock,
        now: () => DateTime.fromMillisecondsSinceEpoch(1000 * 1000),
      );
      await turnstileClient.ensureSession();
      expect(seenTurnstile, 'cf_turnstile_tok');

      Uri? seenEndpointUri;
      String? seenAuth;
      final proxyMock = MockClient((request) async {
        seenEndpointUri = request.url;
        seenAuth = request.headers['authorization'];
        return http.Response(
          jsonEncode(sessionJson(principalId: 'prn_proxy')),
          200,
        );
      });

      final proxyClient = AnonSessionClient(
        baseUrl: baseUrl,
        publishableKey: 'pk_test',
        mintEndpoint: 'https://app.example.com/api/anon/mint',
        httpClient: proxyMock,
        now: () => DateTime.fromMillisecondsSinceEpoch(1000 * 1000),
      );
      final proxySession = await proxyClient.ensureSession();
      expect(proxySession.principalId, 'prn_proxy');
      expect(
          seenEndpointUri.toString(), 'https://app.example.com/api/anon/mint');
      expect(seenAuth, isNull);
    });

    test(
        'cookie transport persists as_refresh across mint, refresh, and revoke',
        () async {
      final seenCookies = <String, String?>{};
      var minted = false;

      final mock = MockClient((request) async {
        seenCookies['${request.url.path}#${minted ? 2 : 1}'] =
            request.headers['cookie'];
        if (request.url.path == '/v1/sessions/refresh') {
          if (request.headers['cookie'] == null) {
            return http.Response(
              jsonEncode(<String, Object?>{
                'code': 'missing_refresh_token',
                'message': 'missing cookie',
              }),
              401,
            );
          }
          return http.Response(
            jsonEncode(
              sessionJson(
                principalId: 'prn_cookie',
                accessToken: 'jwt_2',
                refreshToken: null,
              ),
            ),
            200,
            headers: <String, String>{
              'set-cookie': 'as_refresh=cookie_rot_2; HttpOnly; Path=/',
            },
          );
        }
        if (request.url.path == '/v1/sessions') {
          minted = true;
          return http.Response(
            jsonEncode(
              sessionJson(
                principalId: 'prn_cookie',
                accessToken: 'jwt_1',
                refreshToken: null,
              ),
            ),
            200,
            headers: <String, String>{
              'set-cookie': 'as_refresh=cookie_init_1; HttpOnly; Path=/',
            },
          );
        }
        if (request.url.path == '/v1/sessions/revoke') {
          return http.Response('{}', 200);
        }
        return http.Response('not found', 404);
      });

      final client = AnonSessionClient(
        baseUrl: baseUrl,
        publishableKey: 'pk_test',
        transport: SessionTransport.cookie,
        httpClient: mock,
        now: () => DateTime.fromMillisecondsSinceEpoch(1000 * 1000),
      );

      final s1 = await client.ensureSession();
      expect(s1.principalId, 'prn_cookie');

      final refreshed = await client.refresh();
      expect(refreshed.accessToken, 'jwt_2');
      expect(seenCookies['/v1/sessions/refresh#2'], 'as_refresh=cookie_init_1');

      await client.revoke();
      expect(seenCookies['/v1/sessions/revoke#2'], 'as_refresh=cookie_rot_2');
      expect(client.principalId, isNull);
    });

    test('generation counter guards reset, revoke, and hydrate races',
        () async {
      final storage = MemorySessionStorage();
      final mintGate = Completer<void>();

      final mock = MockClient((request) async {
        await mintGate.future;
        return http.Response(
          jsonEncode(
            sessionJson(
              principalId: 'prn_stale',
              accessToken: 'jwt_stale',
              refreshToken: 'asr_stale',
            ),
          ),
          200,
        );
      });

      final client = AnonSessionClient(
        baseUrl: baseUrl,
        publishableKey: 'pk_test',
        storage: storage,
        httpClient: mock,
        now: () => DateTime.fromMillisecondsSinceEpoch(1000 * 1000),
      );

      final staleFlight = client.ensureSession();
      await Future<void>.delayed(const Duration(milliseconds: 10));

      // Hydrate a newer principal while mint is in-flight
      await client.hydrate(
        principalId: 'prn_fresh',
        accessToken: 'jwt_fresh',
        refreshToken: 'asr_fresh',
        expiresAt: 3000,
      );

      mintGate.complete();
      await staleFlight;

      // Newer hydrated principal and storage must NOT be overwritten
      expect(client.principalId, 'prn_fresh');
      expect(storage.getItem('anonsession.refresh_token'), 'asr_fresh');

      // Hydrating a different principal without refreshToken clears old token
      await client.hydrate(
        principalId: 'prn_third',
        accessToken: 'jwt_third',
        expiresAt: 4000,
      );
      expect(client.principalId, 'prn_third');
      expect(storage.getItem('anonsession.refresh_token'), isNull);

      // reset() racing with an in-flight ensureSession() must not let stale
      // mint repopulate state or storage.
      final resetGate = Completer<void>();
      final resetMock = MockClient((_) async {
        await resetGate.future;
        return http.Response(
          jsonEncode(
            sessionJson(
              principalId: 'prn_after_reset',
              refreshToken: 'asr_after_reset',
            ),
          ),
          200,
        );
      });
      final resetStorage = MemorySessionStorage();
      final resetClient = AnonSessionClient(
        baseUrl: baseUrl,
        publishableKey: 'pk_test',
        storage: resetStorage,
        httpClient: resetMock,
        now: () => DateTime.fromMillisecondsSinceEpoch(1000 * 1000),
      );

      final racingFlight = resetClient.ensureSession();
      await Future<void>.delayed(const Duration(milliseconds: 10));
      await resetClient.reset();
      resetGate.complete();
      await racingFlight;

      expect(resetClient.principalId, isNull);
      expect(resetStorage.getItem('anonsession.refresh_token'), isNull);
    });

    test(
        'PKCE handoff transitions to terminal claimed state and guards stale polls',
        () async {
      final storage = MemorySessionStorage();
      String? seenChallenge;
      var pollCount = 0;

      final mock = MockClient((request) async {
        if (request.url.path == '/v1/sessions') {
          return http.Response(
            jsonEncode(sessionJson(principalId: 'prn_guest')),
            200,
          );
        }
        if (request.url.path == '/v1/claims/handoff') {
          final body = jsonDecode(request.body) as Map<String, Object?>;
          seenChallenge = body['code_challenge'] as String?;
          return http.Response(
            jsonEncode(<String, Object?>{
              'handoff_id': 'clm_h1',
              'claim_code': 'ABCD-1234',
              'expires_at': 3000,
            }),
            200,
          );
        }
        if (request.url.path == '/v1/claims/handoff/poll') {
          pollCount++;
          if (pollCount == 1) {
            return http.Response(
              jsonEncode(<String, Object?>{
                'status': 'pending',
                'claim': null,
              }),
              200,
            );
          }
          return http.Response(
            jsonEncode(<String, Object?>{
              'status': 'redeemed',
              'claim': <String, Object?>{
                'outcome': 'promoted',
                'principal_id': 'prn_guest',
                'merged_from_principal_id': null,
                'provider': 'workos',
                'provider_user_id': 'usr_42',
                'context_json': '{}',
                'should_write_external_id': true,
                'idempotent_replay': false,
              },
            }),
            200,
          );
        }
        return http.Response('not found', 404);
      });

      final client = AnonSessionClient(
        baseUrl: baseUrl,
        publishableKey: 'pk_test',
        storage: storage,
        httpClient: mock,
        now: () => DateTime.fromMillisecondsSinceEpoch(1000 * 1000),
      );

      final handoff = await client.startHandoff();
      final expectedChallenge =
          crypto.sha256.convert(utf8.encode(handoff.handoffSecret)).toString();
      expect(seenChallenge, expectedChallenge);
      expect(handoff.claimCode, 'ABCD-1234');

      final outcome = await client.waitForHandoff(
        handoff,
        interval: const Duration(milliseconds: 5),
      );
      expect(outcome, isNotNull);
      expect(outcome!.outcome, ClaimOutcomeKind.promoted);
      expect(client.isClaimed, isTrue);
      expect(client.claimOutcome?.principalId, 'prn_guest');
      expect(storage.getItem('anonsession.refresh_token'), isNull);

      // Terminal claimed state rejects ensureSession and refresh until reset()
      await expectLater(
        () => client.ensureSession(),
        throwsA(
          isA<AnonSessionException>()
              .having((e) => e.status, 'status', 409)
              .having((e) => e.code, 'code', 'session_already_claimed'),
        ),
      );
      await expectLater(
        () => client.refresh(),
        throwsA(
          isA<AnonSessionException>()
              .having((e) => e.status, 'status', 409)
              .having((e) => e.code, 'code', 'session_already_claimed'),
        ),
      );

      // Explicit reset clears terminal state
      await client.reset();
      expect(client.isClaimed, isFalse);
      expect(client.principalId, isNull);

      // Polling an old handoff after reset must NOT claim the fresh client
      await client.pollHandoff(handoff);
      expect(client.isClaimed, isFalse);
    });

    test(
        'cold hydrate without refreshToken clears prior persisted bearer token',
        () async {
      final storage = MemorySessionStorage()
        ..setItem('anonsession.refresh_token', 'asr_from_prior_launch');

      final client = AnonSessionClient(
        baseUrl: baseUrl,
        publishableKey: 'pk_test',
        storage: storage,
        httpClient: MockClient((_) async => http.Response('{}', 200)),
      );

      // Cold hydrate (no principalId in memory) without refreshToken clears storage
      await client.hydrate(
        principalId: 'prn_cold_new',
        accessToken: 'jwt_cold_new',
        expiresAt: 3000,
      );
      expect(storage.getItem('anonsession.refresh_token'), isNull);

      // Warm hydrate for the exact same principal preserves its refresh token
      await client.hydrate(
        principalId: 'prn_cold_new',
        accessToken: 'jwt_same_1',
        refreshToken: 'asr_same_1',
        expiresAt: 3000,
      );
      await client.hydrate(
        principalId: 'prn_cold_new',
        accessToken: 'jwt_same_2',
        expiresAt: 4000,
      );
      expect(storage.getItem('anonsession.refresh_token'), 'asr_same_1');
    });

    test(
        'cookie-mode reset, stale in-flight cookie race, and mintEndpoint cookie capture',
        () async {
      final mintGate = Completer<void>();
      final seenRefreshCookies = <String?>[];

      final mock = MockClient((request) async {
        if (request.url.toString() == 'https://app.example.com/api/anon/mint') {
          return http.Response(
            jsonEncode(
              sessionJson(
                principalId: 'prn_proxy_cookie',
                accessToken: 'jwt_proxy_1',
                refreshToken: null,
              ),
            ),
            200,
            headers: <String, String>{
              'set-cookie':
                  'unrelated=ignore; Path=/, as_refresh=proxy_cookie_1; HttpOnly; Path=/',
            },
          );
        }
        if (request.url.path == '/v1/sessions/refresh') {
          seenRefreshCookies.add(request.headers['cookie']);
          final cookie = request.headers['cookie'];
          if (cookie == null) {
            return http.Response(
              jsonEncode(<String, Object?>{
                'code': 'missing_refresh_token',
                'message': 'No cookie',
              }),
              401,
            );
          }
          return http.Response(
            jsonEncode(
              sessionJson(
                principalId: 'prn_refreshed_$cookie',
                accessToken: 'jwt_refreshed',
                refreshToken: null,
              ),
            ),
            200,
            headers: <String, String>{
              'set-cookie': 'as_refresh=proxy_cookie_2; HttpOnly; Path=/',
            },
          );
        }
        if (request.url.path == '/v1/sessions') {
          await mintGate.future;
          return http.Response(
            jsonEncode(
              sessionJson(
                principalId: 'prn_stale_cookie',
                refreshToken: null,
              ),
            ),
            200,
            headers: <String, String>{
              'set-cookie': 'as_refresh=stale_cookie_val; HttpOnly; Path=/',
            },
          );
        }
        return http.Response('not found', 404);
      });

      // 1. Stale in-flight mint Set-Cookie racing with reset() must NOT persist
      final racingClient = AnonSessionClient(
        baseUrl: baseUrl,
        publishableKey: 'pk_test',
        transport: SessionTransport.cookie,
        httpClient: mock,
        now: () => DateTime.fromMillisecondsSinceEpoch(1000 * 1000),
      );
      final racingFuture = racingClient.ensureSession();
      await Future<void>.delayed(const Duration(milliseconds: 10));
      await racingClient.reset();
      mintGate.complete();
      await racingFuture;

      expect(racingClient.principalId, isNull);
      await expectLater(
        () => racingClient.refresh(),
        throwsA(
          isA<AnonSessionException>().having((e) => e.status, 'status', 401),
        ),
      );
      expect(seenRefreshCookies.last, isNull);

      // 2. mintEndpoint captures ONLY as_refresh, replays it on refresh, clears on reset()
      final proxyClient = AnonSessionClient(
        baseUrl: baseUrl,
        publishableKey: 'pk_test',
        transport: SessionTransport.cookie,
        mintEndpoint: 'https://app.example.com/api/anon/mint',
        httpClient: mock,
        now: () => DateTime.fromMillisecondsSinceEpoch(1000 * 1000),
      );
      final minted = await proxyClient.ensureSession();
      expect(minted.principalId, 'prn_proxy_cookie');

      final refreshed = await proxyClient.refresh();
      expect(refreshed.principalId, 'prn_refreshed_as_refresh=proxy_cookie_1');
      expect(seenRefreshCookies.last, 'as_refresh=proxy_cookie_1');

      await proxyClient.reset();
      await expectLater(
        () => proxyClient.refresh(),
        throwsA(
          isA<AnonSessionException>().having((e) => e.status, 'status', 401),
        ),
      );
      expect(seenRefreshCookies.last, isNull);
    });

    test('serialized async storage writes cannot race out of order with reset',
        () async {
      final storage = _GatedSessionStorage();
      final mock = MockClient((_) async {
        return http.Response(
          jsonEncode(
            sessionJson(
              principalId: 'prn_slow_write',
              refreshToken: 'asr_slow_write',
            ),
          ),
          200,
        );
      });

      final client = AnonSessionClient(
        baseUrl: baseUrl,
        publishableKey: 'pk_test',
        storage: storage,
        httpClient: mock,
        now: () => DateTime.fromMillisecondsSinceEpoch(1000 * 1000),
      );

      storage.pauseNextSetItem();
      final ensureFuture = client.ensureSession();
      await storage.waitUntilSetItemEntered();

      final resetFuture = client.reset();
      await Future<void>.delayed(const Duration(milliseconds: 10));

      storage.resumeSetItem();
      await ensureFuture;
      await resetFuture;

      expect(client.principalId, isNull);
      expect(await storage.getItem('anonsession.refresh_token'), isNull);
    });

    test('post-revoke ensureSession does not join revoked in-flight session',
        () async {
      final firstMintGate = Completer<void>();
      var mintCount = 0;

      final mock = MockClient((request) async {
        if (request.url.path == '/v1/sessions/revoke') {
          return http.Response('{}', 200);
        }
        if (request.url.path == '/v1/sessions') {
          mintCount++;
          if (mintCount == 1) {
            await firstMintGate.future;
            return http.Response(
              jsonEncode(
                sessionJson(
                  principalId: 'prn_revoked_flight',
                  refreshToken: 'asr_revoked_flight',
                ),
              ),
              200,
            );
          }
          return http.Response(
            jsonEncode(
              sessionJson(
                principalId: 'prn_post_revoke_fresh',
                refreshToken: 'asr_post_revoke_fresh',
              ),
            ),
            200,
          );
        }
        return http.Response('not found', 404);
      });

      final storage = MemorySessionStorage();
      final client = AnonSessionClient(
        baseUrl: baseUrl,
        publishableKey: 'pk_test',
        storage: storage,
        httpClient: mock,
        now: () => DateTime.fromMillisecondsSinceEpoch(1000 * 1000),
      );

      final oldFlight = client.ensureSession();
      await Future<void>.delayed(const Duration(milliseconds: 10));

      await client.revoke();

      final fresh = await client.ensureSession();
      expect(fresh.principalId, 'prn_post_revoke_fresh');

      firstMintGate.complete();
      await oldFlight;

      expect(client.principalId, 'prn_post_revoke_fresh');
      expect(
        storage.getItem('anonsession.refresh_token'),
        'asr_post_revoke_fresh',
      );
    });

    test('principal change on fallback mint invalidates old handoff', () async {
      var nowSec = 1000;
      var mintCount = 0;
      final storage = MemorySessionStorage();

      final mock = MockClient((request) async {
        if (request.url.path == '/v1/sessions') {
          mintCount++;
          if (mintCount == 1) {
            return http.Response(
              jsonEncode(
                sessionJson(
                  principalId: 'prn_A',
                  accessToken: 'jwt_A',
                  refreshToken: 'asr_A',
                  expiresAt: 1600,
                ),
              ),
              200,
            );
          }
          return http.Response(
            jsonEncode(
              sessionJson(
                principalId: 'prn_B',
                accessToken: 'jwt_B',
                refreshToken: 'asr_B',
                expiresAt: 2600,
              ),
            ),
            200,
          );
        }
        if (request.url.path == '/v1/sessions/refresh') {
          return http.Response(
            jsonEncode(<String, Object?>{
              'code': 'refresh_token_revoked',
              'message': 'Revoked',
            }),
            401,
          );
        }
        if (request.url.path == '/v1/claims/handoff') {
          return http.Response(
            jsonEncode(<String, Object?>{
              'handoff_id': 'clm_for_A',
              'claim_code': 'AAAA-1111',
              'expires_at': 2000,
            }),
            200,
          );
        }
        if (request.url.path == '/v1/claims/handoff/poll') {
          return http.Response(
            jsonEncode(<String, Object?>{
              'status': 'redeemed',
              'claim': <String, Object?>{
                'outcome': 'promoted',
                'principal_id': 'prn_A',
                'merged_from_principal_id': null,
                'provider': 'workos',
                'provider_user_id': 'usr_A',
                'context_json': '{}',
                'should_write_external_id': true,
                'idempotent_replay': false,
              },
            }),
            200,
          );
        }
        return http.Response('not found', 404);
      });

      final client = AnonSessionClient(
        baseUrl: baseUrl,
        publishableKey: 'pk_test',
        storage: storage,
        httpClient: mock,
        now: () => DateTime.fromMillisecondsSinceEpoch(nowSec * 1000),
      );

      final handoffA = await client.startHandoff();
      expect(client.principalId, 'prn_A');

      // Expire principal A's token -> 401 refresh -> fallback mints principal B
      nowSec = 1700;
      final sessionB = await client.ensureSession();
      expect(sessionB.principalId, 'prn_B');

      // Polling principal A's old handoff must NOT claim principal B!
      final pollRes = await client.pollHandoff(handoffA);
      expect(pollRes.status, HandoffStatus.redeemed);
      expect(client.isClaimed, isFalse);
      expect(client.principalId, 'prn_B');
      expect(storage.getItem('anonsession.refresh_token'), 'asr_B');
    });

    test('delayed revoke does not clear newer session minted in flight',
        () async {
      final storage = MemorySessionStorage();
      final revokeEntered = Completer<void>();
      final revokeGate = Completer<void>();
      var mintCalls = 0;
      String? revokedRefreshToken;

      final mock = MockClient((request) async {
        if (request.url.path == '/v1/sessions/revoke') {
          final body = jsonDecode(request.body) as Map<String, Object?>;
          revokedRefreshToken = body['refresh_token'] as String?;
          revokeEntered.complete();
          await revokeGate.future;
          return http.Response('{}', 200);
        }
        if (request.url.path == '/v1/sessions') {
          mintCalls++;
          return http.Response(
            jsonEncode(
              sessionJson(
                principalId: 'prn_new',
                accessToken: 'jwt_new',
                refreshToken: 'asr_new',
                expiresAt: 3000,
              ),
            ),
            200,
          );
        }
        return http.Response('not found', 404);
      });

      final client = AnonSessionClient(
        baseUrl: baseUrl,
        publishableKey: 'pk_test',
        storage: storage,
        httpClient: mock,
        now: () => DateTime.fromMillisecondsSinceEpoch(1000 * 1000),
      );

      await client.hydrate(
        principalId: 'prn_old',
        accessToken: 'jwt_old',
        refreshToken: 'asr_old',
        expiresAt: 2000,
      );

      final revokeFuture = client.revoke();
      await revokeEntered.future;

      // Mint a newer session while POST /v1/sessions/revoke is still in flight
      final minted = await client.ensureSession();
      expect(minted.principalId, 'prn_new');

      revokeGate.complete();
      await revokeFuture;

      expect(revokedRefreshToken, 'asr_old');
      expect(client.principalId, 'prn_new');
      expect(storage.getItem('anonsession.refresh_token'), 'asr_new');
      final cached = await client.ensureSession();
      expect(cached.principalId, 'prn_new');
      expect(cached.accessToken, 'jwt_new');
      expect(mintCalls, 1);
    });

    test('stale ensureSession does not send new session refresh token',
        () async {
      final storage = _GatedSessionStorage();
      await storage.setItem('anonsession.refresh_token', 'asr_old');
      var refreshCalls = 0;
      var mintCalls = 0;

      final mock = MockClient((request) async {
        if (request.url.path == '/v1/sessions/refresh') {
          refreshCalls++;
          return http.Response(
            jsonEncode(
              sessionJson(
                principalId: 'prn_unexpected',
                accessToken: 'jwt_unexpected',
                refreshToken: 'asr_unexpected',
              ),
            ),
            200,
          );
        }
        if (request.url.path == '/v1/sessions') {
          mintCalls++;
        }
        return http.Response('not found', 404);
      });

      final client = AnonSessionClient(
        baseUrl: baseUrl,
        publishableKey: 'pk_test',
        storage: storage,
        httpClient: mock,
        now: () => DateTime.fromMillisecondsSinceEpoch(1000 * 1000),
      );

      // 1. Stale ensureSession whose generation changes during storage.getItem
      storage.pauseNextGetItem();
      final staleEnsure = client.ensureSession();
      await storage.waitUntilGetItemEntered();

      final hydrateFuture = client.hydrate(
        principalId: 'prn_new',
        accessToken: 'jwt_new',
        refreshToken: 'asr_new',
        expiresAt: 3000,
      );
      expect(client.principalId, 'prn_new');

      final staleEnsureCheck = expectLater(
        staleEnsure,
        throwsA(
          isA<AnonSessionException>()
              .having((e) => e.status, 'status', 409)
              .having((e) => e.code, 'code', 'stale_session_operation'),
        ),
      );
      storage.resumeGetItem();
      await staleEnsureCheck;
      await hydrateFuture;

      expect(refreshCalls, 0);
      expect(mintCalls, 0);
      expect(await storage.getItem('anonsession.refresh_token'), 'asr_new');

      // 2. Direct refresh() whose generation changes during storage.getItem
      storage.pauseNextGetItem();
      final staleRefresh = client.refresh();
      await storage.waitUntilGetItemEntered();

      final hydrate2Future = client.hydrate(
        principalId: 'prn_newer',
        accessToken: 'jwt_newer',
        refreshToken: 'asr_newer',
        expiresAt: 4000,
      );
      expect(client.principalId, 'prn_newer');

      final staleRefreshCheck = expectLater(
        staleRefresh,
        throwsA(
          isA<AnonSessionException>()
              .having((e) => e.status, 'status', 409)
              .having((e) => e.code, 'code', 'stale_session_operation'),
        ),
      );
      storage.resumeGetItem();
      await staleRefreshCheck;
      await hydrate2Future;

      expect(refreshCalls, 0);
      expect(client.principalId, 'prn_newer');
      expect(await storage.getItem('anonsession.refresh_token'), 'asr_newer');
    });

    test(
        'unawaited revoke followed immediately by hydrate preserves B in bearer mode',
        () async {
      final storage = MemorySessionStorage();
      String? revokedToken;

      final mock = MockClient((request) async {
        if (request.url.path == '/v1/sessions/revoke') {
          final body = jsonDecode(request.body) as Map<String, Object?>;
          revokedToken = body['refresh_token'] as String?;
          return http.Response('{}', 200);
        }
        return http.Response('not found', 404);
      });

      final client = AnonSessionClient(
        baseUrl: baseUrl,
        publishableKey: 'pk_test',
        storage: storage,
        httpClient: mock,
        now: () => DateTime.fromMillisecondsSinceEpoch(1000 * 1000),
      );

      await client.hydrate(
        principalId: 'prn_A',
        accessToken: 'jwt_A',
        refreshToken: 'asr_A',
        expiresAt: 2000,
      );

      final revokeFuture = client.revoke();
      final hydrateFuture = client.hydrate(
        principalId: 'prn_B',
        accessToken: 'jwt_B',
        refreshToken: 'asr_B',
        expiresAt: 3000,
      );
      await Future.wait(<Future<void>>[revokeFuture, hydrateFuture]);

      expect(revokedToken, 'asr_A');
      expect(client.principalId, 'prn_B');
      expect(storage.getItem('anonsession.refresh_token'), 'asr_B');
      final active = await client.ensureSession();
      expect(active.principalId, 'prn_B');
      expect(active.accessToken, 'jwt_B');
    });

    test(
        'unawaited revoke followed immediately by hydrate preserves B in cookie mode',
        () async {
      String? revokedCookie;
      final seenRefreshCookies = <String?>[];

      final mock = MockClient((request) async {
        if (request.url.path == '/v1/sessions/refresh') {
          seenRefreshCookies.add(request.headers['cookie']);
          return http.Response(
            jsonEncode(
              sessionJson(
                principalId: 'prn_A',
                accessToken: 'jwt_A',
                refreshToken: null,
                expiresAt: 2000,
              ),
            ),
            200,
            headers: <String, String>{
              'set-cookie': 'as_refresh=cookie_A; HttpOnly; Path=/',
            },
          );
        }
        if (request.url.path == '/v1/sessions/revoke') {
          revokedCookie = request.headers['cookie'];
          return http.Response('{}', 200);
        }
        return http.Response('not found', 404);
      });

      final client = AnonSessionClient(
        baseUrl: baseUrl,
        publishableKey: 'pk_test',
        transport: SessionTransport.cookie,
        httpClient: mock,
        now: () => DateTime.fromMillisecondsSinceEpoch(1000 * 1000),
      );

      await client.refresh();
      expect(client.principalId, 'prn_A');

      final revokeFuture = client.revoke();
      final hydrateFuture = client.hydrate(
        principalId: 'prn_B',
        accessToken: 'jwt_B',
        expiresAt: 3000,
      );
      await Future.wait(<Future<void>>[revokeFuture, hydrateFuture]);

      expect(revokedCookie, 'as_refresh=cookie_A');
      expect(client.principalId, 'prn_B');
      final active = await client.ensureSession();
      expect(active.principalId, 'prn_B');
      expect(active.accessToken, 'jwt_B');
    });

    test(
        'unawaited revoke followed immediately by ensureSession does not return revoked token',
        () async {
      final storage = MemorySessionStorage();
      String? revokedToken;
      var refreshCalls = 0;
      var mintCalls = 0;

      final mock = MockClient((request) async {
        if (request.url.path == '/v1/sessions/revoke') {
          final body = jsonDecode(request.body) as Map<String, Object?>;
          revokedToken = body['refresh_token'] as String?;
          return http.Response('{}', 200);
        }
        if (request.url.path == '/v1/sessions/refresh') {
          refreshCalls++;
          return http.Response(
            jsonEncode(
              sessionJson(
                principalId: 'prn_unexpected',
                accessToken: 'jwt_unexpected',
                refreshToken: 'asr_unexpected',
              ),
            ),
            200,
          );
        }
        if (request.url.path == '/v1/sessions') {
          mintCalls++;
          return http.Response(
            jsonEncode(
              sessionJson(
                principalId: 'prn_fresh',
                accessToken: 'jwt_fresh',
                refreshToken: 'asr_fresh',
                expiresAt: 3000,
              ),
            ),
            200,
          );
        }
        return http.Response('not found', 404);
      });

      final client = AnonSessionClient(
        baseUrl: baseUrl,
        publishableKey: 'pk_test',
        storage: storage,
        httpClient: mock,
        now: () => DateTime.fromMillisecondsSinceEpoch(1000 * 1000),
      );

      await client.hydrate(
        principalId: 'prn_A',
        accessToken: 'jwt_A',
        refreshToken: 'asr_A',
        expiresAt: 2000,
      );

      final revokeFuture = client.revoke();
      final ensureFuture = client.ensureSession();

      final session = await ensureFuture;
      await revokeFuture;

      expect(session.principalId, 'prn_fresh');
      expect(session.accessToken, 'jwt_fresh');
      expect(revokedToken, 'asr_A');
      expect(refreshCalls, 0);
      expect(mintCalls, 1);
      expect(client.principalId, 'prn_fresh');
      expect(storage.getItem('anonsession.refresh_token'), 'asr_fresh');
    });

    test('sends sessionType on mint, auto-PoW retry, and mintEndpoint',
        () async {
      final sessionBodies = <Map<String, Object?>>[];
      final proxyBodies = <Map<String, Object?>>[];
      var requirePow = true;

      final mock = MockClient((request) async {
        if (request.url.path == '/v1/challenges/pow') {
          return http.Response(
            jsonEncode(<String, Object?>{
              'challenge': 'dart_st_pow',
              'difficulty': 4,
              'algorithm': 'sha256-leading-zero-bits',
              'expires_at': 2000,
            }),
            200,
          );
        }
        if (request.url.path == '/v1/sessions') {
          final body = jsonDecode(request.body) as Map<String, Object?>;
          sessionBodies.add(body);
          if (body['session_type'] == 'agent' &&
              body['pow_nonce'] == null &&
              requirePow) {
            requirePow = false;
            return http.Response(
              jsonEncode(<String, Object?>{
                'code': 'pow_required',
                'message': 'PoW required',
              }),
              403,
            );
          }
          return http.Response(
            jsonEncode(<String, Object?>{
              ...sessionJson(
                principalId: 'prn_st_dart',
                accessToken: 'jwt_st_dart',
                refreshToken: 'asr_st_dart',
                expiresAt: 3000,
              ),
              'session_type': body['session_type'],
            }),
            200,
          );
        }
        if (request.url.path == '/api/proxy-st') {
          final body = jsonDecode(request.body) as Map<String, Object?>;
          proxyBodies.add(body);
          return http.Response(
            jsonEncode(<String, Object?>{
              ...sessionJson(
                principalId: 'prn_proxy_dart',
                accessToken: 'jwt_proxy_dart',
                refreshToken: 'asr_proxy_dart',
                expiresAt: 3000,
              ),
              'session_type': 'human',
            }),
            200,
          );
        }
        return http.Response('not found', 404);
      });

      final agentClient = AnonSessionClient(
        baseUrl: baseUrl,
        publishableKey: 'pk_test',
        sessionType: SessionType.agent,
        httpClient: mock,
        now: () => DateTime.fromMillisecondsSinceEpoch(1000 * 1000),
      );
      await agentClient.ensureSession();

      final proxyClient = AnonSessionClient(
        baseUrl: baseUrl,
        publishableKey: 'pk_test',
        mintEndpoint: 'https://app.example.test/api/proxy-st',
        sessionType: SessionType.human,
        httpClient: mock,
        now: () => DateTime.fromMillisecondsSinceEpoch(1000 * 1000),
      );
      await proxyClient.ensureSession();

      expect(sessionBodies, hasLength(2));
      expect(sessionBodies[0]['session_type'], 'agent');
      expect(sessionBodies[1]['session_type'], 'agent');
      expect(sessionBodies[1]['pow_nonce'], isNotNull);
      expect(proxyBodies, <Map<String, Object?>>[
        <String, Object?>{'transport': 'bearer', 'session_type': 'human'},
      ]);
    });
  });
}

final class _GatedSessionStorage implements SessionStorage {
  final Map<String, String> _store = <String, String>{};
  bool _pauseNextSet = false;
  Completer<void>? _entered;
  Completer<void>? _gate;
  bool _pauseNextGet = false;
  Completer<void>? _getEntered;
  Completer<void>? _getGate;

  void pauseNextSetItem() {
    _pauseNextSet = true;
    _entered = Completer<void>();
    _gate = Completer<void>();
  }

  Future<void> waitUntilSetItemEntered() => _entered!.future;

  void resumeSetItem() {
    _pauseNextSet = false;
    _gate?.complete();
  }

  void pauseNextGetItem() {
    _pauseNextGet = true;
    _getEntered = Completer<void>();
    _getGate = Completer<void>();
  }

  Future<void> waitUntilGetItemEntered() => _getEntered!.future;

  void resumeGetItem() {
    _pauseNextGet = false;
    _getGate?.complete();
  }

  @override
  Future<String?> getItem(String key) async {
    if (_pauseNextGet) {
      _pauseNextGet = false;
      _getEntered?.complete();
      await _getGate?.future;
    }
    return _store[key];
  }

  @override
  Future<void> setItem(String key, String value) async {
    if (_pauseNextSet) {
      _entered?.complete();
      await _gate?.future;
    }
    _store[key] = value;
  }

  @override
  Future<void> removeItem(String key) async {
    _store.remove(key);
  }
}
