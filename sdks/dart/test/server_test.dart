import 'dart:convert';

import 'package:anonsession/server.dart';
import 'package:http/http.dart' as http;
import 'package:http/testing.dart';
import 'package:test/test.dart';

import 'test_helpers.dart';

void main() {
  const baseUrl = 'https://api.example.com';
  const projectId = 'prj_srv_1';
  const issuer = '$baseUrl/v1/projects/$projectId';

  group('AnonSessionServer', () {
    late TestEcKeyPair ecKey;

    setUpAll(() {
      ecKey = generateTestEcKeyPair(kid: 'srv-ec-1');
    });

    String makeGuestJwt({String sub = 'prn_guest_1', int exp = 2000}) {
      return ecKey.signJwt(<String, Object?>{
        'iss': issuer,
        'sub': sub,
        'aud': projectId,
        'iat': 1000,
        'exp': exp,
        'jti': 'tok_srv_1',
        'anon': true,
        'sid': 'rfs_srv_1',
        'ctx': <String, Object?>{'locale': 'en'},
      });
    }

    test(
        'verifyToken, verifyHeaders, resolve, link cache, stale fallback, and prn_ fast-path',
        () async {
      var currentTime = DateTime.fromMillisecondsSinceEpoch(1500 * 1000);
      var resolveCalls = 0;
      var failResolve = false;

      final mock = MockClient((request) async {
        if (request.url.path ==
            '/v1/projects/$projectId/.well-known/jwks.json') {
          return http.Response(
            jsonEncode(<String, Object?>{
              'keys': <JsonObject>[ecKey.jwk.toJson()],
            }),
            200,
          );
        }
        if (request.url.path == '/v1/principals/resolve') {
          resolveCalls++;
          if (failResolve) {
            return http.Response('error', 503);
          }
          final body = jsonDecode(request.body) as Map<String, Object?>;
          if (body['provider_user_id'] == 'usr_linked') {
            return http.Response(
              jsonEncode(<String, Object?>{
                'found': true,
                'principal_id': 'prn_linked_1',
                'external_id_synced': false,
              }),
              200,
            );
          }
          return http.Response(
            jsonEncode(<String, Object?>{
              'found': false,
              'principal_id': null,
              'external_id_synced': false,
            }),
            200,
          );
        }
        return http.Response('not found', 404);
      });

      final server = AnonSessionServer(
        baseUrl: baseUrl,
        projectId: projectId,
        secretKey: 'sk_test',
        httpClient: mock,
        now: () => currentTime,
      );

      final guestJwt = makeGuestJwt();
      final guestHeaders = <String, Object?>{
        'Authorization': 'Bearer $guestJwt'
      };

      // 1. Standalone anonymous resolution
      final anonActor = await server.resolveHeaders(guestHeaders);
      expect(anonActor, isA<AnonymousSession>());
      expect(anonActor!.principalId, 'prn_guest_1');
      expect(anonActor.isAnonymous, isTrue);

      // Missing/invalid token returns null
      expect(
        await server.verifyHeaders(
            <String, Object?>{'Authorization': 'Bearer invalid'}),
        isNull,
      );

      // 2. Authenticated user with prn_ externalId skips /v1/principals/resolve completely
      final fastPath = await server.resolve(
        headers: guestHeaders,
        authenticatedUser: const AuthenticatedUserInput(
          provider: 'workos',
          userId: 'usr_fast',
          externalId: 'prn_external_fast',
        ),
      );
      expect(fastPath, isA<AuthenticatedSession>());
      final fastAuth = fastPath! as AuthenticatedSession;
      expect(fastAuth.principalId, 'prn_external_fast');
      expect(fastAuth.principalLinked, isTrue);
      expect(resolveCalls, 0);

      // 3. Authenticated user without prn_ externalId resolves and caches for 60s
      final linked1 = await server.resolveHeaders(
        guestHeaders,
        authenticatedUser: const AuthenticatedUserInput(
          provider: 'workos',
          userId: 'usr_linked',
          externalId: 'legacy_non_prn_id',
        ),
      );
      final linked1Auth = linked1! as AuthenticatedSession;
      expect(linked1Auth.principalId, 'prn_linked_1');
      expect(linked1Auth.principalLinked, isTrue);
      expect(resolveCalls, 1);

      // Within 60s: served from cache
      currentTime = currentTime.add(const Duration(seconds: 30));
      final linked2 = await server.resolveHeaders(
        guestHeaders,
        authenticatedUser: const AuthenticatedUserInput(
          provider: 'workos',
          userId: 'usr_linked',
        ),
      );
      expect(linked2!.principalId, 'prn_linked_1');
      expect(resolveCalls, 1);

      // Past 60s with upstream error: falls back to stale cached principal
      failResolve = true;
      currentTime = currentTime.add(const Duration(seconds: 40));
      final linkedStale = await server.resolveHeaders(
        guestHeaders,
        authenticatedUser: const AuthenticatedUserInput(
          provider: 'workos',
          userId: 'usr_linked',
        ),
      );
      expect(linkedStale!.principalId, 'prn_linked_1');
      expect(resolveCalls, 2);

      // 4. Unlinked user falls back to provider userId with principalLinked == false
      failResolve = false;
      final unlinked = await server.resolve(
        authenticatedUser: const AuthenticatedUserInput(
          provider: 'clerk',
          userId: 'usr_brand_new',
        ),
      );
      final unlinkedAuth = unlinked! as AuthenticatedSession;
      expect(unlinkedAuth.principalId, 'usr_brand_new');
      expect(unlinkedAuth.principalLinked, isFalse);
    });

    test(
        'startRedirectClaim and claim NEVER forward arbitrary incoming Cookie headers',
        () async {
      final seenCookieHeaders = <String?>[];
      final seenBodies = <Map<String, Object?>>[];

      final mock = MockClient((request) async {
        seenCookieHeaders.add(request.headers['cookie']);
        seenBodies.add(jsonDecode(request.body) as Map<String, Object?>);

        if (request.url.path == '/v1/claims/redirect') {
          return http.Response(
            jsonEncode(<String, Object?>{
              'ticket_id': 'clm_r1',
              'state': 'st_opaque_1',
              'expires_at': 2500,
            }),
            200,
          );
        }
        return http.Response(
          jsonEncode(<String, Object?>{
            'outcome': 'promoted',
            'principal_id': 'prn_1',
            'merged_from_principal_id': null,
            'provider': 'workos',
            'provider_user_id': 'usr_1',
            'context_json': '{"theme":"dark"}',
            'should_write_external_id': true,
            'idempotent_replay': false,
          }),
          200,
          headers: <String, String>{
            'set-cookie': 'as_refresh=; Max-Age=0; Path=/',
          },
        );
      });

      final server = AnonSessionServer(
        baseUrl: baseUrl,
        projectId: projectId,
        secretKey: 'sk_test',
        httpClient: mock,
      );

      final incomingHeaders = <String, Object?>{
        'Cookie': 'app_session=TOP_SECRET; as_refresh=asr_cookie_val; csrf=xyz',
      };

      final started = await server.startRedirectClaim(headers: incomingHeaders);
      expect(started.state, 'st_opaque_1');

      final claimed = await server.claim(
        headers: incomingHeaders,
        provider: 'workos',
        userId: 'usr_1',
        state: started.state,
      );
      expect(claimed.outcome, ClaimOutcomeKind.promoted);
      expect(claimed.context['theme'], 'dark');
      expect(claimed.clearCookieHeader, contains('Max-Age=0'));

      // Never forwarded Cookie header to AnonSession API
      expect(seenCookieHeaders, <String?>[null, null]);
      // Extracted ONLY as_refresh into JSON body refresh_token
      expect(seenBodies[0]['refresh_token'], 'asr_cookie_val');
      expect(seenBodies[1]['mode'], 'redirect');
      expect(seenBodies[1]['state'], 'st_opaque_1');
      expect(seenBodies[1]['refresh_token'], 'asr_cookie_val');
    });

    test(
        'claim supports all 4 modes, canSendVerifiedEmail guard, and promote/merge replay hooks',
        () async {
      final recordedBodies = <Map<String, Object?>>[];
      var callNum = 0;

      final mock = MockClient((request) async {
        callNum++;
        final body = jsonDecode(request.body) as Map<String, Object?>;
        recordedBodies.add(body);

        if (callNum == 1) {
          // Embedded claim -> promoted
          return http.Response(
            jsonEncode(<String, Object?>{
              'outcome': 'promoted',
              'principal_id': 'prn_emb',
              'merged_from_principal_id': null,
              'provider': 'clerk',
              'provider_user_id': 'usr_emb',
              'context_json': '{}',
              'should_write_external_id': true,
              'idempotent_replay': false,
            }),
            200,
          );
        }
        if (callNum == 2) {
          // Handoff claim -> merged
          return http.Response(
            jsonEncode(<String, Object?>{
              'outcome': 'merged',
              'principal_id': 'prn_target',
              'merged_from_principal_id': 'prn_guest_h',
              'provider': 'workos',
              'provider_user_id': 'usr_h',
              'context_json': '{"src":"cli"}',
              'should_write_external_id': false,
              'idempotent_replay': false,
            }),
            200,
          );
        }
        if (callNum == 3) {
          // Deferred claim with unverified email (idempotent replay)
          return http.Response(
            jsonEncode(<String, Object?>{
              'outcome': 'merged',
              'principal_id': 'prn_target',
              'merged_from_principal_id': 'prn_guest_d',
              'provider': 'workos',
              'provider_user_id': 'usr_d',
              'context_json': '{}',
              'should_write_external_id': false,
              'idempotent_replay': true,
            }),
            200,
          );
        }
        // Deferred claim with verified email
        return http.Response(
          jsonEncode(<String, Object?>{
            'outcome': 'promoted',
            'principal_id': 'prn_def',
            'merged_from_principal_id': null,
            'provider': 'workos',
            'provider_user_id': 'usr_d2',
            'context_json': '{}',
            'should_write_external_id': true,
            'idempotent_replay': true,
          }),
          200,
        );
      });

      var promoteCount = 0;
      var mergeCount = 0;
      final server = AnonSessionServer(
        baseUrl: baseUrl,
        projectId: projectId,
        secretKey: 'sk_test',
        httpClient: mock,
        onPromote: (_) => promoteCount++,
        onMerge: (_) => mergeCount++,
      );

      // Flow B: embedded
      await server.claim(
        provider: 'clerk',
        userId: 'usr_emb',
        refreshToken: 'asr_emb_1',
      );
      expect(recordedBodies[0]['mode'], 'embedded');
      expect(recordedBodies[0]['refresh_token'], 'asr_emb_1');
      expect(promoteCount, 1);

      // Flow C: handoff
      await server.claim(
        provider: 'workos',
        userId: 'usr_h',
        claimCode: 'WXYZ-9999',
      );
      expect(recordedBodies[1]['mode'], 'handoff');
      expect(recordedBodies[1]['claim_code'], 'WXYZ-9999');
      expect(mergeCount, 1);

      // Flow D: deferred with emailVerified: false -> MUST NOT send verified_email
      await server.claim(
        provider: 'workos',
        userId: 'usr_d',
        deferredToken: 'dct_1',
        email: 'unverified@example.com',
        emailVerified: false,
      );
      expect(recordedBodies[2]['mode'], 'deferred');
      expect(recordedBodies[2].containsKey('verified_email'), isFalse);
      // Replay recovery: onMerge runs on idempotent replay by default
      expect(mergeCount, 2);

      // Flow D: deferred with emailVerified: true -> sends verified_email
      await server.claim(
        provider: 'workos',
        userId: 'usr_d2',
        deferredToken: 'dct_2',
        email: 'verified@example.com',
        emailVerified: true,
      );
      expect(recordedBodies[3]['verified_email'], 'verified@example.com');
      expect(promoteCount, 2);

      // Verify runHooksOnReplay: false skips hooks on replay
      var skippedCount = 0;
      final skipReplayServer = AnonSessionServer(
        baseUrl: baseUrl,
        projectId: projectId,
        secretKey: 'sk_test',
        httpClient: mock,
        runHooksOnReplay: false,
        onPromote: (_) => skippedCount++,
      );
      await skipReplayServer.claim(
        provider: 'workos',
        userId: 'usr_d2',
        deferredToken: 'dct_3',
      );
      expect(skippedCount, 0);
    });

    test(
        'mintSession, updateContext, getPrincipal, revokePrincipal, createDeferredClaim, and webhooks',
        () async {
      final mock = MockClient((request) async {
        if (request.url.path == '/v1/sessions') {
          return http.Response(
            jsonEncode(<String, Object?>{
              'principal_id': 'prn_m1',
              'access_token': 'jwt_m1',
              'refresh_token': 'asr_m1',
              'token_type': 'Bearer',
              'expires_in': 900,
              'expires_at': 2000,
              'alg': 'ES256',
              'deduped': true,
            }),
            200,
            headers: <String, String>{
              'set-cookie': 'as_refresh=asr_m1; HttpOnly',
            },
          );
        }
        if (request.url.path == '/v1/principals/prn_m1/context' ||
            request.url.path == '/v1/principals/prn_m1') {
          return http.Response(
            jsonEncode(<String, Object?>{
              'id': 'prn_m1',
              'project_id': projectId,
              'status': 'active',
              'merged_into_id': null,
              'context_json': '{"role":"guest"}',
              'created_at': 1000,
              'last_seen_at': 1100,
              'expires_at': 5000,
              'claimed_at': null,
            }),
            200,
          );
        }
        if (request.url.path == '/v1/principals/prn_m1/revoke') {
          return http.Response('{}', 200);
        }
        if (request.url.path == '/v1/claims/deferred') {
          return http.Response(
            jsonEncode(<String, Object?>{
              'ticket_id': 'clm_d1',
              'deferred_token': 'dct_tok_1',
              'expires_at': 9999,
            }),
            200,
          );
        }
        return http.Response('not found', 404);
      });

      final server = AnonSessionServer(
        baseUrl: baseUrl,
        projectId: projectId,
        secretKey: 'sk_test',
        webhookSecret: 'whsec_srv',
        httpClient: mock,
      );

      final minted = await server.mintSession(
        context: <String, Object?>{'role': 'guest'},
        dedupeKey: 'twitch:123',
      );
      expect(minted.session.principalId, 'prn_m1');
      expect(minted.session.deduped, isTrue);
      expect(minted.setCookie, contains('as_refresh=asr_m1'));

      final updated = await server.updateContext(
        'prn_m1',
        <String, Object?>{'role': 'guest'},
      );
      expect(updated.id, 'prn_m1');

      final fetched = await server.getPrincipal('prn_m1');
      expect(fetched.status, PrincipalStatus.active);

      await server.revokePrincipal('prn_m1');

      final deferred = await server.createDeferredClaim(
        'prn_m1',
        ttlSeconds: 3600,
        expectedEmail: 'ada@example.com',
      );
      expect(deferred.deferredToken, 'dct_tok_1');

      const now = 1700000000;
      const body = '{"principal_ids":["prn_old"]}';
      final headers = <String, Object?>{
        'X-AnonSession-Signature': signTestWebhook(
          secret: 'whsec_srv',
          timestamp: now,
          rawBody: body,
        ),
        'X-AnonSession-Event': 'principal.expired',
      };

      final verified = server.verifyWebhook(
        headers: headers,
        rawBody: body,
        nowSeconds: now,
      );
      expect(verified, isA<PrincipalExpiredWebhookEvent>());

      var handled = false;
      await server.handleWebhook(
        headers: headers,
        rawBody: body,
        nowSeconds: now,
        handlers: WebhookHandlers(
          onExpired: (ev) {
            handled = true;
            expect(ev.principalIds, <String>['prn_old']);
          },
        ),
      );
      expect(handled, isTrue);
    });

    test('mintSession and getPrincipal preserve sessionType', () async {
      final seenBodies = <Map<String, Object?>>[];
      final mock = MockClient((request) async {
        if (request.url.path == '/v1/sessions') {
          final body = jsonDecode(request.body) as Map<String, Object?>;
          seenBodies.add(body);
          return http.Response(
            jsonEncode(<String, Object?>{
              'principal_id': 'prn_st_srv',
              'access_token': 'jwt_st_srv',
              'refresh_token': 'asr_st_srv',
              'token_type': 'Bearer',
              'expires_in': 900,
              'expires_at': 2000,
              'alg': 'ES256',
              'deduped': false,
              'session_type': body['session_type'],
            }),
            200,
          );
        }
        if (request.url.path == '/v1/principals/prn_st_srv') {
          return http.Response(
            jsonEncode(<String, Object?>{
              'id': 'prn_st_srv',
              'project_id': projectId,
              'status': 'active',
              'merged_into_id': null,
              'context_json': '{}',
              'created_at': 1000,
              'last_seen_at': 1100,
              'expires_at': 5000,
              'claimed_at': null,
              'session_type': 'agent',
            }),
            200,
          );
        }
        return http.Response('not found', 404);
      });

      final server = AnonSessionServer(
        baseUrl: baseUrl,
        projectId: projectId,
        secretKey: 'sk_test',
        httpClient: mock,
      );

      final minted = await server.mintSession(sessionType: SessionType.human);
      expect(minted.session.sessionType, SessionType.human);

      final mintedUnset = await server.mintSession();
      expect(mintedUnset.session.sessionType, isNull);

      final info = await server.getPrincipal('prn_st_srv');
      expect(info.sessionType, SessionType.agent);

      expect(seenBodies[0]['session_type'], 'human');
      expect(seenBodies[1].containsKey('session_type'), isFalse);
    });
  });
}
