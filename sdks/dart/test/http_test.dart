import 'dart:convert';

import 'package:anonsession/anonsession.dart';
import 'package:http/http.dart' as http;
import 'package:http/testing.dart';
import 'package:test/test.dart';

void main() {
  group('AnonHttpClient and header helpers', () {
    test('stateless client never stores or attaches Set-Cookie across requests',
        () async {
      final seenCookies = <String?>[];
      final mock = MockClient((request) async {
        seenCookies.add(request.headers['cookie']);
        return http.Response(
          '{"ok":true}',
          200,
          headers: <String, String>{
            'set-cookie': 'as_refresh=secret_cookie_1; HttpOnly; Path=/',
          },
        );
      });

      final client = AnonHttpClient(
        baseUrl: 'https://api.example.com/',
        apiKey: 'sk_test',
        httpClient: mock,
        persistCookies: false,
      );

      await client
          .requestJson('POST', '/v1/sessions', body: <String, Object?>{});
      await client
          .requestJson('POST', '/v1/sessions', body: <String, Object?>{});

      expect(client.baseUrl, 'https://api.example.com');
      expect(client.refreshCookie, isNull);
      expect(seenCookies, <String?>[null, null]);
    });

    test(
        'parses only as_refresh from Set-Cookie without auto-persisting and supports explicit commit',
        () async {
      final seenByRequest = <String?>[];
      var call = 0;
      final mock = MockClient((request) async {
        seenByRequest.add(request.headers['cookie']);
        call++;
        if (call == 1) {
          return http.Response(
            '{"ok":true}',
            200,
            headers: <String, String>{
              'set-cookie':
                  'other=ignore; Path=/, as_refresh=tok_a; HttpOnly; Secure; Path=/',
            },
          );
        }
        if (call == 2) {
          return http.Response(
            '{"ok":true}',
            200,
            headers: <String, String>{
              'set-cookie': 'as_refresh=tok_b; HttpOnly; Path=/',
            },
          );
        }
        return http.Response(
          '{"ok":true}',
          200,
          headers: <String, String>{
            'set-cookie': 'as_refresh=; Max-Age=0; Path=/',
          },
        );
      });

      final clientA = AnonHttpClient(
        baseUrl: 'https://api.example.com',
        apiKey: 'pk_test',
        httpClient: mock,
        persistCookies: true,
      );
      final clientB = AnonHttpClient(
        baseUrl: 'https://api.example.com',
        apiKey: 'pk_test',
        httpClient: mock,
        persistCookies: true,
      );

      final resA = await clientA.requestJson('POST', '/v1/sessions');
      expect(resA.refreshCookie, 'tok_a');
      expect(resA.refreshCookieUpdate.kind, RefreshCookieUpdateKind.set);
      // requestJson must NOT auto-persist before caller generation check!
      expect(clientA.refreshCookie, isNull);
      expect(clientB.refreshCookie, isNull);

      clientA.applyRefreshCookieUpdate(resA.refreshCookieUpdate);
      expect(clientA.refreshCookie, 'tok_a');
      expect(clientB.refreshCookie, isNull);

      final resB = await clientB.requestJson('POST', '/v1/sessions');
      expect(resB.refreshCookie, 'tok_b');
      clientB.applyRefreshCookieUpdate(resB.refreshCookieUpdate);
      expect(clientB.refreshCookie, 'tok_b');
      expect(clientA.refreshCookie, 'tok_a');

      final resClear =
          await clientA.requestJson('POST', '/v1/sessions/refresh');
      expect(seenByRequest[2], 'as_refresh=tok_a');
      expect(
          resClear.refreshCookieUpdate.kind, RefreshCookieUpdateKind.cleared);
      clientA.applyRefreshCookieUpdate(resClear.refreshCookieUpdate);
      expect(clientA.refreshCookie, isNull);
    });

    test('parses nested error envelope, requestId, and retryAfter', () async {
      final mock = MockClient((_) async {
        return http.Response(
          jsonEncode(<String, Object?>{
            'error': <String, Object?>{
              'code': 'rate_limited',
              'message': 'Slow down',
            },
          }),
          429,
          headers: <String, String>{
            'x-request-id': 'req_abc123',
            'retry-after': '17',
          },
        );
      });

      final client = AnonHttpClient(
        baseUrl: 'https://api.example.com',
        apiKey: 'sk_test',
        httpClient: mock,
      );

      await expectLater(
        () => client.requestJson('POST', '/v1/sessions'),
        throwsA(
          isA<AnonSessionException>()
              .having((e) => e.status, 'status', 429)
              .having((e) => e.code, 'code', 'rate_limited')
              .having((e) => e.message, 'message', 'Slow down')
              .having((e) => e.requestId, 'requestId', 'req_abc123')
              .having((e) => e.retryAfter, 'retryAfter', 17),
        ),
      );
    });

    test(
        'extractCookieFromHeaders and extractBearerFromHeaders handle casing and lists',
        () {
      expect(
        extractCookieFromHeaders(<String, Object?>{
          'Cookie': 'other=1; as_refresh=asr_tok_1; theme=dark',
        }),
        'asr_tok_1',
      );
      expect(
        extractCookieFromHeaders(<String, Object?>{
          'cookie': <String>['foo=bar', 'as_refresh=asr_tok_2'],
        }),
        'asr_tok_2',
      );
      expect(
        extractCookieFromHeaders(<String, Object?>{'Cookie': 'other=1'}),
        isNull,
      );

      expect(
        extractBearerFromHeaders(<String, Object?>{
          'Authorization': 'Bearer jwt.token.here',
        }),
        'jwt.token.here',
      );
      expect(
        extractBearerFromHeaders(<String, Object?>{
          'authorization': 'bearer   jwt.two  ',
        }),
        'jwt.two',
      );
      expect(
        extractBearerFromHeaders(<String, Object?>{
          'Authorization': 'Basic dXNlcjpwYXNz',
        }),
        isNull,
      );
    });
  });
}
