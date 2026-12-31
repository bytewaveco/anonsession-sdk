import 'dart:convert';

import 'package:anonsession/anonsession.dart';
import 'package:test/test.dart';

import 'test_helpers.dart';

void main() {
  group('Webhooks', () {
    const secret = 'whsec_test_secret_123';
    const now = 1700000000;

    test('timingSafeEqualBytes compares equal and unequal inputs', () {
      expect(timingSafeEqualBytes(<int>[1, 2, 3], <int>[1, 2, 3]), isTrue);
      expect(timingSafeEqualBytes(<int>[1, 2, 3], <int>[1, 2, 4]), isFalse);
      expect(timingSafeEqualBytes(<int>[1, 2], <int>[1, 2, 3]), isFalse);
    });

    test('verifyWebhookSignature validates signature and ±300s replay window',
        () {
      const body = '{"hello":"world"}';
      final header = signTestWebhook(
        secret: secret,
        timestamp: now,
        rawBody: body,
      );

      expect(
        verifyWebhookSignature(
          secret: secret,
          header: header,
          rawBody: body,
          nowSeconds: now + 300,
        ),
        isTrue,
      );
      expect(
        verifyWebhookSignature(
          secret: secret,
          header: header
              .toUpperCase()
              .replaceFirst('T=', 't=')
              .replaceFirst('V1=', 'v1='),
          rawBody: body,
          nowSeconds: now - 300,
        ),
        isTrue,
      );
      expect(
        verifyWebhookSignature(
          secret: secret,
          header: header,
          rawBody: body,
          nowSeconds: now + 301,
        ),
        isFalse,
      );
      expect(
        verifyWebhookSignature(
          secret: secret,
          header: header,
          rawBody: body,
          nowSeconds: now - 301,
        ),
        isFalse,
      );
      expect(
        verifyWebhookSignature(
          secret: 'whsec_wrong',
          header: header,
          rawBody: body,
          nowSeconds: now,
        ),
        isFalse,
      );
      expect(
        verifyWebhookSignature(
          secret: secret,
          header: header,
          rawBody: '{"hello":"tampered"}',
          nowSeconds: now,
        ),
        isFalse,
      );
      expect(
        verifyWebhookSignature(
          secret: secret,
          header: 't=$now',
          rawBody: body,
          nowSeconds: now,
        ),
        isFalse,
      );
    });

    test('verifyWebhookRequest and handleWebhook dispatch all 3 event types',
        () async {
      final promotedBody = jsonEncode(<String, Object?>{
        'outcome': 'promoted',
        'principal_id': 'prn_1',
        'merged_from_principal_id': null,
        'provider': 'workos',
        'provider_user_id': 'usr_1',
        'context_json': '{"plan":"trial"}',
        'should_write_external_id': true,
        'idempotent_replay': false,
      });
      var promotedCalled = false;
      var catchAllCount = 0;

      final promotedEv = await handleWebhook(
        headers: <String, Object?>{
          'X-AnonSession-Signature': signTestWebhook(
            secret: secret,
            timestamp: now,
            rawBody: promotedBody,
          ),
          'X-AnonSession-Event': 'principal.promoted',
          'X-AnonSession-Delivery': 'evt_1',
        },
        rawBody: promotedBody,
        secret: secret,
        nowSeconds: now,
        handlers: WebhookHandlers(
          onPromoted: (ev) {
            promotedCalled = true;
            expect(ev.principalId, 'prn_1');
            expect(ev.provider, 'workos');
            expect(ev.userId, 'usr_1');
            expect(ev.context['plan'], 'trial');
            expect(ev.shouldWriteExternalId, isTrue);
            expect(ev.deliveryId, 'evt_1');
          },
          onEvent: (_) => catchAllCount++,
        ),
      );
      expect(promotedEv, isA<PrincipalPromotedWebhookEvent>());
      expect(promotedCalled, isTrue);

      final mergedBody = jsonEncode(<String, Object?>{
        'outcome': 'merged',
        'principal_id': 'prn_target',
        'merged_from_principal_id': 'prn_guest',
        'provider': 'clerk',
        'provider_user_id': 'usr_2',
        'context_json': '{"cart":3}',
      });
      var mergedCalled = false;
      final mergedEv = await handleWebhook(
        headers: <String, Object?>{
          'x-anonsession-signature': signTestWebhook(
            secret: secret,
            timestamp: now,
            rawBody: mergedBody,
          ),
          'x-anonsession-event': 'principal.merged',
          'x-anonsession-delivery': 'evt_2',
        },
        rawBody: mergedBody,
        secret: secret,
        nowSeconds: now,
        handlers: WebhookHandlers(
          onMerged: (ev) {
            mergedCalled = true;
            expect(ev.principalId, 'prn_target');
            expect(ev.mergedFromPrincipalId, 'prn_guest');
            expect(ev.context['cart'], 3);
          },
          onEvent: (_) => catchAllCount++,
        ),
      );
      expect(mergedEv, isA<PrincipalMergedWebhookEvent>());
      expect(mergedCalled, isTrue);

      final expiredBody = jsonEncode(<String, Object?>{
        'principal_ids': <String>['prn_a', 'prn_b'],
      });
      var expiredCalled = false;
      final expiredEv = await handleWebhook(
        headers: <String, Object?>{
          'X-AnonSession-Signature': signTestWebhook(
            secret: secret,
            timestamp: now,
            rawBody: expiredBody,
          ),
          'X-AnonSession-Event': 'principal.expired',
        },
        rawBody: expiredBody,
        secret: secret,
        nowSeconds: now,
        handlers: WebhookHandlers(
          onExpired: (ev) {
            expiredCalled = true;
            expect(ev.principalIds, <String>['prn_a', 'prn_b']);
          },
          onEvent: (_) => catchAllCount++,
        ),
      );
      expect(expiredEv, isA<PrincipalExpiredWebhookEvent>());
      expect(expiredCalled, isTrue);
      expect(catchAllCount, 3);
    });

    test('verifyWebhookRequest rejects invalid signature, payload, and event',
        () {
      expect(
        () => verifyWebhookRequest(
          headers: <String, Object?>{
            'X-AnonSession-Signature': 't=$now,v1=deadbeef',
            'X-AnonSession-Event': 'principal.expired',
          },
          rawBody: '{}',
          secret: secret,
          nowSeconds: now,
        ),
        throwsA(
          isA<AnonSessionException>()
              .having((e) => e.status, 'status', 401)
              .having((e) => e.code, 'code', 'invalid_webhook_signature'),
        ),
      );

      final unknownSig = signTestWebhook(
        secret: secret,
        timestamp: now,
        rawBody: '{}',
      );
      expect(
        () => verifyWebhookRequest(
          headers: <String, Object?>{
            'X-AnonSession-Signature': unknownSig,
            'X-AnonSession-Event': 'principal.unknown',
          },
          rawBody: '{}',
          secret: secret,
          nowSeconds: now,
        ),
        throwsA(
          isA<AnonSessionException>()
              .having((e) => e.status, 'status', 400)
              .having((e) => e.code, 'code', 'unknown_webhook_event'),
        ),
      );

      final badMerge = jsonEncode(<String, Object?>{
        'principal_id': 'prn_target',
        'provider': 'clerk',
        'provider_user_id': 'usr_2',
      });
      expect(
        () => verifyWebhookRequest(
          headers: <String, Object?>{
            'X-AnonSession-Signature': signTestWebhook(
              secret: secret,
              timestamp: now,
              rawBody: badMerge,
            ),
            'X-AnonSession-Event': 'principal.merged',
          },
          rawBody: badMerge,
          secret: secret,
          nowSeconds: now,
        ),
        throwsA(
          isA<AnonSessionException>()
              .having((e) => e.status, 'status', 400)
              .having((e) => e.code, 'code', 'invalid_webhook_payload'),
        ),
      );
    });
  });
}
