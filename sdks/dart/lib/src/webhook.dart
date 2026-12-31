/// Constant-time HMAC-SHA256 webhook signature verification and event dispatch.
library;

import 'dart:async';
import 'dart:convert';

import 'package:crypto/crypto.dart' as crypto;

import 'error.dart';
import 'http.dart';
import 'policy.dart';
import 'types.dart';

/// Optional typed event handler callbacks dispatched by [handleWebhook].
final class WebhookHandlers {
  /// Invoked when a new account adopts a guest principal
  /// (`principal.promoted`).
  final FutureOr<void> Function(PrincipalPromotedWebhookEvent event)?
      onPromoted;

  /// Invoked when a guest principal merges into an existing account
  /// (`principal.merged`).
  final FutureOr<void> Function(PrincipalMergedWebhookEvent event)? onMerged;

  /// Invoked when unclaimed anonymous principals expire (`principal.expired`).
  final FutureOr<void> Function(PrincipalExpiredWebhookEvent event)? onExpired;

  /// Catch-all callback invoked for every verified webhook event after any
  /// specific handler.
  final FutureOr<void> Function(AnonSessionWebhookEvent event)? onEvent;

  /// Creates a [WebhookHandlers] dispatch table.
  const WebhookHandlers({
    this.onPromoted,
    this.onMerged,
    this.onExpired,
    this.onEvent,
  });
}

/// Compares two byte slices in constant time with respect to their contents.
bool timingSafeEqualBytes(List<int> a, List<int> b) {
  if (a.length != b.length) {
    return false;
  }
  var diff = 0;
  for (var i = 0; i < a.length; i++) {
    diff |= (a[i] & 0xff) ^ (b[i] & 0xff);
  }
  return diff == 0;
}

/// Verifies an `X-AnonSession-Signature: t=<unix>,v1=<hex>` webhook header
/// using constant-time HMAC-SHA256 and a replay window (default: `±300s`).
///
/// The signed payload is `'$timestamp.$rawBody'` keyed with [secret].
bool verifyWebhookSignature({
  required String secret,
  required String header,
  required String rawBody,
  int toleranceSeconds = 300,
  int? nowSeconds,
}) {
  final now = nowSeconds ?? (DateTime.now().millisecondsSinceEpoch ~/ 1000);

  int? timestamp;
  String? sigHex;

  for (final part in header.split(',')) {
    final trimmed = part.trim();
    if (trimmed.startsWith('t=')) {
      final parsed = int.tryParse(trimmed.substring(2));
      if (parsed != null) {
        timestamp = parsed;
      }
    } else if (trimmed.startsWith('v1=')) {
      final value = trimmed.substring(3);
      if (value.isNotEmpty) {
        sigHex = value;
      }
    }
  }

  if (timestamp == null || sigHex == null) {
    return false;
  }
  if (!AnonSessionPolicy.isWebhookTimestampValid(
    timestamp,
    now,
    toleranceSeconds,
  )) {
    return false;
  }

  final hmac = crypto.Hmac(crypto.sha256, utf8.encode(secret));
  final digest = hmac.convert(utf8.encode('$timestamp.$rawBody'));
  final expectedHex = digest.toString();

  return timingSafeEqualBytes(
    utf8.encode(expectedHex),
    utf8.encode(sigHex.toLowerCase()),
  );
}

/// Verifies an incoming webhook's `X-AnonSession-Signature`,
/// `X-AnonSession-Event`, and `X-AnonSession-Delivery` headers and parses the
/// typed [AnonSessionWebhookEvent].
///
/// Throws [AnonSessionException] with status `401` on invalid/missing
/// signature or `400` on unknown/malformed event payloads.
AnonSessionWebhookEvent verifyWebhookRequest({
  required Map<String, Object?> headers,
  required String rawBody,
  required String secret,
  int toleranceSeconds = 300,
  int? nowSeconds,
}) {
  final signature =
      getHeaderCaseInsensitive(headers, 'x-anonsession-signature') ?? '';
  final eventTypeRaw =
      getHeaderCaseInsensitive(headers, 'x-anonsession-event') ?? '';
  final deliveryId =
      getHeaderCaseInsensitive(headers, 'x-anonsession-delivery');

  final valid = verifyWebhookSignature(
    secret: secret,
    header: signature,
    rawBody: rawBody,
    toleranceSeconds: toleranceSeconds,
    nowSeconds: nowSeconds,
  );
  if (!valid) {
    throw const AnonSessionException(
      401,
      'invalid_webhook_signature',
      'X-AnonSession-Signature verification failed',
    );
  }

  final Object? parsed;
  try {
    parsed = jsonDecode(rawBody);
  } catch (_) {
    throw const AnonSessionException(
      400,
      'invalid_webhook_payload',
      'Webhook body is not valid JSON',
    );
  }

  if (parsed is! Map<String, Object?>) {
    throw const AnonSessionException(
      400,
      'invalid_webhook_payload',
      'Webhook body must be a JSON object',
    );
  }

  final eventType = WebhookEventType.tryParse(eventTypeRaw);
  switch (eventType) {
    case WebhookEventType.principalExpired:
      final rawIds = parsed['principal_ids'];
      final ids = rawIds is List<Object?>
          ? List<String>.unmodifiable(rawIds.whereType<String>())
          : const <String>[];
      return PrincipalExpiredWebhookEvent(
        deliveryId: deliveryId,
        principalIds: ids,
      );

    case WebhookEventType.principalPromoted:
    case WebhookEventType.principalMerged:
      final principalId = parsed['principal_id'];
      final provider = parsed['provider'];
      final providerUserId = parsed['provider_user_id'];
      if (principalId is! String ||
          principalId.isEmpty ||
          provider is! String ||
          provider.isEmpty ||
          providerUserId is! String ||
          providerUserId.isEmpty) {
        throw AnonSessionException(
          400,
          'invalid_webhook_payload',
          'Malformed $eventTypeRaw webhook payload',
        );
      }

      final contextJson = parsed['context_json'] is String
          ? parsed['context_json']! as String
          : '{}';
      final mergedFromRaw = parsed['merged_from_principal_id'];
      final mergedFrom = mergedFromRaw is String && mergedFromRaw.isNotEmpty
          ? mergedFromRaw
          : null;
      final shouldWrite = parsed['should_write_external_id'] == true;
      final idempotentReplay = parsed['idempotent_replay'] == true;

      final outcomeKind = eventType == WebhookEventType.principalMerged
          ? ClaimOutcomeKind.merged
          : ClaimOutcomeKind.promoted;

      final rawOutcome = ClaimOutcome(
        outcome: outcomeKind,
        principalId: principalId,
        mergedFromPrincipalId: mergedFrom,
        provider: provider,
        providerUserId: providerUserId,
        contextJson: contextJson,
        shouldWriteExternalId: shouldWrite,
        idempotentReplay: idempotentReplay,
      );

      if (eventType == WebhookEventType.principalMerged) {
        if (mergedFrom == null) {
          throw const AnonSessionException(
            400,
            'invalid_webhook_payload',
            'principal.merged payload missing merged_from_principal_id',
          );
        }
        return PrincipalMergedWebhookEvent(
          deliveryId: deliveryId,
          principalId: principalId,
          mergedFromPrincipalId: mergedFrom,
          provider: provider,
          userId: providerUserId,
          context: parseContextJsonString(contextJson),
          raw: rawOutcome,
        );
      }

      return PrincipalPromotedWebhookEvent(
        deliveryId: deliveryId,
        principalId: principalId,
        provider: provider,
        userId: providerUserId,
        context: parseContextJsonString(contextJson),
        shouldWriteExternalId: shouldWrite,
        raw: rawOutcome,
      );

    case null:
      final label = eventTypeRaw.isEmpty ? '(missing)' : eventTypeRaw;
      throw AnonSessionException(
        400,
        'unknown_webhook_event',
        'Unsupported X-AnonSession-Event header: $label',
      );
  }
}

/// Verifies an incoming webhook request and dispatches it to matching
/// [handlers].
Future<AnonSessionWebhookEvent> handleWebhook({
  required Map<String, Object?> headers,
  required String rawBody,
  required String secret,
  WebhookHandlers handlers = const WebhookHandlers(),
  int toleranceSeconds = 300,
  int? nowSeconds,
}) async {
  final event = verifyWebhookRequest(
    headers: headers,
    rawBody: rawBody,
    secret: secret,
    toleranceSeconds: toleranceSeconds,
    nowSeconds: nowSeconds,
  );

  switch (event) {
    case PrincipalPromotedWebhookEvent():
      if (handlers.onPromoted != null) {
        await handlers.onPromoted!(event);
      }
    case PrincipalMergedWebhookEvent():
      if (handlers.onMerged != null) {
        await handlers.onMerged!(event);
      }
    case PrincipalExpiredWebhookEvent():
      if (handlers.onExpired != null) {
        await handlers.onExpired!(event);
      }
  }

  if (handlers.onEvent != null) {
    await handlers.onEvent!(event);
  }

  return event;
}
