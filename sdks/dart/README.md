# AnonSession Dart & Flutter SDK

**Non-invasive anonymous sessions and progressive account upgrades for Flutter (iOS, Android, Web, macOS, Linux, Windows) and Dart backends (Shelf, Dart Frog, CLI).**

- Pure Dart with **zero `dart:io` dependencies** — compiles cleanly across Flutter mobile, desktop, Web/Wasm, and Dart server runtimes.
- Verifies anonymous JWTs locally with zero network hops using pure-Dart `ES256` (P-256) and `RS256` via `pointycastle`, plus RFC 9964 Post-Quantum `ML-DSA-44` / `ML-DSA-65` support via pluggable `verifyAlgorithm` callbacks.
- Keeps your existing auth stack (Firebase Auth, Supabase, Clerk, WorkOS, Auth0, custom JWT/sessions, or zero auth at all).

## Install

Requires Dart `>=3.4.0 <4.0.0`.

```yaml
dependencies:
  anonsession: ^0.3.3
```

Entry points:

- `package:anonsession/anonsession.dart` — full SDK (client, server, JWKS, policy, PoW, webhooks).
- `package:anonsession/client.dart` — Flutter / mobile / web / CLI client only.
- `package:anonsession/server.dart` — Shelf / Dart Frog / Dart backend server only.

## Flutter & Dart Client Quickstart

```dart
import 'package:anonsession/client.dart';

Future<void> main() async {
  final client = AnonSessionClient(
    publishableKey: 'pk_live_...',
    // Plug in flutter_secure_storage or shared_preferences via SessionStorage
    storage: MemorySessionStorage(),
  );

  // Coalesces concurrent calls, solves Proof-of-Work automatically if required,
  // and preserves visitor identities across transient 5xx/429/network errors.
  final session = await client.ensureSession();
  print('Anonymous principal: ${session.principalId}');

  // Cross-context PKCE handoff for mobile/desktop/CLI upgrades
  final handoff = await client.startHandoff();
  print('Claim at https://yourapp.com/claim?code=${handoff.claimCode}');

  final outcome = await client.waitForHandoff(handoff);
  if (outcome != null) {
    print('Claimed into ${outcome.principalId} (${outcome.outcome.wireValue})');
  }

  client.close();
}
```

## Dart Server Quickstart (Shelf / Dart Frog)

`baseUrl` defaults to `https://api.anonsession.com`.

```dart
import 'package:anonsession/server.dart';

final anon = AnonSessionServer(
  projectId: 'prj_...',
  secretKey: 'sk_...',
  webhookSecret: 'whsec_...',
  onMerge: (event) async {
    // Re-parent rows from event.fromPrincipalId -> event.toPrincipalId
  },
);

Future<void> handleRequest(Map<String, Object?> headers) async {
  // 1. Standalone anonymous verification (zero hops after JWKS cache fill)
  final guest = await anon.verifyHeaders(headers);
  if (guest != null) {
    print('Guest principal: ${guest.principalId}');
  }

  // 2. Unified resolution with your existing auth system
  final actor = await anon.resolveHeaders(
    headers,
    authenticatedUser: const AuthenticatedUserInput(
      provider: 'workos',
      userId: 'user_123',
      externalId: null, // skips /v1/principals/resolve when prefixed with prn_
      email: 'ada@example.com',
      emailVerified: true,
    ),
  );

  switch (actor) {
    case AuthenticatedSession(:final principalId, :final principalLinked):
      print('Authenticated $principalId (linked=$principalLinked)');
    case AnonymousSession(:final principalId):
      print('Anonymous $principalId');
    case null:
      print('Unauthenticated');
  }
}
```

### Claiming Across All Four Flows

```dart
// Flow A (redirect): pass `state`
// Flow B (embedded): omit state/claimCode/deferredToken (uses as_refresh cookie or refreshToken)
// Flow C (handoff):  pass `claimCode`
// Flow D (deferred): pass `deferredToken` + `email` + `emailVerified`
final result = await anon.claim(
  headers: incomingHeaders,
  provider: 'workos',
  userId: 'user_123',
  email: 'ada@example.com',
  emailVerified: true,
  state: oauthState,
);
```

### Webhooks

```dart
await anon.handleWebhook(
  headers: requestHeaders,
  rawBody: rawRequestBody,
  handlers: WebhookHandlers(
    onPromoted: (event) async {
      print('Promoted ${event.principalId}');
    },
    onMerged: (event) async {
      print('Merge ${event.mergedFromPrincipalId} -> ${event.principalId}');
    },
    onExpired: (event) async {
      print('Expired principals: ${event.principalIds}');
    },
  ),
);
```

## Development

```sh
dart pub get
dart format --output=none --set-exit-if-changed .
dart analyze --fatal-infos
dart test
```

## License

MIT — see [LICENSE](LICENSE).
