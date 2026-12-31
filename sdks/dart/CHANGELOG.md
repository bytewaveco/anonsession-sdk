## 0.3.3

- Keep cookie-mode refresh tokens only after the request that set them is still current, and read only the `as_refresh` cookie from responses.
- Clear local session state before the network call in `revoke`, so a request in flight cannot restore a revoked session.
- Remove a stored refresh token when `hydrate` switches to a different guest without one.
- Join a JWKS refresh that is already running when several callers verify a newly rotated key.

## 0.3.2

- Initial release of the official AnonSession Dart & Flutter SDK (`anonsession`).
- Cross-platform pure-Dart implementation with zero `dart:io` dependencies, compatible with Flutter (iOS, Android, Web, macOS, Linux, Windows) and Dart server runtimes (Shelf, Dart Frog, CLI).
- Pure-Dart `ES256` (P-256) and `RS256` local JWKS JWT verification via `pointycastle`, plus RFC 9964 `ML-DSA-44` / `ML-DSA-65` support via pluggable `verifyAlgorithm` callbacks.
- Single-flight JWKS caching with bounded stale fallback, failure backoff, and concurrent `kid`-miss coalescing.
- Full `AnonSessionClient` with single-flight `ensureSession`, generation-guarded `reset`/`revoke`/`hydrate`/`pollHandoff`, automatic SHA-256 Proof-of-Work solving, Cloudflare Turnstile hook, `mintEndpoint`, and isolated per-client cookie jars.
- Full `AnonSessionServer` with local JWT verification, unified `resolve`/`resolveHeaders`, 60-second link cache with stale fallback, all four atomic claim flows (`redirect`, `embedded`, `handoff`, `deferred`), promote/merge hooks with replay recovery, and constant-time HMAC-SHA256 webhook verification.
