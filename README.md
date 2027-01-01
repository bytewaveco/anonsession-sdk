# AnonSession SDKs

Give a guest or AI agent a stable `prn_...` ID and keep their work when they sign in.
AnonSession promotes that ID for a new account or merges it into an existing account.
Your app can verify guest JWTs locally once it has cached the project signing keys.

**Sign-in is backend-asserted.** AnonSession runs alongside WorkOS, Clerk, Auth0, OIDC,
or your own authentication system. It never proxies or replaces your identity provider.
Your backend verifies the sign-in and supplies the provider and user ID. Keep project
secret keys and webhook secrets on the server.

**Release status.** The `0.3.x` line is pre-1.0. APIs can change between releases.
Pin the package version you test, review changes before upgrading, and check the
language README for supported helpers. This branch can include features ahead of a
published package.

[Docs](https://anonsession.com/docs/) · [SDKs](#sdks) · [Claim flows](#claim-flows) · [Auth providers](#auth-providers) · [Development](#development) · [Report a vulnerability](SECURITY.md) · [Security overview](https://anonsession.com/security/)

---

## SDKs

| Language | Package | Install | Directory | Highlights |
| :------- | :------ | :------ | :-------- | :--------- |
| **TypeScript / JavaScript** | [`anonsession`](https://www.npmjs.com/package/anonsession) | `npm install anonsession` | [`sdks/typescript`](sdks/typescript/README.md) | Zero runtime deps, browser/extension/agent client + server, Node 24.7+ native ML-DSA, Pudding formal proofs |
| **Python** | [`anonsession`](https://pypi.org/project/anonsession/) | `pip install anonsession` | [`sdks/python`](sdks/python/README.md) | Sync & async client/server (FastAPI, Django, Flask, AI agents), PEP 561 typed, native ML-DSA via `cryptography` |
| **Rust** | [`anonsession`](https://crates.io/crates/anonsession) | `cargo add anonsession` | [`sdks/rust`](sdks/rust/README.md) | Async Tokio/`http::HeaderMap` server & client (Axum, Actix, CLIs), pure-Rust FIPS 204 ML-DSA (no OpenSSL build dep), Rust 1.88+ |
| **Go** | `github.com/bytewaveco/anonsession-sdk/sdks/go` | `go get github.com/bytewaveco/anonsession-sdk/sdks/go` | [`sdks/go`](sdks/go/README.md) | `net/http` server & client, pure-Go FIPS 204 ML-DSA via `cloudflare/circl`, race-tested single-flight JWKS & refresh |
| **Ruby** | `anonsession` | `gem install anonsession` | [`sdks/ruby`](sdks/ruby/README.md) | Zero runtime gem deps, Rails/Rack/Sinatra header helpers, OpenSSL 3+ ES256/RS256 & OpenSSL 3.5+ ML-DSA, Ruby 3.1+ |
| **Java** | `com.anonsession:anonsession` | Maven / Gradle | [`sdks/java`](sdks/java/README.md) | Java 17+ `java.net.http.HttpClient`, pure-Java FIPS 204 ML-DSA via Bouncy Castle, full `-Xdoclint:all` Javadoc |
| **Kotlin** | `com.anonsession:anonsession-kotlin` | Gradle / Maven | [`sdks/kotlin`](sdks/kotlin/README.md) | Idiomatic `suspend` coroutines for Ktor/Spring/Android, `kotlinx.serialization`, pure-JVM FIPS 204 ML-DSA, Dokka docs |
| **C# / .NET** | `AnonSession` | `dotnet add package AnonSession` | [`sdks/dotnet`](sdks/dotnet/README.md) | .NET 8+ `async`/`await`, ASP.NET Core / worker / CLI ready, pure-.NET FIPS 204 ML-DSA via Bouncy Castle, full XML docs |
| **PHP** | `anonsession/anonsession` | `composer require anonsession/anonsession` | [`sdks/php`](sdks/php/README.md) | PHP 8.2+ `strict_types=1`, zero Composer runtime deps, PHPStan level 8 clean, `ext-openssl` ES256/RS256 & OpenSSL 3.5+ ML-DSA |
| **Swift** | [`AnonSession`](https://github.com/bytewaveco/anonsession-sdk-swift) | Swift Package Manager | [`sdks/swift`](sdks/swift/README.md) | Swift 6 strict concurrency (`actor` + `Sendable`), Apple platforms (iOS/macOS) + Linux server-side Swift via `swift-crypto` |
| **Elixir** | `anonsession` | `{:anonsession, "~> 0.3.2"}` | [`sdks/elixir`](sdks/elixir/README.md) | OTP GenServer JWKS & client, Phoenix/Plug-compatible headers (zero `:plug` dep), Erlang `:crypto` ES256/RS256 & OTP 28+ ML-DSA |
| **Dart / Flutter** | `anonsession` | `dart pub add anonsession` | [`sdks/dart`](sdks/dart/README.md) | 100% pure-Dart (zero `dart:io` imports), works on Flutter Web/iOS/Android/Desktop & Dart servers, `public_member_api_docs` enforced |
| **C++20** | `anonsession::anonsession` | CMake / vcpkg / Conan | [`sdks/cpp`](sdks/cpp/README.md) | Modern C++20, `-Wall -Wextra -Wpedantic` clean, OpenSSL 3.0–4.x (native OpenSSL 3.5+/4.x ML-DSA) + injectable `HttpTransport` |

Every SDK implements the same wire protocol, local verification with cached JWKS (`ES256`, `RS256`, `ML-DSA-44`, `ML-DSA-65`),
automatic SHA-256 Proof-of-Work solver, PKCE human claim handoffs, all four claim ceremonies, and constant-time HMAC-SHA256 webhook verification.

---

## Quickstart

### TypeScript (`anonsession`)

```ts
import { createAnonSession } from 'anonsession/server'

export const anon = createAnonSession({
  projectId: process.env.ANONSESSION_PROJECT_ID!,
  secretKey: process.env.ANONSESSION_SECRET_KEY!,
  webhookSecret: process.env.ANONSESSION_WEBHOOK_SECRET,
})

const guest = await anon.verifyRequest(req)
```

[TypeScript 0.3.3](sdks/typescript/README.md) adds `createAnonSessionProxy` for same-origin
cookie sessions and `client.startHandoff({ expectedEmail })` for a specific recipient.
Supply verified provider email at completion. On the server, `exportPrincipals()`
includes each principal’s JSON `context` and `deletePrincipal(id)` erases one principal
and its sessions, tickets and links. Erase app-owned records separately.

### Python (`anonsession`)

```python
import os
from anonsession import create_async_anon_session

anon = create_async_anon_session(
    project_id=os.environ["ANONSESSION_PROJECT_ID"],
    secret_key=os.environ["ANONSESSION_SECRET_KEY"],
    webhook_secret=os.environ.get("ANONSESSION_WEBHOOK_SECRET"),
)

guest = await anon.verify_request(request.headers)
```

### Rust (`anonsession`)

```rust
use anonsession::{AnonSessionServer, AnonSessionServerOptions};

let anon = AnonSessionServer::new(AnonSessionServerOptions::new(
    std::env::var("ANONSESSION_PROJECT_ID")?,
    std::env::var("ANONSESSION_SECRET_KEY")?,
));

let guest = anon.verify_request(&headers).await;
```

### Go (`github.com/bytewaveco/anonsession-sdk/sdks/go`)

```go
anon := anonsession.NewServer(anonsession.ServerOptions{
	ProjectID:     os.Getenv("ANONSESSION_PROJECT_ID"),
	SecretKey:     os.Getenv("ANONSESSION_SECRET_KEY"),
	WebhookSecret: os.Getenv("ANONSESSION_WEBHOOK_SECRET"),
})

guest := anon.VerifyRequest(r)
```

See each language's directory under `sdks/<lang>/README.md` for full server, client, provider integration, claim, and webhook examples.

---

## Claim flows

| Flow         | When to use it                                      | How to call `claim()`                                                      |
| :----------- | :-------------------------------------------------- | :------------------------------------------------------------------------- |
| **Redirect** | Same-browser OAuth login (WorkOS, Auth0, OAuth 2.0) | `startRedirectClaim` / `start_redirect_claim` → `claim(..., { state })`    |
| **Embedded** | In-page modal signup (`Clerk <SignUp />`, modals)   | `claim(req, { provider, userId })`                                         |
| **Handoff**  | Extensions, mobile apps, CLIs, autonomous AI agents | `previewHandoff({ claimCode })` → user confirmation → `claim(null, { claimCode, provider, userId })` |
| **Deferred** | Async receipt email or SMS links days later         | `createDeferredClaim` / `create_deferred_claim` → `claim(..., { deferredToken })` |

Same-browser claims need the guest's `as_refresh` cookie or an explicit refresh token.
For a handoff, call `POST /v1/claims/handoff/preview` from your backend after sign-in.
Show the guest work to the user before they confirm. Preview leaves the code pending.

**Check the actor on every request.** A guest JWT can still be valid after promotion
for the rest of its lifetime (`access_ttl_seconds`, 10 minutes by default). The guest and
account share a principal ID. Require `actor.kind === 'authenticated'` for account access.

## Data portability

Use TypeScript's `anon.exportPrincipals({ state: 'all' })` or call
`GET /v1/principals/export` with a server key. Pass `next_cursor` back as `cursor` while
`has_more` is true. Retain each principal's `id`, `merged_into_id` and `identities` to
rebuild ownership and provider mappings outside AnonSession. See the
[TypeScript export loop](sdks/typescript/README.md#export-principal-mappings).

## Auth providers

Every SDK accepts any provider that gives you a stable user ID. AnonSession never calls the provider:
your backend verifies the sign-in, then passes a `provider` slug and `userId` to `claim()`.
See [sdks/typescript/README.md#auth-providers](sdks/typescript/README.md#auth-providers) for the full icon table and suggested slugs (`clerk`, `workos`, `auth0`, `better-auth`, `authjs`, `keycloak`, `supabase`, `firebase`, `cognito`, `entra`, `okta`, `stytch`, `descope`, `kinde`, `google`, `github`, `twitch`, `discord`, and more).

---

[OpenAPI 3.1](https://api.anonsession.com/openapi.json) · [llms.txt](https://api.anonsession.com/llms.txt) · [auth.md](https://api.anonsession.com/auth.md) · [Agent Card](https://api.anonsession.com/.well-known/agent-card.json)

## Development

Each SDK is self-contained under `sdks/<lang>/`:

- **TypeScript**: `cd sdks/typescript && bun install --frozen-lockfile && bun run check && bun run test && bun run prove`
- **Python**: `cd sdks/python && ruff check src tests && ruff format --check src tests && mypy src && pytest`
- **Rust**: `cd sdks/rust && cargo fmt --check && cargo clippy --all-targets -- -D warnings && RUSTDOCFLAGS="-D warnings" cargo doc --no-deps && cargo test`
- **Go**: `cd sdks/go && test -z "$(gofmt -l .)" && go vet ./... && go test -race -v ./...`
- **Ruby**: `cd sdks/ruby && bundle exec rubocop && bundle exec rake test && gem build anonsession.gemspec`
- **Java**: `cd sdks/java && mvn -B test javadoc:javadoc package`
- **Kotlin**: `cd sdks/kotlin && gradle --no-daemon check dokkaGenerate`
- **C# / .NET**: `cd sdks/dotnet && dotnet test --configuration Release && dotnet pack src/AnonSession/AnonSession.csproj --configuration Release --no-build`
- **PHP**: `cd sdks/php && composer install && vendor/bin/phpstan analyse && vendor/bin/php-cs-fixer fix --dry-run --diff && vendor/bin/phpunit`
- **Swift**: `cd sdks/swift && swift test -Xswiftc -strict-concurrency=complete`
- **Elixir**: `cd sdks/elixir && mix deps.get && mix format --check-formatted && mix compile --warnings-as-errors && mix docs && mix test`
- **Dart**: `cd sdks/dart && dart pub get && dart format --output=none --set-exit-if-changed . && dart analyze --fatal-infos && dart test`
- **C++20**: `cd sdks/cpp && cmake -S . -B build -DCMAKE_BUILD_TYPE=Release && cmake --build build --parallel && ctest --test-dir build --output-on-failure`

## CI and releases

GitHub Actions verifies all 13 SDKs on pull requests and pushes to `main`.
Maintainers can run [Release](https://github.com/bytewaveco/anonsession-sdk/actions/workflows/release.yml) from `main` with `dry-run` enabled by default. Bump the SDK's version first. Three registries need another step:

- **Elixir**: Hex.pm stages the release. Approve it in the Hex.pm dashboard within seven days.
- **Dart**: push the tag `sdks/dart/v<version>` from a maintainer checkout. pub.dev does not accept tags created by the workflow.
- **PHP** and **Swift**: Composer and Swift Package Manager need a repository per package. Run Release in [anonsession-sdk-php](https://github.com/bytewaveco/anonsession-sdk-php/actions/workflows/release.yml) or [anonsession-sdk-swift](https://github.com/bytewaveco/anonsession-sdk-swift/actions/workflows/release.yml). It copies the SDK from `main` here and tags it. Do not edit those repositories directly.

## License

All SDKs in this repository are available under the [MIT License](LICENSE).
