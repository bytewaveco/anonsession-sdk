# AnonSession SDKs

**Non-invasive anonymous sessions and progressive account upgrades for any auth stack, or no auth at all.**
Keep Clerk, WorkOS AuthKit, Auth0, Better Auth, Auth.js, Supabase, Firebase, Cognito, Okta, custom OAuth, or zero auth.
AnonSession gives human visitors and autonomous AI agents a stable `prn_...` identity in one request,
verifies it locally with zero network hops (`ES256`, `RS256`, and Post-Quantum `ML-DSA-44` / `ML-DSA-65`),
and atomically promotes or merges it when they sign in.

[Docs](https://anonsession.com/docs/) · [SDKs](#sdks) · [Claim flows](#claim-flows) · [Auth providers](#auth-providers) · [Development](#development)

---

## SDKs

| Language | Package | Install | Directory | Highlights |
| :------- | :------ | :------ | :-------- | :--------- |
| **TypeScript / JavaScript** | [`anonsession`](https://www.npmjs.com/package/anonsession) | `npm install anonsession` | [`sdks/typescript`](sdks/typescript/README.md) | Zero runtime deps, browser/extension/agent client + server, Node 24.7+ native ML-DSA, Pudding formal proofs |
| **Python** | `anonsession` | `pip install anonsession` | [`sdks/python`](sdks/python/README.md) | Sync & async client/server (FastAPI, Django, Flask, AI agents), PEP 561 typed, native ML-DSA via `cryptography` |
| **Rust** | `anonsession` | `cargo add anonsession` | [`sdks/rust`](sdks/rust/README.md) | Async Tokio/`http::HeaderMap` server & client (Axum, Actix, CLIs), pure-Rust FIPS 204 ML-DSA (no OpenSSL build dep), Rust 1.88+ |

Every SDK implements the same wire protocol, local zero-hop JWKS verifier (`ES256`, `RS256`, `ML-DSA-44`, `ML-DSA-65`),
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

See [sdks/typescript/README.md](sdks/typescript/README.md) for Clerk, WorkOS, Twitch, browser/agent client, and webhook examples.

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

See [sdks/python/README.md](sdks/python/README.md) for FastAPI, Django/Flask sync usage, clients, and webhook examples.

### Rust (`anonsession`)

```rust
use anonsession::{AnonSessionServer, AnonSessionServerOptions};

let anon = AnonSessionServer::new(AnonSessionServerOptions::new(
    std::env::var("ANONSESSION_PROJECT_ID")?,
    std::env::var("ANONSESSION_SECRET_KEY")?,
));

let guest = anon.verify_request(&headers).await;
```

See [sdks/rust/README.md](sdks/rust/README.md) for Axum, WorkOS/Clerk integration, CLI/agent handoffs, and webhook examples.

---

## Claim flows

| Flow         | When to use it                                      | How to call `claim()`                                                      |
| :----------- | :-------------------------------------------------- | :------------------------------------------------------------------------- |
| **Redirect** | Same-browser OAuth login (WorkOS, Auth0, OAuth 2.0) | `startRedirectClaim` / `start_redirect_claim` → `claim(..., { state })`    |
| **Embedded** | In-page modal signup (`Clerk <SignUp />`, modals)   | `claim(req, { provider, userId })`                                         |
| **Handoff**  | Extensions, mobile apps, CLIs, autonomous AI agents | `claim(null, { claimCode, provider, userId })`                             |
| **Deferred** | Async receipt email or SMS links days later         | `createDeferredClaim` / `create_deferred_claim` → `claim(..., { deferredToken })` |

## Auth providers

Every SDK accepts any provider that gives you a stable user ID. AnonSession never calls the provider:
your backend verifies the sign-in, then passes a `provider` slug and `userId` to `claim()`.
See [sdks/typescript/README.md#auth-providers](sdks/typescript/README.md#auth-providers) for the full icon table and suggested slugs (`clerk`, `workos`, `auth0`, `better-auth`, `authjs`, `keycloak`, `supabase`, `firebase`, `cognito`, `entra`, `okta`, `stytch`, `descope`, `kinde`, `google`, `github`, `twitch`, `discord`, and more).

---

[OpenAPI 3.1](https://api.anonsession.com/openapi.json) · [llms.txt](https://api.anonsession.com/llms.txt) · [auth.md](https://api.anonsession.com/auth.md) · [Agent Card](https://api.anonsession.com/.well-known/agent-card.json)

## Development

### TypeScript

```sh
cd sdks/typescript
bun install --frozen-lockfile
bun run check
bun run test
bun run prove
```

### Python

```sh
cd sdks/python
python3 -m venv .venv
.venv/bin/pip install -e ".[dev]"
.venv/bin/ruff check src tests
.venv/bin/ruff format --check src tests
.venv/bin/mypy src
.venv/bin/pytest
```

### Rust

```sh
cd sdks/rust
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
```

## CI and releases

GitHub Actions verifies all three SDKs on pull requests and pushes to `main`.
Maintainers can run [Release](https://github.com/bytewaveco/anonsession-sdk/actions/workflows/release.yml) from `main`, choosing `typescript`, `python`, or `rust` (with `dry-run` enabled by default).

## License

All SDKs in this repository are available under the [MIT License](LICENSE).
