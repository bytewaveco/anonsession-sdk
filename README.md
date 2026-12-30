# AnonSession

**Non-invasive anonymous sessions and progressive account upgrades for any auth stack—or no auth at all.**
Keep `@clerk/nextjs`, `@workos-inc/authkit-*`, Better Auth, Auth.js, custom OAuth,
or zero auth. AnonSession gives human visitors and autonomous AI agents a stable
`prn_...` identity in one request, verifies it locally with zero network hops,
and atomically promotes or merges it when they sign in.

A guest scans a QR code and donates in five seconds, or votes from a browser
extension across streams. When they sign up later, AnonSession promotes their
`prn_...` onto the new user with zero database row migration. When they sign
into an existing account, it deterministically merges the guest principal into
their canonical ID and fires your `onMerge` hook or webhook.

[Get started](#get-started) · [Plug into your auth](#plug-into-your-auth) · [Client & agents](#client-and-agents) · [Webhooks](#webhooks) · [Subpath exports](#subpath-exports)

---

## Get started

Zero runtime dependencies. Requires Node 24.7+ for native OpenSSL 3.5
Post-Quantum `ML-DSA-44` / `ML-DSA-65` verification, or any WebCrypto runtime
for `ES256` / `RS256`.

```sh
npm install anonsession
```

Create a single server helper—no auth provider configuration required.
`baseUrl` defaults to `https://api.anonsession.com`.

```ts
import { createAnonSession } from 'anonsession/server'

export const anon = createAnonSession({
  projectId: process.env.ANONSESSION_PROJECT_ID!,
  secretKey: process.env.ANONSESSION_SECRET_KEY!,
  webhookSecret: process.env.ANONSESSION_WEBHOOK_SECRET,
})
```

Verify anonymous requests locally with zero network hops after JWKS cache fill:

```ts
// Works standalone with no auth library at all
const guest = await anon.verifyRequest(req)
if (!guest) return new Response('Unauthorized', { status: 401 })

// Stable `prn_...` key for your database rows
const ownerId = guest.principalId
```

## Plug into your auth

Keep your existing auth SDK untouched. Pass the authenticated user it already
gave you into `anon.resolve()` to get one stable `principalId`, and call
`anon.claim()` once inside your existing post-login callback or signup route.

### Clerk (`@clerk/nextjs`)

```ts
import { auth, clerkClient } from '@clerk/nextjs/server'

import { anon } from './anon'

// 1. On any API route — resolve one canonical principalId
const { userId } = await auth()
const actor = await anon.resolve(req, userId ? { provider: 'clerk', userId } : null)

// 2. After <SignUp /> or <SignIn /> completes — claim the guest session
const claim = await anon.claim(req, { provider: 'clerk', userId: userId! })
if (claim.outcome === 'merged') {
  await db.migrateOwner(claim.mergedFromPrincipalId!, claim.principalId)
} else if (claim.shouldWriteExternalId) {
  await (await clerkClient()).users.updateUser(userId!, { externalId: claim.principalId })
}
```

### WorkOS AuthKit (`@workos-inc/authkit-nextjs`)

```ts
import { withAuth } from '@workos-inc/authkit-nextjs'

import { anon } from './anon'

// 1. On any API route — pass externalId if synced to skip /resolve completely
const { user } = await withAuth()
const actor = await anon.resolve(
  req,
  user
    ? { provider: 'workos', userId: user.id, externalId: user.externalId, email: user.email }
    : null,
)

// 2. Inside your AuthKit callback — claim via redirect state, handoff code, or receipt token
const claim = await anon.claim(req, {
  provider: 'workos',
  userId: user.id,
  email: user.email,
  emailVerified: user.emailVerified,
  state, // or claimCode / deferredToken / omit for embedded modal
})
```

### Twitch, OAuth, Better Auth, or custom auth

```ts
// Deduplicate an unlinked Twitch extension viewer by opaque_user_id on your backend
const { session } = await anon.mintSession({
  dedupeKey: `twitch:${opaqueUserId}`,
  context: { channelId },
})

// Later, when the viewer signs in with Twitch / GitHub / Discord / Better Auth:
const claim = await anon.claim(null, {
  claimCode, // from client.startHandoff()
  provider: 'twitch',
  userId: twitchUser.id,
})
```

## Client and agents

Use `createAnonSessionClient` in browsers, extensions, mobile apps, CLIs, or
autonomous AI agents. It defaults to `bearer` transport (works across origins
and cookie-hostile runtimes), coalesces concurrent refreshes, preserves visitor
identities across transient `5xx` errors, and automatically solves SHA-256
Proof-of-Work challenges when `abuse_mode` is `pow` or `challenge`.

```ts
import { createAnonSessionClient } from 'anonsession/client'

const anon = createAnonSessionClient({
  publishableKey: process.env.NEXT_PUBLIC_ANONSESSION_PK!,
})

const { principalId, accessToken } = await anon.ensureSession()

await fetch('/api/votes', {
  method: 'POST',
  headers: { Authorization: `Bearer ${accessToken}` },
  body: JSON.stringify({ matchId: 'm_123' }),
})
```

For extensions, CLIs, and autonomous agents that hand off claiming to a human in
a browser tab:

```ts
const handoff = await anon.startHandoff()
// Send user to https://yourapp.com/claim?code=<handoff.claimCode>

const outcome = await anon.waitForHandoff(handoff)
// Enters terminal claimed state and clears guest credentials
```

For first-party web apps behind a same-site proxy or custom API subdomain, pass
`transport: 'cookie'` to store only the rotating 32-byte opaque refresh token in
an `HttpOnly` `as_refresh` cookie (never the JWT, and omitted from JSON bodies).

## Claim flows

| Flow         | When to use it                                      | How to call `anon.claim()`                                         |
| :----------- | :-------------------------------------------------- | :----------------------------------------------------------------- |
| **Redirect** | Same-browser OAuth login (WorkOS, Auth0, OAuth 2.0) | `anon.startRedirectClaim(req)` → `claim(req, { state, ... })`      |
| **Embedded** | In-page modal signup (`Clerk <SignUp />`, modals)   | `claim(req, { provider, userId })`                                 |
| **Handoff**  | Extensions, mobile apps, CLIs, autonomous AI agents | `claim(null, { claimCode, provider, userId })`                     |
| **Deferred** | Async receipt email or SMS links days later         | `createDeferredClaim(prn)` → `claim(null, { deferredToken, ... })` |

## Webhooks

Handle promotions, merges, and unclaimed-session cleanup completely out-of-band.
Every delivery is signed with a Stripe-style `X-AnonSession-Signature:
t=<unix>,v1=<hmac_sha256_hex>` header using your project's `whsec_...` secret.

```ts
export async function POST(req: Request) {
  await anon.handleWebhook(req, {
    onPromoted: async (ev) => {
      // Optional: sync ev.principalId to your auth provider's external_id
    },
    onMerged: async (ev) => {
      await db.migrateOwner(ev.mergedFromPrincipalId, ev.principalId)
    },
    onExpired: async (ev) => {
      await db.deleteExpiredDrafts(ev.principalIds)
    },
  })

  return new Response('ok')
}
```

## Subpath exports

| Import               | Purpose                                                                                                                                                |
| :------------------- | :----------------------------------------------------------------------------------------------------------------------------------------------------- |
| `anonsession`        | Core types, `JwksVerifier` (`ES256`, `ML-DSA-44`, `ML-DSA-65`, `RS256`), `solvePowChallenge`, `verifyWebhookSignature`, `handleWebhook`                |
| `anonsession/client` | Browser, extension, CLI, and agent client (`bearer` / `cookie`, Turnstile, auto-PoW, `mintEndpoint`, PKCE handoff)                                     |
| `anonsession/server` | Provider-free `createAnonSession()` (`verifyRequest`, `resolve`, `mintSession`, `claim`, `startRedirectClaim`, `createDeferredClaim`, `handleWebhook`) |

---

[OpenAPI 3.1](https://api.anonsession.com/openapi.json) · [llms.txt](https://api.anonsession.com/llms.txt) · [auth.md](https://api.anonsession.com/auth.md) · [Agent Card](https://api.anonsession.com/.well-known/agent-card.json)

## Development

Use Node.js 24.7 or later and Bun 1.3.6. The default suite runs locally without a project, API credentials, or a running service.

```sh
bun install --frozen-lockfile
bun run check
bun run test
bun run prove
```

The checks cover formatting, linting, and TypeScript. The tests build the package and exercise session state and webhook verification. Pudding checks the policy laws with Lean.

Maintainers with a local AnonSession server build can also run the integration suite. Set `ANONSESSION_ROOT` to the checkout containing `server/target/anonsession` and the discovery documents. The suite starts a temporary in-memory server on port 18493.

```sh
ANONSESSION_ROOT=/path/to/anonsession bun run test:e2e
```

## CI and releases

GitHub Actions checks pull requests and pushes to `main`. CI builds and tests the SDK, proves the policy laws, and installs the npm tarball in an empty project to check all three entry points.

Maintainers can run [Release](https://github.com/bytewaveco/anonsession-sdk/actions/workflows/release.yml) from `main`. The default dry run checks the tarball and npm authentication without publishing. For a release, merge a new version in `package.json` and run Release with the dry-run box unchecked. The publish job sends the tested tarball to npm with provenance. Only the release job uses the `NPM_TOKEN` Actions secret.

## License

The TypeScript SDK is available under the [MIT License](LICENSE).
