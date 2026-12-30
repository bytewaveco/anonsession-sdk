# AnonSession

**Non-invasive anonymous sessions and progressive account upgrades for any auth stack, or no auth at all.**
Keep `@clerk/nextjs`, `@workos-inc/authkit-*`, Better Auth, Auth.js, custom OAuth,
or zero auth. AnonSession gives human visitors and autonomous AI agents a stable
`prn_...` identity in one request, verifies it locally with zero network hops,
and atomically promotes or merges it when they sign in.

A guest scans a QR code and donates in five seconds, or votes from a browser
extension across streams. When they sign up later, AnonSession promotes their
`prn_...` onto the new user with zero database row migration. When they sign
into an existing account, it deterministically merges the guest principal into
their canonical ID and fires your `onMerge` hook or webhook.

[Docs](https://anonsession.com/docs/) · [Get started](#get-started) · [Plug into your auth](#plug-into-your-auth) · [Client & agents](#client-and-agents) · [Webhooks](#webhooks) · [Subpath exports](#subpath-exports)

---

## Get started

Zero runtime dependencies. Requires Node 24.7+ for native OpenSSL 3.5
Post-Quantum `ML-DSA-44` / `ML-DSA-65` verification, or any WebCrypto runtime
for `ES256` / `RS256`.

```sh
npm install anonsession
```

Create a single server helper. No auth provider configuration is required.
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

// 1. On any API route, resolve one canonical principalId
const { userId } = await auth()
const actor = await anon.resolve(req, userId ? { provider: 'clerk', userId } : null)

// 2. After <SignUp /> or <SignIn /> completes, claim the guest session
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

// 1. On any API route, pass externalId if synced to skip /resolve completely
const { user } = await withAuth()
const actor = await anon.resolve(
  req,
  user
    ? { provider: 'workos', userId: user.id, externalId: user.externalId, email: user.email }
    : null,
)

// 2. Inside your AuthKit callback, claim via redirect state, handoff code, or receipt token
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

### Auth providers

Every flow accepts any provider that gives you a stable user ID. AnonSession never
calls the provider: your backend verifies the sign-in, then passes a `provider` slug
and `userId` to `anon.claim()`. These are the suggested slugs.

**Auth platforms and libraries**

|                                                                                                                                                                                                                                |                                                                                                                                                                                                                                   |                                                                                                                                                                                                                                                                                                                                                                                 |                                                                                                                                                                                                                                              |
| :----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | :-------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | :------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ | :------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| <picture><source media="(prefers-color-scheme: dark)" srcset="https://svgl.app/library/clerk-icon-dark.svg"><img src="https://svgl.app/library/clerk-icon-light.svg" alt="" width="20" height="20"></picture> Clerk<br>`clerk` | <picture><source media="(prefers-color-scheme: dark)" srcset="https://svgl.app/library/workos-light.svg"><img src="https://svgl.app/library/workos.svg" alt="" width="20" height="20"></picture> WorkOS<br>`workos`               | <img src="https://svgl.app/library/auth0.svg" alt="" width="20" height="20"> Auth0<br>`auth0`                                                                                                                                                                                                                                                                                   | <picture><source media="(prefers-color-scheme: dark)" srcset="https://svgl.app/library/better-auth_dark.svg"><img src="https://svgl.app/library/better-auth_light.svg" alt="" width="20" height="20"></picture> Better Auth<br>`better-auth` |
| <img src="https://svgl.app/library/authjs.svg" alt="" width="20" height="20"> Auth.js<br>`authjs`                                                                                                                              | <img src="https://svgl.app/library/keycloak.svg" alt="" width="20" height="20"> Keycloak<br>`keycloak`                                                                                                                            | <img src="https://svgl.app/library/supabase.svg" alt="" width="20" height="20"> Supabase Auth<br>`supabase`                                                                                                                                                                                                                                                                     | <img src="https://svgl.app/library/firebase.svg" alt="" width="20" height="20"> Firebase Auth<br>`firebase`                                                                                                                                  |
| <picture><source media="(prefers-color-scheme: dark)" srcset="https://svgl.app/library/aws_dark.svg"><img src="https://svgl.app/library/aws_light.svg" alt="" width="20" height="20"></picture> Amazon Cognito<br>`cognito`    | <img src="https://svgl.app/library/microsoft.svg" alt="" width="20" height="20"> Microsoft Entra ID<br>`entra`                                                                                                                    | <img src="https://svgl.app/library/cloudflare.svg" alt="" width="20" height="20"> Cloudflare Access<br>`cloudflare-access`                                                                                                                                                                                                                                                      | <img src="https://svgl.app/library/convex.svg" alt="" width="20" height="20"> Convex Auth<br>`convex`                                                                                                                                        |
| <img src="https://svgl.app/library/neon.svg" alt="" width="20" height="20"> Neon Auth<br>`neon`                                                                                                                                | <img src="https://svgl.app/library/appwrite.svg" alt="" width="20" height="20"> Appwrite<br>`appwrite`                                                                                                                            | <img src="https://svgl.app/library/pocket-base.svg" alt="" width="20" height="20"> PocketBase<br>`pocketbase`                                                                                                                                                                                                                                                                   | <img src="https://svgl.app/library/nhost.svg" alt="" width="20" height="20"> Nhost<br>`nhost`                                                                                                                                                |
| <img src="https://cdn.simpleicons.org/okta/007DC1" alt="" width="20" height="20"> Okta<br>`okta`                                                                                                                               | <img src="https://avatars.githubusercontent.com/u/69983493?s=40&v=4" alt="" width="20" height="20"> Stytch<br>`stytch`                                                                                                            | <img src="https://avatars.githubusercontent.com/u/97479186?s=40&v=4" alt="" width="20" height="20"> Descope<br>`descope`                                                                                                                                                                                                                                                        | <img src="https://avatars.githubusercontent.com/u/97858324?s=40&v=4" alt="" width="20" height="20"> Kinde<br>`kinde`                                                                                                                         |
| <img src="https://cdn.jsdelivr.net/gh/homarr-labs/dashboard-icons@d48edaaa9ee9ba390294d558e30497944d43532a/svg/logto.svg" alt="" width="20" height="20"> Logto<br>`logto`                                                      | <img src="https://cdn.simpleicons.org/fusionauth/F58320" alt="" width="20" height="20"> FusionAuth<br>`fusionauth`                                                                                                                | <picture><source media="(prefers-color-scheme: dark)" srcset="https://cdn.jsdelivr.net/gh/homarr-labs/dashboard-icons@d48edaaa9ee9ba390294d558e30497944d43532a/svg/zitadel-light.svg"><img src="https://cdn.jsdelivr.net/gh/homarr-labs/dashboard-icons@d48edaaa9ee9ba390294d558e30497944d43532a/svg/zitadel.svg" alt="" width="20" height="20"></picture> ZITADEL<br>`zitadel` | <img src="https://cdn.simpleicons.org/ory/4F46E5" alt="" width="20" height="20"> Ory<br>`ory`                                                                                                                                                |
| <img src="https://cdn.jsdelivr.net/gh/gilbarbara/logos@875d71c5a8e4aa90a33f8b3ea15b8945de9cc183/logos/supertokens-icon.svg" alt="" width="20" height="20"> SuperTokens<br>`supertokens`                                        | <img src="https://avatars.githubusercontent.com/u/20222142?s=40&v=4" alt="" width="20" height="20"> Hanko<br>`hanko`                                                                                                              | <img src="https://avatars.githubusercontent.com/u/67857107?s=40&v=4" alt="" width="20" height="20"> Frontegg<br>`frontegg`                                                                                                                                                                                                                                                      | <img src="https://avatars.githubusercontent.com/u/89474619?s=40&v=4" alt="" width="20" height="20"> PropelAuth<br>`propelauth`                                                                                                               |
| <img src="https://avatars.githubusercontent.com/u/152854286?s=40&v=4" alt="" width="20" height="20"> Scalekit<br>`scalekit`                                                                                                    | <img src="https://avatars.githubusercontent.com/u/580170?s=40&v=4" alt="" width="20" height="20"> Ping Identity<br>`ping`                                                                                                         | <img src="https://avatars.githubusercontent.com/u/263373?s=40&v=4" alt="" width="20" height="20"> OneLogin<br>`onelogin`                                                                                                                                                                                                                                                        | <img src="https://avatars.githubusercontent.com/u/4927461?s=40&v=4" alt="" width="20" height="20"> JumpCloud<br>`jumpcloud`                                                                                                                  |
| <img src="https://cdn.simpleicons.org/authentik/FD4B2D" alt="" width="20" height="20"> authentik<br>`authentik`                                                                                                                | <picture><source media="(prefers-color-scheme: dark)" srcset="https://cdn.simpleicons.org/authelia/ffffff"><img src="https://cdn.simpleicons.org/authelia/113155" alt="" width="20" height="20"></picture> Authelia<br>`authelia` | <img src="https://avatars.githubusercontent.com/u/81824329?s=40&v=4" alt="" width="20" height="20"> Privy<br>`privy`                                                                                                                                                                                                                                                            | <img src="https://cdn.simpleicons.org/magic/6851FF" alt="" width="20" height="20"> Magic<br>`magic`                                                                                                                                          |
| <img src="https://avatars.githubusercontent.com/u/96269716?s=40&v=4" alt="" width="20" height="20"> Dynamic<br>`dynamic`                                                                                                       |                                                                                                                                                                                                                                   |                                                                                                                                                                                                                                                                                                                                                                                 |                                                                                                                                                                                                                                              |

**Social, gaming, and creator logins**

|                                                                                                                                                                                                                   |                                                                                                                                                                                                                                    |                                                                                                                                                                                                                                                  |                                                                                                                                                                                                                           |
| :---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | :--------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | :----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | :------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| <img src="https://svgl.app/library/google.svg" alt="" width="20" height="20"> Google<br>`google`                                                                                                                  | <picture><source media="(prefers-color-scheme: dark)" srcset="https://svgl.app/library/apple_dark.svg"><img src="https://svgl.app/library/apple.svg" alt="" width="20" height="20"></picture> Apple<br>`apple`                     | <img src="https://svgl.app/library/microsoft.svg" alt="" width="20" height="20"> Microsoft<br>`microsoft`                                                                                                                                        | <img src="https://svgl.app/library/facebook-icon.svg" alt="" width="20" height="20"> Facebook<br>`facebook`                                                                                                               |
| <picture><source media="(prefers-color-scheme: dark)" srcset="https://svgl.app/library/x_dark.svg"><img src="https://svgl.app/library/x.svg" alt="" width="20" height="20"></picture> X<br>`x`                    | <img src="https://svgl.app/library/linkedin.svg" alt="" width="20" height="20"> LinkedIn<br>`linkedin`                                                                                                                             | <img src="https://svgl.app/library/discord.svg" alt="" width="20" height="20"> Discord<br>`discord`                                                                                                                                              | <img src="https://svgl.app/library/twitch.svg" alt="" width="20" height="20"> Twitch<br>`twitch`                                                                                                                          |
| <picture><source media="(prefers-color-scheme: dark)" srcset="https://cdn.simpleicons.org/kick/53FC18"><img src="https://cdn.simpleicons.org/kick/000000" alt="" width="20" height="20"></picture> Kick<br>`kick` | <img src="https://svgl.app/library/steam.svg" alt="" width="20" height="20"> Steam<br>`steam`                                                                                                                                      | <picture><source media="(prefers-color-scheme: dark)" srcset="https://svgl.app/library/epicgames-icon-dark.svg"><img src="https://svgl.app/library/epicgames-icon-light.svg" alt="" width="20" height="20"></picture> Epic Games<br>`epic-games` | <picture><source media="(prefers-color-scheme: dark)" srcset="https://cdn.simpleicons.org/roblox/ffffff"><img src="https://cdn.simpleicons.org/roblox/000000" alt="" width="20" height="20"></picture> Roblox<br>`roblox` |
| <img src="https://svgl.app/library/xbox.svg" alt="" width="20" height="20"> Xbox<br>`xbox`                                                                                                                        | <picture><source media="(prefers-color-scheme: dark)" srcset="https://svgl.app/library/tiktok-icon-dark.svg"><img src="https://svgl.app/library/tiktok-icon-light.svg" alt="" width="20" height="20"></picture> TikTok<br>`tiktok` | <img src="https://svgl.app/library/reddit.svg" alt="" width="20" height="20"> Reddit<br>`reddit`                                                                                                                                                 | <img src="https://svgl.app/library/snapchat.svg" alt="" width="20" height="20"> Snapchat<br>`snapchat`                                                                                                                    |
| <img src="https://svgl.app/library/pinterest.svg" alt="" width="20" height="20"> Pinterest<br>`pinterest`                                                                                                         | <img src="https://svgl.app/library/spotify.svg" alt="" width="20" height="20"> Spotify<br>`spotify`                                                                                                                                | <picture><source media="(prefers-color-scheme: dark)" srcset="https://svgl.app/library/patreon_dark.svg"><img src="https://svgl.app/library/patreon.svg" alt="" width="20" height="20"></picture> Patreon<br>`patreon`                           | <img src="https://svgl.app/library/telegram.svg" alt="" width="20" height="20"> Telegram<br>`telegram`                                                                                                                    |
| <img src="https://svgl.app/library/bluesky.svg" alt="" width="20" height="20"> Bluesky<br>`bluesky`                                                                                                               | <img src="https://svgl.app/library/mastodon.svg" alt="" width="20" height="20"> Mastodon<br>`mastodon`                                                                                                                             | <img src="https://svgl.app/library/vk.svg" alt="" width="20" height="20"> VK<br>`vk`                                                                                                                                                             | <img src="https://cdn.simpleicons.org/battledotnet/4381C3" alt="" width="20" height="20"> Battle.net<br>`battlenet`                                                                                                       |
| <img src="https://avatars.githubusercontent.com/u/16574?s=40&v=4" alt="" width="20" height="20"> Yahoo<br>`yahoo`                                                                                                 | <img src="https://cdn.simpleicons.org/line/00C300" alt="" width="20" height="20"> LINE<br>`line`                                                                                                                                   | <img src="https://cdn.simpleicons.org/kakaotalk/FFCD00" alt="" width="20" height="20"> Kakao<br>`kakao`                                                                                                                                          | <img src="https://cdn.simpleicons.org/naver/03C75A" alt="" width="20" height="20"> Naver<br>`naver`                                                                                                                       |
| <img src="https://cdn.simpleicons.org/wechat/07C160" alt="" width="20" height="20"> WeChat<br>`wechat`                                                                                                            | <img src="https://cdn.simpleicons.org/strava/FC4C02" alt="" width="20" height="20"> Strava<br>`strava`                                                                                                                             |                                                                                                                                                                                                                                                  |                                                                                                                                                                                                                           |

**Developer, workplace, and commerce logins**

|                                                                                                                                                                                                                          |                                                                                                                   |                                                                                                                 |                                                                                                           |
| :----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | :---------------------------------------------------------------------------------------------------------------- | :-------------------------------------------------------------------------------------------------------------- | :-------------------------------------------------------------------------------------------------------- |
| <picture><source media="(prefers-color-scheme: dark)" srcset="https://svgl.app/library/github_dark.svg"><img src="https://svgl.app/library/github_light.svg" alt="" width="20" height="20"></picture> GitHub<br>`github` | <img src="https://svgl.app/library/gitlab.svg" alt="" width="20" height="20"> GitLab<br>`gitlab`                  | <img src="https://cdn.simpleicons.org/bitbucket/0052CC" alt="" width="20" height="20"> Bitbucket<br>`bitbucket` | <img src="https://svgl.app/library/atlassian.svg" alt="" width="20" height="20"> Atlassian<br>`atlassian` |
| <picture><source media="(prefers-color-scheme: dark)" srcset="https://svgl.app/library/vercel_dark.svg"><img src="https://svgl.app/library/vercel.svg" alt="" width="20" height="20"></picture> Vercel<br>`vercel`       | <img src="https://svgl.app/library/hugging_face.svg" alt="" width="20" height="20"> Hugging Face<br>`huggingface` | <img src="https://svgl.app/library/slack.svg" alt="" width="20" height="20"> Slack<br>`slack`                   | <img src="https://svgl.app/library/notion.svg" alt="" width="20" height="20"> Notion<br>`notion`          |
| <img src="https://svgl.app/library/linear.svg" alt="" width="20" height="20"> Linear<br>`linear`                                                                                                                         | <img src="https://svgl.app/library/figma.svg" alt="" width="20" height="20"> Figma<br>`figma`                     | <img src="https://svgl.app/library/asana-logo.svg" alt="" width="20" height="20"> Asana<br>`asana`              | <img src="https://svgl.app/library/zoom.svg" alt="" width="20" height="20"> Zoom<br>`zoom`                |
| <img src="https://svgl.app/library/dropbox.svg" alt="" width="20" height="20"> Dropbox<br>`dropbox`                                                                                                                      | <img src="https://svgl.app/library/salesforce.svg" alt="" width="20" height="20"> Salesforce<br>`salesforce`      | <img src="https://svgl.app/library/shopify.svg" alt="" width="20" height="20"> Shopify<br>`shopify`             | <img src="https://svgl.app/library/paypal.svg" alt="" width="20" height="20"> PayPal<br>`paypal`          |
| <img src="https://svgl.app/library/coinbase.svg" alt="" width="20" height="20"> Coinbase<br>`coinbase`                                                                                                                   | <img src="https://svgl.app/library/wordpress.svg" alt="" width="20" height="20"> WordPress.com<br>`wordpress`     |                                                                                                                 |                                                                                                           |

Any other OAuth, OIDC, SAML, or in-house login works too.

- **Name the system that issued the ID.** For Google sign-in through Clerk, pass `clerk` with the Clerk user ID, not `google`. With Auth.js and no database adapter, pass the login provider, such as `github`, with its account ID.
- **Keep the slug identical everywhere.** Matching is exact and case-sensitive, so `auth0` and `Auth0` are two different accounts.
- **Use one slug per issuer when IDs are only unique within it,** such as `keycloak:acme` for a Keycloak realm or `mastodon:mastodon.social` for a Mastodon server.

Icons from [SVGL](https://svgl.app), [Simple Icons](https://simpleicons.org), [Dashboard Icons](https://github.com/homarr-labs/dashboard-icons), [gilbarbara/logos](https://github.com/gilbarbara/logos), and vendor GitHub profiles. Trademarks belong to their owners; a listing does not imply a partnership or endorsement.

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

Maintainers can run [Release](https://github.com/bytewaveco/anonsession-sdk/actions/workflows/release.yml) from `main`. The default dry run checks the tarball without publishing. For a release, merge a new version in `package.json` and run Release with the dry-run box unchecked. The publish job sends the tested tarball to npm with provenance. npm trusts `release.yml` in this repository through [trusted publishing](https://docs.npmjs.com/trusted-publishers), so no npm token is stored.

## License

The TypeScript SDK is available under the [MIT License](LICENSE).
