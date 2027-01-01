# AnonSession

Give guests and agents a stable `prn_...` ID before signup. When a guest signs up,
their new account keeps that ID. When they sign into an existing account, AnonSession
returns the surviving ID so your app can move the guest's work.

Sign-in is **backend-asserted**. Your backend verifies the user with Clerk, WorkOS,
Auth0, OIDC or your own system. AnonSession never proxies or replaces your IdP.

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

### Browser quickstart

Create one client per browser session. Start it on the first action worth saving.
Each new guest costs one credit. Loading a landing page should never mint a session.

```ts
import { AnonSessionError } from 'anonsession'
import { createAnonSessionClient } from 'anonsession/client'

export const guest = createAnonSessionClient({
  baseUrl: '/api/guest',
  publishableKey: process.env.NEXT_PUBLIC_ANONSESSION_PK!,
  transport: 'cookie',
  autoPow: true,
  // getTurnstileToken: () => getFreshWidgetToken(),
})

export async function guestTokenForWrite() {
  try {
    return await guest.getAccessToken() // calls ensureSession() lazily
  } catch (error) {
    if (
      error instanceof AnonSessionError &&
      error.status === 402 &&
      error.code === 'credits_exhausted'
    ) {
      return null // keep the draft locally and offer sign-in
    }
    throw error
  }
}
```

In 0.3.3, mount this Fetch handler in `app/api/guest/[...path]/route.ts` or pass a
Web Request to it in your framework. Add the same exact HTTPS origin to the project.

```ts
import { createAnonSessionProxy } from 'anonsession/server'

export const POST = createAnonSessionProxy({
  publishableKey: process.env.NEXT_PUBLIC_ANONSESSION_PK!,
  allowedOrigins: process.env.APP_ORIGIN!,
})
```

The default `basePath` is `/api/guest`. The proxy checks the Origin and publishable
Bearer key, then forwards only POSTs to `/v1/sessions`, its `/refresh` and `/revoke`
routes, and `/v1/challenges/pow`. It sends only the `as_refresh` cookie upstream.
Handle claims separately on the server. Pass an array to `allowedOrigins` for multiple
origins. Set `trustedIpHeader: 'cf-connecting-ip'` only when your edge replaces that
header and clients cannot reach the origin directly. By default no client IP is forwarded.
Set `baseUrl` for a custom upstream or `fetchImpl` for a custom transport.

Keep the cookie `HttpOnly` and `Secure` in production, with a path covering both the proxy
and your claim handler. Only the opaque refresh token belongs in that cookie.
The browser keeps the short-lived access JWT in memory.

- For Turnstile, supply `getTurnstileToken` with a fresh widget token for each mint.
  With no widget token, `autoPow` defaults to true and solves `403 pow_required` or
  `403 challenge_required`. A Turnstile-only project needs the widget.
- On `402 credits_exhausted`, pause new guest creation until credits return. Avoid a
  retry loop. Existing guests can still refresh and claim when mint credits run out.
- `mintEndpoint` overrides minting alone. Cookie refresh still uses `baseUrl`.
  If your backend mints with a secret key, enforce your own abuse controls.
  A custom mint endpoint reports HTTP 402 as `mint_endpoint_402`.

### Verify guest requests and monitor outages

`anon.verifyRequest(req)` returns a verified guest or `null` for any failure.
Use the detailed variant to count verification outages separately from bad credentials.

```ts
const result = await anon.verifyRequestWithResult(req)
if (result.status === 'unavailable') {
  metrics.increment('guest.verification_unavailable')
  return new Response('Try again later', { status: 503 })
}
if (result.status !== 'verified') {
  // 'missing' or 'invalid'
  return new Response('Unauthorized', { status: 401 })
}
const ownerId = result.session.principalId
```

`createAnonSession` accepts `jwksCacheTtlMs` (300,000), `jwksMaxStaleMs` (3,600,000),
`jwksKidMissCooldownMs` (30,000) and `clockToleranceSec` (30). The stale limit is
the **total age** of cached keys during refresh failures. Set `jwksMaxStaleMs` to
zero to disable stale fallback. Verification with a usable
cached key can still succeed. Call `await anon.refreshJwks()` to warm the cache or
check for rotation. It rejects on failure even if cached keys still work.

## Plug into your auth

**A principal ID alone never proves sign-in.** After promotion, a guest access JWT
shares the account's `prn_...` and remains valid until expiry (`access_ttl_seconds`
defaults to 10 minutes, plus any verifier clock tolerance). Check `actor.kind` or
`isAnonymous` on each request. A verified `anon: true` token grants guest access only.
Require an authenticated actor for account data and actions, even when IDs match.

### Clerk (`@clerk/nextjs`)

Call this helper from a write handler after Clerk has loaded. Pass the current
`isSignedIn` value from `useAuth()`. Signed-in requests use Clerk's same-origin cookie.
Keep the guest bearer off Clerk requests and third-party URLs.

```ts
import { guestTokenForWrite } from './guest'

export async function saveDraft(text: string, isSignedIn: boolean | undefined) {
  if (isSignedIn === undefined) throw new Error('Wait for Clerk to load')
  const headers = new Headers({ 'Content-Type': 'application/json' })
  if (!isSignedIn) {
    const token = await guestTokenForWrite()
    if (!token) return { saved: false, offerSignIn: true }
    headers.set('Authorization', 'Bearer ' + token)
  }
  const response = await fetch('/api/drafts', {
    method: 'POST',
    credentials: 'same-origin',
    headers,
    body: JSON.stringify({ text }),
  })
  if (!response.ok) throw new Error('Draft save failed')
  return { saved: true }
}
```

On the server, allow guest access to this route and verify the Clerk session first.
The database helpers below represent your application's own operations.

```ts
import { auth } from '@clerk/nextjs/server'

import { anon } from './anon'

const { userId } = await auth()
const actor = await anon.resolve(
  req,
  userId ? { provider: 'clerk', userId, externalId: await db.principalFor('clerk', userId) } : null,
)
if (!actor) return new Response('Unauthorized', { status: 401 })
// For account-only routes also require actor.kind === 'authenticated'.
```

**Only pass `externalId` from an immutable, server-controlled store or claim.**
A `prn_...` value bypasses the provider lookup. Never use user-editable IdP attributes
or a value from the request. Omit it if you have no trusted mapping. In that case,
`resolve()` caches hits for 60 seconds and misses for five seconds per server instance.
The cache holds up to 4,096 entries. Expired links cannot mask a lookup failure.
A successful `claim()` updates that instance immediately. Until linked, a signed-in
actor has `principalLinked: false` and uses the provider user ID.

Add these hooks to the server helper in `anon.ts`. Store the mapping idempotently
and move guest-owned rows in a transaction. Propagate errors from both hooks.

```ts
export const anon = createAnonSession({
  projectId: process.env.ANONSESSION_PROJECT_ID!,
  secretKey: process.env.ANONSESSION_SECRET_KEY!,
  webhookSecret: process.env.ANONSESSION_WEBHOOK_SECRET,
  onPromote: async ({ provider, userId, principalId }) => {
    await db.linkOnce(provider, userId, principalId)
  },
  onMerge: async ({ fromPrincipalId, toPrincipalId }) => {
    await db.migrateOwner(fromPrincipalId, toPrincipalId)
  },
})
```

After Clerk sign-in or signup, make a separate CSRF-protected POST from the same
browser when the visitor has a guest session. Read the verified Clerk user again.
`claim(req, ...)` reads `as_refresh` from the request. Forward the clearing cookie
and reset the browser client's in-memory credentials after success.

```ts
export async function POST(req: Request) {
  const { userId } = await auth()
  if (!userId) return new Response('Sign in first', { status: 401 })
  const claim = await anon.claim(req, { provider: 'clerk', userId })
  const headers = new Headers()
  if (claim.clearCookieHeader) headers.append('Set-Cookie', claim.clearCookieHeader)
  return Response.json({ principalId: claim.principalId }, { headers })
}
```

A hook can fail after the upstream claim commits. Let the handler fail so the
caller can retry with the same proof. Hooks run on idempotent replay by default.
Use [signed webhooks](#webhooks) for recovery if the caller never retries.

### WorkOS AuthKit (`@workos-inc/authkit-nextjs`)

Start a redirect with `anon.startRedirectClaim(req)`. Bind the returned state to
your existing OAuth flow and validate the callback before completing the claim.
Preserve your provider's own CSRF checks. Forward `clearCookieHeader` on success.

```ts
import { withAuth } from '@workos-inc/authkit-nextjs'

import { anon } from './anon'

const { user } = await withAuth()
if (!user) return new Response('Sign in first', { status: 401 })
const claim = await anon.claim(req, {
  provider: 'workos',
  userId: user.id,
  state,
})
```

## Client and agents

For a CLI, extension or agent, the default `bearer` transport stores the refresh
token through the configured `storage` adapter. Keep the polling secret on the
originating device. Give the human only the code.

```ts
import { createAnonSessionClient } from 'anonsession/client'

const client = createAnonSessionClient({ publishableKey: 'pk_...' })
const handoff = await client.startHandoff()
displayCode(handoff.claimCode)
const outcome = await client.waitForHandoff(handoff)
```

For Twitch or another trusted backend integration, you can also mint with
`anon.mintSession({ dedupeKey: 'twitch:' + verifiedOpaqueUserId, context: { channelId } })`
and pass the returned session to `client.hydrate(session)` before starting a handoff.

### Preview and confirm a handoff

To bind a code to one recipient, call `client.startHandoff({ expectedEmail: 'ada@example.com' })`.
The SDK sends `expected_email` and computes the lowercase hex SHA-256 challenge.
Calling `startHandoff()` leaves the recipient open. In either case, keep the secret on
the initiating device. For a bound code, pass `email` and `emailVerified` from the
verified provider session to `anon.claim`. A mismatch returns `403 email_mismatch`.

After sign-in, accept the `claim_code` on your backend. Rate limit attempts per user.
`previewHandoff` calls `POST /v1/claims/handoff/preview` without consuming the code.

```ts
// Preview handler. Bind the code and preview to this signed-in user's server session.
const preview = await anon.previewHandoff({ claimCode })
const confirmationId = await pending.save(userId, {
  claimCode,
  handoffId: preview.handoff_id,
  expiresAt: preview.expires_at,
})
return Response.json({
  confirmationId,
  summary: await db.guestSummary(preview.principal_id),
  expiresAt: preview.expires_at,
})
```

Show a limited summary of the guest's work and the destination account. Require an
explicit confirmation. Never complete a claim just because someone opens a link.
In a separate CSRF-protected POST, verify the same account and retrieve the exact
unexpired code bound to the confirmation from your server session. Use a unique
confirmation ID per preview so multiple tabs cannot overwrite each other.

```ts
const confirmed = await pending.getConfirmed(userId, confirmationId)
const claim = await anon.claim(null, {
  claimCode: confirmed.claimCode,
  provider: 'clerk',
  userId,
})
```

Preview and completion share a rate limit. Handle expiry or redemption between
requests by asking for a fresh code. On redemption the polling client clears guest
credentials and enters its claimed state.

## Claim flows

| Flow     | Proof                                                           | Completion                                                                    |
| -------- | --------------------------------------------------------------- | ----------------------------------------------------------------------------- |
| Redirect | OAuth state plus guest refresh cookie or explicit refresh token | `anon.claim(req, { state, provider, userId })`                                |
| Embedded | Same-browser `as_refresh` cookie                                | `anon.claim(req, { provider, userId })`                                       |
| Handoff  | Cross-device code, preview and confirmation                     | `anon.claim(null, { claimCode, provider, userId })`                           |
| Deferred | Receipt token, with verified email when required                | `anon.claim(null, { deferredToken, provider, userId, email, emailVerified })` |

For a same-browser bearer session, pass an explicit `refreshToken` for embedded
or redirect claims over a protected backend route. A guest access JWT alone
cannot complete the claim. A different device needs the handoff flow.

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

Use `principal.promoted` and `principal.merged` to recover missed hook work.
Pass the unparsed request to `handleWebhook`. Reuse the same idempotent database
operations as the hooks and only acknowledge delivery after they succeed.
Every delivery is signed with a Stripe-style `X-AnonSession-Signature:
t=<unix>,v1=<hmac_sha256_hex>` header using your project's `whsec_...` secret.

```ts
export async function POST(req: Request) {
  await anon.handleWebhook(req, {
    onPromoted: async (ev) => {
      await db.linkOnce(ev.provider, ev.userId, ev.principalId)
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

## Export principal mappings

Run `GET /v1/principals/export` from a trusted backend for a backup or migration.
Each page reads live data, so reconcile concurrent claims before cutover. Use
`state: 'all'` to retain merge pointers. Provider identities are on the surviving
account. Each record includes server-controlled JSON `context`. Protect this export like other account data.

```ts
let cursor: string | undefined
for (;;) {
  const page = await anon.exportPrincipals({ limit: 500, state: 'all', cursor })
  for (const { id, merged_into_id, identities, context } of page.principals) {
    await backup.savePrincipal(id, merged_into_id, identities, context)
  }
  if (!page.has_more) break
  if (!page.next_cursor) throw new Error('Missing export cursor')
  cursor = page.next_cursor
}
```

`identities[].external_id` is the provider user ID supplied at claim time. Keep it
together with its provider slug. The export maps owners to accounts. Back up the
guest work stored in your own database separately.

## Erase one principal

After checking authorization and confirming the ID, call `await anon.deletePrincipal(principalId)`
with the server helper. `DELETE /v1/principals/{principal_id}` returns
`{ deleted: true, principal_id }` and removes sessions, tickets and provider links.
A missing principal returns `404 principal_not_found`. Remove local mappings and app
data separately. Deletion cannot invalidate a JWT that still verifies offline.

## Subpath exports

| Import               | Purpose                                                                                                                                                                                                                                                               |
| :------------------- | :-------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `anonsession`        | Core types, `JwksVerifier` (`ES256`, `ML-DSA-44`, `ML-DSA-65`, `RS256`), `solvePowChallenge`, `verifyWebhookSignature`, `handleWebhook`                                                                                                                               |
| `anonsession/client` | Browser, extension, CLI, and agent client (`bearer` / `cookie`, Turnstile, auto-PoW, `mintEndpoint`, PKCE handoff)                                                                                                                                                    |
| `anonsession/server` | `createAnonSessionProxy`, `createAnonSession()` (`verifyRequest`, `verifyRequestWithResult`, `refreshJwks`, `resolve`, `mintSession`, `previewHandoff`, `exportPrincipals`, `deletePrincipal`, `claim`, `startRedirectClaim`, `createDeferredClaim`, `handleWebhook`) |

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
