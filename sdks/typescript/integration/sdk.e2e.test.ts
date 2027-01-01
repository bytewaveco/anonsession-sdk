import assert from 'node:assert/strict'
import { spawn } from 'node:child_process'
import path from 'node:path'
import { after, before, describe, test } from 'node:test'

import { createAnonSessionClient } from '../dist/client/index.js'
import { AnonSessionError, JwksVerifier } from '../dist/index.js'
import { createAnonSession, createAnonSessionProxy } from '../dist/server/index.js'

import type { JsonObject, JsonValue } from '../dist/index.js'
import type { ChildProcess } from 'node:child_process'

const PORT = 18493
const BASE_URL = `http://127.0.0.1:${PORT}`
const ADMIN_TOKEN = 'adm_' + crypto.randomUUID()

let serverProc: ChildProcess | null = null

interface BootstrappedProject {
  project_id: string
  publishable_key: string
  secret_key: string
  webhook_secret: string | null
  active_kid: string
  active_alg: string
}

function isString(value: JsonValue | undefined): value is string {
  return typeof value === 'string'
}

function requestUrl(input: RequestInfo | URL): string {
  if (input instanceof URL) return input.href
  if (input instanceof Request) return input.url

  return input
}

async function createProject(
  name: string,
  alg = 'ES256',
  extra?: JsonObject,
): Promise<BootstrappedProject> {
  const res = await fetch(`${BASE_URL}/v1/admin/projects`, {
    method: 'POST',
    headers: {
      Authorization: `Bearer ${ADMIN_TOKEN}`,
      'Content-Type': 'application/json',
    },
    body: JSON.stringify({ name, alg, ...extra }),
  })
  assert.equal(res.status, 201)

  return (await res.json()) as BootstrappedProject
}

async function waitForServerReady(proc: ChildProcess): Promise<void> {
  const ready = Promise.withResolvers<void>()
  let output = ''

  const onChunk = (buf: Buffer) => {
    output += buf.toString()

    if (output.includes('listening on')) {
      ready.resolve()
    }
  }

  const onExit = (code: number | null) => {
    ready.reject(new Error(`anonsession binary exited early (${code}): ${output}`))
  }

  proc.stdout?.on('data', onChunk)
  proc.stderr?.on('data', onChunk)
  proc.once('error', ready.reject)
  proc.once('exit', onExit)

  try {
    await ready.promise
  } finally {
    proc.stdout?.off('data', onChunk)
    proc.stderr?.off('data', onChunk)
    proc.off('error', ready.reject)
    proc.off('exit', onExit)
  }
}

before(async () => {
  const root = process.env.ANONSESSION_ROOT
  if (!root)
    throw new Error('Set ANONSESSION_ROOT to a local AnonSession checkout with a built server.')
  const binPath = path.resolve(root, 'server/target/anonsession')
  const proc = spawn(binPath, [], {
    env: {
      PATH: process.env.PATH,
      PORT: String(PORT),
      ANONSESSION_ISSUER_BASE: BASE_URL,
      ANONSESSION_ADMIN_TOKEN: ADMIN_TOKEN,
      ANONSESSION_COOKIE_SECURE: 'false',
      ANONSESSION_RL_PER_MINUTE: '1000',
      ANONSESSION_RL_BURST: '1000',
      ANONSESSION_POW_DIFFICULTY: '10',
      ANONSESSION_DOCS_DIR: path.resolve(root),
    },
    stdio: 'pipe',
  })
  serverProc = proc

  await waitForServerReady(proc)
})

after(() => {
  serverProc?.kill('SIGTERM')
})

describe('anonsession provider-free SDK <-> compiled Blood server E2E', () => {
  test('Guest-only (zero auth provider) + redirect promote + deferred merge with non-invasive hooks', async () => {
    const proj = await createProject('church-giving-e2e', 'ES256')
    const promotedOrgs: Array<{ orgId: string; userId: string; principalId: string }> = []
    const merges: Array<{ from: string; to: string }> = []

    const anon = createAnonSession({
      baseUrl: BASE_URL,
      projectId: proj.project_id,
      secretKey: proj.secret_key,
      onPromote: ({ userId, principalId, context }) => {
        if (isString(context.orgId)) {
          promotedOrgs.push({ orgId: context.orgId, userId, principalId })
        }
      },
      onMerge: ({ fromPrincipalId, toPrincipalId }) => {
        merges.push({ from: fromPrincipalId, to: toPrincipalId })
      },
    })

    const { session: s1, setCookie } = await anon.mintSession({
      transport: 'cookie',
      context: { orgId: 'org_grace_church' },
    })
    assert.ok(s1.principal_id.startsWith('prn_'))
    assert.equal(s1.refresh_token, null)
    const cookieToken = /as_refresh=([^;]+)/.exec(setCookie ?? '')?.[1]
    assert.ok(cookieToken?.startsWith('asr_'))

    const guestReq = new Request('https://give.church.org/api/donate', {
      headers: { Authorization: `Bearer ${s1.access_token}` },
    })
    const guest = await anon.verifyRequest(guestReq)
    assert.equal(guest?.kind, 'anonymous')
    assert.equal(guest?.principalId, s1.principal_id)
    assert.equal(guest?.context.orgId, 'org_grace_church')

    const resolvedGuest = await anon.resolve(guestReq)
    assert.equal(resolvedGuest?.kind, 'anonymous')
    assert.equal(resolvedGuest?.principalId, s1.principal_id)

    const cookieHeader = `as_refresh=${cookieToken}; app_session=secret_unrelated_cookie`
    const ticket = await anon.startRedirectClaim(
      new Request('https://give.church.org/auth/upgrade', { headers: { Cookie: cookieHeader } }),
    )
    assert.ok(ticket.state.length > 0)

    const promoted = await anon.claim(
      new Request('https://give.church.org/auth/callback', { headers: { Cookie: cookieHeader } }),
      {
        state: ticket.state,
        provider: 'workos',
        userId: 'user_01H_donor',
        email: 'donor@grace.org',
        emailVerified: true,
      },
    )
    assert.equal(promoted.outcome, 'promoted')
    assert.equal(promoted.principalId, s1.principal_id)
    assert.equal(promoted.shouldWriteExternalId, true)
    assert.ok(promoted.clearCookieHeader?.includes('Max-Age=0'))
    assert.deepEqual(promotedOrgs, [
      { orgId: 'org_grace_church', userId: 'user_01H_donor', principalId: s1.principal_id },
    ])

    const stillGuest = await anon.verifyRequestWithResult(guestReq)
    assert.equal(stillGuest.status, 'verified')
    assert.equal(stillGuest.session.principalId, promoted.principalId)
    assert.equal(stillGuest.session.isAnonymous, true)

    const resolvedAuthed = await anon.resolve(guestReq, {
      provider: 'workos',
      userId: 'user_01H_donor',
      email: 'donor@grace.org',
    })
    assert.equal(resolvedAuthed?.kind, 'authenticated')
    assert.equal(resolvedAuthed?.principalId, s1.principal_id)

    if (resolvedAuthed?.kind === 'authenticated') {
      assert.equal(resolvedAuthed.principalLinked, true)
    }

    const { session: s2 } = await anon.mintSession({ context: { orgId: 'org_grace_church' } })
    const deferred = await anon.createDeferredClaim(s2.principal_id, {
      expectedEmail: 'donor@grace.org',
    })
    const merged = await anon.claim(null, {
      deferredToken: deferred.deferred_token,
      provider: 'workos',
      userId: 'user_01H_donor',
      email: 'donor@grace.org',
      emailVerified: true,
    })
    assert.equal(merged.outcome, 'merged')
    assert.equal(merged.principalId, s1.principal_id)
    assert.equal(merged.mergedFromPrincipalId, s2.principal_id)
    assert.deepEqual(merges, [{ from: s2.principal_id, to: s1.principal_id }])

    const first = await anon.exportPrincipals({ limit: 1 })
    assert.equal(first.project_id, proj.project_id)
    assert.equal(first.has_more, true)
    assert.ok(first.next_cursor)
    assert.equal(first.principals.length, 1)
    const last = await anon.exportPrincipals({ limit: 1, cursor: first.next_cursor })
    assert.equal(last.has_more, false)
    assert.equal(last.next_cursor, null)
    assert.equal(last.principals.length, 1)
    const rows = [...first.principals, ...last.principals]
    const account = rows.find((row) => row.id === s1.principal_id)
    const guestRow = rows.find((row) => row.id === s2.principal_id)
    assert.equal(account?.state, 'claimed')
    assert.deepEqual(account.context, { orgId: 'org_grace_church' })
    assert.equal(account.identities[0]?.provider, 'workos')
    assert.equal(account.identities[0]?.external_id, 'user_01H_donor')
    assert.equal(guestRow?.state, 'merged')
    assert.equal(guestRow.merged_into_id, account.id)
    assert.deepEqual(guestRow.identities, [])
    assert.deepEqual((await anon.exportPrincipals({ state: 'claimed' })).principals, [account])
    assert.deepEqual((await anon.exportPrincipals({ state: 'anonymous' })).principals, [])
    await assert.rejects(anon.exportPrincipals({ limit: 501 }), {
      status: 400,
      code: 'invalid_limit',
    })
  })

  test('Extension / agent flow: bearer client + dedupeKey + PKCE handoff + terminal claimed state', async () => {
    const proj = await createProject('cs2-ext-e2e')
    const anon = createAnonSession({
      baseUrl: BASE_URL,
      projectId: proj.project_id,
      secretKey: proj.secret_key,
    })

    const { session: viewerSession } = await anon.mintSession({
      transport: 'bearer',
      dedupeKey: 'twitch_opaque_viewer_42',
      context: { channel: 'esl_cs' },
    })
    const { session: reconnectSession } = await anon.mintSession({
      transport: 'bearer',
      dedupeKey: 'twitch_opaque_viewer_42',
    })
    assert.equal(reconnectSession.deduped, true)
    assert.equal(reconnectSession.principal_id, viewerSession.principal_id)

    const extClient = createAnonSessionClient({
      baseUrl: BASE_URL,
      publishableKey: proj.publishable_key,
    })
    await extClient.hydrate(viewerSession)
    const jwt = await extClient.getAccessToken()
    const verified = await anon.verifyToken(jwt)
    assert.equal(verified.sub, viewerSession.principal_id)

    const handoff = await extClient.startHandoff({ expectedEmail: 'ada@example.com' })
    assert.equal(handoff.claimCode.length, 9)

    const preview = await anon.previewHandoff({ claimCode: handoff.claimCode })
    assert.equal(typeof preview.expires_at, 'number')
    assert.deepEqual(preview, {
      handoff_id: handoff.handoffId,
      principal_id: viewerSession.principal_id,
      context: { channel: 'esl_cs' },
      expires_at: handoff.expiresAt,
      status: 'pending',
    })
    assert.deepEqual(
      await anon.previewHandoff({ claimCode: handoff.claimCode.toLowerCase() }),
      preview,
    )
    const before = await extClient.pollHandoff(handoff)
    assert.equal(before.status, 'pending')

    await assert.rejects(
      anon.claim(null, {
        claimCode: handoff.claimCode,
        provider: 'twitch',
        userId: 'other',
        email: 'other@example.com',
        emailVerified: true,
      }),
      { status: 403, code: 'email_mismatch' },
    )
    const claimRes = await anon.claim(null, {
      claimCode: handoff.claimCode,
      email: 'ada@example.com',
      emailVerified: true,
      provider: 'twitch',
      userId: 'tw_user_777',
    })
    assert.equal(claimRes.outcome, 'promoted')

    const after = await extClient.pollHandoff(handoff)
    assert.equal(after.status, 'redeemed')
    assert.equal(after.claim?.principal_id, viewerSession.principal_id)
    assert.equal(extClient.isClaimed(), true)
    await assert.rejects(anon.previewHandoff({ claimCode: handoff.claimCode }), {
      status: 409,
      code: 'claim_ticket_already_redeemed',
    })
  })

  test('Cookie proxy rotates the refresh cookie and deletion removes the guest', async () => {
    const origin = 'https://app.example'
    const proj = await createProject('proxy-e2e', 'ES256', {
      allowed_origins: [origin],
      abuse_mode: 'adaptive',
    })
    const proxy = createAnonSessionProxy({
      baseUrl: BASE_URL,
      publishableKey: proj.publishable_key,
      allowedOrigins: origin,
    })
    const post = (suffix: string, cookie = '') =>
      proxy(
        new Request(origin + '/api/guest/v1/sessions' + suffix, {
          method: 'POST',
          headers: { origin, authorization: 'Bearer ' + proj.publishable_key, cookie },
          body: JSON.stringify({ transport: 'cookie' }),
        }),
      )
    const minted = await post('')
    assert.equal(minted.status, 201)
    const session = (await minted.json()) as { principal_id: string; refresh_token?: string | null }
    assert.ok(!session.refresh_token)
    const cookie = minted.headers.get('set-cookie')?.split(';')[0]
    assert.ok(cookie)
    const rotated = await post('/refresh', '__session=private; ' + cookie)
    assert.equal(rotated.status, 200)
    const next = rotated.headers.get('set-cookie')?.split(';')[0]
    assert.ok(next && next !== cookie)
    const anon = createAnonSession({
      baseUrl: BASE_URL,
      projectId: proj.project_id,
      secretKey: proj.secret_key,
    })
    assert.deepEqual(await anon.deletePrincipal(session.principal_id), {
      deleted: true,
      principal_id: session.principal_id,
    })
    assert.deepEqual((await anon.exportPrincipals()).principals, [])
    await assert.rejects(anon.deletePrincipal(session.principal_id), {
      status: 404,
      code: 'principal_not_found',
    })
    assert.equal((await post('/refresh', next)).ok, false)
  })

  test('Embedded modal flow + resolve() with externalId shortcut and provider_links fallback', async () => {
    const proj = await createProject('embedded-e2e')
    let lookups = 0
    const anon = createAnonSession({
      baseUrl: BASE_URL,
      projectId: proj.project_id,
      secretKey: proj.secret_key,
      fetchImpl: async (input, init) => {
        if (requestUrl(input).endsWith('/v1/principals/resolve')) lookups++
        return fetch(input, init)
      },
    })
    const me = new Request('https://app.example/api/me')
    const user = { provider: 'clerk', userId: 'user_clerk_99' }
    assert.equal((await anon.resolve(me, user))?.principalId, user.userId)
    assert.equal((await anon.resolve(me, user))?.principalId, user.userId)
    assert.equal(lookups, 1)

    const { session: guest, setCookie } = await anon.mintSession({ transport: 'cookie' })
    const refreshCookie = /as_refresh=([^;]+)/.exec(setCookie ?? '')?.[1]
    assert.ok(refreshCookie?.startsWith('asr_'))

    const claim = await anon.claim(
      new Request('https://app.example/api/claim', {
        headers: { Cookie: `as_refresh=${refreshCookie}` },
      }),
      {
        provider: 'clerk',
        userId: 'user_clerk_99',
      },
    )
    assert.equal(claim.outcome, 'promoted')
    assert.equal(claim.principalId, guest.principal_id)

    const liveSession = await anon.resolve(new Request('https://app.example/api/me'), {
      provider: 'clerk',
      userId: 'user_clerk_99',
    })
    assert.equal(liveSession?.kind, 'authenticated')
    assert.equal(liveSession?.principalId, guest.principal_id)
    assert.equal(lookups, 1)

    const externalIdShortcut = await anon.resolve(new Request('https://app.example/api/me'), {
      provider: 'clerk',
      userId: 'user_never_linked_in_db',
      externalId: guest.principal_id,
    })
    assert.equal(externalIdShortcut?.kind, 'authenticated')
    assert.equal(externalIdShortcut?.principalId, guest.principal_id)
  })

  test('JWKS outage, manual recovery and token rejection produce distinct results', async () => {
    const proj = await createProject('jwks-recovery')
    let offline = true
    const anon = createAnonSession({
      baseUrl: BASE_URL,
      projectId: proj.project_id,
      secretKey: proj.secret_key,
      fetchImpl: async (input, init) => {
        if (offline && requestUrl(input).endsWith('/jwks.json')) throw new TypeError('offline')
        return fetch(input, init)
      },
    })
    const { session } = await anon.mintSession()
    const req = new Request(BASE_URL, {
      headers: { Authorization: `Bearer ${session.access_token}` },
    })
    assert.equal((await anon.verifyRequestWithResult(req)).status, 'unavailable')
    assert.equal(await anon.verifyRequest(req), null)
    offline = false
    await anon.refreshJwks()
    offline = true
    const result = await anon.verifyRequestWithResult(req)
    assert.equal(result.status, 'verified')
    assert.equal(result.session.principalId, session.principal_id)
    const other = await createProject('other-issuer')
    const foreign = createAnonSession({
      baseUrl: BASE_URL,
      projectId: other.project_id,
      secretKey: other.secret_key,
    })
    const rejected = await foreign.verifyRequestWithResult(req)
    assert.equal(rejected.status, 'invalid')
    assert.equal(rejected.error.code, 'unknown_kid')
  })

  test('Zero-downtime Post-Quantum ML-DSA-44 key rotation verified end-to-end by JwksVerifier', async () => {
    const proj = await createProject('pq-e2e', 'ES256')
    const verifier = new JwksVerifier({
      jwksUrl: `${BASE_URL}/v1/projects/${proj.project_id}/.well-known/jwks.json`,
      expectedAudience: proj.project_id,
    })

    const r1 = await fetch(`${BASE_URL}/v1/sessions`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${proj.publishable_key}` },
    })
    const s1 = (await r1.json()) as { access_token: string; principal_id: string; alg: string }
    assert.equal(s1.alg, 'ES256')
    const c1 = await verifier.verify(s1.access_token)
    assert.equal(c1.sub, s1.principal_id)

    const rot = await fetch(`${BASE_URL}/v1/admin/projects/${proj.project_id}/keys/rotate`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${ADMIN_TOKEN}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ alg: 'ML-DSA-44' }),
    })
    assert.equal(rot.status, 200)

    const r2 = await fetch(`${BASE_URL}/v1/sessions`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${proj.publishable_key}` },
    })
    const s2 = (await r2.json()) as { access_token: string; principal_id: string; alg: string }
    assert.equal(s2.alg, 'ML-DSA-44')
    const c2 = await verifier.verify(s2.access_token)
    assert.equal(c2.sub, s2.principal_id)

    const c1Again = await verifier.verify(s1.access_token)
    assert.equal(c1Again.sub, s1.principal_id)
  })

  test('Webhook secrets are issued once per endpoint and rotate independently', async () => {
    const webhook_url = 'https://example.com/events'
    const project = await createProject('hooks', 'ES256', { webhook_url })
    assert.match(project.webhook_secret!, /^whsec_.+/)
    assert.notEqual(project.webhook_secret, project.secret_key)

    const patch = async (projectId: string, body: JsonObject) => {
      const res = await fetch(`${BASE_URL}/v1/admin/projects/${projectId}`, {
        method: 'PATCH',
        headers: { Authorization: `Bearer ${ADMIN_TOKEN}`, 'Content-Type': 'application/json' },
        body: JSON.stringify(body),
      })
      assert.equal(res.status, 200)
      const result = (await res.json()) as {
        rotated_secret_key: string | null
        webhook_secret?: string
        rotated_webhook_secret: string | null
        webhook_url: string | null
      }
      assert.equal(result.rotated_secret_key, null)
      assert.equal(result.webhook_secret, undefined)
      return result
    }

    const changed = await patch(project.project_id, { webhook_url: webhook_url + '/new' })
    assert.equal(changed.rotated_webhook_secret, null)
    const rotated = await patch(project.project_id, { rotate_webhook_secret: true })
    assert.match(rotated.rotated_webhook_secret!, /^whsec_.+/)
    assert.notEqual(rotated.rotated_webhook_secret, project.webhook_secret)
    const removed = await patch(project.project_id, { clear_webhook_url: true })
    assert.equal(removed.webhook_url, null)
    assert.equal(removed.rotated_webhook_secret, null)
    const restored = await patch(project.project_id, { webhook_url })
    assert.match(restored.rotated_webhook_secret!, /^whsec_.+/)
    assert.notEqual(restored.rotated_webhook_secret, rotated.rotated_webhook_secret)
    const blank = await createProject('no-hooks', 'ES256', { webhook_url: ' ' })
    assert.equal(blank.webhook_secret, null)
    const disabled = await patch(blank.project_id, { rotate_webhook_secret: true })
    assert.equal(disabled.webhook_url, null)
    assert.equal(disabled.rotated_webhook_secret, null)
    const enabled = await patch(blank.project_id, { webhook_url })
    assert.match(enabled.rotated_webhook_secret!, /^whsec_.+/)
  })

  test('Agent & LLM discovery endpoints (/openapi.json, /llms.txt, /llms-full.txt, agent-card, oidc)', async () => {
    const proj = await createProject('discovery-e2e')

    const idxRes = await fetch(`${BASE_URL}/`)
    assert.equal(idxRes.status, 200)
    const idx = (await idxRes.json()) as {
      service: string
      discovery: {
        mcp: string
        workos_agent_auth: string
        oauth_protected_resource: string
        openapi: string
        agent_card: string
        live: string
        ready: string
      }
    }
    assert.equal(idx.service, 'anonsession')
    assert.ok(idx.discovery.openapi.endsWith('/openapi.json'))
    assert.ok(idx.discovery.live.endsWith('/livez'))
    assert.ok(idx.discovery.ready.endsWith('/readyz'))

    const liveRes = await fetch(`${BASE_URL}/livez`)
    assert.equal(liveRes.status, 200)
    assert.equal(((await liveRes.json()) as { status: string }).status, 'ok')

    const readyRes = await fetch(`${BASE_URL}/readyz`)
    assert.equal(readyRes.status, 200)
    const ready = (await readyRes.json()) as { status: string; db: string }
    assert.equal(ready.status, 'ready')
    assert.equal(ready.db, 'ok')

    const healthRes = await fetch(`${BASE_URL}/healthz`)
    assert.equal(healthRes.status, 200)
    const health = (await healthRes.json()) as { status: string; db: string }
    assert.equal(health.status, 'ok')
    assert.equal(health.db, 'ok')

    const oapiRes = await fetch(`${BASE_URL}/openapi.json`)
    assert.equal(oapiRes.status, 200)
    const oapi = (await oapiRes.json()) as { openapi: string; paths: JsonObject }
    assert.equal(oapi.openapi, '3.1.0')
    assert.ok('/livez' in oapi.paths)
    assert.ok('/readyz' in oapi.paths)
    assert.ok('/v1/sessions' in oapi.paths)
    assert.ok('/v1/claims/handoff' in oapi.paths)

    const llmsRes = await fetch(`${BASE_URL}/llms.txt`)
    assert.equal(llmsRes.status, 200)
    assert.ok((await llmsRes.text()).includes('# AnonSession'))

    const llmsFullRes = await fetch(`${BASE_URL}/llms-full.txt`)
    assert.equal(llmsFullRes.status, 200)
    assert.ok((await llmsFullRes.text()).includes('POST /v1/claims/handoff'))

    const cardRes = await fetch(`${BASE_URL}/.well-known/agent-card.json`)
    assert.equal(cardRes.status, 200)
    const card = (await cardRes.json()) as { name: string; skills: Array<{ id: string }> }
    assert.equal(idx.discovery.mcp, 'https://manage.anonsession.com/mcp')
    assert.equal(idx.discovery.workos_agent_auth, 'https://anonsession.com/auth.md')
    assert.equal(
      idx.discovery.oauth_protected_resource,
      'https://anonsession.com/.well-known/oauth-protected-resource',
    )
    assert.ok('/agent/me' in oapi.paths)

    for (const path of [
      '/mcp',
      '/auth/email',
      '/auth/verify',
      '/workos/webhook',
      '/account/alerts',
      '/authorize',
    ])
      assert.ok(path in oapi.paths)

    assert.ok('/.well-known/oauth-protected-resource' in oapi.paths)
    assert.ok(card.skills.some((s) => s.id === 'verify-workos-agent'))
    assert.ok(card.skills.some((s) => s.id === 'remote-mcp'))
    assert.equal(card.name, 'AnonSession')
    assert.ok(card.skills.some((s) => s.id === 'pkce-human-claim-handoff'))

    const oidcRes = await fetch(
      `${BASE_URL}/v1/projects/${proj.project_id}/.well-known/openid-configuration`,
    )
    assert.equal(oidcRes.status, 200)
    const oidc = (await oidcRes.json()) as {
      jwks_uri: string
      id_token_signing_alg_values_supported: string[]
    }
    assert.ok(oidc.jwks_uri.endsWith(`/v1/projects/${proj.project_id}/.well-known/jwks.json`))
    assert.ok(oidc.id_token_signing_alg_values_supported.includes('ML-DSA-44'))

    const authMdRes = await fetch(`${BASE_URL}/auth.md`)
    assert.equal(authMdRes.status, 200)
    const authMd = await authMdRes.text()
    assert.ok(authMd.includes('/v1/challenges/pow'))
    assert.ok(authMd.includes('/v1/claims/handoff'))
  })

  test('Headless agent auto-PoW + server mintEndpoint proxy against hybrid challenge project', async () => {
    const proj = await createProject('agent-challenge-e2e', 'ES256', { abuse_mode: 'challenge' })

    const strictClient = createAnonSessionClient({
      baseUrl: BASE_URL,
      publishableKey: proj.publishable_key,
      autoPow: false,
    })
    await assert.rejects(
      () => strictClient.ensureSession(),
      (err) => err instanceof AnonSessionError && err.code === 'challenge_required',
    )

    const agentClient = createAnonSessionClient({
      baseUrl: BASE_URL,
      publishableKey: proj.publishable_key,
    })
    const session = await agentClient.ensureSession()
    assert.ok(session.principalId.startsWith('prn_'))

    const verifier = new JwksVerifier({
      jwksUrl: `${BASE_URL}/v1/projects/${proj.project_id}/.well-known/jwks.json`,
      expectedAudience: proj.project_id,
    })
    const claims = await verifier.verify(session.accessToken)
    assert.equal(claims.sub, session.principalId)

    const anon = createAnonSession({
      baseUrl: BASE_URL,
      projectId: proj.project_id,
      secretKey: proj.secret_key,
    })
    const proxiedClient = createAnonSessionClient({
      baseUrl: BASE_URL,
      publishableKey: proj.publishable_key,
      mintEndpoint: 'https://app.local/api/anon/session',
      fetchImpl: async (input, init) => {
        const url = requestUrl(input)

        if (url === 'https://app.local/api/anon/session') {
          const { session: s } = await anon.mintSession({
            transport: 'bearer',
            context: { via: 'backend_proxy' },
          })

          return new Response(JSON.stringify(s), {
            status: 201,
            headers: { 'Content-Type': 'application/json' },
          })
        }

        return fetch(input, init)
      },
    })
    const proxied = await proxiedClient.ensureSession()
    const proxiedClaims = await verifier.verify(proxied.accessToken)
    assert.equal(proxiedClaims.ctx.via, 'backend_proxy')
  })

  test('Security regressions: unverified email blocked, no cookie leakage, hook replay recovery, stale JWKS fallback, restricted localStorage', async () => {
    const proj = await createProject('security-reg-e2e')
    const forwardedCookies: Array<string | null> = []
    let mergeAttempts = 0
    let failFirstMerge = true

    const anon = createAnonSession({
      baseUrl: BASE_URL,
      projectId: proj.project_id,
      secretKey: proj.secret_key,
      fetchImpl: async (input, init) => {
        const headers = new Headers(init?.headers)

        if (requestUrl(input).includes('/v1/claims/')) {
          forwardedCookies.push(headers.get('cookie'))
        }

        return fetch(input, init)
      },
      onMerge: () => {
        mergeAttempts += 1

        if (failFirstMerge) {
          failFirstMerge = false

          throw new Error('simulated transient DB failure during onMerge')
        }
      },
    })

    const { session: s1 } = await anon.mintSession({ transport: 'bearer' })

    await anon.startRedirectClaim(
      new Request('https://app.example/upgrade', {
        headers: { Cookie: `as_refresh=${s1.refresh_token}; app_secret=do_not_leak` },
      }),
    )
    assert.deepEqual(forwardedCookies, [null])

    const deferred = await anon.createDeferredClaim(s1.principal_id, {
      expectedEmail: 'donor@grace.org',
    })
    await assert.rejects(
      () =>
        anon.claim(null, {
          deferredToken: deferred.deferred_token,
          provider: 'workos',
          userId: 'user_unverified_1',
          email: 'donor@grace.org',
          emailVerified: false,
        }),
      (err) => err instanceof AnonSessionError && err.code === 'email_verification_required',
    )

    const firstProm = await anon.claim(null, {
      deferredToken: deferred.deferred_token,
      provider: 'workos',
      userId: 'user_verified_1',
      email: 'donor@grace.org',
      emailVerified: true,
    })
    assert.equal(firstProm.outcome, 'promoted')

    const { session: s2 } = await anon.mintSession({ transport: 'bearer' })
    const def2 = await anon.createDeferredClaim(s2.principal_id)

    await assert.rejects(() =>
      anon.claim(null, {
        deferredToken: def2.deferred_token,
        provider: 'workos',
        userId: 'user_verified_1',
      }),
    )
    assert.equal(mergeAttempts, 1)

    const retryRes = await anon.claim(null, {
      deferredToken: def2.deferred_token,
      provider: 'workos',
      userId: 'user_verified_1',
    })
    assert.equal(retryRes.idempotentReplay, true)
    assert.equal(mergeAttempts, 2)

    await assert.rejects(
      () => anon.verifyToken('!!!.@@@.###'),
      (err) => err instanceof AnonSessionError && err.code === 'malformed_jwt',
    )

    let jwksShouldFail = false
    const resilientVerifier = new JwksVerifier({
      jwksUrl: `${BASE_URL}/v1/projects/${proj.project_id}/.well-known/jwks.json`,
      expectedAudience: proj.project_id,
      cacheTtlMs: -1,
      maxStaleMs: 60_000,
      fetchImpl: async (input, init) => {
        if (jwksShouldFail) return new Response('down', { status: 503 })

        return fetch(input, init)
      },
    })
    await resilientVerifier.verify(s1.access_token, { requireAnon: true, requireExp: true })
    jwksShouldFail = true
    const staleVerified = await resilientVerifier.verify(s1.access_token, {
      requireAnon: true,
      requireExp: true,
    })
    assert.equal(staleVerified.sub, s1.principal_id)

    const prevDescriptor = Object.getOwnPropertyDescriptor(globalThis, 'localStorage')
    Object.defineProperty(globalThis, 'localStorage', {
      configurable: true,
      get() {
        throw new Error('SecurityError: storage blocked')
      },
    })

    try {
      const restricted = createAnonSessionClient({
        baseUrl: BASE_URL,
        publishableKey: proj.publishable_key,
      })
      assert.equal(restricted.getPrincipalId(), null)
    } finally {
      if (prevDescriptor) {
        Object.defineProperty(globalThis, 'localStorage', prevDescriptor)
      }
    }
  })
})
