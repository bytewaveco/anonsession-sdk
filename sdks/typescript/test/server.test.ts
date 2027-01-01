import assert from 'node:assert/strict'
import { generateKeyPairSync, sign } from 'node:crypto'
import { test } from 'node:test'

import { AnonSessionError } from '../dist/index.js'
import { createAnonSession } from '../dist/server/index.js'

import type {
  HandoffPreviewResult,
  PrincipalExportResult,
  VerifyRequestResult,
} from '../dist/index.js'

const options = { baseUrl: 'https://api.example', projectId: 'prj_test', secretKey: 'sk_test' }
const user = { provider: 'clerk', userId: 'u1' }
const req = new Request('https://app.example')
const miss = { found: false, principal_id: null, external_id_synced: false }
const promotion = {
  outcome: 'promoted',
  principal_id: 'prn_linked',
  provider: user.provider,
  provider_user_id: user.userId,
  context_json: '{}',
  merged_from_principal_id: null,
  should_write_external_id: true,
  idempotent_replay: false,
}

test('preview sends only claim_code and returns pending context without completing', async () => {
  const preview: HandoffPreviewResult = {
    handoff_id: 'clm_1',
    principal_id: 'prn_1',
    status: 'pending',
    context: { app: { name: 'draft' } },
    expires_at: 100,
  }
  const anon = createAnonSession({
    ...options,
    fetchImpl: async (input, init) => {
      assert.equal(input, options.baseUrl + '/v1/claims/handoff/preview')
      assert.equal(init?.method, 'POST')
      assert.equal(new Headers(init?.headers).get('authorization'), 'Bearer sk_test')
      assert.equal(init?.body, JSON.stringify({ claim_code: 'ABCD-1234' }))
      return Response.json(preview)
    },
  })
  assert.deepEqual(await anon.previewHandoff({ claimCode: 'ABCD-1234' }), preview)
})

test('preview and export preserve API error statuses and codes', async () => {
  for (const [status, code] of [
    [400, 'invalid_claim_code'],
    [403, 'server_key_required'],
    [403, 'claim_ticket_revoked'],
    [403, 'principal_revoked'],
    [404, 'claim_code_not_found'],
    [409, 'claim_ticket_expired'],
    [409, 'claim_ticket_already_redeemed'],
    [409, 'already_claimed'],
    [409, 'principal_expired'],
    [429, 'rate_limited'],
  ] as const) {
    const anon = createAnonSession({
      ...options,
      fetchImpl: async () => Response.json({ error: { code } }, { status }),
    })
    await assert.rejects(anon.previewHandoff({ claimCode: 'ABCD-1234' }), { status, code })
    if (code === 'server_key_required')
      await assert.rejects(anon.exportPrincipals(), { status, code })
  }
})

test('export omits defaults and encodes opaque cursors without adding query parameters', async () => {
  const cursor = 'abc+/=?&limit=123#'
  const first: PrincipalExportResult = {
    project_id: options.projectId,
    exported_at: 123,
    principals: [
      {
        id: 'prn_old',
        state: 'merged',
        merged_into_id: 'prn_linked',
        created_at: 100,
        expires_at: 200,
        claimed_at: 120,
        identities: [],
      },
    ],
    next_cursor: cursor,
    has_more: true,
  }
  const last: PrincipalExportResult = {
    ...first,
    principals: [
      {
        ...first.principals[0]!,
        id: 'prn_linked',
        state: 'claimed',
        merged_into_id: null,
        identities: [{ provider: 'clerk', external_id: 'u1', linked_at: 110 }],
      },
    ],
    next_cursor: null,
    has_more: false,
  }
  let calls = 0
  const anon = createAnonSession({
    ...options,
    fetchImpl: async (input, init) => {
      const url = new URL(String(input))
      assert.equal(url.pathname, '/v1/principals/export')
      assert.equal(init?.method, 'GET')
      assert.equal(init?.body, undefined)
      assert.equal(new Headers(init?.headers).get('authorization'), 'Bearer sk_test')
      if (++calls === 1) {
        assert.equal(url.search, '')
        return Response.json(first)
      }
      assert.deepEqual(
        [...url.searchParams],
        [
          ['limit', '500'],
          ['cursor', cursor],
          ['state', 'all'],
        ],
      )
      return Response.json(last)
    },
  })
  assert.deepEqual(await anon.exportPrincipals(), first)
  assert.deepEqual(await anon.exportPrincipals({ limit: 500, cursor, state: 'all' }), last)
})

test('resolve caches explicit misses for five seconds and never reuses them on errors', async (t) => {
  t.mock.timers.enable({ apis: ['Date'], now: 1000 })
  let calls = 0
  const anon = createAnonSession({
    ...options,
    fetchImpl: async () => {
      calls++
      if (calls === 1) return Response.json(miss)
      if (calls === 2) return new Response('down', { status: 503 })
      return Response.json({ ...miss, found: true, principal_id: 'prn_linked' })
    },
  })
  assert.equal((await anon.resolve(req, user))?.principalId, 'u1')
  t.mock.timers.tick(4999)
  assert.equal((await anon.resolve(req, user))?.principalId, 'u1')
  assert.equal(
    (await anon.resolve(req, { ...user, externalId: 'prn_trusted' }))?.principalId,
    'prn_trusted',
  )
  assert.equal(calls, 1)
  t.mock.timers.tick(1)
  await assert.rejects(anon.resolve(req, user), { status: 503 })
  assert.equal((await anon.resolve(req, user))?.principalId, 'prn_linked')
  assert.equal(calls, 3)
})

test('provider and user IDs containing colons remain distinct cache keys', async () => {
  let calls = 0
  const anon = createAnonSession({
    ...options,
    fetchImpl: async () =>
      Response.json(++calls === 1 ? miss : { found: true, principal_id: 'prn_other' }),
  })
  const a = { provider: 'oidc:a', userId: 'b' }
  const b = { provider: 'oidc', userId: 'a:b' }
  assert.equal((await anon.resolve(req, a))?.principalId, 'b')
  assert.equal((await anon.resolve(req, b))?.principalId, 'prn_other')
  assert.equal((await anon.resolve(req, a))?.principalId, 'b')
  assert.equal(calls, 2)
})

test('a late miss cannot replace a completed link even when its hook throws', async () => {
  const pending = Promise.withResolvers<Response>()
  const anon = createAnonSession({
    ...options,
    fetchImpl: async (input) =>
      String(input).endsWith('/resolve') ? pending.promise : Response.json(promotion),
    onPromote: () => {
      throw new Error('write failed')
    },
  })
  const resolving = anon.resolve(req, user)
  await assert.rejects(anon.claim(null, { ...user, claimCode: 'ABCD-1234' }), /write failed/)
  pending.resolve(Response.json(miss))
  assert.equal((await resolving)?.principalId, 'prn_linked')
  assert.equal((await anon.resolve(req, user))?.principalId, 'prn_linked')
})

const { publicKey, privateKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' })
const jwk = { ...publicKey.export({ format: 'jwk' }), kid: 'known', alg: 'ES256' }

function signedRequest(kid = 'known', exp = Math.floor(Date.now() / 1000) + 600): Request {
  const encode = (value: object) => Buffer.from(JSON.stringify(value)).toString('base64url')
  const payload = encode({
    exp,
    sub: 'prn_guest',
    anon: true,
    aud: options.projectId,
    iss: options.baseUrl + '/v1/projects/' + options.projectId,
  })
  const input = encode({ alg: 'ES256', kid }) + '.' + payload
  const signature = sign('sha256', Buffer.from(input), {
    key: privateKey,
    dsaEncoding: 'ieee-p1363',
  })
  return new Request(req.url, {
    headers: { authorization: 'Bearer ' + input + '.' + signature.toString('base64url') },
  })
}

test('missing and malformed credentials require no JWKS. HTTP, network and document errors are unavailable', async () => {
  const token = signedRequest()
  for (const fetchKeys of [
    () => new Response('denied', { status: 401 }),
    () => new Response('down', { status: 503 }),
    () => new Response('not JSON'),
    () => Response.json({}),
    () => {
      throw new TypeError('disconnected')
    },
  ]) {
    let calls = 0
    const anon = createAnonSession({
      ...options,
      fetchImpl: async () => {
        calls++
        return fetchKeys()
      },
    })
    assert.deepEqual(await anon.verifyRequestWithResult(req), { status: 'missing' })
    for (const malformed of ['bad', 'bnVsbA.e30.AA']) {
      const bad = new Request(req.url, { headers: { authorization: 'Bearer ' + malformed } })
      assert.equal((await anon.verifyRequestWithResult(bad)).status, 'invalid')
      assert.equal(await anon.verifyRequest(bad), null)
    }
    assert.equal(calls, 0)
    const result: VerifyRequestResult = await anon.verifyRequestWithResult(token)
    assert.equal(result.status, 'unavailable')
    assert.ok(result.error instanceof AnonSessionError)
    assert.equal(result.error.code, 'jwks_fetch_failed')
    assert.equal(await anon.verifyRequest(token), null)
    await assert.rejects(anon.refreshJwks(), { code: 'jwks_fetch_failed' })
  }
})

test('JWKS cache TTL, maximum total stale age and JWT clock tolerance are configurable', async (t) => {
  t.mock.timers.enable({ apis: ['Date'], now: 100_000 })
  let calls = 0
  const anon = createAnonSession({
    ...options,
    jwksCacheTtlMs: 1000,
    jwksMaxStaleMs: 2000,
    clockToleranceSec: 2,
    fetchImpl: async () =>
      ++calls === 1 ? Response.json({ keys: [jwk] }) : new Response('down', { status: 503 }),
  })
  await Promise.all([anon.refreshJwks(), anon.refreshJwks()])
  assert.equal((await anon.verifyRequestWithResult(signedRequest('known', 99))).status, 'verified')
  const expired = await anon.verifyRequestWithResult(signedRequest('known', 97))
  assert.equal(expired.status, 'invalid')
  assert.equal(expired.error.code, 'token_expired')
  assert.equal(calls, 1)
  t.mock.timers.tick(1000)
  assert.equal((await anon.verifyRequestWithResult(signedRequest())).status, 'verified')
  assert.equal(calls, 2)
  assert.equal((await anon.verifyRequestWithResult(signedRequest('new'))).status, 'unavailable')
  t.mock.timers.tick(1001)
  assert.equal((await anon.verifyRequestWithResult(signedRequest())).status, 'unavailable')
})

test('unknown key refresh shares outage during cooldown and recovers with a manual reload', async () => {
  let calls = 0
  const anon = createAnonSession({
    ...options,
    fetchImpl: async () => {
      if (++calls === 2) throw new Error('offline')
      return Response.json({ keys: [jwk] })
    },
  })
  await anon.refreshJwks()
  const rotated = signedRequest('rotated')
  const verify = () => anon.verifyRequestWithResult(rotated)
  const results = await Promise.all([verify(), verify()])
  for (const result of results) assert.equal(result.status, 'unavailable')
  assert.equal((await verify()).status, 'unavailable')
  assert.equal(calls, 2)
  await anon.refreshJwks()
  const rejected = await verify()
  assert.equal(rejected.status, 'invalid')
  assert.equal(rejected.error.code, 'unknown_kid')
  assert.equal(calls, 3)
})

test('zero stale allowance rejects a failed reload even within the same millisecond', async (t) => {
  t.mock.timers.enable({ apis: ['Date'], now: 100_000 })
  let offline = false
  const anon = createAnonSession({
    ...options,
    jwksCacheTtlMs: 0,
    jwksMaxStaleMs: 0,
    fetchImpl: async () =>
      offline ? new Response('down', { status: 503 }) : Response.json({ keys: [jwk] }),
  })
  await anon.refreshJwks()
  offline = true
  assert.equal((await anon.verifyRequestWithResult(signedRequest())).status, 'unavailable')
})
