import assert from 'node:assert/strict'
import { generateKeyPairSync, sign } from 'node:crypto'
import { test } from 'node:test'

import { createAnonSessionClient } from '../dist/client/index.js'
import { AnonSessionError, createAnonSessionProxy } from '../dist/index.js'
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
        context: { draft: true },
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

const origin = 'https://app.example'
const proxyOptions = { publishableKey: 'pk_test', allowedOrigins: origin }
const proxyHeaders = { origin, authorization: 'Bearer pk_test' }

test('proxy checks method, exact path, origin and publishable key before forwarding', async () => {
  assert.throws(
    () => createAnonSessionProxy({ ...proxyOptions, publishableKey: 'sk_secret' }),
    TypeError,
  )
  const proxy = createAnonSessionProxy({
    ...proxyOptions,
    fetchImpl: async () => assert.fail('unexpected forward'),
  })
  const path = '/api/guest/v1/sessions'
  for (const [url, method, headers, status] of [
    [path, 'GET', proxyHeaders, 405],
    [path + '/extra', 'POST', proxyHeaders, 404],
    ['/api/guest/v1/claims/complete', 'POST', proxyHeaders, 404],
    ['/v1/sessions', 'POST', proxyHeaders, 404],
    [path, 'POST', { ...proxyHeaders, origin: origin + '.evil.test' }, 403],
    [path, 'POST', { authorization: proxyHeaders.authorization }, 403],
    [path, 'POST', { origin }, 401],
    [path, 'POST', { origin, authorization: 'Bearer sk_test' }, 401],
  ] as const) {
    const res = await proxy(new Request(origin + url, { method, headers }))
    assert.equal(res.status, status)
    assert.equal(res.headers.get('cache-control'), 'no-store')
  }
})

test('proxy streams only public routes, refresh cookie and explicitly trusted IP', async () => {
  for (const trusted of [false, true]) {
    const prefix = trusted ? '/guest' : '/api/guest'
    for (const path of [
      '/v1/sessions',
      '/v1/sessions/refresh',
      '/v1/sessions/revoke',
      '/v1/challenges/pow',
    ]) {
      const proxy = createAnonSessionProxy({
        ...proxyOptions,
        allowedOrigins: ['https://other.example', origin],
        ...(trusted
          ? {
              basePath: prefix + '/',
              baseUrl: options.baseUrl + '/',
              trustedIpHeader: 'cf-connecting-ip',
            }
          : {}),
        fetchImpl: async (url, init) => {
          assert.equal(url, (trusted ? options.baseUrl : 'https://api.anonsession.com') + path)
          assert.equal(init?.redirect, 'error')
          assert.equal(init?.method, 'POST')
          const headers = new Headers(init.headers)
          assert.equal(headers.get('authorization'), proxyHeaders.authorization)
          assert.equal(headers.get('origin'), origin)
          assert.equal(headers.get('cookie'), 'as_refresh=asr_1')
          assert.equal(headers.get('x-real-ip'), trusted ? '192.0.2.1' : null)
          assert.equal(headers.has('x-forwarded-for'), false)
          assert.equal(await new Response(init.body).text(), '{}')
          return new Response('limited', {
            status: 429,
            headers: {
              'set-cookie': 'as_refresh=asr_2; HttpOnly',
              'retry-after': '5',
              'x-private': 'secret',
            },
          })
        },
      })
      const res = await proxy(
        new Request(origin + prefix + path + '?ignored', {
          method: 'POST',
          body: '{}',
          headers: {
            ...proxyHeaders,
            cookie: '__session=private; as_refresh=asr_1; other=secret',
            'cf-connecting-ip': '192.0.2.1',
            'x-real-ip': 'spoof',
            'x-forwarded-for': 'spoof',
          },
        }),
      )
      assert.equal(res.status, 429)
      assert.equal(res.headers.get('cache-control'), 'no-store')
      assert.equal(res.headers.get('set-cookie'), 'as_refresh=asr_2; HttpOnly')
      assert.equal(res.headers.get('retry-after'), '5')
      assert.equal(res.headers.has('x-private'), false)
      assert.equal(await res.text(), 'limited')
    }
  }
})

test('handoff binds optional email and sends only verified email at completion', async () => {
  const email = 'ada@example.com'
  for (const bound of [false, true]) {
    const client = createAnonSessionClient({
      publishableKey: 'pk_test',
      transport: 'cookie',
      fetchImpl: async (_, init) => {
        const body = JSON.parse(String(init?.body)) as Record<string, string>
        assert.equal(body.expected_email, bound ? email : undefined)
        assert.match(body.code_challenge!, /^[a-f0-9]{64}$/)
        return Response.json({ claim_code: 'ABCD-1234' })
      },
    })
    await client.hydrate({ principal_id: 'prn_1', access_token: 'jwt', expires_at: 4_000_000_000 })
    const handoff = bound
      ? await client.startHandoff({ expectedEmail: email })
      : await client.startHandoff()
    const anon = createAnonSession({
      ...options,
      fetchImpl: async (_, init) => {
        const body = JSON.parse(String(init?.body)) as Record<string, string>
        assert.equal(body.verified_email, bound ? email : undefined)
        return Response.json(promotion)
      },
    })
    await anon.claim(null, { ...user, claimCode: handoff.claimCode, email, emailVerified: bound })
  }
})

test('positive links expire even during outages and are evicted at capacity', async (t) => {
  t.mock.timers.enable({ apis: ['Date'], now: 1000 })
  let calls = 0
  let offline = false
  const anon = createAnonSession({
    ...options,
    fetchImpl: async () => {
      calls++
      return offline
        ? new Response('down', { status: 503 })
        : Response.json({ found: true, principal_id: 'prn_linked' })
    },
  })
  for (let i = 0; i <= 4096; i++) await anon.resolve(req, { ...user, userId: String(i) })
  await anon.resolve(req, { ...user, userId: '0' })
  assert.equal(calls, 4098)
  offline = true
  t.mock.timers.tick(59_999)
  assert.equal((await anon.resolve(req, { ...user, userId: '0' }))?.principalId, 'prn_linked')
  t.mock.timers.tick(1)
  await assert.rejects(anon.resolve(req, { ...user, userId: '0' }), { status: 503 })
})

test('delete uses the server key, clears local links and rejects stale in-flight lookups', async () => {
  const pending = Promise.withResolvers<Response>()
  const deleted = { deleted: true, principal_id: 'prn_linked' }
  let calls = 0
  const anon = createAnonSession({
    ...options,
    fetchImpl: async (url, init) => {
      if (init?.method === 'DELETE') {
        assert.equal(url, options.baseUrl + '/v1/principals/prn_linked')
        assert.equal(new Headers(init.headers).get('authorization'), 'Bearer sk_test')
        return Response.json(deleted)
      }
      calls++
      if (calls === 2) return pending.promise
      return Response.json(calls === 1 ? { found: true, principal_id: 'prn_linked' } : miss)
    },
  })
  await assert.rejects(anon.deletePrincipal('prn_1/../other'), TypeError)
  assert.equal((await anon.resolve(req, user))?.principalId, 'prn_linked')
  const resolving = anon.resolve(req, { ...user, userId: 'second' })
  assert.deepEqual(await anon.deletePrincipal('prn_linked'), deleted)
  pending.resolve(Response.json({ found: true, principal_id: 'prn_linked' }))
  assert.equal((await resolving)?.principalId, 'second')
  assert.equal((await anon.resolve(req, user))?.principalId, user.userId)
})

test('failed deletePrincipal still invalidates local links and preserves the error', async () => {
  let lookups = 0
  const anon = createAnonSession({
    baseUrl: 'https://api.test',
    projectId: 'prj_1',
    secretKey: 'sk_1',
    fetchImpl: async (input, init) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.href : input.url
      if (init?.method === 'DELETE' && url.endsWith('/v1/principals/prn_linked')) {
        throw new Error('connection reset after delete')
      }
      lookups++
      return Response.json(
        lookups === 1
          ? { found: true, principal_id: 'prn_linked' }
          : { found: false, principal_id: null },
      )
    },
  })
  const req = new Request('https://app.test')
  const user = { provider: 'workos', userId: 'user_del_fail' }
  assert.equal((await anon.resolve(req, user))?.principalId, 'prn_linked')
  await assert.rejects(anon.deletePrincipal('prn_linked'), /connection reset after delete/)
  assert.equal((await anon.resolve(req, user))?.principalId, user.userId)
  assert.equal(lookups, 2)
})

test('sessionType flows through client mint, auto-PoW retry, mintEndpoint, server mint, principal, and export', async () => {
  const seenMintBodies: Array<Record<string, unknown>> = []
  let powRequired = true

  const client = createAnonSessionClient({
    baseUrl: 'https://api.test',
    publishableKey: 'pk_test',
    sessionType: 'agent',
    fetchImpl: async (input, init) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.href : input.url
      const body = init?.body ? (JSON.parse(String(init.body)) as Record<string, unknown>) : {}
      if (url.endsWith('/v1/challenges/pow')) {
        return Response.json({
          challenge: 'pow_st_1',
          difficulty: 4,
          algorithm: 'sha256-leading-zero-bits',
          expires_at: 4_000_000_000,
        })
      }
      if (url.endsWith('/v1/sessions')) {
        seenMintBodies.push(body)
        if (powRequired) {
          powRequired = false
          return Response.json({ code: 'pow_required', message: 'PoW required' }, { status: 403 })
        }
        return Response.json({
          principal_id: 'prn_agent_1',
          access_token: 'jwt_agent_1',
          refresh_token: 'asr_agent_1',
          token_type: 'Bearer',
          expires_in: 600,
          expires_at: 4_000_000_000,
          alg: 'ES256',
          deduped: false,
          session_type: 'agent',
        })
      }
      return new Response('not found', { status: 404 })
    },
  })

  const active = await client.ensureSession()
  assert.equal(active.principalId, 'prn_agent_1')
  assert.equal(seenMintBodies.length, 2)
  assert.equal(seenMintBodies[0]?.session_type, 'agent')
  assert.equal(seenMintBodies[1]?.session_type, 'agent')
  assert.ok(seenMintBodies[1]?.pow_nonce)

  const seenEndpointBodies: Array<Record<string, unknown>> = []
  const proxied = createAnonSessionClient({
    publishableKey: 'pk_test',
    mintEndpoint: 'https://app.test/api/anon',
    sessionType: 'human',
    fetchImpl: async (_, init) => {
      seenEndpointBodies.push(JSON.parse(String(init?.body)) as Record<string, unknown>)
      return Response.json({
        principal_id: 'prn_human_1',
        access_token: 'jwt_human_1',
        refresh_token: 'asr_human_1',
        token_type: 'Bearer',
        expires_in: 600,
        expires_at: 4_000_000_000,
        alg: 'ES256',
        deduped: false,
        session_type: 'human',
      })
    },
  })
  await proxied.ensureSession()
  assert.deepEqual(seenEndpointBodies, [{ transport: 'bearer', session_type: 'human' }])

  const serverBodies: Array<Record<string, unknown>> = []
  const anon = createAnonSession({
    ...options,
    fetchImpl: async (input, init) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.href : input.url
      if (url.endsWith('/v1/sessions')) {
        serverBodies.push(JSON.parse(String(init?.body)) as Record<string, unknown>)
        return Response.json({
          principal_id: 'prn_srv_1',
          access_token: 'jwt_srv_1',
          refresh_token: 'asr_srv_1',
          token_type: 'Bearer',
          expires_in: 600,
          expires_at: 4_000_000_000,
          alg: 'ES256',
          deduped: false,
          session_type: serverBodies.at(-1)?.session_type ?? null,
        })
      }
      if (url.endsWith('/v1/principals/prn_srv_1')) {
        return Response.json({
          id: 'prn_srv_1',
          project_id: 'prj_1',
          status: 'active',
          merged_into_id: null,
          context_json: '{}',
          created_at: 1000,
          last_seen_at: 1000,
          expires_at: 2000,
          claimed_at: null,
          session_type: 'agent',
        })
      }
      if (url.includes('/v1/principals/export')) {
        return Response.json({
          project_id: 'prj_1',
          exported_at: 1000,
          principals: [
            {
              id: 'prn_srv_1',
              state: 'anonymous',
              merged_into_id: null,
              created_at: 1000,
              expires_at: 2000,
              claimed_at: null,
              context: {},
              session_type: 'agent',
              identities: [],
            },
            {
              id: 'prn_srv_future',
              state: 'anonymous',
              merged_into_id: null,
              created_at: 1000,
              expires_at: 2000,
              claimed_at: null,
              context: {},
              session_type: 'future_label',
              identities: [],
            },
          ],
          next_cursor: null,
          has_more: false,
        })
      }
      return new Response('not found', { status: 404 })
    },
  })

  const mintedAgent = await anon.mintSession({ sessionType: 'agent' })
  assert.equal(mintedAgent.session.session_type, 'agent')
  assert.equal(serverBodies[0]?.session_type, 'agent')

  const mintedUnset = await anon.mintSession()
  assert.equal(mintedUnset.session.session_type, null)
  assert.equal('session_type' in (serverBodies[1] ?? {}), false)

  const principal = await anon.getPrincipal('prn_srv_1')
  assert.equal(principal.session_type, 'agent')

  const exported = await anon.exportPrincipals()
  assert.equal(exported.principals[0]?.session_type, 'agent')
  assert.equal(exported.principals[1]?.session_type, null)
})
