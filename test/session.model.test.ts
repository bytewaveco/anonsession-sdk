import { assertModel, branch, step } from '@bytewaveco/pudding/model'
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'

import { AnonSessionClient } from '../dist/client/index.js'
import { AnonSessionError, selectSessionKind, shouldRetryWithPow } from '../dist/index.js'

type LifecycleStatus = 'none' | 'anonymous' | 'handoff_pending' | 'promoted' | 'merged' | 'revoked'
type ChallengeMode = 'none' | 'turnstile' | 'pow' | 'challenge'

interface ClientSessionState {
  status: LifecycleStatus
  challengeMode: ChallengeMode
  hasRefreshToken: boolean
  principalId: 'prn_guest' | 'prn_existing' | null
  mergedFromId: 'prn_guest' | null
}

function isTerminal(status: LifecycleStatus): boolean {
  return status === 'promoted' || status === 'merged' || status === 'revoked'
}

describe('AnonSession SDK lifecycle state machine (Pudding model check)', () => {
  test('exhaustively proves claim/merge/revocation invariants across all challenge modes', () => {
    const report = assertModel<ClientSessionState>(
      {
        init: () =>
          branch([
            step('mode=none', {
              status: 'none',
              challengeMode: 'none',
              hasRefreshToken: false,
              principalId: null,
              mergedFromId: null,
            }),
            step('mode=turnstile', {
              status: 'none',
              challengeMode: 'turnstile',
              hasRefreshToken: false,
              principalId: null,
              mergedFromId: null,
            }),
            step('mode=pow', {
              status: 'none',
              challengeMode: 'pow',
              hasRefreshToken: false,
              principalId: null,
              mergedFromId: null,
            }),
            step('mode=challenge', {
              status: 'none',
              challengeMode: 'challenge',
              hasRefreshToken: false,
              principalId: null,
              mergedFromId: null,
            }),
          ]),
        actions: {
          mintDirect: (s) =>
            s.status === 'none' && s.challengeMode === 'none'
              ? { ...s, status: 'anonymous', hasRefreshToken: true, principalId: 'prn_guest' }
              : undefined,
          mintWithTurnstile: (s) =>
            s.status === 'none' &&
            (s.challengeMode === 'turnstile' || s.challengeMode === 'challenge')
              ? { ...s, status: 'anonymous', hasRefreshToken: true, principalId: 'prn_guest' }
              : undefined,
          mintWithAutoPow: (s) => {
            if (s.status !== 'none') return undefined

            const errorCode =
              s.challengeMode === 'pow'
                ? 'pow_required'
                : s.challengeMode === 'challenge'
                  ? 'challenge_required'
                  : 'turnstile_required'

            return shouldRetryWithPow({
              autoPow: true,
              hasTurnstileToken: false,
              status: 403,
              errorCode,
            })
              ? { ...s, status: 'anonymous', hasRefreshToken: true, principalId: 'prn_guest' }
              : undefined
          },
          mintViaServerProxy: (s) =>
            s.status === 'none'
              ? { ...s, status: 'anonymous', hasRefreshToken: true, principalId: 'prn_guest' }
              : undefined,
          startHandoff: (s) =>
            s.status === 'anonymous' && s.hasRefreshToken
              ? { ...s, status: 'handoff_pending' }
              : undefined,
          expireHandoff: (s) =>
            s.status === 'handoff_pending' ? { ...s, status: 'anonymous' } : undefined,
          promote: (s) =>
            s.status === 'anonymous' || s.status === 'handoff_pending'
              ? {
                  ...s,
                  status: 'promoted',
                  hasRefreshToken: false,
                  principalId: 'prn_guest',
                  mergedFromId: null,
                }
              : undefined,
          merge: (s) =>
            s.status === 'anonymous' || s.status === 'handoff_pending'
              ? {
                  ...s,
                  status: 'merged',
                  hasRefreshToken: false,
                  principalId: 'prn_existing',
                  mergedFromId: 'prn_guest',
                }
              : undefined,
          revoke: (s) =>
            s.status === 'anonymous' || s.status === 'handoff_pending'
              ? {
                  ...s,
                  status: 'revoked',
                  hasRefreshToken: false,
                  principalId: null,
                  mergedFromId: null,
                }
              : undefined,
        },
        invariants: {
          'promoted sessions preserve guest principalId and clear anon refresh token': (s) =>
            s.status !== 'promoted' ||
            (s.principalId === 'prn_guest' && s.mergedFromId === null && !s.hasRefreshToken),
          'merged sessions re-parent guest into existing account and clear anon refresh token': (
            s,
          ) =>
            s.status !== 'merged' ||
            (s.principalId === 'prn_existing' &&
              s.mergedFromId === 'prn_guest' &&
              s.principalId !== s.mergedFromId &&
              !s.hasRefreshToken),
          'revoked sessions clear principalId and refresh token': (s) =>
            s.status !== 'revoked' || (s.principalId === null && !s.hasRefreshToken),
          'authenticated terminal states resolve strictly as authenticated': (s) => {
            const hasProviderUser = s.status === 'promoted' || s.status === 'merged'
            const hasValidAnonClaims = s.status === 'anonymous' || s.status === 'handoff_pending'

            return (
              selectSessionKind({ hasProviderUser, hasValidAnonClaims }) ===
              (hasProviderUser ? 'authenticated' : hasValidAnonClaims ? 'anonymous' : 'none')
            )
          },
        },
        transitions: {
          'terminal states never transition or downgrade back to anonymous': (prev) =>
            !isTerminal(prev.status),
        },
        reachable: {
          'anonymous session can be promoted': (s) => s.status === 'promoted',
          'anonymous session can be merged into existing account': (s) => s.status === 'merged',
          'anonymous session can be revoked': (s) => s.status === 'revoked',
          'cross-context handoff can be started': (s) => s.status === 'handoff_pending',
        },
        terminal: (s) => isTerminal(s.status),
      },
      { strict: true },
    )

    assert.equal(report.ok, true)
    assert.equal(report.status, 'exhaustive')
  })

  test('real AnonSessionClient upholds terminal claimed state, coalescing, and transient refresh preservation', async () => {
    let mintCalls = 0
    let refreshMode: 'ok' | '503' | '401_expired' = 'ok'
    let handoffOutcome: 'pending' | 'merged' = 'pending'

    const mockFetch: typeof fetch = async (input) => {
      const url = input instanceof URL ? input.href : input instanceof Request ? input.url : input

      if (url.endsWith('/v1/sessions')) {
        mintCalls += 1

        return new Response(
          JSON.stringify({
            principal_id: `prn_guest_${mintCalls}`,
            access_token: `jwt_guest_${mintCalls}`,
            refresh_token: `asr_guest_${mintCalls}`,
            token_type: 'Bearer',
            expires_in: 600,
            expires_at: Math.floor(Date.now() / 1000) + 600,
            alg: 'ES256',
            deduped: false,
          }),
          { status: 201, headers: { 'Content-Type': 'application/json' } },
        )
      }

      if (url.endsWith('/v1/sessions/refresh')) {
        if (refreshMode === '503') {
          return new Response(
            JSON.stringify({ code: 'service_unavailable', message: 'temporarily unavailable' }),
            { status: 503, headers: { 'Content-Type': 'application/json' } },
          )
        }

        if (refreshMode === '401_expired') {
          return new Response(
            JSON.stringify({ code: 'refresh_token_expired', message: 'expired' }),
            { status: 401, headers: { 'Content-Type': 'application/json' } },
          )
        }

        return new Response(
          JSON.stringify({
            principal_id: 'prn_guest_1',
            access_token: 'jwt_refreshed_1',
            refresh_token: 'asr_refreshed_1',
            token_type: 'Bearer',
            expires_in: 600,
            expires_at: Math.floor(Date.now() / 1000) + 600,
            alg: 'ES256',
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        )
      }

      if (url.endsWith('/v1/claims/handoff')) {
        return new Response(
          JSON.stringify({
            handoff_id: 'clm_1',
            claim_code: 'ABCD-EFGH',
            expires_at: Math.floor(Date.now() / 1000) + 600,
          }),
          { status: 201, headers: { 'Content-Type': 'application/json' } },
        )
      }

      if (url.endsWith('/v1/claims/handoff/poll')) {
        if (handoffOutcome === 'pending') {
          return new Response(JSON.stringify({ status: 'pending', claim: null }), {
            status: 200,
            headers: { 'Content-Type': 'application/json' },
          })
        }

        return new Response(
          JSON.stringify({
            status: 'redeemed',
            claim: {
              outcome: 'merged',
              principal_id: 'prn_existing',
              merged_from_principal_id: 'prn_guest_1',
              provider: 'workos',
              provider_user_id: 'user_1',
              context_json: '{}',
              should_write_external_id: false,
              idempotent_replay: false,
            },
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        )
      }

      return new Response('not found', { status: 404 })
    }

    const store = new Map<string, string>()
    const storage = {
      getItem: (k: string) => store.get(k) ?? null,
      setItem: (k: string, v: string) => {
        store.set(k, v)
      },
      removeItem: (k: string) => {
        store.delete(k)
      },
    }

    const client = new AnonSessionClient({
      baseUrl: 'https://anon.mock',
      publishableKey: 'pk_test',
      storage,
      fetchImpl: mockFetch,
    })

    const [a, b] = await Promise.all([client.ensureSession(), client.ensureSession()])
    assert.equal(mintCalls, 1)
    assert.equal(a.principalId, 'prn_guest_1')
    assert.equal(b.principalId, 'prn_guest_1')

    await client.hydrate({
      principal_id: 'prn_guest_1',
      access_token: 'jwt_stale',
      refresh_token: 'asr_guest_1',
      expires_at: 1,
    })
    refreshMode = '503'
    await assert.rejects(
      () => client.ensureSession(),
      (err) => err instanceof AnonSessionError && err.status === 503,
    )
    assert.equal(mintCalls, 1)
    assert.equal(client.getPrincipalId(), 'prn_guest_1')
    assert.equal(store.get('anonsession.refresh_token'), 'asr_guest_1')

    refreshMode = 'ok'
    await client.ensureSession()
    const handoff = await client.startHandoff()
    handoffOutcome = 'merged'
    const poll = await client.pollHandoff(handoff)
    assert.equal(poll.status, 'redeemed')
    assert.equal(client.isClaimed(), true)
    assert.equal(client.getPrincipalId(), 'prn_existing')
    assert.equal(store.get('anonsession.refresh_token'), undefined)

    await assert.rejects(
      () => client.ensureSession(),
      (err) => err instanceof AnonSessionError && err.code === 'session_already_claimed',
    )
    assert.equal(mintCalls, 1)
  })
})
