import assert from 'node:assert/strict'
import { test } from 'node:test'

import { AnonSessionError, handleWebhook, verifyWebhookSignature } from '../dist/index.js'

async function signWebhook(secret: string, ts: number, rawBody: string): Promise<string> {
  const key = await crypto.subtle.importKey(
    'raw',
    new TextEncoder().encode(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign'],
  )
  const sigBytes = new Uint8Array(
    await crypto.subtle.sign('HMAC', key, new TextEncoder().encode(`${ts}.${rawBody}`)),
  )
  const sigHex = Array.from(sigBytes, (b) => b.toString(16).padStart(2, '0')).join('')

  return `t=${ts},v1=${sigHex}`
}

test('Webhook signature verification, typed event dispatch (promoted, merged, expired), and replay rejection', async () => {
  const secret = 'whsec_e2e_secret'
  const ts = 1767000000
  const mergedBody = JSON.stringify({
    outcome: 'merged',
    principal_id: 'prn_canon',
    merged_from_principal_id: 'prn_guest',
    provider: 'workos',
    provider_user_id: 'user_1',
    context_json: '{"orgId":"org_1"}',
    should_write_external_id: false,
    idempotent_replay: false,
  })
  const header = await signWebhook(secret, ts, mergedBody)

  assert.equal(
    await verifyWebhookSignature({ secret, header, rawBody: mergedBody, nowSec: ts + 30 }),
    true,
  )
  assert.equal(
    await verifyWebhookSignature({ secret, header, rawBody: `${mergedBody} `, nowSec: ts + 30 }),
    false,
  )
  assert.equal(
    await verifyWebhookSignature({
      secret: 'wrong',
      header,
      rawBody: mergedBody,
      nowSec: ts + 30,
    }),
    false,
  )
  assert.equal(
    await verifyWebhookSignature({ secret, header, rawBody: mergedBody, nowSec: ts + 500 }),
    false,
  )

  let mergedFrom: string | null = null
  const mergedEvent = await handleWebhook(
    new Request('https://app.example/webhooks/anonsession', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-AnonSession-Signature': header,
        'X-AnonSession-Event': 'principal.merged',
        'X-AnonSession-Delivery': 'evt_123',
      },
      body: mergedBody,
    }),
    {
      secret,
      nowSec: ts + 30,
      onMerged: (ev) => {
        mergedFrom = ev.mergedFromPrincipalId
      },
    },
  )
  assert.equal(mergedEvent.type, 'principal.merged')
  assert.equal(mergedEvent.deliveryId, 'evt_123')
  assert.equal(mergedFrom, 'prn_guest')

  const expiredBody = JSON.stringify({ principal_ids: ['prn_old_1', 'prn_old_2'] })
  const expiredSig = await signWebhook(secret, ts, expiredBody)
  let expiredIds: string[] = []
  await handleWebhook(
    new Request('https://app.example/webhooks/anonsession', {
      method: 'POST',
      headers: {
        'X-AnonSession-Signature': expiredSig,
        'X-AnonSession-Event': 'principal.expired',
      },
      body: expiredBody,
    }),
    {
      secret,
      nowSec: ts + 10,
      onExpired: (ev) => {
        expiredIds = ev.principalIds
      },
    },
  )
  assert.deepEqual(expiredIds, ['prn_old_1', 'prn_old_2'])

  await assert.rejects(
    () =>
      handleWebhook(
        new Request('https://app.example/webhooks/anonsession', {
          method: 'POST',
          headers: {
            'X-AnonSession-Signature': header,
            'X-AnonSession-Event': 'principal.merged',
          },
          body: mergedBody,
        }),
        { secret: 'whsec_wrong', nowSec: ts + 10 },
      ),
    (err) => err instanceof AnonSessionError && err.code === 'invalid_webhook_signature',
  )
})
