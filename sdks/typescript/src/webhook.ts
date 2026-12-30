import { isWebhookTimestampValid } from './policy.js'
import { AnonSessionError } from './types.js'

import type {
  AnonSessionWebhookEvent,
  ClaimOutcome,
  JsonObject,
  JsonValue,
  PrincipalExpiredWebhookEvent,
  PrincipalMergedWebhookEvent,
  PrincipalPromotedWebhookEvent,
} from './types.js'

/**
 * Parameters passed to {@link verifyWebhookSignature}.
 */
export interface VerifyWebhookSignatureOptions {
  /**
   * Project webhook signing secret (`whsec_...`).
   */
  secret: string
  /**
   * Raw value of the incoming `X-AnonSession-Signature` HTTP header (`t=<unix>,v1=<hex>`).
   */
  header: string
  /**
   * Exact raw request body string received over the wire before JSON parsing.
   */
  rawBody: string
  /**
   * Maximum allowed timestamp drift in seconds (default: `300`).
   */
  toleranceSec?: number
  /**
   * Override current Unix timestamp in seconds (primarily for deterministic tests).
   */
  nowSec?: number
}

/**
 * Options passed to {@link verifyWebhookRequest}.
 */
export interface VerifyWebhookRequestOptions {
  /**
   * Project webhook signing secret (`whsec_...`).
   */
  secret: string
  /**
   * Maximum allowed timestamp drift in seconds (default: `300`).
   */
  toleranceSec?: number
  /**
   * Override current Unix timestamp in seconds (primarily for deterministic tests).
   */
  nowSec?: number
}

/**
 * Event handler callbacks passed to {@link handleWebhook}.
 */
export interface WebhookHandlers {
  /**
   * Invoked when a new account adopts a guest principal (`principal.promoted`).
   */
  onPromoted?: (event: PrincipalPromotedWebhookEvent) => Promise<void> | void
  /**
   * Invoked when a guest principal merges into an existing account (`principal.merged`).
   */
  onMerged?: (event: PrincipalMergedWebhookEvent) => Promise<void> | void
  /**
   * Invoked when unclaimed anonymous principals expire (`principal.expired`).
   */
  onExpired?: (event: PrincipalExpiredWebhookEvent) => Promise<void> | void
  /**
   * Catch-all callback invoked for every verified webhook event after any specific handler.
   */
  onEvent?: (event: AnonSessionWebhookEvent) => Promise<void> | void
}

/**
 * Combined verification options and event handlers passed to {@link handleWebhook}.
 */
export interface HandleWebhookOptions extends VerifyWebhookRequestOptions, WebhookHandlers {}

function timingSafeEqualBytes(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false

  let diff = 0

  for (let i = 0; i < a.length; i++) {
    diff |= a[i]! ^ b[i]!
  }

  return diff === 0
}

function toHex(bytes: Uint8Array): string {
  let out = ''

  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i]!.toString(16).padStart(2, '0')
  }

  return out
}

function isJsonObject(value: JsonValue | undefined): value is JsonObject {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}

function isString(value: JsonValue | undefined): value is string {
  return typeof value === 'string'
}

function parseContextJson(raw: string): JsonObject {
  try {
    const parsed = JSON.parse(raw) as JsonValue

    return isJsonObject(parsed) ? parsed : {}
  } catch {
    return {}
  }
}

/**
 * Verifies an `X-AnonSession-Signature: t=<unix>,v1=<hex>` webhook header using WebCrypto HMAC-SHA256.
 *
 * Applies constant-time digest comparison and replay-window validation (default `300` seconds).
 *
 * @param opts - Webhook secret, signature header, raw body, and optional replay-window overrides.
 * @returns `true` if the timestamp is within tolerance and the HMAC-SHA256 signature matches.
 */
export async function verifyWebhookSignature(
  opts: VerifyWebhookSignatureOptions,
): Promise<boolean> {
  const tolerance = opts.toleranceSec ?? 300
  const now = opts.nowSec ?? Math.floor(Date.now() / 1000)

  let timestamp: number | null = null
  let sigHex: string | null = null

  for (const part of opts.header.split(',')) {
    const trimmed = part.trim()

    if (trimmed.startsWith('t=')) {
      const parsed = Number.parseInt(trimmed.slice(2), 10)

      if (Number.isFinite(parsed)) timestamp = parsed
    } else if (trimmed.startsWith('v1=')) {
      sigHex = trimmed.slice(3)
    }
  }

  if (timestamp === null || !sigHex) return false
  if (!isWebhookTimestampValid(timestamp, now, tolerance)) return false

  const enc = new TextEncoder()
  const key = await crypto.subtle.importKey(
    'raw',
    enc.encode(opts.secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign'],
  )
  const mac = new Uint8Array(
    await crypto.subtle.sign('HMAC', key, enc.encode(`${timestamp}.${opts.rawBody}`)),
  )
  const expectedHex = toHex(mac)

  return timingSafeEqualBytes(enc.encode(expectedHex), enc.encode(sigHex.toLowerCase()))
}

/**
 * Verifies an incoming webhook `Request` (`X-AnonSession-Signature`, `X-AnonSession-Event`, `X-AnonSession-Delivery`)
 * and returns the strongly typed {@link AnonSessionWebhookEvent}.
 *
 * @param req - Incoming HTTP webhook request.
 * @param opts - Webhook signing secret (`whsec_...`) and optional replay tolerance.
 * @returns Verified and parsed webhook event.
 * @throws {AnonSessionError} With status `401` on invalid/missing signature or `400` on unknown/malformed event payload.
 */
export async function verifyWebhookRequest(
  req: Request,
  opts: VerifyWebhookRequestOptions,
): Promise<AnonSessionWebhookEvent> {
  const signature = req.headers.get('x-anonsession-signature') ?? ''
  const eventType = req.headers.get('x-anonsession-event') ?? ''
  const deliveryId = req.headers.get('x-anonsession-delivery')
  const rawBody = await req.text()

  const valid = await verifyWebhookSignature({
    secret: opts.secret,
    header: signature,
    rawBody,
    toleranceSec: opts.toleranceSec,
    nowSec: opts.nowSec,
  })

  if (!valid) {
    throw new AnonSessionError(
      401,
      'invalid_webhook_signature',
      'X-AnonSession-Signature verification failed',
    )
  }

  let parsed: JsonValue

  try {
    parsed = JSON.parse(rawBody) as JsonValue
  } catch {
    throw new AnonSessionError(400, 'invalid_webhook_payload', 'Webhook body is not valid JSON')
  }

  if (!isJsonObject(parsed)) {
    throw new AnonSessionError(400, 'invalid_webhook_payload', 'Webhook body must be a JSON object')
  }

  if (eventType === 'principal.expired') {
    const rawIds = parsed.principal_ids
    const principalIds = Array.isArray(rawIds)
      ? rawIds.filter((item): item is string => isString(item))
      : []

    return {
      type: 'principal.expired',
      deliveryId,
      principalIds,
    }
  }

  if (eventType === 'principal.promoted' || eventType === 'principal.merged') {
    if (
      !isString(parsed.principal_id) ||
      !isString(parsed.provider) ||
      !isString(parsed.provider_user_id)
    ) {
      throw new AnonSessionError(
        400,
        'invalid_webhook_payload',
        `Malformed ${eventType} webhook payload`,
      )
    }

    const contextJson = isString(parsed.context_json) ? parsed.context_json : '{}'
    const mergedFrom = isString(parsed.merged_from_principal_id)
      ? parsed.merged_from_principal_id
      : null
    const rawOutcome: ClaimOutcome = {
      outcome: eventType === 'principal.merged' ? 'merged' : 'promoted',
      principal_id: parsed.principal_id,
      merged_from_principal_id: mergedFrom,
      provider: parsed.provider,
      provider_user_id: parsed.provider_user_id,
      context_json: contextJson,
      should_write_external_id: parsed.should_write_external_id === true,
      idempotent_replay: parsed.idempotent_replay === true,
    }

    if (eventType === 'principal.merged') {
      if (!mergedFrom) {
        throw new AnonSessionError(
          400,
          'invalid_webhook_payload',
          'principal.merged payload missing merged_from_principal_id',
        )
      }

      return {
        type: 'principal.merged',
        deliveryId,
        principalId: parsed.principal_id,
        mergedFromPrincipalId: mergedFrom,
        provider: parsed.provider,
        userId: parsed.provider_user_id,
        context: parseContextJson(contextJson),
        raw: rawOutcome,
      }
    }

    return {
      type: 'principal.promoted',
      deliveryId,
      principalId: parsed.principal_id,
      provider: parsed.provider,
      userId: parsed.provider_user_id,
      context: parseContextJson(contextJson),
      shouldWriteExternalId: parsed.should_write_external_id === true,
      raw: rawOutcome,
    }
  }

  throw new AnonSessionError(
    400,
    'unknown_webhook_event',
    `Unsupported X-AnonSession-Event header: ${eventType || '(missing)'}`,
  )
}

/**
 * Verifies an incoming webhook `Request` and dispatches it to the matching typed handler (`onPromoted`, `onMerged`, `onExpired`, `onEvent`).
 *
 * @param req - Incoming HTTP webhook request.
 * @param opts - Webhook signing secret and event handler callbacks.
 * @returns The verified webhook event after handlers complete.
 * @throws {AnonSessionError} When signature verification fails or the payload is malformed.
 */
export async function handleWebhook(
  req: Request,
  opts: HandleWebhookOptions,
): Promise<AnonSessionWebhookEvent> {
  const event = await verifyWebhookRequest(req, opts)

  if (event.type === 'principal.promoted' && opts.onPromoted) {
    await opts.onPromoted(event)
  } else if (event.type === 'principal.merged' && opts.onMerged) {
    await opts.onMerged(event)
  } else if (event.type === 'principal.expired' && opts.onExpired) {
    await opts.onExpired(event)
  }

  if (opts.onEvent) {
    await opts.onEvent(event)
  }

  return event
}
