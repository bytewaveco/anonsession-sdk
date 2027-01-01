import { validateJwtClaimsPolicy, validateJwtHeaderPolicy } from './policy.js'
import { AnonSessionError } from './types.js'

import type { AnonJwtClaims, JsonObject, JsonValue } from './types.js'

/**
 * Single public key entry inside a JWKS document (supports RFC 7517 EC/RSA and RFC 9964 ML-DSA AKP keys).
 */
export interface JwkKey {
  /**
   * Key type (`'EC'`, `'RSA'`, or RFC 9964 `'AKP'` for ML-DSA).
   */
  kty: string
  /**
   * Key identifier (`kid`) matched against the JWT header.
   */
  kid?: string
  /**
   * Intended signing algorithm (`'ES256'`, `'RS256'`, `'ML-DSA-44'`, `'ML-DSA-65'`).
   */
  alg?: string
  /**
   * Intended key use (typically `'sig'`).
   */
  use?: string
  /**
   * Elliptic curve name for EC keys (e.g., `'P-256'`).
   */
  crv?: string
  /**
   * Base64url-encoded EC `x` coordinate.
   */
  x?: string
  /**
   * Base64url-encoded EC `y` coordinate.
   */
  y?: string
  /**
   * Base64url-encoded RSA modulus.
   */
  n?: string
  /**
   * Base64url-encoded RSA public exponent.
   */
  e?: string
  /**
   * Base64url-encoded RFC 9964 AKP raw public key for `ML-DSA-44` or `ML-DSA-65`.
   */
  pub?: string
}

/**
 * JSON Web Key Set (JWKS) response document returned by `/.well-known/jwks.json`.
 */
export interface JwksDocument {
  /**
   * Active and retiring public keys published for the project.
   */
  keys: JwkKey[]
}

/**
 * Configuration options for {@link JwksVerifier}.
 */
export interface JwksVerifierOptions {
  /**
   * Project JWKS endpoint URL (`https://<host>/v1/projects/<project_id>/.well-known/jwks.json`).
   */
  jwksUrl: string
  /**
   * Optional expected `iss` claim value enforced during verification.
   */
  expectedIssuer?: string
  /**
   * Optional expected `aud` claim value (typically the project ID `prj_...`).
   */
  expectedAudience?: string
  /**
   * In-memory JWKS cache lifetime in milliseconds (default: `300_000` / 5 minutes).
   */
  cacheTtlMs?: number
  /**
   * Maximum age in milliseconds to keep serving previously cached keys if a JWKS refresh fails during an outage (default: `3_600_000` / 1 hour).
   */
  maxStaleMs?: number
  /**
   * Minimum cooldown in milliseconds between forced JWKS refetches triggered by an unknown `kid` (default: `30_000` / 30 seconds).
   */
  kidMissCooldownMs?: number
  /**
   * Allowed clock-skew tolerance in seconds for `exp` / `nbf` checks (default: `30`).
   */
  clockToleranceSec?: number
  /**
   * Optional custom `fetch` implementation.
   */
  fetchImpl?: typeof fetch
  /**
   * Optional custom signature verifier override (for plugging in `@noble/post-quantum` ML-DSA on runtimes without native OpenSSL 3.5+).
   */
  verifyAlgorithm?: (
    alg: string,
    jwk: JwkKey,
    signingInput: Uint8Array,
    signature: Uint8Array,
  ) => Promise<boolean> | boolean
}

const ML_DSA_44_SPKI_PREFIX = new Uint8Array([
  0x30, 0x82, 0x05, 0x32, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03,
  0x11, 0x03, 0x82, 0x05, 0x21, 0x00,
])

const ML_DSA_65_SPKI_PREFIX = new Uint8Array([
  0x30, 0x82, 0x07, 0xb2, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03,
  0x12, 0x03, 0x82, 0x07, 0xa1, 0x00,
])

/**
 * Decodes an RFC 4648 base64url string (with or without padding) into raw bytes.
 *
 * @param input - Base64url-encoded string.
 * @returns Decoded byte array.
 */
export function base64UrlDecode(input: string): Uint8Array {
  const normalized = input.replace(/-/g, '+').replace(/_/g, '/')
  const pad = normalized.length % 4 === 0 ? '' : '='.repeat(4 - (normalized.length % 4))
  const binary = atob(normalized + pad)
  const out = new Uint8Array(binary.length)

  for (let i = 0; i < binary.length; i++) {
    out[i] = binary.charCodeAt(i)
  }

  return out
}

/**
 * Encodes raw bytes into an unpadded RFC 4648 base64url string.
 *
 * @param bytes - Byte slice to encode.
 * @returns Unpadded base64url string.
 */
export function base64UrlEncode(bytes: Uint8Array): string {
  let binary = ''

  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]!)
  }

  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')
}

function concatBytes(a: Uint8Array, b: Uint8Array): Uint8Array {
  const out = new Uint8Array(a.length + b.length)
  out.set(a, 0)
  out.set(b, a.length)

  return out
}

function toArrayBuffer(bytes: Uint8Array): ArrayBuffer {
  const copy = new Uint8Array(bytes.byteLength)
  copy.set(bytes)

  return copy.buffer
}

async function verifySignatureWithKey(
  alg: string,
  jwk: JwkKey,
  signingInput: Uint8Array,
  signature: Uint8Array,
): Promise<boolean> {
  if (alg === 'ES256') {
    const key = await crypto.subtle.importKey(
      'jwk',
      { kty: 'EC', crv: 'P-256', x: jwk.x, y: jwk.y, ext: true },
      { name: 'ECDSA', namedCurve: 'P-256' },
      false,
      ['verify'],
    )

    return crypto.subtle.verify(
      { name: 'ECDSA', hash: 'SHA-256' },
      key,
      toArrayBuffer(signature),
      toArrayBuffer(signingInput),
    )
  }

  if (alg === 'RS256') {
    const key = await crypto.subtle.importKey(
      'jwk',
      { kty: 'RSA', n: jwk.n, e: jwk.e, ext: true },
      { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' },
      false,
      ['verify'],
    )

    return crypto.subtle.verify(
      'RSASSA-PKCS1-v1_5',
      key,
      toArrayBuffer(signature),
      toArrayBuffer(signingInput),
    )
  }

  if (alg === 'ML-DSA-44' || alg === 'ML-DSA-65') {
    if (!jwk.pub) return false

    const rawPub = base64UrlDecode(jwk.pub)
    const prefix = alg === 'ML-DSA-44' ? ML_DSA_44_SPKI_PREFIX : ML_DSA_65_SPKI_PREFIX
    const spkiDer = concatBytes(prefix, rawPub)

    try {
      const nodeCrypto = await import('node:crypto')
      const pubKey = nodeCrypto.createPublicKey({
        key: Buffer.from(spkiDer),
        format: 'der',
        type: 'spki',
      })

      return nodeCrypto.verify(null, Buffer.from(signingInput), pubKey, Buffer.from(signature))
    } catch {
      throw new AnonSessionError(
        501,
        'pqc_runtime_unsupported',
        `Runtime does not natively support ${alg}; use Node 24.7+ or pass verifyAlgorithm (e.g. @noble/post-quantum)`,
      )
    }
  }

  return false
}

/**
 * Per-call validation options for {@link JwksVerifier.verify}.
 */
export interface VerifyJwtOptions {
  /**
   * Require the verified JWT payload to include `anon === true`.
   */
  requireAnon?: boolean
  /**
   * Require the verified JWT payload to include a finite numeric `exp` claim.
   */
  requireExp?: boolean
}

/**
 * Unverified claims peeked from a compact JWT payload strictly for routing before cryptographic verification.
 */
export interface UnverifiedJwtPeek {
  /**
   * Unverified `iss` claim, if present.
   */
  iss?: string
  /**
   * Unverified `aud` claim, if present.
   */
  aud?: string | string[]
  /**
   * Unverified `anon` claim, if present.
   */
  anon?: boolean
}

function isJsonObject(value: JsonValue | undefined): value is JsonObject {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}

function isString(value: JsonValue | undefined): value is string {
  return typeof value === 'string'
}

function isBoolean(value: JsonValue | undefined): value is boolean {
  return typeof value === 'boolean'
}

function isStringArray(value: JsonValue | undefined): value is string[] {
  return Array.isArray(value) && value.every((item) => isString(item))
}

/**
 * Decodes a compact JWT's payload without verifying its signature strictly for pre-verification routing
 * (for example, avoiding unnecessary upstream provider JWKS fetches on anonymous Bearer tokens).
 *
 * Never trust returned values for authorization decisions; always verify cryptographically via {@link JwksVerifier.verify}.
 *
 * @param token - Compact three-segment JWT string.
 * @returns Minimal unverified routing fields, or `null` if the string is not a well-formed JWT.
 */
export function peekUnverifiedJwtClaims(token: string): UnverifiedJwtPeek | null {
  const parts = token.split('.')

  if (parts.length !== 3 || !parts[1]) return null

  try {
    const raw = JSON.parse(new TextDecoder().decode(base64UrlDecode(parts[1]))) as JsonValue

    if (!isJsonObject(raw)) return null

    const aud = isString(raw.aud) ? raw.aud : isStringArray(raw.aud) ? raw.aud : undefined

    return {
      iss: isString(raw.iss) ? raw.iss : undefined,
      aud,
      anon: isBoolean(raw.anon) ? raw.anon : undefined,
    }
  } catch {
    return null
  }
}

/**
 * Zero-hop local JWKS verifier supporting `ES256`, `RS256`, and RFC 9964 Post-Quantum `ML-DSA-44` / `ML-DSA-65`.
 *
 * ### Key rotation & outage resilience
 * - Keys are cached in memory for `cacheTtlMs` (default 5 minutes) and concurrent fetches are coalesced.
 * - During zero-downtime key rotation (including `ES256` -> `ML-DSA-44` / `ML-DSA-65` transitions), the server
 *   publishes both active and retiring keys in `/.well-known/jwks.json`. Presenting a token with an unseen `kid`
 *   triggers a forced refetch subject to `kidMissCooldownMs` (default 30 seconds), or call {@link JwksVerifier.refreshKeys}
 *   (or `server.refreshJwks()`) to force an immediate refresh.
 * - If an upstream JWKS fetch fails, previously cached keys continue verifying tokens for up to `maxStaleMs`
 *   (default 1 hour) to avoid thundering-herd logouts.
 *
 * ### Custom / self-hosted deployments & export limits
 * - Point `jwksUrl` (`https://<host>/v1/projects/<project_id>/.well-known/jwks.json`) and `expectedIssuer`
 *   (`https://<host>/v1/projects/<project_id>`) at `https://api.anonsession.com` or any compatible custom/Docker
 *   AnonSession deployment whose `ANONSESSION_ISSUER_BASE` matches `expectedIssuer`.
 * - For offboarding or reconciling local ownership tables, call `server.exportPrincipals()`
 *   (`GET /v1/principals/export` with `sk_...`). Each page returns `1..500` principals (`limit`, default `100`)
 *   with `next_cursor` / `has_more` pagination, linked `identities`, and `merged_into_id`.
 */
export class JwksVerifier {
  private readonly jwksUrl: string
  private readonly expectedIssuer?: string
  private readonly expectedAudience?: string
  private readonly cacheTtlMs: number
  private readonly maxStaleMs: number
  private readonly kidMissCooldownMs: number
  private readonly clockToleranceSec: number
  private readonly fetchImpl: typeof fetch
  private readonly customVerify?: JwksVerifierOptions['verifyAlgorithm']

  private cachedKeys: Map<string, JwkKey> = new Map()
  private cachedAt = 0
  private lastForcedRefreshAt = -Infinity
  private lastRefreshError: AnonSessionError | null = null
  private inflightRefresh: Promise<void> | null = null

  /**
   * Creates a local JWKS verifier bound to a project's `/.well-known/jwks.json` endpoint.
   *
   * @param opts - JWKS endpoint URL, expected issuer/audience, cache TTL, and optional custom verifier.
   */
  constructor(opts: JwksVerifierOptions) {
    this.jwksUrl = opts.jwksUrl
    this.expectedIssuer = opts.expectedIssuer
    this.expectedAudience = opts.expectedAudience
    this.cacheTtlMs = opts.cacheTtlMs ?? 5 * 60_000
    this.maxStaleMs = opts.maxStaleMs ?? 60 * 60_000
    this.kidMissCooldownMs = opts.kidMissCooldownMs ?? 30_000
    this.clockToleranceSec = opts.clockToleranceSec ?? 30
    if (
      ![this.cacheTtlMs, this.maxStaleMs, this.kidMissCooldownMs, this.clockToleranceSec].every(
        Number.isFinite,
      )
    ) {
      throw new RangeError('JWKS timing options must be finite')
    }
    this.fetchImpl = opts.fetchImpl ?? globalThis.fetch.bind(globalThis)
    this.customVerify = opts.verifyAlgorithm
  }

  /**
   * Fetches and replaces the cached JWKS key map from `jwksUrl`, coalescing concurrent refreshes.
   *
   * @returns Promise that resolves once the key cache has been updated.
   * @throws {AnonSessionError} When the JWKS cannot be fetched or decoded.
   */
  async refreshKeys(): Promise<void> {
    if (this.inflightRefresh) {
      return this.inflightRefresh
    }

    this.inflightRefresh = (async () => {
      const res = await this.fetchImpl(this.jwksUrl, {
        headers: { Accept: 'application/jwk-set+json, application/json' },
      })

      if (!res.ok) {
        throw new AnonSessionError(
          res.status,
          'jwks_fetch_failed',
          `JWKS fetch failed (${res.status})`,
        )
      }

      const doc = (await res.json()) as JwksDocument
      const next = new Map<string, JwkKey>()

      if (!Array.isArray(doc?.keys)) {
        throw new AnonSessionError(502, 'jwks_fetch_failed', 'Invalid JWKS document')
      }

      for (const k of doc.keys) {
        if (k.kid) next.set(k.kid, k)
      }

      this.cachedKeys = next
      this.cachedAt = Date.now()
      this.lastRefreshError = null
    })()
      .catch((error: unknown) => {
        this.lastRefreshError =
          error instanceof AnonSessionError && error.code === 'jwks_fetch_failed'
            ? error
            : new AnonSessionError(503, 'jwks_fetch_failed', 'Unable to load project signing keys')
        throw this.lastRefreshError
      })
      .finally(() => {
        this.inflightRefresh = null
      })

    return this.inflightRefresh
  }

  private async getKey(kid: string): Promise<JwkKey | undefined> {
    const now = Date.now()
    const key = this.cachedKeys.get(kid)

    if (this.cachedKeys.size === 0 || now - this.cachedAt >= this.cacheTtlMs) {
      try {
        await this.refreshKeys()
      } catch (err) {
        if (!key || this.maxStaleMs <= 0 || Date.now() - this.cachedAt > this.maxStaleMs) throw err
        return key
      }
      return this.cachedKeys.get(kid)
    }

    if (key) return key

    // A failed key rotation check cannot establish that a token is invalid.
    // Share its result across concurrent misses and retain the failure during cooldown.
    if (this.inflightRefresh) {
      await this.inflightRefresh
    } else if (now - this.lastForcedRefreshAt >= this.kidMissCooldownMs) {
      this.lastForcedRefreshAt = now
      await this.refreshKeys()
    } else if (this.lastRefreshError) {
      throw this.lastRefreshError
    }

    return this.cachedKeys.get(kid)
  }

  /**
   * Verifies a compact JWS/JWT signature and validates header, expiry, issuer, audience, and subject claims.
   *
   * @template T - Expected decoded JWT claims interface (defaults to {@link AnonJwtClaims}).
   * @param token - Compact three-segment JWT string (`header.payload.signature`).
   * @param opts - Optional claim enforcement flags (`requireAnon`, `requireExp`).
   * @returns Verified and decoded JWT claims payload.
   * @throws {AnonSessionError} When the token is malformed, uses a disallowed algorithm, fails signature verification, or fails claim policy checks.
   */
  async verify<T extends object = AnonJwtClaims>(
    token: string,
    opts?: VerifyJwtOptions,
  ): Promise<T> {
    const parts = token.split('.')

    if (parts.length !== 3 || !parts[0] || !parts[1] || !parts[2]) {
      throw new AnonSessionError(401, 'malformed_jwt', 'JWT must have 3 segments')
    }

    let header: { alg?: string; kid?: string }

    try {
      header = JSON.parse(new TextDecoder().decode(base64UrlDecode(parts[0]))) as {
        alg?: string
        kid?: string
      }
    } catch {
      throw new AnonSessionError(401, 'malformed_jwt', 'JWT header is not valid base64url JSON')
    }

    if (
      !header ||
      typeof header !== 'object' ||
      (header.kid !== undefined && typeof header.kid !== 'string')
    ) {
      throw new AnonSessionError(401, 'malformed_jwt', 'Invalid JWT header')
    }

    const preCheck = validateJwtHeaderPolicy(header.alg, header.kid, undefined)

    if (!preCheck.ok) {
      throw new AnonSessionError(401, preCheck.code, `Invalid JWT header (${preCheck.code})`)
    }

    const alg = header.alg!
    const kid = header.kid!
    const jwk = await this.getKey(kid)

    if (!jwk) {
      throw new AnonSessionError(401, 'unknown_kid', `Unknown signing key: ${kid}`)
    }

    const jwkCheck = validateJwtHeaderPolicy(alg, kid, jwk.alg)

    if (!jwkCheck.ok) {
      throw new AnonSessionError(401, jwkCheck.code, 'JWT alg does not match JWK alg')
    }

    let signature: Uint8Array

    try {
      signature = base64UrlDecode(parts[2])
    } catch {
      throw new AnonSessionError(401, 'malformed_jwt', 'JWT signature is not valid base64url')
    }

    const signingInput = new TextEncoder().encode(`${parts[0]}.${parts[1]}`)
    const valid = this.customVerify
      ? await this.customVerify(alg, jwk, signingInput, signature)
      : await verifySignatureWithKey(alg, jwk, signingInput, signature)

    if (!valid) {
      throw new AnonSessionError(401, 'invalid_signature', 'JWT signature verification failed')
    }

    let claims: T & {
      exp?: number
      nbf?: number
      iss?: string
      aud?: string | string[]
      sub?: string
      anon?: boolean
    }

    try {
      claims = JSON.parse(new TextDecoder().decode(base64UrlDecode(parts[1]))) as T & {
        exp?: number
        nbf?: number
        iss?: string
        aud?: string | string[]
        sub?: string
        anon?: boolean
      }
    } catch {
      throw new AnonSessionError(401, 'malformed_jwt', 'JWT payload is not valid base64url JSON')
    }

    if (!claims || typeof claims !== 'object') {
      throw new AnonSessionError(401, 'malformed_jwt', 'Invalid JWT payload')
    }

    const nowSec = Math.floor(Date.now() / 1000)
    const audMatch = this.expectedAudience
      ? Array.isArray(claims.aud)
        ? claims.aud.includes(this.expectedAudience)
        : claims.aud === this.expectedAudience
      : true
    const claimsCheck = validateJwtClaimsPolicy(
      {
        exp: claims.exp,
        nbf: claims.nbf,
        iss: claims.iss,
        audMatch,
        sub: claims.sub,
        anon: claims.anon,
      },
      {
        nowSec,
        clockToleranceSec: this.clockToleranceSec,
        expectedIssuer: this.expectedIssuer,
        requireAudience: Boolean(this.expectedAudience),
        requireAnon: opts?.requireAnon ?? false,
        requireExp: opts?.requireExp ?? false,
      },
    )

    if (!claimsCheck.ok) {
      throw new AnonSessionError(
        401,
        claimsCheck.code,
        `JWT claim validation failed (${claimsCheck.code})`,
      )
    }

    return claims
  }
}
