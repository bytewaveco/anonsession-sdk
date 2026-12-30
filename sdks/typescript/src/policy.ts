/**
 * Signing algorithms accepted by AnonSession JWKS verification (`ES256`, `ML-DSA-44`, `ML-DSA-65`, `RS256`).
 */
export const ALLOWED_SIGNING_ALGS = ['ES256', 'ML-DSA-44', 'ML-DSA-65', 'RS256'] as const

/**
 * Checks whether a JWT header `alg` is in AnonSession's allowlist, preventing algorithm-confusion attacks.
 *
 * @param alg - Algorithm identifier from the JWT header.
 * @returns `true` if `alg` is one of `'ES256'`, `'ML-DSA-44'`, `'ML-DSA-65'`, or `'RS256'`.
 */
export function isAllowedSigningAlg(alg: string): boolean {
  return alg === 'ES256' || alg === 'ML-DSA-44' || alg === 'ML-DSA-65' || alg === 'RS256'
}

/**
 * Result of validating a JWT header against allowed algorithms and the resolved JWK.
 */
export type JwtHeaderPolicyResult =
  | { ok: true }
  | { ok: false; code: 'missing_jwt_header' | 'disallowed_alg' | 'alg_mismatch' }

/**
 * Validates JWT header `alg` and `kid` presence, allowlist membership, and JWK algorithm agreement.
 *
 * @param headerAlg - `alg` field from the decoded JWT header.
 * @param headerKid - `kid` field from the decoded JWT header.
 * @param jwkAlg - Optional `alg` declared on the matched JWK entry.
 * @returns `{ ok: true }` when valid, or `{ ok: false, code }` with the exact rejection reason.
 */
export function validateJwtHeaderPolicy(
  headerAlg: string | undefined,
  headerKid: string | undefined,
  jwkAlg: string | undefined,
): JwtHeaderPolicyResult {
  if (!headerAlg || !headerKid) {
    return { ok: false, code: 'missing_jwt_header' }
  }

  if (!isAllowedSigningAlg(headerAlg)) {
    return { ok: false, code: 'disallowed_alg' }
  }

  if (jwkAlg && jwkAlg !== headerAlg) {
    return { ok: false, code: 'alg_mismatch' }
  }

  return { ok: true }
}

/**
 * Result of validating decoded JWT claims against time, issuer, audience, subject, and `anon` policies.
 */
export type JwtClaimsPolicyResult =
  | { ok: true }
  | {
      ok: false
      code:
        | 'missing_exp'
        | 'token_expired'
        | 'token_not_yet_valid'
        | 'invalid_issuer'
        | 'invalid_audience'
        | 'missing_subject'
        | 'not_anonymous'
    }

/**
 * Normalized claim fields evaluated by {@link validateJwtClaimsPolicy}.
 */
export interface JwtClaimsPolicyInput {
  /**
   * Token expiry Unix timestamp in seconds.
   */
  exp?: number
  /**
   * Optional not-before Unix timestamp in seconds.
   */
  nbf?: number
  /**
   * Token issuer (`iss`) claim.
   */
  iss?: string
  /**
   * Pre-evaluated audience match result (`true` when `aud` contains the expected project ID).
   */
  audMatch: boolean
  /**
   * Subject (`sub`) claim carrying the principal ID.
   */
  sub?: string
  /**
   * Anonymous session discriminator (`anon`) claim.
   */
  anon?: boolean
}

/**
 * Policy parameters controlling JWT claim validation.
 */
export interface JwtClaimsPolicyConfig {
  /**
   * Current wall-clock Unix timestamp in seconds.
   */
  nowSec: number
  /**
   * Allowed clock-skew leeway in seconds (negative values are clamped to `0`).
   */
  clockToleranceSec: number
  /**
   * Optional required issuer string.
   */
  expectedIssuer?: string
  /**
   * Whether audience matching (`audMatch`) is required.
   */
  requireAudience: boolean
  /**
   * Whether `claims.anon === true` is required.
   */
  requireAnon: boolean
  /**
   * Whether a finite `exp` claim is required.
   */
  requireExp?: boolean
}

/**
 * Evaluates decoded JWT claims against expiry, not-before, issuer, audience, subject, and anonymous-token rules.
 *
 * @param claims - Normalized claims extracted from the verified JWT payload.
 * @param cfg - Current clock and policy expectations.
 * @returns `{ ok: true }` when all policy checks pass, or `{ ok: false, code }` for the first failing check.
 */
export function validateJwtClaimsPolicy(
  claims: JwtClaimsPolicyInput,
  cfg: JwtClaimsPolicyConfig,
): JwtClaimsPolicyResult {
  const tolerance = cfg.clockToleranceSec < 0 ? 0 : cfg.clockToleranceSec

  if (cfg.requireExp && claims.exp === undefined) {
    return { ok: false, code: 'missing_exp' }
  }

  if (claims.exp !== undefined && claims.exp + tolerance < cfg.nowSec) {
    return { ok: false, code: 'token_expired' }
  }

  if (claims.nbf !== undefined && claims.nbf - tolerance > cfg.nowSec) {
    return { ok: false, code: 'token_not_yet_valid' }
  }

  if (cfg.expectedIssuer !== undefined && claims.iss !== cfg.expectedIssuer) {
    return { ok: false, code: 'invalid_issuer' }
  }

  if (cfg.requireAudience && !claims.audMatch) {
    return { ok: false, code: 'invalid_audience' }
  }

  if (claims.sub === undefined || claims.sub.length === 0) {
    return { ok: false, code: 'missing_subject' }
  }

  if (cfg.requireAnon && claims.anon !== true) {
    return { ok: false, code: 'not_anonymous' }
  }

  return { ok: true }
}

/**
 * Checks whether an `X-AnonSession-Signature` webhook timestamp falls within the allowed replay window.
 *
 * @param timestamp - Unix timestamp (seconds) parsed from the `t=` signature parameter.
 * @param nowSec - Current wall-clock Unix timestamp in seconds.
 * @param toleranceSec - Maximum permitted clock drift in seconds (must be non-negative).
 * @returns `true` if `timestamp > 0`, `toleranceSec >= 0`, and `|nowSec - timestamp| <= toleranceSec`.
 */
export function isWebhookTimestampValid(
  timestamp: number,
  nowSec: number,
  toleranceSec: number,
): boolean {
  if (timestamp <= 0 || toleranceSec < 0) return false

  return nowSec - timestamp <= toleranceSec && timestamp - nowSec <= toleranceSec
}

/**
 * Counts the exact number of leading zero bits in a single unsigned byte (`0..255`).
 *
 * @param b - Unsigned byte value in the range `0..255`.
 * @returns Number of leading zero bits (`0..8`).
 */
export function leadingZeroBitsByte(b: number): number {
  if (b === 0) return 8
  if (b < 2) return 7
  if (b < 4) return 6
  if (b < 8) return 5
  if (b < 16) return 4
  if (b < 32) return 3
  if (b < 64) return 2
  if (b < 128) return 1

  return 0
}

/**
 * Counts the exact number of leading zero bits across the first four bytes of a SHA-256 digest.
 *
 * @param b0 - First digest byte (`0..255`).
 * @param b1 - Second digest byte (`0..255`).
 * @param b2 - Third digest byte (`0..255`).
 * @param b3 - Fourth digest byte (`0..255`).
 * @returns Total leading zero bits across the 32-bit prefix (`0..32`).
 */
export function leadingZeroBits4(b0: number, b1: number, b2: number, b3: number): number {
  if (b0 !== 0) return leadingZeroBitsByte(b0)
  if (b1 !== 0) return 8 + leadingZeroBitsByte(b1)
  if (b2 !== 0) return 16 + leadingZeroBitsByte(b2)

  return 24 + leadingZeroBitsByte(b3)
}

/**
 * Determines whether the client must refresh or mint a new Bearer access token before use.
 *
 * @param hasToken - `true` when an in-memory access token and principal ID are currently cached.
 * @param expiresAt - Cached access token expiration Unix timestamp in seconds.
 * @param nowSec - Current wall-clock Unix timestamp in seconds.
 * @param leewaySec - Early-refresh buffer in seconds (negative values are clamped to `0`).
 * @returns `true` when the client must refresh or mint a fresh session.
 */
export function shouldRefreshAccessToken(
  hasToken: boolean,
  expiresAt: number,
  nowSec: number,
  leewaySec: number,
): boolean {
  if (!hasToken) return true

  const safeLeeway = leewaySec < 0 ? 0 : leewaySec

  return expiresAt - safeLeeway <= nowSec
}

/**
 * Inputs evaluated by {@link shouldRetryWithPow}.
 */
export interface AutoPowRetryContext {
  /**
   * Whether automatic Proof-of-Work solving is enabled on the client.
   */
  autoPow: boolean
  /**
   * Whether the caller already supplied a Cloudflare Turnstile token on the failed attempt.
   */
  hasTurnstileToken: boolean
  /**
   * HTTP status code returned by `POST /v1/sessions`.
   */
  status: number
  /**
   * Machine-readable AnonSession error code from the rejected mint response.
   */
  errorCode: string
}

/**
 * Determines whether `AnonSessionClient` should automatically fetch and solve a Proof-of-Work challenge.
 *
 * @param ctx - Client configuration and HTTP failure details from the initial mint attempt.
 * @returns `true` only on `403 pow_required` or `403 challenge_required` when `autoPow` is enabled and no Turnstile token was sent.
 */
export function shouldRetryWithPow(ctx: AutoPowRetryContext): boolean {
  return (
    ctx.autoPow &&
    !ctx.hasTurnstileToken &&
    ctx.status === 403 &&
    (ctx.errorCode === 'pow_required' || ctx.errorCode === 'challenge_required')
  )
}

/**
 * Inputs evaluated by {@link selectSessionKind}.
 */
export interface SessionPrecedenceInput {
  /**
   * `true` when the upstream auth provider verified an authenticated user session.
   */
  hasProviderUser: boolean
  /**
   * `true` when a valid anonymous Bearer JWT was verified locally via JWKS.
   */
  hasValidAnonClaims: boolean
}

/**
 * Resolves unified session precedence so authenticated provider users never downgrade to anonymous sessions.
 *
 * @param input - Presence flags for authenticated provider sessions and anonymous JWT claims.
 * @returns `'authenticated'`, `'anonymous'`, or `'none'`.
 */
export function selectSessionKind(
  input: SessionPrecedenceInput,
): 'authenticated' | 'anonymous' | 'none' {
  if (input.hasProviderUser) return 'authenticated'
  if (input.hasValidAnonClaims) return 'anonymous'

  return 'none'
}

/**
 * Determines whether a refresh error definitively means the anonymous session is absent or dead
 * and it is safe to mint a replacement identity (as opposed to transient 5xx, 429, or network errors).
 *
 * @param status - HTTP status code returned by `POST /v1/sessions/refresh`.
 * @param code - Machine-readable AnonSession error code.
 * @returns `true` only on definitive `401` refresh-token authentication failures.
 */
export function isDefinitiveRefreshAuthError(status: number, code: string): boolean {
  if (status !== 401) return false

  return (
    code === 'missing_refresh_token' ||
    code === 'invalid_refresh_token' ||
    code === 'refresh_token_expired' ||
    code === 'refresh_token_revoked' ||
    code === 'refresh_token_reused' ||
    code === 'principal_not_active'
  )
}

/**
 * Returns the provider email address for deferred-claim verification only when the provider verified ownership.
 *
 * @param email - Email address returned by the upstream auth provider.
 * @param emailVerified - Provider's `email_verified` flag.
 * @returns The email string only when `emailVerified === true` and `email` is non-empty; otherwise `undefined`.
 */
export function extractVerifiedEmail(
  email: string | null | undefined,
  emailVerified: boolean | undefined,
): string | undefined {
  if (emailVerified !== true || !email || email.length === 0) return undefined

  return email
}

/**
 * Checks whether an identifier is an AnonSession canonical principal ID (`prn_...`).
 *
 * @param value - Candidate identifier string.
 * @returns `true` when `value` starts with `'prn_'` and has characters after the prefix.
 */
export function isCanonicalPrincipalId(value: string | null | undefined): value is string {
  return typeof value === 'string' && value.length > 4 && value.startsWith('prn_')
}

/**
 * Resolves the canonical principal ID for an authenticated provider user.
 *
 * Only accepts `externalId` when it carries an AnonSession `prn_...` identifier so unrelated
 * pre-existing customer `external_id` values never shadow a linked AnonSession principal.
 *
 * @param externalId - Principal ID read directly from the provider's `external_id` claim, if present.
 * @param resolvedLinkId - Principal ID resolved from AnonSession `provider_links`, if found.
 * @param providerUserId - Fallback upstream provider user identifier.
 * @returns The highest-precedence canonical identifier (`prn_` `externalId` > `resolvedLinkId` > `providerUserId`).
 */
export function resolveAuthenticatedPrincipalId(
  externalId: string | null,
  resolvedLinkId: string | null,
  providerUserId: string,
): string {
  if (externalId !== null && externalId.length > 4 && externalId.startsWith('prn_')) {
    return externalId
  }

  if (resolvedLinkId !== null && resolvedLinkId.length > 0) return resolvedLinkId

  return providerUserId
}
