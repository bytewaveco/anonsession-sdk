import { domain, expect, law } from '@bytewaveco/pudding'

import {
  extractVerifiedEmail,
  isAllowedSigningAlg,
  isDefinitiveRefreshAuthError,
  isWebhookTimestampValid,
  leadingZeroBits4,
  leadingZeroBitsByte,
  resolveAuthenticatedPrincipalId,
  selectSessionKind,
  shouldRefreshAccessToken,
  shouldRetryWithPow,
  validateJwtClaimsPolicy,
  validateJwtHeaderPolicy,
} from '../src/policy.ts'

import type { Integer } from '@bytewaveco/pudding'

type UnixSec = Integer<1_000_000_000, 2_000_000_000>
type ToleranceSec = Integer<0, 3600>
type Byte = Integer<0, 255>
type SmallOffset = Integer<0, 7200>

type CandidateAlg = 'ES256' | 'ML-DSA-44' | 'ML-DSA-65' | 'RS256' | 'HS256' | 'none' | 'EdDSA' | ''

type CandidateErrorCode =
  | 'pow_required'
  | 'challenge_required'
  | 'turnstile_required'
  | 'turnstile_failed'
  | 'origin_not_allowed'
  | 'pow_replayed'
  | 'pow_insufficient_work'
  | 'rate_limited'

law(
  'disallowed JWT algorithms (none, HS256, EdDSA, empty) are always rejected',
  domain<[CandidateAlg, 'key_1' | '']>(),
  ([alg, kid]) => {
    const res = validateJwtHeaderPolicy(alg, kid, alg)

    if (!isAllowedSigningAlg(alg)) {
      expect(res.ok).toBe(false)
    }
  },
)

law(
  'JWT header alg mismatch with JWK alg is always rejected',
  domain<[CandidateAlg, CandidateAlg]>(),
  ([headerAlg, jwkAlg]) => {
    const res = validateJwtHeaderPolicy(headerAlg, 'key_1', jwkAlg)

    if (isAllowedSigningAlg(headerAlg) && jwkAlg.length > 0 && headerAlg !== jwkAlg) {
      expect(res.ok).toBe(false)

      if (!res.ok) expect(res.code).toBe('alg_mismatch')
    }
  },
)

law(
  'expired JWT outside clock tolerance is always rejected with token_expired',
  domain<[UnixSec, UnixSec, ToleranceSec, boolean]>(),
  ([exp, nowSec, tol, audMatch]) => {
    if (exp + tol < nowSec) {
      const res = validateJwtClaimsPolicy(
        { exp, iss: 'https://api.anonsession.com', audMatch, sub: 'prn_1', anon: true },
        {
          nowSec,
          clockToleranceSec: tol,
          expectedIssuer: 'https://api.anonsession.com',
          requireAudience: true,
          requireAnon: true,
        },
      )

      expect(res.ok).toBe(false)

      if (!res.ok) expect(res.code).toBe('token_expired')
    }
  },
)

law(
  'valid unexpired anonymous JWT passes every check when iss/aud/sub/anon match',
  domain<[UnixSec, UnixSec, ToleranceSec]>(),
  ([exp, nowSec, tol]) => {
    if (exp >= nowSec) {
      const res = validateJwtClaimsPolicy(
        {
          exp,
          nbf: nowSec,
          iss: 'https://api.anonsession.com',
          audMatch: true,
          sub: 'prn_1',
          anon: true,
        },
        {
          nowSec,
          clockToleranceSec: tol,
          expectedIssuer: 'https://api.anonsession.com',
          requireAudience: true,
          requireAnon: true,
        },
      )

      expect(res.ok).toBe(true)
    }
  },
)

law(
  'requireAnon rejects any token where anon !== true',
  domain<[boolean | undefined, boolean]>(),
  ([anon, audMatch]) => {
    const res = validateJwtClaimsPolicy(
      { exp: 1_800_000_000, audMatch, sub: 'prn_1', anon },
      { nowSec: 1_700_000_000, clockToleranceSec: 30, requireAudience: false, requireAnon: true },
    )

    if (anon !== true) {
      expect(res.ok).toBe(false)

      if (!res.ok) expect(res.code).toBe('not_anonymous')
    }
  },
)

law(
  'webhook replay window accepts iff timestamp is within ±toleranceSec',
  domain<[UnixSec, UnixSec, ToleranceSec]>(),
  ([ts, nowSec, tol]) => {
    const ok = isWebhookTimestampValid(ts, nowSec, tol)
    const inWindow = nowSec - ts <= tol && ts - nowSec <= tol

    expect(ok).toBe(inWindow)
  },
)

law(
  'webhook replay window is symmetric around nowSec',
  domain<[UnixSec, SmallOffset, ToleranceSec]>(),
  ([nowSec, delta, tol]) => {
    expect(isWebhookTimestampValid(nowSec + delta, nowSec, tol)).toBe(
      isWebhookTimestampValid(nowSec - delta, nowSec, tol),
    )
  },
)

law(
  'webhook replay window rejects non-positive timestamps and negative tolerance',
  domain<[Integer<-1000, 0>, UnixSec, Integer<-100, 300>]>(),
  ([badTs, nowSec, tol]) => {
    expect(isWebhookTimestampValid(badTs, nowSec, tol)).toBe(false)

    if (tol < 0) {
      expect(isWebhookTimestampValid(nowSec, nowSec, tol)).toBe(false)
    }
  },
)

law(
  'leadingZeroBitsByte is always in 0..8 and monotonically non-increasing',
  domain<[Byte, Byte]>(),
  ([a, b]) => {
    const za = leadingZeroBitsByte(a)
    const zb = leadingZeroBitsByte(b)

    expect(za >= 0 && za <= 8).toBe(true)
    expect(zb >= 0 && zb <= 8).toBe(true)

    if (a <= b) {
      expect(za >= zb).toBe(true)
    }
  },
)

law(
  'leadingZeroBitsByte matches exact power-of-two bit thresholds',
  domain<[Byte, Integer<0, 8>]>(),
  ([b, k]) => {
    const threshold = 2 ** (8 - k)

    expect(leadingZeroBitsByte(b) >= k).toBe(b < threshold)
  },
)

law(
  'default PoW difficulty 18 holds iff b0 == 0, b1 == 0, and b2 < 64',
  domain<[Byte, Byte, Byte, Byte]>(),
  ([b0, b1, b2, b3]) => {
    expect(leadingZeroBits4(b0, b1, b2, b3) >= 18).toBe(b0 === 0 && b1 === 0 && b2 < 64)
  },
)

law(
  'missing or expired access token always triggers refresh, and refresh is monotonic in time',
  domain<[boolean, UnixSec, UnixSec, Integer<0, 300>, Integer<0, 300>]>(),
  ([hasToken, expiresAt, nowSec, leeway, advance]) => {
    if (!hasToken || expiresAt <= nowSec) {
      expect(shouldRefreshAccessToken(hasToken, expiresAt, nowSec, leeway)).toBe(true)
    }

    if (shouldRefreshAccessToken(hasToken, expiresAt, nowSec, leeway)) {
      expect(shouldRefreshAccessToken(hasToken, expiresAt, nowSec + advance, leeway)).toBe(true)
    }
  },
)

law(
  'auto-PoW retry only fires on 403 pow_required/challenge_required without a Turnstile token',
  domain<[boolean, boolean, 200 | 401 | 403 | 429, CandidateErrorCode]>(),
  ([autoPow, hasTurnstileToken, status, errorCode]) => {
    const retry = shouldRetryWithPow({ autoPow, hasTurnstileToken, status, errorCode })

    if (!autoPow || hasTurnstileToken || status !== 403) {
      expect(retry).toBe(false)
    }

    if (
      errorCode === 'turnstile_failed' ||
      errorCode === 'origin_not_allowed' ||
      errorCode === 'pow_replayed' ||
      errorCode === 'pow_insufficient_work' ||
      errorCode === 'rate_limited'
    ) {
      expect(retry).toBe(false)
    }
  },
)

law(
  'authenticated provider user never downgrades to anonymous or none',
  domain<[boolean, boolean]>(),
  ([hasProviderUser, hasValidAnonClaims]) => {
    const kind = selectSessionKind({ hasProviderUser, hasValidAnonClaims })

    if (hasProviderUser) {
      expect(kind).toBe('authenticated')
    } else if (hasValidAnonClaims) {
      expect(kind).toBe('anonymous')
    } else {
      expect(kind).toBe('none')
    }
  },
)

law(
  'canonical principal resolution prefers prn_ externalId over resolvedLinkId over providerUserId',
  domain<['prn_ext' | 'crm_999' | '' | null, 'prn_link' | '' | null, 'usr_1']>(),
  ([ext, link, uid]) => {
    const resolved = resolveAuthenticatedPrincipalId(ext, link, uid)

    if (ext !== null && ext.length > 4 && ext.startsWith('prn_')) {
      expect(resolved).toBe(ext)
    } else if (link !== null && link.length > 0) {
      expect(resolved).toBe(link)
    } else {
      expect(resolved).toBe(uid)
    }
  },
)

type RefreshErrorCode =
  | 'missing_refresh_token'
  | 'invalid_refresh_token'
  | 'refresh_token_expired'
  | 'refresh_token_revoked'
  | 'refresh_token_reused'
  | 'principal_not_active'
  | 'rate_limited'
  | 'internal_error'
  | 'service_unavailable'

law(
  'only definitive 401 refresh-token errors permit falling through to mint a replacement identity',
  domain<[200 | 401 | 403 | 429 | 500 | 503, RefreshErrorCode]>(),
  ([status, code]) => {
    const definitive = isDefinitiveRefreshAuthError(status, code)

    if (status !== 401) {
      expect(definitive).toBe(false)
    }

    if (code === 'rate_limited' || code === 'internal_error' || code === 'service_unavailable') {
      expect(definitive).toBe(false)
    }
  },
)

law(
  'deferred claim email is only forwarded when provider emailVerified is explicitly true',
  domain<['donor@grace.org' | '' | null | undefined, boolean | undefined]>(),
  ([email, emailVerified]) => {
    const verified = extractVerifiedEmail(email, emailVerified)

    if (emailVerified !== true || !email || email.length === 0) {
      expect(verified).toBe(undefined)
    } else {
      expect(verified).toBe(email)
    }
  },
)

law('requireExp rejects tokens missing exp claim', domain<[boolean]>(), ([requireExp]) => {
  const res = validateJwtClaimsPolicy(
    { exp: undefined, audMatch: true, sub: 'prn_1', anon: true },
    {
      nowSec: 1_700_000_000,
      clockToleranceSec: 30,
      requireAudience: false,
      requireAnon: true,
      requireExp,
    },
  )

  if (requireExp) {
    expect(res.ok).toBe(false)

    if (!res.ok) expect(res.code).toBe('missing_exp')
  }
})
