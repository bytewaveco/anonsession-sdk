import {
  AnonHttpClient,
  DEFAULT_ANONSESSION_BASE_URL,
  extractBearerFromRequest,
  extractCookieFromRequest,
} from '../http.js'
import { JwksVerifier } from '../jwks.js'
import {
  extractVerifiedEmail,
  isCanonicalPrincipalId,
  resolveAuthenticatedPrincipalId,
  selectSessionKind,
} from '../policy.js'
import { AnonSessionError } from '../types.js'
import { handleWebhook as dispatchWebhook } from '../webhook.js'

import type {
  AnonJwtClaims,
  AnonymousSession,
  AnonSessionWebhookEvent,
  AppSession,
  AuthenticatedUserInput,
  ClaimOutcome,
  DeferredClaimCreated,
  HandoffPreviewResult,
  JsonObject,
  JsonValue,
  MintSessionResponse,
  PrincipalExportResult,
  PrincipalInfo,
  RedirectClaimStarted,
  ResolveProviderResponse,
  SessionTransport,
  SessionType,
  VerifyRequestResult,
} from '../types.js'
import type { WebhookHandlers } from '../webhook.js'

function normalizeSessionTypeField<T extends { session_type?: SessionType | null }>(item: T): T {
  if (item.session_type === undefined) return item
  const st =
    item.session_type === 'human' || item.session_type === 'agent' ? item.session_type : null
  return st === item.session_type ? item : { ...item, session_type: st }
}

export * from './proxy.js'

/**
 * Event payload passed to {@link AnonSessionServerOptions.onPromote}.
 */
export interface PromoteHookEvent {
  /**
   * Canonical principal identifier promoted onto the new account (`prn_...`).
   */
  principalId: string
  /**
   * Provider slug supplied during the claim.
   */
  provider: string
  /**
   * User identifier in your auth system.
   */
  userId: string
  /**
   * Server-controlled JSON context originally attached to the anonymous principal.
   */
  context: JsonObject
  /**
   * `true` when the host app should optionally persist `principalId` to the provider's `external_id`.
   */
  shouldWriteExternalId: boolean
  /**
   * Full claim outcome returned by AnonSession.
   */
  outcome: ClaimOutcome
}

/**
 * Event payload passed to {@link AnonSessionServerOptions.onMerge}.
 */
export interface MergeHookEvent {
  /**
   * Anonymous principal identifier whose rows should be re-parented (`prn_...`).
   */
  fromPrincipalId: string
  /**
   * Existing account's canonical surviving principal identifier (`prn_...`).
   */
  toPrincipalId: string
  /**
   * Provider slug supplied during the claim.
   */
  provider: string
  /**
   * User identifier in your auth system.
   */
  userId: string
  /**
   * Server-controlled JSON context originally attached to the merged anonymous principal.
   */
  context: JsonObject
  /**
   * Full claim outcome returned by AnonSession.
   */
  outcome: ClaimOutcome
}

/**
 * Configuration options for {@link AnonSessionServer}.
 *
 * Requires no auth-provider adapter. Plugs cleanly into WorkOS, Clerk, Better Auth, Auth.js, custom auth, or no auth at all.
 */
export interface AnonSessionServerOptions {
  /**
   * Base URL of the AnonSession API (default: `'https://api.anonsession.com'`).
   */
  baseUrl?: string
  /**
   * Project identifier (`prj_...`) used to locate `/.well-known/jwks.json` and validate JWT `aud`.
   */
  projectId: string
  /**
   * Project secret key (`sk_...`) used for privileged server-side calls.
   */
  secretKey: string
  /**
   * Optional expected JWT `iss` claim override (default: `${baseUrl}/v1/projects/${projectId}`).
   */
  expectedIssuer?: string
  /** Time in milliseconds before refreshing cached keys (default 300,000). */
  jwksCacheTtlMs?: number
  /** Maximum total key age in milliseconds on error (default 3,600,000). Zero disables fallback. */
  jwksMaxStaleMs?: number
  /** Minimum interval between unknown-key refreshes in milliseconds (default 30,000). */
  jwksKidMissCooldownMs?: number
  /** Allowed clock skew in seconds for JWT expiry and not-before checks (default 30). */
  clockToleranceSec?: number
  /**
   * Optional default webhook signing secret (`whsec_...`) used by {@link AnonSessionServer.handleWebhook}.
   */
  webhookSecret?: string
  /**
   * Optional hook invoked when a new account promotes an anonymous principal (zero DB row migration needed).
   */
  onPromote?: (event: PromoteHookEvent) => Promise<void> | void
  /**
   * Optional hook invoked when a guest logs into an existing account so application rows can be re-parented from `fromPrincipalId` to `toPrincipalId`.
   */
  onMerge?: (event: MergeHookEvent) => Promise<void> | void
  /**
   * Whether to invoke `onPromote` / `onMerge` hooks on idempotent claim replays (default: `true`, so failed hooks recover on retry).
   */
  runHooksOnReplay?: boolean
  /**
   * Optional custom `fetch` implementation.
   */
  fetchImpl?: typeof fetch
}

/**
 * Options for server-side anonymous session minting via {@link AnonSessionServer.mintSession}.
 */
export interface ServerMintSessionOptions {
  /**
   * Refresh token transport mode (default: `'bearer'`).
   */
  transport?: SessionTransport
  /**
   * Optional session type (`'human'` or `'agent'`) recorded on the minted principal.
   */
  sessionType?: SessionType
  /**
   * Trusted server-controlled context stamped into the signed JWT `ctx` claim (max 512 bytes serialized).
   */
  context?: JsonObject
  /**
   * Deterministic deduplication key returning the same active principal across reconnects.
   */
  dedupeKey?: string
}

/** Filters for a single page of {@link AnonSessionServer.exportPrincipals}. */
export interface ExportPrincipalsOptions {
  /** Number of rows per page, from 1 to 500 (default 100). */
  limit?: number
  /** Opaque next_cursor from the preceding page. Omit on the first call. */
  cursor?: string
  /** The default, all, also includes merged, expired and revoked principals. */
  state?: 'all' | 'anonymous' | 'claimed'
}

/** Code supplied to {@link AnonSessionServer.previewHandoff}. */
export interface PreviewHandoffOptions {
  /** Human-entered code (XXXX-YYYY) from the originating device. */
  claimCode: string
}

/**
 * Options for starting a redirect claim intent via {@link AnonSessionServer.startRedirectClaim}.
 */
export interface StartRedirectClaimOptions {
  /**
   * Explicit opaque refresh token override when not read from the `as_refresh` cookie.
   */
  refreshToken?: string
}

/**
 * Options for creating a long-lived deferred claim token via {@link AnonSessionServer.createDeferredClaim}.
 */
export interface CreateDeferredClaimOptions {
  /**
   * Token lifetime in seconds (defaults to project TTL, typically 30 days).
   */
  ttlSeconds?: number
  /**
   * Optional expected email address enforced when the deferred receipt link is redeemed.
   */
  expectedEmail?: string
}

/**
 * Options passed to {@link AnonSessionServer.claim} for all four claim flows (`redirect`, `embedded`, `handoff`, `deferred`).
 */
export interface ClaimOptions extends AuthenticatedUserInput {
  /**
   * Flow A (`redirect`): opaque OAuth `state` returned by `startRedirectClaim` / `client.startRedirectUpgrade`.
   */
  state?: string
  /**
   * Flow C (`handoff`): human-entered claim code (`XXXX-YYYY`) created by `client.startHandoff`.
   */
  claimCode?: string
  /**
   * Flow D (`deferred`): one-time deferred claim token (`dct_...`) from `createDeferredClaim`.
   */
  deferredToken?: string
  /**
   * Flow D (`deferred`): set `true` to bypass the `expectedEmail` guard on redemption.
   */
  skipEmailCheck?: boolean
  /**
   * Flows A & B (`redirect`, `embedded`): explicit opaque refresh token override when not read from the `as_refresh` cookie.
   */
  refreshToken?: string
}

/**
 * Normalized result returned by {@link AnonSessionServer.claim}.
 */
export interface ClaimResult {
  /**
   * `'promoted'` when a brand-new account adopts the guest principal; `'merged'` when linking into an existing account.
   */
  outcome: 'promoted' | 'merged'
  /**
   * Canonical surviving principal identifier (`prn_...`).
   */
  principalId: string
  /**
   * Guest principal identifier whose rows should be re-parented when `outcome === 'merged'`, otherwise `null`.
   */
  mergedFromPrincipalId: string | null
  /**
   * Auth provider identifier.
   */
  provider: string
  /**
   * User identifier in your auth system.
   */
  userId: string
  /**
   * Parsed server-controlled JSON context originally attached to the claimed principal.
   */
  context: JsonObject
  /**
   * `true` when the host app may optionally persist `principalId` to the provider's `external_id`.
   */
  shouldWriteExternalId: boolean
  /**
   * `true` when this response is an idempotent replay of an already-completed claim.
   */
  idempotentReplay: boolean
  /**
   * `Set-Cookie` header value clearing `as_refresh` on browser redirect/embedded claims, or `null`.
   */
  clearCookieHeader: string | null
  /**
   * Raw API `ClaimOutcome` payload.
   */
  raw: ClaimOutcome
}

/**
 * Options passed to {@link AnonSessionServer.handleWebhook}.
 */
export interface ServerHandleWebhookOptions extends WebhookHandlers {
  /**
   * Optional webhook secret override (defaults to `AnonSessionServerOptions.webhookSecret`).
   */
  secret?: string
  /**
   * Maximum allowed timestamp drift in seconds (default: `300`).
   */
  toleranceSec?: number
  /**
   * Override current Unix timestamp in seconds (primarily for deterministic tests).
   */
  nowSec?: number
}

function isJsonObject(value: JsonValue): value is JsonObject {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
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
 * Non-invasive, provider-agnostic server SDK for AnonSession.
 *
 * Verifies anonymous JWTs locally with cached keys, pairs with any existing auth library (or no auth at all)
 * via {@link resolve}, runs all four atomic claim flows via {@link claim}, and verifies signed webhook events via {@link handleWebhook}.
 */
export class AnonSessionServer {
  private readonly http: AnonHttpClient
  private readonly jwks: JwksVerifier
  private readonly webhookSecret?: string
  private readonly onPromote?: AnonSessionServerOptions['onPromote']
  private readonly onMerge?: AnonSessionServerOptions['onMerge']
  private readonly runHooksOnReplay: boolean
  private deletionEpoch = 0
  private readonly resolvedLinkCache = new Map<
    string,
    { principalId: string | null; expiresAt: number }
  >()

  /**
   * Creates a provider-agnostic AnonSession server helper bound to your project.
   *
   * @param opts - Project ID, secret key, optional API URL, optional webhook secret, and optional promote/merge hooks.
   */
  constructor(opts: AnonSessionServerOptions) {
    const baseUrl = (opts.baseUrl ?? DEFAULT_ANONSESSION_BASE_URL).replace(/\/+$/, '')
    this.http = new AnonHttpClient({
      baseUrl,
      apiKey: opts.secretKey,
      fetchImpl: opts.fetchImpl,
    })
    this.jwks = new JwksVerifier({
      jwksUrl: `${baseUrl}/v1/projects/${opts.projectId}/.well-known/jwks.json`,
      expectedIssuer: opts.expectedIssuer ?? `${baseUrl}/v1/projects/${opts.projectId}`,
      expectedAudience: opts.projectId,
      cacheTtlMs: opts.jwksCacheTtlMs,
      maxStaleMs: opts.jwksMaxStaleMs,
      kidMissCooldownMs: opts.jwksKidMissCooldownMs,
      clockToleranceSec: opts.clockToleranceSec,
      fetchImpl: opts.fetchImpl,
    })
    this.webhookSecret = opts.webhookSecret
    this.onPromote = opts.onPromote
    this.onMerge = opts.onMerge
    this.runHooksOnReplay = opts.runHooksOnReplay ?? true
  }

  /**
   * Verifies an anonymous Bearer JWT locally against the cached project JWKS, enforcing `anon === true`, `exp`, `iss`, and `aud`.
   *
   * @param token - Compact anonymous JWT string.
   * @returns Verified anonymous JWT claims.
   * @throws {AnonSessionError} When the token is malformed, expired, not anonymous, or fails signature/claim checks.
   */
  async verifyToken(token: string): Promise<AnonJwtClaims> {
    return this.jwks.verify<AnonJwtClaims>(token, { requireAnon: true, requireExp: true })
  }

  /**
   * Reloads the project signing keys immediately, sharing any in-flight refresh.
   * Rejects on failure even when cached keys are still usable.
   */
  refreshJwks(): Promise<void> {
    return this.jwks.refreshKeys()
  }

  /**
   * Verifies an incoming Bearer JWT, returning null for all verification failures.
   * Use {@link verifyRequestWithResult} to distinguish outages from rejected tokens.
   */
  async verifyRequest(req: Request): Promise<AnonymousSession | null> {
    const result = await this.verifyRequestWithResult(req)

    return result.status === 'verified' ? result.session : null
  }

  /**
   * Verifies a guest Bearer JWT and distinguishes missing credentials, invalid tokens
   * and unavailable verification. Fail closed on unavailable and retry later.
   * A known cached key within the stale window can still verify during an outage.
   */
  async verifyRequestWithResult(req: Request): Promise<VerifyRequestResult> {
    const bearer = extractBearerFromRequest(req)

    if (!bearer) return { status: 'missing' }

    try {
      const claims = await this.verifyToken(bearer)

      return {
        status: 'verified',
        session: {
          kind: 'anonymous',
          principalId: claims.sub,
          isAnonymous: true,
          context: claims.ctx ?? {},
          expiresAt: claims.exp,
          claims,
        },
      }
    } catch (error) {
      if (
        error instanceof AnonSessionError &&
        error.status === 401 &&
        error.code !== 'jwks_fetch_failed'
      ) {
        return { status: 'invalid', error }
      }

      return { status: 'unavailable', error }
    }
  }

  /**
   * Resolves a single canonical {@link AppSession} (`authenticated` or `anonymous`) by combining an optional user
   * from your existing auth library with AnonSession's local JWKS verification and `provider_links` graph.
   *
   * **Warning:** Only pass `externalId` from an immutable, server-controlled store or claim.
   * A `prn_...` value bypasses lookup. Never trust user-editable IdP attributes or request data.
   *
   * Authenticated users always take precedence over anonymous tokens. Omit `authenticatedUser` (or pass `null`) for guest-only routes.
   *
   * @param req - Incoming HTTP request.
   * @param authenticatedUser - Optional authenticated user resolved by your existing auth stack (Clerk, WorkOS, Better Auth, etc.).
   * @returns Unified authenticated or anonymous session, or `null` when neither is present.
   */
  async resolve(
    req: Request,
    authenticatedUser?: AuthenticatedUserInput | null,
  ): Promise<AppSession | null> {
    if (
      selectSessionKind({
        hasProviderUser: Boolean(authenticatedUser),
        hasValidAnonClaims: false,
      }) === 'authenticated' &&
      authenticatedUser
    ) {
      const canonicalExternalId = isCanonicalPrincipalId(authenticatedUser.externalId)
        ? authenticatedUser.externalId
        : null
      const resolvedLinkId = canonicalExternalId
        ? null
        : await this.resolveCanonicalPrincipalId(
            authenticatedUser.provider,
            authenticatedUser.userId,
          )
      const principalId = resolveAuthenticatedPrincipalId(
        canonicalExternalId,
        resolvedLinkId,
        authenticatedUser.userId,
      )

      return {
        kind: 'authenticated',
        principalId,
        principalLinked: Boolean(canonicalExternalId || resolvedLinkId),
        isAnonymous: false,
        provider: authenticatedUser.provider,
        userId: authenticatedUser.userId,
        orgId: authenticatedUser.orgId ?? null,
        email: authenticatedUser.email ?? null,
      }
    }

    return this.verifyRequest(req)
  }

  /**
   * Mints an anonymous session from a trusted backend using `sk_...` (bypasses Turnstile, PoW, and IP rate limits).
   *
   * @param opts - Optional transport, server-controlled JWT context, and deterministic deduplication key.
   * @returns Minted session credentials paired with any `Set-Cookie` header to forward to the browser.
   * @throws {AnonSessionError} When the API rejects the secret key or context payload.
   */
  async mintSession(
    opts?: ServerMintSessionOptions,
  ): Promise<{ session: MintSessionResponse; setCookie: string | null }> {
    const body: JsonObject = {
      transport: opts?.transport ?? 'bearer',
      session_type: opts?.sessionType,
      context_json: opts?.context ? JSON.stringify(opts.context) : undefined,
      dedupe_key: opts?.dedupeKey,
    }

    const { data, headers } = await this.http.request<MintSessionResponse>('POST', '/v1/sessions', {
      body,
    })

    return { session: normalizeSessionTypeField(data), setCookie: headers.get('set-cookie') }
  }

  /**
   * Shallow-merges server-controlled `context_json` stored on an active anonymous principal.
   *
   * @param principalId - Target anonymous principal identifier (`prn_...`).
   * @param context - JSON context patch to merge (max 512 bytes serialized result).
   * @returns Updated principal metadata.
   * @throws {AnonSessionError} When the principal is not found or context exceeds size limits.
   */
  async updateContext(principalId: string, context: JsonObject): Promise<PrincipalInfo> {
    const { data } = await this.http.request<PrincipalInfo>(
      'PATCH',
      `/v1/principals/${principalId}/context`,
      {
        body: { context_json: JSON.stringify(context) },
      },
    )

    return normalizeSessionTypeField(data)
  }

  /**
   * Fetches status, merge pointer, and metadata for a principal.
   *
   * @param principalId - Target principal identifier (`prn_...`).
   * @returns Principal record from AnonSession.
   * @throws {AnonSessionError} When the principal does not exist.
   */
  async getPrincipal(principalId: string): Promise<PrincipalInfo> {
    const { data } = await this.http.request<PrincipalInfo>('GET', `/v1/principals/${principalId}`)

    return normalizeSessionTypeField(data)
  }

  /**
   * Exports one live page of project principals and provider identities using the secret key.
   * Pass next_cursor as cursor until has_more is false. Protect exported account data.
   */
  async exportPrincipals(opts: ExportPrincipalsOptions = {}): Promise<PrincipalExportResult> {
    const query = new URLSearchParams()
    if (opts.limit !== undefined) query.set('limit', String(opts.limit))
    if (opts.cursor !== undefined) query.set('cursor', opts.cursor)
    if (opts.state !== undefined) query.set('state', opts.state)

    const { data } = await this.http.request<PrincipalExportResult>(
      'GET',
      `/v1/principals/export${query.size ? `?${query}` : ''}`,
    )

    return {
      ...data,
      principals: data.principals.map((principal) => normalizeSessionTypeField(principal)),
    }
  }

  /**
   * Permanently deletes one principal, its sessions, claim tickets and provider links.
   *
   * @param principalId - Principal identifier to erase (prn_...).
   * @returns The deletion acknowledgement and erased principal ID.
   * @throws TypeError for an invalid principal identifier.
   * @throws {AnonSessionError} When the principal does not exist or the key lacks access.
   */
  async deletePrincipal(principalId: string): Promise<{ deleted: true; principal_id: string }> {
    if (!/^prn_[\w-]+$/.test(principalId)) throw new TypeError('Invalid principal ID')
    try {
      const { data } = await this.http.request<{ deleted: true; principal_id: string }>(
        'DELETE',
        `/v1/principals/${principalId}`,
      )
      return data
    } finally {
      this.deletionEpoch++
      for (const [key, link] of this.resolvedLinkCache) {
        if (link.principalId === principalId) this.resolvedLinkCache.delete(key)
      }
    }
  }

  /**
   * Revokes a principal and all of its active refresh-token families (`POST /v1/principals/:id/revoke`).
   *
   * @param principalId - Target principal identifier (`prn_...`).
   * @returns Promise resolving once the principal has been revoked.
   */
  async revokePrincipal(principalId: string): Promise<void> {
    await this.http.request('POST', `/v1/principals/${principalId}/revoke`)
  }

  /**
   * Resolves a `(provider, userId)` pair to its canonical AnonSession `principal_id` via `POST /v1/principals/resolve`.
   *
   * @param provider - Auth provider slug (e.g., `'workos'`, `'clerk'`, `'twitch'`).
   * @param userId - User identifier in your auth system.
   * @returns Resolution result indicating whether a mapping exists and its canonical principal ID.
   */
  async resolveProviderUser(provider: string, userId: string): Promise<ResolveProviderResponse> {
    const { data } = await this.http.request<ResolveProviderResponse>(
      'POST',
      '/v1/principals/resolve',
      {
        body: { provider, provider_user_id: userId },
      },
    )

    return data
  }

  /**
   * Starts a Flow A redirect claim intent bound to the visitor's anonymous session family and returns an opaque `state`
   * you can pass directly into your existing OAuth/AuthKit redirect flow.
   *
   * @param req - Incoming HTTP request carrying the `as_refresh` cookie (or `null` when passing `opts.refreshToken`).
   * @param opts - Optional explicit refresh token override.
   * @returns Created redirect claim ticket and opaque `state` parameter.
   */
  async startRedirectClaim(
    req: Request | null,
    opts?: StartRedirectClaimOptions,
  ): Promise<RedirectClaimStarted> {
    const refreshToken =
      opts?.refreshToken ?? (req ? extractCookieFromRequest(req) : null) ?? undefined
    const body: JsonObject = refreshToken ? { refresh_token: refreshToken } : {}
    const { data } = await this.http.request<RedirectClaimStarted>('POST', '/v1/claims/redirect', {
      body,
    })

    return data
  }

  /**
   * Creates a Flow D long-lived deferred claim token (`dct_...`) suitable for receipt emails or SMS links.
   *
   * @param principalId - Active anonymous principal identifier (`prn_...`).
   * @param opts - Optional custom TTL and expected-email verification guard.
   * @returns Ticket identifier, one-time `deferred_token`, and expiry timestamp.
   */
  async createDeferredClaim(
    principalId: string,
    opts?: CreateDeferredClaimOptions,
  ): Promise<DeferredClaimCreated> {
    const body: JsonObject = {
      principal_id: principalId,
      ttl_seconds: opts?.ttlSeconds,
      expected_email: opts?.expectedEmail,
    }

    const { data } = await this.http.request<DeferredClaimCreated>('POST', '/v1/claims/deferred', {
      body,
    })

    return data
  }

  /**
   * Previews a pending handoff with the project secret key without consuming the code.
   * Show the signed-in user what they will claim and require confirmation before {@link claim}.
   * @throws {AnonSessionError} When the code cannot be claimed or the request is rate limited.
   */
  async previewHandoff({ claimCode }: PreviewHandoffOptions): Promise<HandoffPreviewResult> {
    const { data } = await this.http.request<HandoffPreviewResult>(
      'POST',
      '/v1/claims/handoff/preview',
      { body: { claim_code: claimCode } },
    )

    return data
  }

  /**
   * Atomically claims an anonymous principal into your authenticated user account across any of the four claim flows.
   *
   * Call this inside your existing auth callback, post-signup route, or claim handler:
   * - Pass `state` for Flow A (`redirect`).
   * - After preview and explicit confirmation, pass `claimCode` for Flow C (`handoff`: extensions, CLIs, mobile, agents).
   * - Pass `deferredToken` for Flow D (`deferred`: receipt emails / SMS links).
   * - Omit all three for Flow B (`embedded`: Clerk `<SignUp />`, modals) using the `as_refresh` cookie or `refreshToken`.
   *
   * @param req - Incoming HTTP request (used to read the `as_refresh` cookie on redirect/embedded flows, or `null` for handoff/deferred).
   * @param opts - Authenticated user details from your auth system plus flow-specific claim proof.
   * @returns Normalized claim result including `outcome`, canonical `principalId`, `mergedFromPrincipalId`, parsed `context`, and `clearCookieHeader`.
   * @throws {AnonSessionError} When proof validation, email verification, or claim completion fails.
   */
  async claim(req: Request | null, opts: ClaimOptions): Promise<ClaimResult> {
    const refreshToken =
      opts.refreshToken ?? (req ? extractCookieFromRequest(req) : null) ?? undefined
    const providerHadExternalId = isCanonicalPrincipalId(opts.externalId)
    let body: JsonObject

    if (opts.state) {
      body = {
        mode: 'redirect',
        state: opts.state,
        provider: opts.provider,
        provider_user_id: opts.userId,
        provider_had_external_id: providerHadExternalId,
        refresh_token: refreshToken,
      }
    } else if (opts.claimCode) {
      body = {
        mode: 'handoff',
        verified_email: extractVerifiedEmail(opts.email, opts.emailVerified),
        claim_code: opts.claimCode,
        provider: opts.provider,
        provider_user_id: opts.userId,
        provider_had_external_id: providerHadExternalId,
      }
    } else if (opts.deferredToken) {
      body = {
        mode: 'deferred',
        deferred_token: opts.deferredToken,
        skip_email_check: opts.skipEmailCheck ?? false,
        provider: opts.provider,
        provider_user_id: opts.userId,
        provider_had_external_id: providerHadExternalId,
        verified_email: extractVerifiedEmail(opts.email, opts.emailVerified),
      }
    } else {
      body = {
        mode: 'embedded',
        provider: opts.provider,
        provider_user_id: opts.userId,
        provider_had_external_id: providerHadExternalId,
        refresh_token: refreshToken,
      }
    }

    const epoch = this.deletionEpoch
    const { data: outcome, headers } = await this.http.request<ClaimOutcome>(
      'POST',
      '/v1/claims/complete',
      { body },
    )
    const context = parseContextJson(outcome.context_json)

    const cacheKey = JSON.stringify([opts.provider, opts.userId])
    if (epoch === this.deletionEpoch) this.cacheLink(cacheKey, outcome.principal_id)
    else this.resolvedLinkCache.delete(cacheKey)

    if (!outcome.idempotent_replay || this.runHooksOnReplay) {
      if (outcome.outcome === 'promoted' && this.onPromote) {
        await this.onPromote({
          principalId: outcome.principal_id,
          provider: opts.provider,
          userId: opts.userId,
          context,
          shouldWriteExternalId: outcome.should_write_external_id,
          outcome,
        })
      } else if (outcome.outcome === 'merged' && outcome.merged_from_principal_id && this.onMerge) {
        await this.onMerge({
          fromPrincipalId: outcome.merged_from_principal_id,
          toPrincipalId: outcome.principal_id,
          provider: opts.provider,
          userId: opts.userId,
          context,
          outcome,
        })
      }
    }

    return {
      outcome: outcome.outcome,
      principalId: outcome.principal_id,
      mergedFromPrincipalId: outcome.merged_from_principal_id,
      provider: outcome.provider,
      userId: outcome.provider_user_id,
      context,
      shouldWriteExternalId: outcome.should_write_external_id,
      idempotentReplay: outcome.idempotent_replay,
      clearCookieHeader: headers.get('set-cookie'),
      raw: outcome,
    }
  }

  /**
   * Verifies an incoming `X-AnonSession-Signature` webhook request and dispatches to your event handlers.
   *
   * @param req - Incoming HTTP webhook request.
   * @param opts - Event handlers and optional secret override (defaults to `AnonSessionServerOptions.webhookSecret`).
   * @returns Verified webhook event after handlers finish.
   * @throws {AnonSessionError} When no webhook secret is configured, signature verification fails, or payload is malformed.
   */
  async handleWebhook(
    req: Request,
    opts: ServerHandleWebhookOptions,
  ): Promise<AnonSessionWebhookEvent> {
    const secret = opts.secret ?? this.webhookSecret

    if (!secret) {
      throw new AnonSessionError(
        500,
        'missing_webhook_secret',
        'Pass webhookSecret to createAnonSession() or secret to handleWebhook()',
      )
    }

    return dispatchWebhook(req, { ...opts, secret })
  }

  private cacheLink(key: string, principalId: string | null): void {
    // Bound memory even when many different users have no links.
    this.resolvedLinkCache.delete(key)
    if (this.resolvedLinkCache.size >= 4096) {
      this.resolvedLinkCache.delete(this.resolvedLinkCache.keys().next().value!)
    }
    this.resolvedLinkCache.set(key, {
      principalId,
      expiresAt: Date.now() + (principalId === null ? 5_000 : 60_000),
    })
  }

  private async resolveCanonicalPrincipalId(
    provider: string,
    userId: string,
  ): Promise<string | null> {
    const cacheKey = JSON.stringify([provider, userId])
    const hit = this.resolvedLinkCache.get(cacheKey)

    if (hit && Date.now() < hit.expiresAt) return hit.principalId

    const epoch = this.deletionEpoch
    let res: ResolveProviderResponse
    try {
      res = await this.resolveProviderUser(provider, userId)
    } catch (err) {
      // A concurrent claim can supply a fresh link while this lookup is in flight.
      const cached = this.resolvedLinkCache.get(cacheKey)
      if (cached?.principalId && Date.now() < cached.expiresAt) return cached.principalId
      throw err
    }

    // Recheck once without caching if a deletion raced this lookup.
    if (epoch !== this.deletionEpoch) {
      const fresh = await this.resolveProviderUser(provider, userId)
      return fresh.found ? fresh.principal_id : null
    }

    // A concurrent claim may have replaced the entry while the lookup was in flight.
    const latest = this.resolvedLinkCache.get(cacheKey)
    if (latest !== hit && latest?.principalId && Date.now() < latest.expiresAt)
      return latest.principalId

    if (res.found && res.principal_id) {
      this.cacheLink(cacheKey, res.principal_id)
      return res.principal_id
    }
    if (res.found === false) this.cacheLink(cacheKey, null)

    return null
  }
}

/**
 * Factory helper that instantiates a provider-agnostic {@link AnonSessionServer}.
 *
 * @param opts - Project ID, secret key, optional API URL, optional webhook secret, and optional promote/merge hooks.
 * @returns Configured `AnonSessionServer` instance.
 */
export function createAnonSession(opts: AnonSessionServerOptions): AnonSessionServer {
  return new AnonSessionServer(opts)
}
