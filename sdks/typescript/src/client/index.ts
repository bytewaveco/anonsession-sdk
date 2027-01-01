import { AnonHttpClient, DEFAULT_ANONSESSION_BASE_URL } from '../http.js'
import {
  isDefinitiveRefreshAuthError,
  shouldRefreshAccessToken,
  shouldRetryWithPow,
} from '../policy.js'
import { solvePowChallenge } from '../pow.js'
import { AnonSessionError } from '../types.js'

import type {
  ClaimOutcome,
  HandoffClaimStarted,
  HandoffPollResponse,
  JsonObject,
  MintSessionResponse,
  PowChallengeResponse,
  RedirectClaimStarted,
  RefreshSessionResponse,
  SessionTransport,
  SessionType,
} from '../types.js'

/**
 * Storage adapter interface used to persist opaque refresh tokens when `transport === 'bearer'`.
 */
export interface TokenStorage {
  /**
   * Reads a stored value by key.
   *
   * @param key - Storage key name.
   * @returns Stored value or `null` when absent.
   */
  getItem(key: string): Promise<string | null> | string | null

  /**
   * Persists a string value under `key`.
   *
   * @param key - Storage key name.
   * @param value - Value to store.
   * @returns Void or a promise resolving once written.
   */
  setItem(key: string, value: string): Promise<void> | void

  /**
   * Removes a stored value by key.
   *
   * @param key - Storage key name.
   * @returns Void or a promise resolving once removed.
   */
  removeItem(key: string): Promise<void> | void
}

/**
 * Configuration options for {@link AnonSessionClient}.
 *
 * ### Same-site cookie proxy & custom/Docker hosting
 * - For browser apps using `transport: 'cookie'`, point `baseUrl` at a same-origin proxy path
 *   (e.g., `'/api/guest'`) or same-site API subdomain (e.g., `'https://auth.yourapp.com'`) that
 *   forwards only the refresh cookie, `Set-Cookie`, `Authorization`, and `Origin` headers. Requests in `'cookie'`
 *   mode automatically send `credentials: 'include'` so the `HttpOnly` `as_refresh` cookie stays
 *   first-party and is never readable by JavaScript.
 * - `baseUrl` also accepts any compatible local or Docker-hosted AnonSession server
 *   (e.g., `'http://localhost:8080'` configured with `ANONSESSION_ISSUER_BASE`, `PORT`, and
 *   `ANONSESSION_COOKIE_SECURE`).
 * - Per-project discovery endpoints live on the same API host at
 *   `/v1/projects/{project_id}/.well-known/openid-configuration` and
 *   `/v1/projects/{project_id}/.well-known/jwks.json`, alongside `/openapi.json`, `/llms.txt`,
 *   `/llms-full.txt`, `/auth.md`, and `/.well-known/agent-card.json`. When exposing a same-origin
 *   cookie proxy, only proxy the public `/v1/sessions`, `/v1/sessions/refresh`, `/v1/challenges/pow`,
 *   and `/v1/sessions/revoke` routes (or use `mintEndpoint` for server-side `sk_...` minting); keep
 *   `sk_...` strictly on the server.
 */
export interface AnonSessionClientOptions {
  /**
   * Base URL of the AnonSession API, same-origin cookie proxy, or custom/Docker deployment
   * (default: `'https://api.anonsession.com'`).
   */
  baseUrl?: string
  /**
   * Project publishable key (`pk_...`).
   */
  publishableKey: string
  /**
   * Refresh token transport (default: `'bearer'`).
   *
   * - `'bearer'` works out of the box across origins, extensions, mobile apps, CLIs, and autonomous agents.
   * - `'cookie'` uses an `HttpOnly` `as_refresh` cookie; pair with a same-site proxy or custom API subdomain (e.g., `auth.yourapp.com`).
   */
  transport?: SessionTransport
  /**
   * Optional session type (`'human'` or `'agent'`) sent on `POST /v1/sessions`.
   *
   * When omitted, the API infers `'human'` from cookie/Turnstile/redirect and `'agent'` from PoW/handoff.
   */
  sessionType?: SessionType
  /**
   * Persistence backend used when `transport === 'bearer'` (e.g., `chrome.storage.local` wrapper or `localStorage`).
   */
  storage?: TokenStorage
  /**
   * Storage key name used for the opaque refresh token (default: `'anonsession.refresh_token'`).
   */
  storageKey?: string
  /**
   * Refresh access tokens this many seconds before expiry (default: `45`).
   */
  refreshLeewaySec?: number
  /**
   * Optional Cloudflare Turnstile token provider for browsers when project `abuse_mode` is `'turnstile'` or `'challenge'`.
   */
  getTurnstileToken?: () => Promise<string | null | undefined> | string | null | undefined
  /**
   * Automatically request and solve `POST /v1/challenges/pow` when `POST /v1/sessions` returns `403 pow_required` or `403 challenge_required` (default: `true`).
   */
  autoPow?: boolean
  /**
   * Optional app-backend proxy URL (e.g., `'/api/anon/session'`) that mints sessions server-side with `sk_...` and returns a `MintSessionResponse` JSON body.
   */
  mintEndpoint?: string
  /**
   * Optional custom `fetch` implementation.
   */
  fetchImpl?: typeof fetch
}

/**
 * Active PKCE cross-context handoff returned by {@link AnonSessionClient.startHandoff}.
 */
export interface ActiveHandoff {
  /**
   * Handoff ticket identifier (`clm_...`).
   */
  handoffId: string
  /**
   * Human-enterable claim code (`XXXX-YYYY`) displayed or passed to the browser claim URL.
   */
  claimCode: string
  /**
   * High-entropy client-side PKCE secret kept locally for polling `/v1/claims/handoff/poll`.
   */
  handoffSecret: string
  /**
   * Handoff expiry Unix timestamp in seconds.
   */
  expiresAt: number
}

/**
 * Active anonymous session credentials returned by {@link AnonSessionClient.ensureSession}.
 */
export interface ActiveAnonSession {
  /**
   * Stable canonical principal identifier (`prn_...`).
   */
  principalId: string
  /**
   * Short-lived signed Bearer JWT.
   */
  accessToken: string
  /**
   * Access token expiry Unix timestamp in seconds.
   */
  expiresAt: number
}

/**
 * Options for {@link AnonSessionClient.waitForHandoff}.
 */
export interface WaitForHandoffOptions {
  /**
   * Polling interval in milliseconds (default: `1500`).
   */
  intervalMs?: number
  /**
   * Optional `AbortSignal` to cancel polling.
   */
  signal?: AbortSignal
}

class MemoryStorage implements TokenStorage {
  private map = new Map<string, string>()

  getItem(k: string) {
    return this.map.get(k) ?? null
  }

  setItem(k: string, v: string) {
    this.map.set(k, v)
  }

  removeItem(k: string) {
    this.map.delete(k)
  }
}

function isUsableLocalStorage(candidate: Storage | undefined): candidate is Storage {
  return (
    candidate !== undefined &&
    typeof candidate.getItem === 'function' &&
    typeof candidate.setItem === 'function' &&
    typeof candidate.removeItem === 'function'
  )
}

function resolveFallbackStorage(): TokenStorage {
  try {
    const candidate = globalThis.localStorage

    if (isUsableLocalStorage(candidate)) {
      return candidate
    }
  } catch {
    return new MemoryStorage()
  }

  return new MemoryStorage()
}

function bytesToHex(bytes: Uint8Array): string {
  let out = ''

  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i]!.toString(16).padStart(2, '0')
  }

  return out
}

async function generatePkcePair(): Promise<{ secret: string; challengeHex: string }> {
  const raw = new Uint8Array(32)
  crypto.getRandomValues(raw)
  const secret = bytesToHex(raw)
  const digest = new Uint8Array(
    await crypto.subtle.digest('SHA-256', new TextEncoder().encode(secret)),
  )

  return { secret, challengeHex: bytesToHex(digest) }
}

/**
 * Browser, extension, CLI, and autonomous-agent client for AnonSession.
 *
 * Manages anonymous session minting, coalesced refresh-token rotation, Cloudflare Turnstile / auto-PoW challenges, and PKCE human claim handoffs.
 */
export class AnonSessionClient {
  private readonly http: AnonHttpClient
  private readonly fetchImpl: typeof fetch
  private readonly transport: SessionTransport
  private readonly sessionType?: SessionType
  private readonly storage: TokenStorage
  private readonly storageKey: string
  private readonly refreshLeewaySec: number
  private readonly getTurnstileToken?: AnonSessionClientOptions['getTurnstileToken']
  private readonly autoPow: boolean
  private readonly mintEndpoint?: string

  private principalId: string | null = null
  private accessToken: string | null = null
  private expiresAt = 0
  private claimed = false
  private claimOutcome: ClaimOutcome | null = null
  private inflightSession: Promise<ActiveAnonSession> | null = null

  /**
   * Creates an AnonSession client instance.
   *
   * @param opts - Connection, transport, storage, Turnstile, PoW, and proxy configuration.
   */
  constructor(opts: AnonSessionClientOptions) {
    this.fetchImpl = opts.fetchImpl ?? globalThis.fetch.bind(globalThis)
    this.http = new AnonHttpClient({
      baseUrl: opts.baseUrl ?? DEFAULT_ANONSESSION_BASE_URL,
      apiKey: opts.publishableKey,
      fetchImpl: this.fetchImpl,
    })
    this.transport = opts.transport ?? 'bearer'
    this.sessionType = opts.sessionType
    this.storage = opts.storage ?? resolveFallbackStorage()
    this.storageKey = opts.storageKey ?? 'anonsession.refresh_token'
    this.refreshLeewaySec = opts.refreshLeewaySec ?? 45
    this.getTurnstileToken = opts.getTurnstileToken
    this.autoPow = opts.autoPow ?? true
    this.mintEndpoint = opts.mintEndpoint
  }

  /**
   * Returns the currently active or claimed canonical principal identifier (`prn_...`), or `null` if no session is loaded.
   *
   * @returns Active or claimed principal ID, or `null`.
   */
  getPrincipalId(): string | null {
    return this.principalId
  }

  /**
   * Returns `true` once this client's anonymous session has been redeemed via a claim handoff.
   *
   * @returns Whether the client has transitioned to a terminal claimed state.
   */
  isClaimed(): boolean {
    return this.claimed
  }

  /**
   * Returns the completed {@link ClaimOutcome} if this client's session was redeemed via handoff, otherwise `null`.
   *
   * @returns Claim outcome or `null`.
   */
  getClaimOutcome(): ClaimOutcome | null {
    return this.claimOutcome
  }

  /**
   * Clears all local in-memory and persisted credentials (including terminal claimed state) so a fresh anonymous session may be started explicitly.
   *
   * @returns Promise resolving once local storage has been cleared.
   */
  async reset(): Promise<void> {
    this.principalId = null
    this.accessToken = null
    this.expiresAt = 0
    this.claimed = false
    this.claimOutcome = null
    this.inflightSession = null

    if (this.transport === 'bearer') {
      await this.storage.removeItem(this.storageKey)
    }
  }

  /**
   * Requests a stateless SHA-256 Proof-of-Work challenge for this project (`POST /v1/challenges/pow`).
   *
   * @returns Signed challenge string, required leading-zero-bit difficulty, algorithm, and expiry.
   * @throws {AnonSessionError} When the API rejects the publishable key or origin.
   */
  async requestPowChallenge(): Promise<PowChallengeResponse> {
    const { data } = await this.http.request<PowChallengeResponse>('POST', '/v1/challenges/pow')

    return data
  }

  /**
   * Hydrates the client with an externally minted session (e.g., a server-minted Twitch-deduped session).
   *
   * @param session - Session response fields containing `principal_id`, `access_token`, `refresh_token`, and `expires_at`.
   * @returns Promise resolving once in-memory state and bearer storage have been updated.
   */
  async hydrate(
    session: Pick<
      MintSessionResponse,
      'principal_id' | 'access_token' | 'refresh_token' | 'expires_at'
    >,
  ): Promise<void> {
    this.principalId = session.principal_id
    this.accessToken = session.access_token
    this.expiresAt = session.expires_at
    this.claimed = false
    this.claimOutcome = null

    if (this.transport === 'bearer' && session.refresh_token) {
      await this.storage.setItem(this.storageKey, session.refresh_token)
    }
  }

  private async mintFreshSession(): Promise<MintSessionResponse> {
    if (this.mintEndpoint) {
      const res = await this.fetchImpl(this.mintEndpoint, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          transport: this.transport,
          ...(this.sessionType !== undefined ? { session_type: this.sessionType } : {}),
        }),
        credentials: this.transport === 'cookie' ? 'include' : undefined,
      })

      if (!res.ok) {
        const text = await res.text()

        throw new AnonSessionError(
          res.status,
          `mint_endpoint_${res.status}`,
          text || `mintEndpoint failed (${res.status})`,
        )
      }

      return (await res.json()) as MintSessionResponse
    }

    const turnstileToken = this.getTurnstileToken ? await this.getTurnstileToken() : null
    const baseBody: JsonObject = {
      transport: this.transport,
      ...(this.sessionType !== undefined ? { session_type: this.sessionType } : {}),
      ...(turnstileToken ? { turnstile_token: turnstileToken } : {}),
    }

    try {
      const { data } = await this.http.request<MintSessionResponse>('POST', '/v1/sessions', {
        body: baseBody,
        credentials: this.transport === 'cookie' ? 'include' : undefined,
      })

      return data
    } catch (err) {
      if (
        err instanceof AnonSessionError &&
        shouldRetryWithPow({
          autoPow: this.autoPow,
          hasTurnstileToken: Boolean(turnstileToken),
          status: err.status,
          errorCode: err.code,
        })
      ) {
        const pow = await this.requestPowChallenge()
        const nonce = await solvePowChallenge(pow.challenge, pow.difficulty)
        const { data } = await this.http.request<MintSessionResponse>('POST', '/v1/sessions', {
          body: {
            transport: this.transport,
            ...(this.sessionType !== undefined ? { session_type: this.sessionType } : {}),
            pow_challenge: pow.challenge,
            pow_nonce: nonce,
          },
          credentials: this.transport === 'cookie' ? 'include' : undefined,
        })

        return data
      }

      throw err
    }
  }

  /**
   * Ensures an active anonymous session exists, coalescing concurrent calls and refreshing or minting as needed.
   *
   * Only falls through from refresh to mint on definitive `401` refresh-token authentication errors;
   * transient `5xx`, `429`, and network failures are rethrown so existing visitor identities are never silently replaced.
   *
   * @returns Active principal identifier, Bearer access JWT, and expiry timestamp.
   * @throws {AnonSessionError} When the session is already claimed, refresh encounters a transient error, or minting fails.
   */
  async ensureSession(): Promise<ActiveAnonSession> {
    if (this.claimed) {
      throw new AnonSessionError(
        409,
        'session_already_claimed',
        'Anonymous session has already been claimed; authenticate with your full account provider or call reset()',
      )
    }

    const nowSec = Math.floor(Date.now() / 1000)

    if (
      !shouldRefreshAccessToken(
        Boolean(this.accessToken && this.principalId),
        this.expiresAt,
        nowSec,
        this.refreshLeewaySec,
      )
    ) {
      return {
        principalId: this.principalId!,
        accessToken: this.accessToken!,
        expiresAt: this.expiresAt,
      }
    }

    if (!this.inflightSession) {
      this.inflightSession = this.acquireSession().finally(() => {
        this.inflightSession = null
      })
    }

    return this.inflightSession
  }

  private async acquireSession(): Promise<ActiveAnonSession> {
    const storedRefresh =
      this.transport === 'bearer' ? await this.storage.getItem(this.storageKey) : null

    if (this.transport === 'cookie' || storedRefresh) {
      try {
        const refreshed = await this.refresh()

        return {
          principalId: refreshed.principal_id,
          accessToken: refreshed.access_token,
          expiresAt: refreshed.expires_at,
        }
      } catch (err) {
        if (!(
          err instanceof AnonSessionError && isDefinitiveRefreshAuthError(err.status, err.code)
        )) {
          throw err
        }

        if (this.transport === 'bearer') {
          await this.storage.removeItem(this.storageKey)
        }
      }
    }

    const data = await this.mintFreshSession()
    await this.hydrate(data)

    return {
      principalId: data.principal_id,
      accessToken: data.access_token,
      expiresAt: data.expires_at,
    }
  }

  /**
   * Returns a valid short-lived Bearer JWT, coalescing concurrent refresh calls into a single network request.
   *
   * @returns Signed Bearer access JWT string.
   * @throws {AnonSessionError} When the session is already claimed or refreshing/minting fails.
   */
  async getAccessToken(): Promise<string> {
    const session = await this.ensureSession()

    return session.accessToken
  }

  /**
   * Rotates the opaque refresh token and updates the cached Bearer JWT.
   *
   * @returns Freshly rotated session payload from `POST /v1/sessions/refresh`.
   * @throws {AnonSessionError} When the refresh token is missing, expired, revoked, or reused outside the grace window.
   */
  async refresh(): Promise<RefreshSessionResponse> {
    const refreshToken =
      this.transport === 'bearer' ? await this.storage.getItem(this.storageKey) : undefined
    const body: JsonObject = refreshToken
      ? { refresh_token: refreshToken, transport: this.transport }
      : { transport: this.transport }
    const { data } = await this.http.request<RefreshSessionResponse>(
      'POST',
      '/v1/sessions/refresh',
      {
        body,
        credentials: this.transport === 'cookie' ? 'include' : undefined,
      },
    )
    await this.hydrate(data)

    return data
  }

  /**
   * Revokes the active anonymous refresh-token family on the server and clears local session state.
   *
   * @returns Promise resolving once revocation completes and local tokens are cleared.
   */
  async revoke(): Promise<void> {
    const refreshToken =
      this.transport === 'bearer' ? await this.storage.getItem(this.storageKey) : undefined
    const body: JsonObject = refreshToken ? { refresh_token: refreshToken } : {}

    try {
      await this.http.request('POST', '/v1/sessions/revoke', {
        body,
        credentials: this.transport === 'cookie' ? 'include' : undefined,
      })
    } finally {
      this.principalId = null
      this.accessToken = null
      this.expiresAt = 0

      if (this.transport === 'bearer') {
        await this.storage.removeItem(this.storageKey)
      }
    }
  }

  /**
   * Starts a same-browser OAuth redirect upgrade intent bound to the current anonymous session.
   *
   * @returns Redirect claim ticket and opaque OAuth `state` parameter.
   * @throws {AnonSessionError} When the anonymous session cannot be established or the API rejects the request.
   */
  async startRedirectUpgrade(): Promise<RedirectClaimStarted> {
    await this.ensureSession()
    const refreshToken =
      this.transport === 'bearer' ? await this.storage.getItem(this.storageKey) : undefined
    const body: JsonObject = refreshToken ? { refresh_token: refreshToken } : {}
    const { data } = await this.http.request<RedirectClaimStarted>('POST', '/v1/claims/redirect', {
      body,
      credentials: this.transport === 'cookie' ? 'include' : undefined,
    })

    return data
  }

  /**
   * Starts a PKCE cross-context handoff for browser/Twitch extensions, mobile apps, CLIs, and autonomous agents.
   *
   * Open `https://yourapp.com/claim?code=<claimCode>` in a browser tab, then poll with {@link pollHandoff} or {@link waitForHandoff}.
   *
   * @param opts - Optional recipient binding. Set expectedEmail to require this verified email at completion.
   * @returns Handoff identifier, short human claim code, client-held PKCE secret, and expiry timestamp.
   * @throws {AnonSessionError} When the anonymous session cannot be established or handoff creation fails.
   */
  async startHandoff(opts?: { expectedEmail?: string }): Promise<ActiveHandoff> {
    await this.ensureSession()
    const { secret, challengeHex } = await generatePkcePair()
    const refreshToken =
      this.transport === 'bearer' ? await this.storage.getItem(this.storageKey) : undefined
    const body: JsonObject = {
      code_challenge: challengeHex,
      refresh_token: refreshToken || undefined,
      expected_email: opts?.expectedEmail,
    }

    const { data } = await this.http.request<HandoffClaimStarted>('POST', '/v1/claims/handoff', {
      body,
      credentials: this.transport === 'cookie' ? 'include' : undefined,
    })

    return {
      handoffId: data.handoff_id,
      claimCode: data.claim_code,
      handoffSecret: secret,
      expiresAt: data.expires_at,
    }
  }

  /**
   * Polls a PKCE cross-context handoff using the locally retained `handoffSecret`.
   *
   * @param handoff - Handoff identifier and PKCE secret returned by {@link startHandoff}.
   * @returns Current handoff status (`'pending'`, `'redeemed'`, or `'expired'`) and claim outcome once redeemed.
   * @throws {AnonSessionError} When the PKCE secret fails verification or the handoff does not exist.
   */
  async pollHandoff(
    handoff: Pick<ActiveHandoff, 'handoffId' | 'handoffSecret'>,
  ): Promise<HandoffPollResponse> {
    const { data } = await this.http.request<HandoffPollResponse>(
      'POST',
      '/v1/claims/handoff/poll',
      {
        body: {
          handoff_id: handoff.handoffId,
          handoff_secret: handoff.handoffSecret,
        },
      },
    )

    if (data.status === 'redeemed' && data.claim) {
      this.principalId = data.claim.principal_id
      this.accessToken = null
      this.expiresAt = 0
      this.claimed = true
      this.claimOutcome = data.claim

      if (this.transport === 'bearer') {
        await this.storage.removeItem(this.storageKey)
      }
    }

    return data
  }

  /**
   * Polls a PKCE handoff on a timer until a human claims the session, the ticket expires, or `signal` aborts.
   *
   * @param handoff - Handoff identifier and PKCE secret returned by {@link startHandoff}.
   * @param opts - Optional polling interval (`intervalMs`) and cancellation `AbortSignal`.
   * @returns The completed {@link ClaimOutcome} once redeemed, or `null` if expired or aborted.
   */
  async waitForHandoff(
    handoff: Pick<ActiveHandoff, 'handoffId' | 'handoffSecret'>,
    opts?: WaitForHandoffOptions,
  ): Promise<ClaimOutcome | null> {
    const intervalMs = opts?.intervalMs ?? 1500

    while (!opts?.signal?.aborted) {
      const res = await this.pollHandoff(handoff)

      if (res.status === 'redeemed') return res.claim
      if (res.status === 'expired') return null

      await new Promise((resolve) => setTimeout(resolve, intervalMs))
    }

    return null
  }
}

/**
 * Factory helper that instantiates a configured {@link AnonSessionClient}.
 *
 * @param opts - Connection, transport, storage, Turnstile, PoW, and proxy options.
 * @returns Configured `AnonSessionClient` instance.
 */
export function createAnonSessionClient(opts: AnonSessionClientOptions): AnonSessionClient {
  return new AnonSessionClient(opts)
}
