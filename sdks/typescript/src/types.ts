/**
 * JSON primitive value supported inside AnonSession JWT claims and principal context.
 */
export type JsonPrimitive = string | number | boolean | null

/**
 * Recursive JSON value supported inside AnonSession JWT claims and principal context.
 */
export type JsonValue = JsonPrimitive | JsonObject | JsonArray

/**
 * JSON object map used for JWT claims (`ctx`, `rawClaims`) and principal context payloads.
 */
export interface JsonObject {
  readonly [key: string]: JsonValue | undefined
}

/**
 * JSON array value.
 */
export type JsonArray = readonly JsonValue[]

/**
 * Signing algorithm supported by AnonSession JWKS verification and key rotation.
 */
export type SigningAlg = 'ES256' | 'ML-DSA-44' | 'ML-DSA-65' | 'RS256'

/**
 * Refresh token transport mode for anonymous sessions.
 *
 * - `'cookie'` stores the 32-byte opaque refresh token in an `HttpOnly` `as_refresh` cookie.
 * - `'bearer'` returns the opaque refresh token in JSON for cookie-hostile contexts (extensions, CLIs, agents, mobile).
 */
export type SessionTransport = 'cookie' | 'bearer'

/**
 * Self-reported or inferred session type label (`'human'` or `'agent'`).
 *
 * Treat this as a display/analytics label rather than an authorization signal.
 */
export type SessionType = 'human' | 'agent'

/**
 * Per-project abuse-protection policy enforced on public (`pk_...`) `POST /v1/sessions` requests.
 *
 * - `'adaptive'` (default): allows public `pk_...` minting with per-IP GCRA rate limiting (default 30/min, burst 10).
 * - `'none'`: blocks public `pk_...` minting (`403 server_key_required`) and permits session minting only from trusted
 *   backend servers using `sk_...`.
 * - `'turnstile'`: requires a Cloudflare Turnstile token (`turnstile_token` or `X-Turnstile-Token`; returns
 *   `403 turnstile_required` or `403 turnstile_failed`).
 * - `'pow'`: requires a single-use SHA-256 Proof-of-Work solution from `POST /v1/challenges/pow` (`pow_challenge` +
 *   `pow_nonce` or `X-Pow-Challenge` + `X-Pow-Nonce`; returns `403 pow_required`, `pow_expired`, `pow_replayed`, or
 *   `pow_insufficient_work`).
 * - `'challenge'`: hybrid mode accepting either Cloudflare Turnstile (browsers) or SHA-256 PoW (headless agents/CLIs;
 *   returns `403 challenge_required` if neither is provided).
 *
 * Trusted backend calls using `Authorization: Bearer sk_...` always bypass per-IP rate limits, Turnstile, and PoW.
 */
export type AbuseMode = 'none' | 'adaptive' | 'turnstile' | 'pow' | 'challenge'

/**
 * Account-upgrade claim ceremony mode supported by `POST /v1/claims/complete`.
 */
export type ClaimMode = 'redirect' | 'embedded' | 'handoff' | 'deferred'

/**
 * Lifecycle state of an AnonSession principal (`prn_...`).
 */
export type PrincipalStatus = 'active' | 'claimed' | 'merged' | 'expired' | 'revoked'

/**
 * Stateless SHA-256 Proof-of-Work challenge returned by `POST /v1/challenges/pow`.
 */
export interface PowChallengeResponse {
  /**
   * HMAC-signed challenge string bound to project, difficulty, and expiry.
   */
  challenge: string
  /**
   * Required number of leading zero bits in `SHA-256("<challenge>:<nonce>")`.
   */
  difficulty: number
  /**
   * Proof-of-Work algorithm identifier (`"sha256-leading-zero-bits"`).
   */
  algorithm: 'sha256-leading-zero-bits' | string
  /**
   * Unix timestamp (seconds) after which this challenge expires.
   */
  expires_at: number
}

/**
 * Signed claims embedded inside an AnonSession anonymous access JWT.
 */
export interface AnonJwtClaims {
  /**
   * Project issuer URL (`https://<host>/v1/projects/<project_id>`).
   */
  iss: string
  /**
   * Stable canonical principal identifier (`prn_...`, 36-char UUIDv7).
   */
  sub: string
  /**
   * Target project identifier (`prj_...`).
   */
  aud: string
  /**
   * Issued-at Unix timestamp in seconds.
   */
  iat: number
  /**
   * Expiration Unix timestamp in seconds.
   */
  exp: number
  /**
   * Unique JWT identifier (`tok_...`).
   */
  jti: string
  /**
   * Discriminator marking this JWT as an anonymous session token.
   */
  anon: true
  /**
   * Refresh-token family/session identifier (`rfs_...`).
   */
  sid: string
  /**
   * Server-controlled immutable context object stamped into the JWT (max 512 bytes).
   */
  ctx: JsonObject
}

/**
 * Response payload returned by `POST /v1/sessions`.
 *
 * ### Session-creation behavior
 * - Mint sessions lazily (on first user action or draft save rather than on page load) so bounced traffic does not
 *   consume session credits.
 * - Supplying `dedupe_key` returns an existing active principal (`deduped: true`) instead of minting a duplicate.
 * - In `'cookie'` transport mode, the 32-byte opaque refresh token is stored exclusively in an `HttpOnly` `as_refresh`
 *   cookie and `refresh_token` is omitted from JSON; cross-origin cookie minting requires an explicitly allowlisted
 *   `Origin` (never empty or `*`).
 * - When an owned project exhausts session credits, new `POST /v1/sessions` mints return `402 credits_exhausted` while
 *   token refreshes and account claims keep working. Unclaimed Guest MCP projects stop both mints and refreshes with
 *   `402 credits_exhausted` once their 7-day expiry elapses.
 */
export interface MintSessionResponse {
  /**
   * Canonical principal identifier (`prn_...`).
   */
  principal_id: string
  /**
   * Short-lived signed Bearer JWT (`ES256`, `ML-DSA-44`, or `ML-DSA-65`).
   */
  access_token: string
  /**
   * Rotating 32-byte opaque refresh token (`asr_...`), present in `'bearer'` mode and omitted in `'cookie'` mode (where it is set exclusively via `HttpOnly` `Set-Cookie`).
   */
  refresh_token?: string | null
  /**
   * Token scheme (always `"Bearer"`).
   */
  token_type: 'Bearer'
  /**
   * Access token lifetime in seconds.
   */
  expires_in: number
  /**
   * Access token expiry Unix timestamp in seconds.
   */
  expires_at: number
  /**
   * Algorithm used to sign `access_token`.
   */
  alg: SigningAlg
  /**
   * `true` when an existing active principal was returned via `dedupe_key`.
   */
  deduped: boolean
  /**
   * Recorded session type (`'human'` or `'agent'`), or `null` when neither provided nor inferred at mint time.
   */
  session_type?: SessionType | null
}

/**
 * Response payload returned by `POST /v1/sessions/refresh`.
 */
export interface RefreshSessionResponse {
  /**
   * Canonical principal identifier (`prn_...`).
   */
  principal_id: string
  /**
   * Newly minted short-lived Bearer JWT.
   */
  access_token: string
  /**
   * Newly rotated opaque refresh token (`asr_...`), present in `'bearer'` mode and omitted in `'cookie'` mode.
   */
  refresh_token?: string | null
  /**
   * Token scheme (always `"Bearer"`).
   */
  token_type: 'Bearer'
  /**
   * Access token lifetime in seconds.
   */
  expires_in: number
  /**
   * Access token expiry Unix timestamp in seconds.
   */
  expires_at: number
  /**
   * Algorithm used to sign `access_token`.
   */
  alg: SigningAlg
}

/**
 * Response payload returned by `POST /v1/claims/redirect`.
 */
export interface RedirectClaimStarted {
  /**
   * Claim ticket identifier (`clm_...`).
   */
  ticket_id: string
  /**
   * Opaque OAuth `state` parameter bound to the caller's anonymous refresh cookie.
   */
  state: string
  /**
   * Ticket expiry Unix timestamp in seconds.
   */
  expires_at: number
}

/**
 * Response payload returned by `POST /v1/claims/handoff`.
 */
export interface HandoffClaimStarted {
  /**
   * Claim ticket identifier (`clm_...`) passed to `/v1/claims/handoff/poll`.
   */
  handoff_id: string
  /**
   * Short human-enterable claim code (`XXXX-YYYY`) for cross-context browser confirmation.
   */
  claim_code: string
  /**
   * Handoff expiry Unix timestamp in seconds.
   */
  expires_at: number
}

/** Pending handoff returned by POST /v1/claims/handoff/preview without redeeming the code. */
export interface HandoffPreviewResult {
  /** Ticket identifier from the originating client. */
  handoff_id: string
  /** Guest whose work the signed-in user is reviewing. */
  principal_id: string
  /** Server-controlled guest context, already decoded. */
  context: Record<string, unknown>
  /** Claim code expiry in Unix seconds. */
  expires_at: number
  /** Only pending tickets can be previewed. */
  status: 'pending'
}

/** Provider account linked to an exported principal. */
export interface ExportedIdentity {
  /** Case-sensitive provider slug. */
  provider: string
  /** Provider user ID originally supplied to claim(). */
  external_id: string
  /** Link time in Unix seconds. */
  linked_at: number
}

/** Principal and account links from a project export. */
export interface ExportedPrincipal {
  /** Stable principal identifier. */
  id: string
  /** Export state. Active guests appear as anonymous. */
  state: 'anonymous' | 'claimed' | 'merged' | 'expired' | 'revoked'
  /** Surviving principal for a merged guest, otherwise null. */
  merged_into_id: string | null
  /** Creation time in Unix seconds. */
  created_at: number
  /** Guest expiry in Unix seconds. Ignore after claim or merge. */
  expires_at: number
  /** Claim time in Unix seconds, or null for an unclaimed guest. */
  claimed_at: number | null
  /** Server-controlled JSON metadata stored with the principal. */
  context: JsonObject
  /** Recorded session type (`'human'` or `'agent'`), or `null` when unknown. */
  session_type?: SessionType | null
  /** Linked provider accounts, listed on the surviving principal after a merge. */
  identities: ExportedIdentity[]
}

/** One live page from GET /v1/principals/export. */
export interface PrincipalExportResult {
  /** Project that owns this page. */
  project_id: string
  /** Page export time in Unix seconds. */
  exported_at: number
  /** Principal records in ascending ID order. */
  principals: ExportedPrincipal[]
  /** Opaque cursor for the next page, or null on the last page. */
  next_cursor: string | null
  /** Whether more records are available. */
  has_more: boolean
}

/**
 * Result of atomically claiming an anonymous principal into a full auth provider account.
 */
export interface ClaimOutcome {
  /**
   * `'promoted'` when a brand-new account adopts the guest `principal_id`; `'merged'` when linking into an existing account.
   */
  outcome: 'promoted' | 'merged'
  /**
   * Canonical surviving principal identifier (`prn_...`).
   */
  principal_id: string
  /**
   * Previous anonymous principal identifier when `outcome === 'merged'`, or `null` when promoted.
   */
  merged_from_principal_id: string | null
  /**
   * Auth provider identifier (e.g., `'workos'`, `'clerk'`, `'twitch'`).
   */
  provider: string
  /**
   * User identifier assigned by the upstream auth provider.
   */
  provider_user_id: string
  /**
   * Raw JSON string of server-controlled context attached to the claimed principal.
   */
  context_json: string
  /**
   * `true` when the host backend should persist `principal_id` to the provider's `external_id`.
   */
  should_write_external_id: boolean
  /**
   * `true` when this response is an idempotent replay of an already-completed claim.
   */
  idempotent_replay: boolean
}

/**
 * Response payload returned by `POST /v1/claims/handoff/poll`.
 */
export interface HandoffPollResponse {
  /**
   * Current status of the PKCE handoff ticket.
   */
  status: 'pending' | 'redeemed' | 'expired'
  /**
   * Completed claim outcome once `status === 'redeemed'`, otherwise `null`.
   */
  claim: ClaimOutcome | null
}

/**
 * Response payload returned by `POST /v1/claims/deferred`.
 */
export interface DeferredClaimCreated {
  /**
   * Claim ticket identifier (`clm_...`).
   */
  ticket_id: string
  /**
   * One-time deferred claim token (`dct_...`) suitable for receipt emails or SMS links.
   */
  deferred_token: string
  /**
   * Token expiry Unix timestamp in seconds.
   */
  expires_at: number
}

/**
 * Server-side principal record returned by `GET /v1/principals/:id` and `PATCH /v1/principals/:id/context`.
 */
export interface PrincipalInfo {
  /**
   * Principal identifier (`prn_...`).
   */
  id: string
  /**
   * Owning project identifier (`prj_...`).
   */
  project_id: string
  /**
   * Current principal lifecycle status.
   */
  status: PrincipalStatus
  /**
   * Target canonical principal identifier if `status === 'merged'`, otherwise `null`.
   */
  merged_into_id: string | null
  /**
   * Raw JSON string of server-controlled context.
   */
  context_json: string
  /**
   * Creation Unix timestamp in seconds.
   */
  created_at: number
  /**
   * Last-seen Unix timestamp in seconds.
   */
  last_seen_at: number
  /**
   * Expiry Unix timestamp in seconds for unclaimed anonymous principals.
   */
  expires_at: number
  /**
   * Claim Unix timestamp in seconds, or `null` if unclaimed.
   */
  claimed_at: number | null
  /**
   * Recorded session type (`'human'` or `'agent'`), or `null` when unknown.
   */
  session_type?: SessionType | null
}

/**
 * Response payload returned by `POST /v1/principals/resolve`.
 */
export interface ResolveProviderResponse {
  /**
   * `true` when a `provider_links` mapping exists for `(provider, provider_user_id)`.
   */
  found: boolean
  /**
   * Canonical principal identifier (`prn_...`) when found, otherwise `null`.
   */
  principal_id: string | null
  /**
   * Whether `external_id` write-back has been recorded as synced.
   */
  external_id_synced: boolean
}

/**
 * Authenticated user details supplied by your existing auth library (WorkOS, Clerk, Better Auth, Auth.js, custom auth, etc.).
 */
export interface AuthenticatedUserInput {
  /**
   * Stable provider identifier stored in `provider_links` (e.g., `'workos'`, `'clerk'`, `'twitch'`, `'auth0'`, `'custom'`).
   */
  provider: string
  /**
   * User identifier assigned by your auth system (e.g., WorkOS `user.id`, Clerk `userId`, or your own DB user ID).
   */
  userId: string
  /**
   * Optional canonical principal ID from an immutable, server-controlled store or claim.
   * Never use user-editable attributes or client input.
   * When present and prefixed with `prn_`, `resolve()` skips `/v1/principals/resolve` completely.
   */
  externalId?: string | null
  /**
   * Optional user email address (used for bound handoff and deferred claims when `emailVerified === true`).
   */
  email?: string | null
  /**
   * Whether your auth provider has verified ownership of `email`.
   */
  emailVerified?: boolean
  /**
   * Optional active organization identifier carried through on the resolved session.
   */
  orgId?: string | null
}

/**
 * Verified anonymous session resolved locally from a Bearer JWT via cached JWKS.
 */
export interface AnonymousSession {
  /**
   * Session discriminator.
   */
  kind: 'anonymous'
  /**
   * Stable canonical principal identifier (`prn_...`).
   */
  principalId: string
  /**
   * Always `true` for anonymous sessions.
   */
  isAnonymous: true
  /**
   * Server-controlled immutable context object embedded in the JWT (`ctx`).
   */
  context: JsonObject
  /**
   * Token expiration Unix timestamp in seconds.
   */
  expiresAt: number
  /**
   * Full verified anonymous JWT claims.
   */
  claims: AnonJwtClaims
}

/**
 * Outcome of verifyRequestWithResult(). Only verified requests carry a session.
 * Unavailable means verification could not finish due to a JWKS or runtime failure.
 */
export type VerifyRequestResult =
  | { status: 'verified'; session: AnonymousSession }
  | { status: 'missing' }
  | { status: 'invalid'; error: AnonSessionError }
  | { status: 'unavailable'; error: unknown }

/**
 * Authenticated session resolved by pairing your existing auth user with its canonical AnonSession `principalId`.
 */
export interface AuthenticatedSession {
  /**
   * Session discriminator.
   */
  kind: 'authenticated'
  /**
   * Canonical surviving principal identifier (`prn_...` when linked, or `userId` when not yet linked to a guest principal).
   */
  principalId: string
  /**
   * `true` when `principalId` resolved to a linked AnonSession `prn_...` principal; `false` when the user has never claimed an anonymous session.
   */
  principalLinked: boolean
  /**
   * Always `false` for authenticated sessions.
   */
  isAnonymous: false
  /**
   * Provider slug supplied by your auth system.
   */
  provider: string
  /**
   * User identifier supplied by your auth system.
   */
  userId: string
  /**
   * Active organization identifier, if supplied.
   */
  orgId: string | null
  /**
   * User email address, if supplied.
   */
  email: string | null
}

/**
 * Unified session discriminated union returned by `AnonSessionServer.resolve()`.
 */
export type AppSession = AnonymousSession | AuthenticatedSession

/**
 * Event types delivered to project webhook endpoints with `X-AnonSession-Event` and `X-AnonSession-Signature`.
 */
export type WebhookEventType = 'principal.promoted' | 'principal.merged' | 'principal.expired'

/**
 * Verified `principal.promoted` webhook event emitted when a new account adopts a guest principal.
 */
export interface PrincipalPromotedWebhookEvent {
  /**
   * Event type discriminator.
   */
  type: 'principal.promoted'
  /**
   * Unique delivery identifier from `X-AnonSession-Delivery` (`evt_...`), if present.
   */
  deliveryId: string | null
  /**
   * Canonical promoted principal identifier (`prn_...`).
   */
  principalId: string
  /**
   * Auth provider identifier.
   */
  provider: string
  /**
   * Upstream provider user identifier.
   */
  userId: string
  /**
   * Parsed server-controlled JSON context attached to the promoted principal.
   */
  context: JsonObject
  /**
   * `true` when the host app should write `principalId` to the provider's `external_id`.
   */
  shouldWriteExternalId: boolean
  /**
   * Raw `ClaimOutcome` payload delivered by AnonSession.
   */
  raw: ClaimOutcome
}

/**
 * Verified `principal.merged` webhook event emitted when a guest principal merges into an existing account.
 */
export interface PrincipalMergedWebhookEvent {
  /**
   * Event type discriminator.
   */
  type: 'principal.merged'
  /**
   * Unique delivery identifier from `X-AnonSession-Delivery` (`evt_...`), if present.
   */
  deliveryId: string | null
  /**
   * Surviving canonical principal identifier (`prn_...`).
   */
  principalId: string
  /**
   * Guest principal identifier whose application rows should be re-parented (`prn_...`).
   */
  mergedFromPrincipalId: string
  /**
   * Auth provider identifier.
   */
  provider: string
  /**
   * Upstream provider user identifier.
   */
  userId: string
  /**
   * Parsed server-controlled JSON context attached to the merged guest principal.
   */
  context: JsonObject
  /**
   * Raw `ClaimOutcome` payload delivered by AnonSession.
   */
  raw: ClaimOutcome
}

/**
 * Verified `principal.expired` webhook event emitted when unclaimed anonymous principals pass their TTL.
 */
export interface PrincipalExpiredWebhookEvent {
  /**
   * Event type discriminator.
   */
  type: 'principal.expired'
  /**
   * Unique delivery identifier from `X-AnonSession-Delivery` (`evt_...`), if present.
   */
  deliveryId: string | null
  /**
   * Expired anonymous principal identifiers (`prn_...`) eligible for application data cleanup.
   */
  principalIds: string[]
}

/**
 * Discriminated union of all verified AnonSession webhook events.
 */
export type AnonSessionWebhookEvent =
  | PrincipalPromotedWebhookEvent
  | PrincipalMergedWebhookEvent
  | PrincipalExpiredWebhookEvent

/**
 * Structured error thrown by AnonSession HTTP clients, JWKS verification, and provider adapters.
 */
export class AnonSessionError extends Error {
  /**
   * HTTP status code associated with the error (e.g., `401`, `403`, `409`, `429`).
   */
  readonly status: number

  /**
   * Machine-readable AnonSession error code (e.g., `'challenge_required'`, `'token_expired'`).
   */
  readonly code: string

  /**
   * Creates a typed `AnonSessionError`.
   *
   * @param status - HTTP status code associated with the failure.
   * @param code - Machine-readable error code.
   * @param message - Human-readable error message.
   */
  constructor(status: number, code: string, message: string) {
    super(message)
    this.name = 'AnonSessionError'
    this.status = status
    this.code = code
  }
}
