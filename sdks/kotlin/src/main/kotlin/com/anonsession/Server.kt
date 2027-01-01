package com.anonsession

import kotlinx.serialization.DeserializationStrategy
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import java.net.http.HttpClient
import java.time.Duration
import java.util.concurrent.ConcurrentHashMap

/**
 * Event payload passed to [ServerOptions.onPromote] when a new account adopts a guest principal.
 *
 * @property principalId Canonical principal identifier promoted onto the new account (`prn_...`).
 * @property provider Provider slug supplied during the claim.
 * @property userId User identifier in your auth system.
 * @property context Server-controlled JSON context originally attached to the anonymous principal.
 * @property shouldWriteExternalId `true` when the host app may optionally persist [principalId] to the provider's `external_id`.
 * @property outcome Full [ClaimOutcome] returned by AnonSession.
 */
public data class PromoteHookEvent(
    val principalId: String,
    val provider: String,
    val userId: String,
    val context: JsonObject,
    val shouldWriteExternalId: Boolean,
    val outcome: ClaimOutcome,
)

/**
 * Event payload passed to [ServerOptions.onMerge] when a guest session merges into an existing account.
 *
 * @property fromPrincipalId Anonymous principal identifier whose rows should be re-parented (`prn_...`).
 * @property toPrincipalId Existing account's canonical surviving principal identifier (`prn_...`).
 * @property provider Provider slug supplied during the claim.
 * @property userId User identifier in your auth system.
 * @property context Server-controlled JSON context originally attached to the merged guest principal.
 * @property outcome Full [ClaimOutcome] returned by AnonSession.
 */
public data class MergeHookEvent(
    val fromPrincipalId: String,
    val toPrincipalId: String,
    val provider: String,
    val userId: String,
    val context: JsonObject,
    val outcome: ClaimOutcome,
)

/**
 * Configuration options for [AnonSessionServer].
 *
 * @property projectId Project identifier (`prj_...`) used for JWKS discovery and JWT `aud` validation.
 * @property secretKey Project secret key (`sk_...`) used for privileged server-side API calls.
 * @property baseUrl Base URL of the AnonSession API (default: [DEFAULT_ANONSESSION_BASE_URL]).
 * @property expectedIssuer Optional expected JWT `iss` claim override (default: `"$baseUrl/v1/projects/$projectId"`).
 * @property webhookSecret Optional default webhook signing secret (`whsec_...`) for [AnonSessionServer.verifyWebhook] / [AnonSessionServer.handleWebhook].
 * @property onPromote Optional suspending hook invoked when a new account promotes an anonymous principal.
 * @property onMerge Optional suspending hook invoked when a guest merges into an existing account.
 * @property runHooksOnReplay Whether to invoke [onPromote] / [onMerge] on idempotent claim replays (default: `true`, so failed hooks recover on retry).
 * @property httpClient Optional custom JDK [HttpClient] (must not attach a `CookieHandler` to prevent cross-visitor cookie leakage).
 * @property requestTimeout Per-request HTTP timeout (default: `30` seconds).
 * @property verifyAlgorithm Optional custom signature verifier callback forwarded to [JwksVerifier].
 */
public data class ServerOptions(
    val projectId: String,
    val secretKey: String,
    val baseUrl: String = DEFAULT_ANONSESSION_BASE_URL,
    val expectedIssuer: String? = null,
    val webhookSecret: String? = null,
    val onPromote: (suspend (PromoteHookEvent) -> Unit)? = null,
    val onMerge: (suspend (MergeHookEvent) -> Unit)? = null,
    val runHooksOnReplay: Boolean = true,
    val httpClient: HttpClient? = null,
    val requestTimeout: Duration = DEFAULT_REQUEST_TIMEOUT,
    val verifyAlgorithm: CustomVerifyFn? = null,
)

/**
 * Options for server-side anonymous session minting via [AnonSessionServer.mintSession].
 *
 * @property transport Refresh-token transport mode (default: [SessionTransport.BEARER]).
 * @property context Trusted server-controlled JSON context stamped into the signed JWT `ctx` claim (max 512 bytes serialized).
 * @property dedupeKey Optional deterministic deduplication key returning the same active principal across reconnects.
 * @property sessionType Optional session type ([SessionType.HUMAN] or [SessionType.AGENT]) recorded on the minted principal.
 */
public data class ServerMintSessionOptions(
    val transport: SessionTransport = SessionTransport.BEARER,
    val context: JsonObject? = null,
    val dedupeKey: String? = null,
    val sessionType: SessionType? = null,
)

/**
 * Result of [AnonSessionServer.mintSession], pairing the minted session with any `Set-Cookie` header.
 *
 * @property session Minted session credentials.
 * @property setCookie `Set-Cookie` header value returned by AnonSession (for example in cookie transport), or `null`.
 */
public data class MintedSession(
    val session: MintSessionResponse,
    val setCookie: String? = null,
)

/**
 * Options for [AnonSessionServer.startRedirectClaim].
 *
 * @property refreshToken Explicit opaque refresh token override when not read from the `as_refresh` cookie.
 */
public data class StartRedirectClaimOptions(
    val refreshToken: String? = null,
)

/**
 * Options for [AnonSessionServer.createDeferredClaim].
 *
 * @property ttlSeconds Optional deferred claim token lifetime in seconds when positive.
 * @property expectedEmail Optional email address enforced when the deferred receipt link is redeemed.
 */
public data class CreateDeferredClaimOptions(
    val ttlSeconds: Long? = null,
    val expectedEmail: String? = null,
)

/**
 * Inputs for [AnonSessionServer.claim] across all four claim flows (`redirect`, `embedded`, `handoff`, `deferred`).
 *
 * @property provider Auth provider slug (for example `"workos"`, `"clerk"`, `"twitch"`).
 * @property userId User identifier assigned by your auth system.
 * @property externalId Optional canonical `prn_...` ID already stored on your provider's `external_id` field.
 * @property email Optional user email address.
 * @property emailVerified Whether your auth provider verified ownership of [email].
 * @property state Flow A (`redirect`): opaque OAuth `state` parameter.
 * @property claimCode Flow C (`handoff`): human-entered claim code (`XXXX-YYYY`).
 * @property deferredToken Flow D (`deferred`): one-time deferred claim token (`dct_...`).
 * @property skipEmailCheck Flow D (`deferred`): bypasses the `expected_email` guard when `true`.
 * @property refreshToken Flows A & B (`redirect`, `embedded`): explicit opaque refresh token override when not read from the `as_refresh` cookie.
 */
public data class ClaimOptions(
    val provider: String,
    val userId: String,
    val externalId: String? = null,
    val email: String? = null,
    val emailVerified: Boolean = false,
    val state: String? = null,
    val claimCode: String? = null,
    val deferredToken: String? = null,
    val skipEmailCheck: Boolean = false,
    val refreshToken: String? = null,
)

/**
 * Normalized result returned by [AnonSessionServer.claim].
 *
 * @property outcome Whether the guest principal was promoted or merged.
 * @property principalId Canonical surviving principal identifier (`prn_...`).
 * @property mergedFromPrincipalId Guest principal identifier whose rows should be re-parented on merge, or `null`.
 * @property provider Auth provider slug.
 * @property userId User identifier in your auth system.
 * @property context Parsed server-controlled JSON context originally attached to the claimed principal.
 * @property shouldWriteExternalId `true` when the host app may persist [principalId] to the provider's `external_id`.
 * @property idempotentReplay `true` when this response is an idempotent replay of an already-completed claim.
 * @property clearCookieHeader `Set-Cookie` header value clearing `as_refresh` on browser claims, or `null`.
 * @property raw Underlying API [ClaimOutcome] payload.
 */
public data class ClaimResult(
    val outcome: ClaimOutcomeKind,
    val principalId: String,
    val mergedFromPrincipalId: String? = null,
    val provider: String,
    val userId: String,
    val context: JsonObject,
    val shouldWriteExternalId: Boolean,
    val idempotentReplay: Boolean,
    val clearCookieHeader: String? = null,
    val raw: ClaimOutcome,
)

/**
 * Per-call webhook verification overrides for [AnonSessionServer.verifyWebhook] and [AnonSessionServer.handleWebhook].
 *
 * @property secret Optional webhook secret override (defaults to [ServerOptions.webhookSecret]).
 * @property toleranceSec Maximum allowed timestamp drift in seconds (default: `300`).
 * @property nowSec Optional wall-clock Unix timestamp override in seconds (primarily for deterministic tests).
 */
public data class ServerWebhookOptions(
    val secret: String? = null,
    val toleranceSec: Long = Webhooks.DEFAULT_TOLERANCE_SEC,
    val nowSec: Long? = null,
)

private data class CachedLink(
    val principalId: String,
    val cachedAtMs: Long,
)

/**
 * Non-invasive, provider-agnostic server SDK for AnonSession.
 *
 * Verifies anonymous JWTs locally with zero network hops via [JwksVerifier], pairs with any existing
 * auth library (or no auth at all) via [resolve] / [resolveHeaders], runs all four atomic claim flows
 * via [claim], and verifies signed webhooks via [verifyWebhook] / [handleWebhook].
 *
 * @param options Server configuration options.
 */
public class AnonSessionServer(
    options: ServerOptions,
) {
    private val normalizedBaseUrl = options.baseUrl.trimEnd('/')
    private val isolatedClient: HttpClient = validateIsolatedHttpClient(options.httpClient)

    private val http = AnonHttpClient(
        baseUrl = normalizedBaseUrl,
        apiKey = options.secretKey,
        httpClient = isolatedClient,
        persistCookies = false,
        requestTimeout = options.requestTimeout,
    )

    /**
     * Underlying local [JwksVerifier] used for zero-hop JWT verification.
     */
    public val jwks: JwksVerifier = JwksVerifier(
        JwksVerifierOptions(
            jwksUrl = "$normalizedBaseUrl/v1/projects/${options.projectId}/.well-known/jwks.json",
            expectedIssuer = options.expectedIssuer ?: "$normalizedBaseUrl/v1/projects/${options.projectId}",
            expectedAudience = options.projectId,
            httpClient = isolatedClient,
            requestTimeout = options.requestTimeout,
            verifyAlgorithm = options.verifyAlgorithm,
        ),
    )

    private val webhookSecret: String? = options.webhookSecret
    private val onPromote: (suspend (PromoteHookEvent) -> Unit)? = options.onPromote
    private val onMerge: (suspend (MergeHookEvent) -> Unit)? = options.onMerge
    private val runHooksOnReplay: Boolean = options.runHooksOnReplay
    private val resolvedLinkCache = ConcurrentHashMap<String, CachedLink>()

    private fun monotonicMs(): Long = System.nanoTime() / 1_000_000L

    /**
     * Verifies an anonymous Bearer JWT locally against the cached project JWKS,
     * enforcing `anon == true`, `exp`, `iss`, and `aud`.
     *
     * @param token Compact anonymous JWT string.
     * @return Verified [AnonJwtClaims].
     * @throws AnonSessionException When the token is malformed, expired, not anonymous, or fails verification.
     */
    public suspend fun verifyToken(token: String): AnonJwtClaims = jwks.verifyAnonToken(token)

    /**
     * Extracts and locally verifies an anonymous `Authorization: Bearer` JWT from multi-value HTTP headers.
     *
     * @param headers Incoming HTTP request headers.
     * @return Verified [AnonymousSession], or `null` when missing or invalid.
     */
    public suspend fun verifyHeaders(headers: Map<String, List<String>>?): AnonymousSession? {
        val bearer = extractBearerFromHeaders(headers) ?: return null
        return try {
            val claims = verifyToken(bearer)
            AnonymousSession(
                principalId = claims.sub,
                context = claims.ctx,
                expiresAt = claims.exp,
                claims = claims,
            )
        } catch (_: AnonSessionException) {
            null
        }
    }

    /**
     * Extracts and locally verifies an anonymous `Authorization: Bearer` JWT from single-value HTTP headers.
     *
     * @param headers Incoming HTTP request headers.
     * @return Verified [AnonymousSession], or `null` when missing or invalid.
     */
    @JvmName("verifySingleHeaders")
    public suspend fun verifyHeaders(headers: Map<String, String>): AnonymousSession? =
        verifyHeaders(toMultiValueHeaders(headers))

    /**
     * Resolves a single canonical [AppSession] (`AuthenticatedSession` or `AnonymousSession`) from
     * multi-value HTTP headers and an optional authenticated user from your existing auth library.
     *
     * Authenticated users always take precedence over anonymous tokens. When `authenticatedUser.externalId`
     * is prefixed with `prn_`, `/v1/principals/resolve` is skipped completely. Otherwise results are cached
     * in memory for 60 seconds with stale fallback on transient upstream failures.
     *
     * @param headers Incoming HTTP request headers.
     * @param authenticatedUser Optional authenticated user resolved by your existing auth system.
     * @return Unified [AppSession], or `null` when neither an authenticated nor an anonymous session is present.
     * @throws AnonSessionException When resolving an uncached provider link fails upstream.
     */
    public suspend fun resolveHeaders(
        headers: Map<String, List<String>>?,
        authenticatedUser: AuthenticatedUserInput? = null,
    ): AppSession? {
        if (
            authenticatedUser != null &&
            AnonSessionPolicy.selectSessionKind(hasProviderUser = true, hasValidAnonClaims = false) ==
            SessionKind.AUTHENTICATED
        ) {
            val canonicalExternalId = authenticatedUser.externalId
                ?.takeIf { AnonSessionPolicy.isCanonicalPrincipalId(it) }
            val resolvedLinkId = if (canonicalExternalId == null) {
                resolveCanonicalPrincipalId(authenticatedUser.provider, authenticatedUser.userId)
            } else {
                null
            }
            val principalId = AnonSessionPolicy.resolveAuthenticatedPrincipalId(
                externalId = canonicalExternalId,
                resolvedLinkId = resolvedLinkId,
                providerUserId = authenticatedUser.userId,
            )
            return AuthenticatedSession(
                principalId = principalId,
                principalLinked = canonicalExternalId != null || resolvedLinkId != null,
                provider = authenticatedUser.provider,
                userId = authenticatedUser.userId,
                orgId = authenticatedUser.orgId,
                email = authenticatedUser.email,
            )
        }

        return verifyHeaders(headers)
    }

    /**
     * Resolves a single canonical [AppSession] from multi-value HTTP headers and an optional authenticated user.
     *
     * Alias for [resolveHeaders].
     *
     * @param headers Incoming HTTP request headers.
     * @param authenticatedUser Optional authenticated user resolved by your existing auth system.
     * @return Unified [AppSession], or `null` when neither is present.
     */
    public suspend fun resolve(
        headers: Map<String, List<String>>?,
        authenticatedUser: AuthenticatedUserInput? = null,
    ): AppSession? = resolveHeaders(headers, authenticatedUser)

    /**
     * Resolves a single canonical [AppSession] from single-value HTTP headers and an optional authenticated user.
     *
     * @param headers Incoming HTTP request headers.
     * @param authenticatedUser Optional authenticated user resolved by your existing auth system.
     * @return Unified [AppSession], or `null` when neither is present.
     */
    @JvmName("resolveSingleHeaders")
    public suspend fun resolve(
        headers: Map<String, String>,
        authenticatedUser: AuthenticatedUserInput? = null,
    ): AppSession? = resolveHeaders(toMultiValueHeaders(headers), authenticatedUser)

    /**
     * Mints an anonymous session from a trusted backend using `sk_...`
     * (bypasses Turnstile, PoW, and IP rate limits).
     *
     * @param options Transport, server-controlled JWT context, and optional deduplication key.
     * @return [MintedSession] containing session credentials and any `Set-Cookie` header to forward to the browser.
     * @throws AnonSessionException When the API rejects the secret key or context payload.
     */
    public suspend fun mintSession(
        options: ServerMintSessionOptions = ServerMintSessionOptions(),
    ): MintedSession {
        val body = buildJsonObject {
            put("transport", options.transport.wireName)
            if (options.sessionType != null) {
                put("session_type", options.sessionType.wireName)
            }
            if (options.context != null) {
                put("context_json", AnonJson.encodeToString(JsonElement.serializer(), options.context))
            }
            if (!options.dedupeKey.isNullOrEmpty()) {
                put("dedupe_key", options.dedupeKey)
            }
        }
        val res = http.request("POST", "/v1/sessions", body = body)
        val session = decodeBody(res.body, MintSessionResponse.serializer())
        return MintedSession(
            session = session,
            setCookie = firstHeaderIgnoreCase(res.headers, "Set-Cookie"),
        )
    }

    /**
     * Shallow-merges server-controlled `context_json` stored on an active anonymous principal.
     *
     * @param principalId Target anonymous principal identifier (`prn_...`).
     * @param context JSON context patch to merge (max 512 bytes serialized result).
     * @return Updated [PrincipalInfo] metadata.
     * @throws AnonSessionException When the principal is not found or context exceeds size limits.
     */
    public suspend fun updateContext(principalId: String, context: JsonObject): PrincipalInfo {
        val body = buildJsonObject {
            put("context_json", AnonJson.encodeToString(JsonElement.serializer(), context))
        }
        val res = http.request("PATCH", "/v1/principals/$principalId/context", body = body)
        return decodeBody(res.body, PrincipalInfo.serializer())
    }

    /**
     * Fetches status, merge pointer, and metadata for a principal (`GET /v1/principals/:id`).
     *
     * @param principalId Target principal identifier (`prn_...`).
     * @return [PrincipalInfo] record from AnonSession.
     * @throws AnonSessionException When the principal does not exist.
     */
    public suspend fun getPrincipal(principalId: String): PrincipalInfo {
        val res = http.request("GET", "/v1/principals/$principalId")
        return decodeBody(res.body, PrincipalInfo.serializer())
    }

    /**
     * Revokes a principal and all of its active refresh-token families (`POST /v1/principals/:id/revoke`).
     *
     * @param principalId Target principal identifier (`prn_...`).
     * @throws AnonSessionException When the API rejects the revocation request.
     */
    public suspend fun revokePrincipal(principalId: String) {
        http.request("POST", "/v1/principals/$principalId/revoke")
    }

    /**
     * Resolves a `(provider, userId)` pair to its canonical AnonSession `principal_id` (`POST /v1/principals/resolve`).
     *
     * @param provider Auth provider slug (for example `"workos"`, `"clerk"`, `"twitch"`).
     * @param userId User identifier in your auth system.
     * @return [ResolveProviderResponse] indicating whether a mapping exists and its canonical principal ID.
     * @throws AnonSessionException When the API request fails.
     */
    public suspend fun resolveProviderUser(provider: String, userId: String): ResolveProviderResponse {
        val body = buildJsonObject {
            put("provider", provider)
            put("provider_user_id", userId)
        }
        val res = http.request("POST", "/v1/principals/resolve", body = body)
        return decodeBody(res.body, ResolveProviderResponse.serializer())
    }

    /**
     * Starts a Flow A redirect claim intent bound to the visitor's anonymous session.
     *
     * Extracts only the `as_refresh` cookie from [headers] into JSON body `refresh_token` and
     * never forwards arbitrary `Cookie` headers upstream.
     *
     * @param headers Incoming HTTP request headers carrying `as_refresh` (or `null` when passing [StartRedirectClaimOptions.refreshToken]).
     * @param options Optional explicit refresh token override.
     * @return [RedirectClaimStarted] containing ticket ID, opaque OAuth `state`, and expiry.
     * @throws AnonSessionException When the API rejects the redirect claim request.
     */
    public suspend fun startRedirectClaim(
        headers: Map<String, List<String>>? = null,
        options: StartRedirectClaimOptions = StartRedirectClaimOptions(),
    ): RedirectClaimStarted {
        val refreshToken = options.refreshToken?.takeIf { it.isNotEmpty() }
            ?: extractCookieFromHeaders(headers, "as_refresh")
        val body = buildJsonObject {
            if (!refreshToken.isNullOrEmpty()) {
                put("refresh_token", refreshToken)
            }
        }
        val res = http.request("POST", "/v1/claims/redirect", body = body)
        return decodeBody(res.body, RedirectClaimStarted.serializer())
    }

    /**
     * Starts a Flow A redirect claim intent from a single-value HTTP header map.
     *
     * @param headers Incoming HTTP request headers.
     * @param options Optional explicit refresh token override.
     * @return [RedirectClaimStarted].
     */
    @JvmName("startRedirectClaimSingleHeaders")
    public suspend fun startRedirectClaim(
        headers: Map<String, String>,
        options: StartRedirectClaimOptions = StartRedirectClaimOptions(),
    ): RedirectClaimStarted = startRedirectClaim(toMultiValueHeaders(headers), options)

    /**
     * Creates a Flow D long-lived deferred claim token (`dct_...`) suitable for receipt emails or SMS links.
     *
     * @param principalId Active anonymous principal identifier (`prn_...`).
     * @param options Optional custom TTL and expected-email verification guard.
     * @return [DeferredClaimCreated] containing ticket ID, `deferred_token`, and expiry.
     * @throws AnonSessionException When the API rejects the request.
     */
    public suspend fun createDeferredClaim(
        principalId: String,
        options: CreateDeferredClaimOptions = CreateDeferredClaimOptions(),
    ): DeferredClaimCreated {
        val body = buildJsonObject {
            put("principal_id", principalId)
            if (options.ttlSeconds != null && options.ttlSeconds > 0L) {
                put("ttl_seconds", options.ttlSeconds)
            }
            if (!options.expectedEmail.isNullOrEmpty()) {
                put("expected_email", options.expectedEmail)
            }
        }
        val res = http.request("POST", "/v1/claims/deferred", body = body)
        return decodeBody(res.body, DeferredClaimCreated.serializer())
    }

    /**
     * Atomically claims an anonymous principal into your authenticated user account across any of the four claim flows:
     * - Set [ClaimOptions.state] for Flow A (`redirect`).
     * - Set [ClaimOptions.claimCode] for Flow C (`handoff`).
     * - Set [ClaimOptions.deferredToken] for Flow D (`deferred`).
     * - Leave all three `null`/empty for Flow B (`embedded`), extracting only `as_refresh` from [headers] or [ClaimOptions.refreshToken].
     *
     * Never forwards arbitrary `Cookie` headers upstream. Only forwards `verified_email` on deferred claims
     * when `options.emailVerified == true`.
     *
     * @param headers Incoming HTTP request headers (used to extract `as_refresh` on redirect/embedded flows, or `null`).
     * @param options Authenticated user details and flow-specific claim proof.
     * @return Normalized [ClaimResult] including outcome, canonical `principalId`, `mergedFromPrincipalId`,
     *   parsed `context`, and `clearCookieHeader`.
     * @throws AnonSessionException When proof validation, email verification, or claim completion fails.
     */
    public suspend fun claim(
        headers: Map<String, List<String>>? = null,
        options: ClaimOptions,
    ): ClaimResult {
        val refreshToken = options.refreshToken?.takeIf { it.isNotEmpty() }
            ?: extractCookieFromHeaders(headers, "as_refresh")
        val providerHadExternalId = AnonSessionPolicy.isCanonicalPrincipalId(options.externalId)

        val body = buildJsonObject {
            put("provider", options.provider)
            put("provider_user_id", options.userId)
            put("provider_had_external_id", providerHadExternalId)

            when {
                !options.state.isNullOrEmpty() -> {
                    put("mode", ClaimMode.REDIRECT.wireName)
                    put("state", options.state)
                    if (!refreshToken.isNullOrEmpty()) {
                        put("refresh_token", refreshToken)
                    }
                }
                !options.claimCode.isNullOrEmpty() -> {
                    put("mode", ClaimMode.HANDOFF.wireName)
                    put("claim_code", options.claimCode)
                }
                !options.deferredToken.isNullOrEmpty() -> {
                    put("mode", ClaimMode.DEFERRED.wireName)
                    put("deferred_token", options.deferredToken)
                    put("skip_email_check", options.skipEmailCheck)
                    val verifiedEmail = AnonSessionPolicy.extractVerifiedEmail(options.email, options.emailVerified)
                    if (verifiedEmail != null) {
                        put("verified_email", verifiedEmail)
                    }
                }
                else -> {
                    put("mode", ClaimMode.EMBEDDED.wireName)
                    if (!refreshToken.isNullOrEmpty()) {
                        put("refresh_token", refreshToken)
                    }
                }
            }
        }

        val res = http.request("POST", "/v1/claims/complete", body = body)
        val outcome = decodeBody(res.body, ClaimOutcome.serializer())
        val parsedContext = parseContextJson(outcome.contextJson)

        resolvedLinkCache["${options.provider}:${options.userId}"] = CachedLink(
            principalId = outcome.principalId,
            cachedAtMs = monotonicMs(),
        )

        if (!outcome.idempotentReplay || runHooksOnReplay) {
            when (outcome.outcome) {
                ClaimOutcomeKind.PROMOTED -> {
                    onPromote?.invoke(
                        PromoteHookEvent(
                            principalId = outcome.principalId,
                            provider = options.provider,
                            userId = options.userId,
                            context = parsedContext,
                            shouldWriteExternalId = outcome.shouldWriteExternalId,
                            outcome = outcome,
                        ),
                    )
                }
                ClaimOutcomeKind.MERGED -> {
                    val fromId = outcome.mergedFromPrincipalId
                    if (!fromId.isNullOrEmpty()) {
                        onMerge?.invoke(
                            MergeHookEvent(
                                fromPrincipalId = fromId,
                                toPrincipalId = outcome.principalId,
                                provider = options.provider,
                                userId = options.userId,
                                context = parsedContext,
                                outcome = outcome,
                            ),
                        )
                    }
                }
            }
        }

        return ClaimResult(
            outcome = outcome.outcome,
            principalId = outcome.principalId,
            mergedFromPrincipalId = outcome.mergedFromPrincipalId,
            provider = outcome.provider,
            userId = outcome.providerUserId,
            context = parsedContext,
            shouldWriteExternalId = outcome.shouldWriteExternalId,
            idempotentReplay = outcome.idempotentReplay,
            clearCookieHeader = firstHeaderIgnoreCase(res.headers, "Set-Cookie"),
            raw = outcome,
        )
    }

    /**
     * Atomically claims an anonymous principal using a single-value HTTP header map.
     *
     * @param headers Incoming HTTP request headers.
     * @param options Authenticated user details and flow-specific claim proof.
     * @return Normalized [ClaimResult].
     */
    @JvmName("claimSingleHeaders")
    public suspend fun claim(
        headers: Map<String, String>,
        options: ClaimOptions,
    ): ClaimResult = claim(toMultiValueHeaders(headers), options)

    /**
     * Verifies an incoming webhook request using [ServerOptions.webhookSecret] (or [ServerWebhookOptions.secret]).
     *
     * @param headers Incoming HTTP request headers.
     * @param rawBody Exact raw request body bytes received over the wire.
     * @param options Optional webhook secret and replay-window overrides.
     * @return Verified [AnonSessionWebhookEvent].
     * @throws AnonSessionException With status `500` (`"missing_webhook_secret"`) if no secret is configured,
     *   `401` on invalid signature, or `400` on malformed payload.
     */
    public fun verifyWebhook(
        headers: Map<String, List<String>>,
        rawBody: ByteArray,
        options: ServerWebhookOptions = ServerWebhookOptions(),
    ): AnonSessionWebhookEvent {
        val secret = resolveWebhookSecret(options.secret)
        return Webhooks.verifyWebhookRequest(
            headers = headers,
            rawBody = rawBody,
            secret = secret,
            toleranceSec = options.toleranceSec,
            nowSec = options.nowSec,
        )
    }

    /**
     * Verifies an incoming webhook request with a UTF-8 string body.
     *
     * @param headers Incoming HTTP request headers.
     * @param rawBody Exact raw request body string received over the wire.
     * @param options Optional webhook secret and replay-window overrides.
     * @return Verified [AnonSessionWebhookEvent].
     */
    public fun verifyWebhook(
        headers: Map<String, List<String>>,
        rawBody: String,
        options: ServerWebhookOptions = ServerWebhookOptions(),
    ): AnonSessionWebhookEvent = verifyWebhook(headers, rawBody.toByteArray(Charsets.UTF_8), options)

    /**
     * Verifies an incoming webhook request with single-value headers and a UTF-8 string body.
     *
     * @param headers Incoming HTTP request headers.
     * @param rawBody Exact raw request body string received over the wire.
     * @param options Optional webhook secret and replay-window overrides.
     * @return Verified [AnonSessionWebhookEvent].
     */
    @JvmName("verifyWebhookSingleHeaders")
    public fun verifyWebhook(
        headers: Map<String, String>,
        rawBody: String,
        options: ServerWebhookOptions = ServerWebhookOptions(),
    ): AnonSessionWebhookEvent = verifyWebhook(toMultiValueHeaders(headers), rawBody.toByteArray(Charsets.UTF_8), options)

    /**
     * Verifies an incoming webhook request and dispatches it to typed [WebhookHandlers].
     *
     * @param headers Incoming HTTP request headers.
     * @param rawBody Exact raw request body bytes received over the wire.
     * @param options Optional webhook secret and replay-window overrides.
     * @param handlers Typed suspending webhook handlers.
     * @return Verified [AnonSessionWebhookEvent] after handlers finish.
     * @throws AnonSessionException When no secret is configured, signature fails, or payload is malformed.
     */
    public suspend fun handleWebhook(
        headers: Map<String, List<String>>,
        rawBody: ByteArray,
        options: ServerWebhookOptions = ServerWebhookOptions(),
        handlers: WebhookHandlers = WebhookHandlers(),
    ): AnonSessionWebhookEvent {
        val secret = resolveWebhookSecret(options.secret)
        return Webhooks.handleWebhook(
            headers = headers,
            rawBody = rawBody,
            secret = secret,
            handlers = handlers,
            toleranceSec = options.toleranceSec,
            nowSec = options.nowSec,
        )
    }

    /**
     * Verifies an incoming webhook request with a UTF-8 string body and dispatches it to [WebhookHandlers].
     *
     * @param headers Incoming HTTP request headers.
     * @param rawBody Exact raw request body string received over the wire.
     * @param options Optional webhook secret and replay-window overrides.
     * @param handlers Typed suspending webhook handlers.
     * @return Verified [AnonSessionWebhookEvent] after handlers finish.
     */
    public suspend fun handleWebhook(
        headers: Map<String, List<String>>,
        rawBody: String,
        options: ServerWebhookOptions = ServerWebhookOptions(),
        handlers: WebhookHandlers = WebhookHandlers(),
    ): AnonSessionWebhookEvent = handleWebhook(headers, rawBody.toByteArray(Charsets.UTF_8), options, handlers)

    /**
     * Verifies an incoming webhook request with single-value headers and a UTF-8 string body and dispatches it.
     *
     * @param headers Incoming HTTP request headers.
     * @param rawBody Exact raw request body string received over the wire.
     * @param options Optional webhook secret and replay-window overrides.
     * @param handlers Typed suspending webhook handlers.
     * @return Verified [AnonSessionWebhookEvent] after handlers finish.
     */
    @JvmName("handleWebhookSingleHeaders")
    public suspend fun handleWebhook(
        headers: Map<String, String>,
        rawBody: String,
        options: ServerWebhookOptions = ServerWebhookOptions(),
        handlers: WebhookHandlers = WebhookHandlers(),
    ): AnonSessionWebhookEvent = handleWebhook(
        headers = toMultiValueHeaders(headers),
        rawBody = rawBody.toByteArray(Charsets.UTF_8),
        options = options,
        handlers = handlers,
    )

    private fun resolveWebhookSecret(override: String?): String {
        val secret = override?.takeIf { it.isNotEmpty() } ?: webhookSecret?.takeIf { it.isNotEmpty() }
        if (secret == null) {
            throw AnonSessionException(
                status = 500,
                code = "missing_webhook_secret",
                message = "Set webhookSecret in ServerOptions or pass options.secret",
            )
        }
        return secret
    }

    private suspend fun resolveCanonicalPrincipalId(provider: String, userId: String): String? {
        val cacheKey = "$provider:$userId"
        val hit = resolvedLinkCache[cacheKey]
        val now = monotonicMs()
        if (hit != null && (now - hit.cachedAtMs) < LINK_CACHE_TTL_MS) {
            return hit.principalId
        }

        return try {
            val res = resolveProviderUser(provider, userId)
            val resolvedId = res.principalId?.takeIf { it.isNotEmpty() }
            if (res.found && resolvedId != null) {
                resolvedLinkCache[cacheKey] = CachedLink(principalId = resolvedId, cachedAtMs = monotonicMs())
                resolvedId
            } else {
                null
            }
        } catch (err: AnonSessionException) {
            if (hit != null) {
                hit.principalId
            } else {
                throw err
            }
        }
    }

    private fun <T> decodeBody(raw: String, serializer: DeserializationStrategy<T>): T =
        try {
            AnonJson.decodeFromString(serializer, raw)
        } catch (e: Exception) {
            throw AnonSessionException(502, "invalid_response", "Failed to decode JSON response: ${e.message}", cause = e)
        }

    private companion object {
        private const val LINK_CACHE_TTL_MS: Long = 60_000L
    }
}
