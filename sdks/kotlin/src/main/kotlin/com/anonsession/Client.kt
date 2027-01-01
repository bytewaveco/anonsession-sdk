package com.anonsession

import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import java.net.URI
import java.net.http.HttpClient
import java.net.http.HttpRequest
import java.net.http.HttpResponse
import java.security.MessageDigest
import java.security.SecureRandom
import java.time.Duration
import java.util.concurrent.ConcurrentHashMap
import kotlin.coroutines.coroutineContext

/**
 * Persistence adapter for opaque refresh tokens when [SessionTransport.BEARER] is active.
 */
public interface TokenStorage {
    /**
     * Reads a stored value by [key].
     *
     * @param key Storage key name.
     * @return Stored value, or `null` when absent.
     */
    public suspend fun getItem(key: String): String?

    /**
     * Persists [value] under [key].
     *
     * @param key Storage key name.
     * @param value Value to store.
     */
    public suspend fun setItem(key: String, value: String)

    /**
     * Deletes any stored value under [key].
     *
     * @param key Storage key name.
     */
    public suspend fun removeItem(key: String)
}

/**
 * Thread-safe in-memory [TokenStorage] implementation backed by [ConcurrentHashMap].
 */
public class MemoryStorage : TokenStorage {
    private val map = ConcurrentHashMap<String, String>()

    override suspend fun getItem(key: String): String? = map[key]

    override suspend fun setItem(key: String, value: String) {
        map[key] = value
    }

    override suspend fun removeItem(key: String) {
        map.remove(key)
    }
}

/**
 * Configuration options for [AnonSessionClient].
 *
 * @property publishableKey Project publishable key (`pk_...`).
 * @property baseUrl Base URL of the AnonSession API (default: [DEFAULT_ANONSESSION_BASE_URL]).
 * @property transport Refresh-token transport mode (default: [SessionTransport.BEARER]).
 * @property storage Persistence backend for opaque refresh tokens in bearer mode (defaults to [MemoryStorage]).
 * @property storageKey Storage key name used for the opaque refresh token (default: `"anonsession.refresh_token"`).
 * @property refreshLeewaySec Refresh access tokens this many seconds before expiry (default: `45`).
 * @property getTurnstileToken Optional suspending Cloudflare Turnstile token provider callback.
 * @property autoPow Automatically request and solve `POST /v1/challenges/pow` on `403 pow_required` / `403 challenge_required` (default: `true`).
 * @property mintEndpoint Optional host-backend proxy URL that mints sessions server-side with `sk_...` and returns a [MintSessionResponse] JSON body.
 * @property httpClient Optional custom JDK [HttpClient]. Must not attach a `CookieHandler`; cookie-mode `as_refresh` tokens are managed explicitly inside [AnonSessionClient].
 * @property requestTimeout Per-request HTTP timeout (default: `30` seconds).
 * @property sessionType Optional self-reported session type label ([SessionType.HUMAN] or [SessionType.AGENT]) sent on `POST /v1/sessions`. Display metadata only; not an authorization check.
 */
public data class ClientOptions(
    val publishableKey: String,
    val baseUrl: String = DEFAULT_ANONSESSION_BASE_URL,
    val transport: SessionTransport = SessionTransport.BEARER,
    val storage: TokenStorage = MemoryStorage(),
    val storageKey: String = "anonsession.refresh_token",
    val refreshLeewaySec: Long = 45L,
    val getTurnstileToken: (suspend () -> String?)? = null,
    val autoPow: Boolean = true,
    val mintEndpoint: String? = null,
    val httpClient: HttpClient? = null,
    val requestTimeout: Duration = DEFAULT_REQUEST_TIMEOUT,
    val sessionType: SessionType? = null,
)

/**
 * Active PKCE cross-context handoff returned by [AnonSessionClient.startHandoff].
 *
 * @property handoffId Handoff ticket identifier (`clm_...`).
 * @property claimCode Human-enterable claim code (`XXXX-YYYY`) for browser confirmation.
 * @property handoffSecret High-entropy client-side PKCE secret retained locally for polling `/v1/claims/handoff/poll`.
 * @property expiresAt Handoff expiry Unix timestamp in seconds.
 */
public data class ActiveHandoff(
    val handoffId: String,
    val claimCode: String,
    val handoffSecret: String,
    val expiresAt: Long,
)

/**
 * Active anonymous session credentials returned by [AnonSessionClient.ensureSession].
 *
 * @property principalId Stable canonical principal identifier (`prn_...`).
 * @property accessToken Short-lived signed Bearer JWT.
 * @property expiresAt Access token expiry Unix timestamp in seconds.
 */
public data class ActiveAnonSession(
    val principalId: String,
    val accessToken: String,
    val expiresAt: Long,
)

/**
 * Polling options for [AnonSessionClient.waitForHandoff].
 *
 * @property intervalMs Delay between poll requests in milliseconds (default: `1500`).
 */
public data class WaitForHandoffOptions(
    val intervalMs: Long = 1_500L,
)

/**
 * Coroutine-safe Kotlin client for AnonSession (Android, JVM desktop, CLIs, workers, and autonomous agents).
 *
 * Coalesces concurrent refreshes into a single network request, guards state transitions with a
 * monotonic generation counter across `reset`, `revoke`, `hydrate`, and `pollHandoff`, preserves
 * existing visitor identities across transient `5xx`/`429`/network failures, automatically solves
 * SHA-256 Proof-of-Work challenges, and supports PKCE human claim handoffs.
 *
 * @param options Client configuration options.
 */
public class AnonSessionClient(
    options: ClientOptions,
) {
    private val http = AnonHttpClient(
        baseUrl = options.baseUrl,
        apiKey = options.publishableKey,
        httpClient = options.httpClient,
        persistCookies = false,
        requestTimeout = options.requestTimeout,
    )
    private val transport: SessionTransport = options.transport
    private val sessionType: SessionType? = options.sessionType
    private val storage: TokenStorage = options.storage
    private val storageKey: String = options.storageKey.ifEmpty { "anonsession.refresh_token" }
    private val refreshLeewaySec: Long = options.refreshLeewaySec
    private val getTurnstileToken: (suspend () -> String?)? = options.getTurnstileToken
    private val autoPow: Boolean = options.autoPow
    private val mintEndpoint: String? = options.mintEndpoint
    private val requestTimeout: Duration = options.requestTimeout
    private val secureRandom = SecureRandom()
    private val sharedScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)

    private val mutex = Mutex()

    @Volatile
    private var _principalId: String? = null
    private var accessToken: String? = null
    private var expiresAt: Long = 0L

    @Volatile
    private var _claimed: Boolean = false

    @Volatile
    private var _claimOutcome: ClaimOutcome? = null

    private var generation: Long = 0L
    private val handoffGenerations: MutableMap<String, Long> = mutableMapOf()
    private var inflightSession: CompletableDeferred<ActiveAnonSession>? = null
    private var cookieRefreshToken: String? = null

    private data class MintedResult(
        val response: MintSessionResponse,
        val cookieRefreshToken: String?,
    )

    /**
     * Currently active or claimed canonical principal identifier (`prn_...`), or `null` when unloaded.
     */
    public val principalId: String?
        get() = _principalId

    /**
     * `true` once this client's anonymous session has transitioned into its terminal claimed state.
     */
    public val isClaimed: Boolean
        get() = _claimed

    /**
     * Completed [ClaimOutcome] if redeemed via handoff, otherwise `null`.
     */
    public val claimOutcome: ClaimOutcome?
        get() = _claimOutcome

    /**
     * Clears all local in-memory and persisted credentials (including terminal claimed state and
     * any cookie-mode `as_refresh` token) so a fresh anonymous session may be started explicitly.
     */
    public suspend fun reset() {
        mutex.withLock {
            generation++
            handoffGenerations.clear()
            _principalId = null
            accessToken = null
            expiresAt = 0L
            _claimed = false
            _claimOutcome = null
            inflightSession = null
            cookieRefreshToken = null
            if (transport == SessionTransport.BEARER) {
                storage.removeItem(storageKey)
            }
        }
    }

    /**
     * Requests a stateless SHA-256 Proof-of-Work challenge (`POST /v1/challenges/pow`).
     *
     * @return Signed [PowChallengeResponse] containing challenge string, difficulty, algorithm, and expiry.
     * @throws AnonSessionException When the API rejects the publishable key or request.
     */
    public suspend fun requestPowChallenge(): PowChallengeResponse {
        val res = http.request("POST", "/v1/challenges/pow")
        return decodeBody(res.body, PowChallengeResponse.serializer())
    }

    /**
     * Loads an externally minted or refreshed session into the client.
     *
     * Always invalidates any in-flight session acquisition and pending handoffs. When [refreshToken]
     * is `null`/empty in bearer mode, any previously stored refresh token is removed unless the
     * client already holds the exact same non-empty [principalId] in memory.
     *
     * @param principalId Canonical principal identifier (`prn_...`).
     * @param accessToken Short-lived signed Bearer JWT.
     * @param refreshToken Optional opaque refresh token (`asr_...`) to store in bearer mode.
     * @param expiresAt Access token expiry Unix timestamp in seconds.
     */
    public suspend fun hydrate(
        principalId: String,
        accessToken: String,
        refreshToken: String? = null,
        expiresAt: Long,
    ) {
        mutex.withLock {
            val samePrincipal = !_claimed && !_principalId.isNullOrEmpty() && _principalId == principalId
            generation++
            handoffGenerations.clear()
            inflightSession = null
            _principalId = principalId
            this.accessToken = accessToken
            this.expiresAt = expiresAt
            _claimed = false
            _claimOutcome = null

            if (transport == SessionTransport.BEARER) {
                if (!refreshToken.isNullOrEmpty()) {
                    storage.setItem(storageKey, refreshToken)
                } else if (!samePrincipal) {
                    storage.removeItem(storageKey)
                }
            } else if (!samePrincipal) {
                cookieRefreshToken = null
            }
        }
    }

    private suspend fun commitIfCurrent(
        startGen: Long,
        principalId: String,
        accessToken: String,
        refreshToken: String?,
        newCookieRefreshToken: String?,
        expiresAt: Long,
    ) {
        mutex.withLock {
            if (_claimed) {
                throw sessionAlreadyClaimedError()
            }
            if (generation != startGen) {
                return
            }
            val principalChanged = !_principalId.isNullOrEmpty() && _principalId != principalId
            if (principalChanged) {
                generation++
                handoffGenerations.clear()
            }
            _principalId = principalId
            this.accessToken = accessToken
            this.expiresAt = expiresAt

            if (transport == SessionTransport.BEARER) {
                if (!refreshToken.isNullOrEmpty()) {
                    storage.setItem(storageKey, refreshToken)
                } else if (principalChanged) {
                    storage.removeItem(storageKey)
                }
            } else {
                if (newCookieRefreshToken != null) {
                    cookieRefreshToken = newCookieRefreshToken.ifEmpty { null }
                } else if (principalChanged) {
                    cookieRefreshToken = null
                }
            }
        }
    }

    private fun cookieHeadersLocked(): Map<String, String> {
        val tok = cookieRefreshToken
        return if (transport == SessionTransport.COOKIE && !tok.isNullOrEmpty()) {
            mapOf("Cookie" to "as_refresh=$tok")
        } else {
            emptyMap()
        }
    }

    private suspend fun mintFreshSession(): MintedResult {
        val endpoint = mintEndpoint
        if (!endpoint.isNullOrEmpty()) {
            val uri = try {
                URI.create(endpoint)
            } catch (e: Exception) {
                throw AnonSessionException(400, "invalid_request", "Invalid mintEndpoint: ${e.message}", cause = e)
            }
            val payload = AnonJson.encodeToString(
                JsonElement.serializer(),
                buildJsonObject {
                    put("transport", transport.wireName)
                    if (sessionType != null) {
                        put("session_type", sessionType.wireName)
                    }
                },
            )
            val request = HttpRequest.newBuilder(uri)
                .timeout(requestTimeout)
                .POST(HttpRequest.BodyPublishers.ofString(payload, Charsets.UTF_8))
                .header("Content-Type", "application/json")
                .header("User-Agent", "anonsession-kotlin/$ANONSESSION_VERSION")
                .build()

            val response = try {
                http.rawClient.sendAsync(request, HttpResponse.BodyHandlers.ofString(Charsets.UTF_8))
                    .awaitCancellable()
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                throw AnonSessionException(
                    status = 503,
                    code = "network_error",
                    message = "mintEndpoint failed: ${e.message ?: e::class.simpleName}",
                    cause = e,
                )
            }

            val status = response.statusCode()
            val body = response.body() ?: ""
            val headersMap = response.headers().map()
            if (status !in 200..299) {
                val requestId = firstHeaderIgnoreCase(headersMap, "x-request-id")
                    ?: firstHeaderIgnoreCase(headersMap, "request-id")
                val retryAfter = firstHeaderIgnoreCase(headersMap, "retry-after")?.trim()?.toLongOrNull()
                throw AnonSessionException(
                    status = status,
                    code = "mint_endpoint_$status",
                    message = body.ifEmpty { "mintEndpoint failed ($status)" },
                    requestId = requestId,
                    retryAfter = retryAfter,
                )
            }
            val decoded = decodeBody(body, MintSessionResponse.serializer())
            val cookie = if (transport == SessionTransport.COOKIE) {
                extractSetCookieValue(headersMap, "as_refresh")
            } else {
                null
            }
            return MintedResult(decoded, cookie)
        }

        val turnstileToken = getTurnstileToken?.invoke()?.takeIf { it.isNotEmpty() }
        val body = buildJsonObject {
            put("transport", transport.wireName)
            if (sessionType != null) {
                put("session_type", sessionType.wireName)
            }
            if (turnstileToken != null) {
                put("turnstile_token", turnstileToken)
            }
        }

        return try {
            val res = http.request("POST", "/v1/sessions", body = body)
            val cookie = if (transport == SessionTransport.COOKIE) {
                extractSetCookieValue(res.headers, "as_refresh")
            } else {
                null
            }
            MintedResult(decodeBody(res.body, MintSessionResponse.serializer()), cookie)
        } catch (err: AnonSessionException) {
            if (
                AnonSessionPolicy.shouldRetryWithPow(
                    AutoPowRetryContext(
                        autoPow = autoPow,
                        hasTurnstileToken = turnstileToken != null,
                        status = err.status,
                        errorCode = err.code,
                    ),
                )
            ) {
                val pow = requestPowChallenge()
                val nonce = ProofOfWork.solveChallenge(pow.challenge, pow.difficulty)
                val retryBody = buildJsonObject {
                    put("transport", transport.wireName)
                    if (sessionType != null) {
                        put("session_type", sessionType.wireName)
                    }
                    put("pow_challenge", pow.challenge)
                    put("pow_nonce", nonce)
                }
                val retryRes = http.request("POST", "/v1/sessions", body = retryBody)
                val retryCookie = if (transport == SessionTransport.COOKIE) {
                    extractSetCookieValue(retryRes.headers, "as_refresh")
                } else {
                    null
                }
                MintedResult(decodeBody(retryRes.body, MintSessionResponse.serializer()), retryCookie)
            } else {
                throw err
            }
        }
    }

    /**
     * Ensures an active anonymous session exists, coalescing concurrent calls and refreshing or minting as needed.
     *
     * Only falls through from refresh to mint on definitive `401` refresh-token authentication errors;
     * transient `5xx`, `429`, and network failures are rethrown without replacing existing visitor identities.
     *
     * @return Active [ActiveAnonSession] credentials.
     * @throws AnonSessionException When the session is already claimed, refresh encounters a transient error, or minting fails.
     * @throws CancellationException When the calling coroutine is cancelled.
     */
    public suspend fun ensureSession(): ActiveAnonSession {
        var cachedHit: ActiveAnonSession? = null
        var existingFlight: CompletableDeferred<ActiveAnonSession>? = null
        var ownedFlight: CompletableDeferred<ActiveAnonSession>? = null
        var startGen = 0L

        mutex.withLock {
            if (_claimed) {
                throw sessionAlreadyClaimedError()
            }
            val nowSec = System.currentTimeMillis() / 1000L
            val currentPrincipal = _principalId
            val currentToken = accessToken
            if (
                !AnonSessionPolicy.shouldRefreshAccessToken(
                    hasToken = currentToken != null && currentPrincipal != null,
                    expiresAt = expiresAt,
                    nowSec = nowSec,
                    leewaySec = refreshLeewaySec,
                )
            ) {
                cachedHit = ActiveAnonSession(
                    principalId = currentPrincipal!!,
                    accessToken = currentToken!!,
                    expiresAt = expiresAt,
                )
            } else if (inflightSession != null) {
                existingFlight = inflightSession
            } else {
                coroutineContext.ensureActive()
                val created = CompletableDeferred<ActiveAnonSession>()
                inflightSession = created
                ownedFlight = created
                startGen = generation
            }
        }

        if (cachedHit != null) return cachedHit!!
        if (existingFlight != null) return existingFlight!!.await()

        val flight = ownedFlight!!
        sharedScope.launch {
            try {
                val session = acquireSession(startGen)
                withContext(NonCancellable) {
                    mutex.withLock {
                        if (inflightSession === flight) {
                            inflightSession = null
                        }
                    }
                }
                flight.complete(session)
            } catch (e: Throwable) {
                withContext(NonCancellable) {
                    mutex.withLock {
                        if (inflightSession === flight) {
                            inflightSession = null
                        }
                    }
                }
                flight.completeExceptionally(e)
            }
        }

        return flight.await()
    }

    private suspend fun acquireSession(startGen: Long): ActiveAnonSession {
        val hasRefresh = mutex.withLock {
            if (_claimed) {
                throw sessionAlreadyClaimedError()
            }
            if (generation != startGen) {
                throw staleSessionOperationError()
            }
            if (transport == SessionTransport.BEARER) {
                !storage.getItem(storageKey).isNullOrEmpty()
            } else {
                !cookieRefreshToken.isNullOrEmpty()
            }
        }

        if (hasRefresh) {
            try {
                val refreshed = refreshForGeneration(startGen)
                return ActiveAnonSession(
                    principalId = refreshed.principalId,
                    accessToken = refreshed.accessToken,
                    expiresAt = refreshed.expiresAt,
                )
            } catch (err: AnonSessionException) {
                if (!AnonSessionPolicy.isDefinitiveRefreshAuthError(err.status, err.code)) {
                    throw err
                }
                mutex.withLock {
                    if (_claimed) {
                        throw sessionAlreadyClaimedError()
                    }
                    if (generation != startGen) {
                        throw err
                    }
                    if (transport == SessionTransport.BEARER) {
                        storage.removeItem(storageKey)
                    } else {
                        cookieRefreshToken = null
                    }
                }
            }
        }

        mutex.withLock {
            if (_claimed) {
                throw sessionAlreadyClaimedError()
            }
            if (generation != startGen) {
                throw staleSessionOperationError()
            }
        }

        val minted = mintFreshSession()
        val data = minted.response
        commitIfCurrent(
            startGen = startGen,
            principalId = data.principalId,
            accessToken = data.accessToken,
            refreshToken = data.refreshToken,
            newCookieRefreshToken = minted.cookieRefreshToken,
            expiresAt = data.expiresAt,
        )
        return ActiveAnonSession(
            principalId = data.principalId,
            accessToken = data.accessToken,
            expiresAt = data.expiresAt,
        )
    }

    /**
     * Returns a valid short-lived Bearer JWT, coalescing concurrent refresh calls into a single network request.
     *
     * @return Signed Bearer access JWT string.
     * @throws AnonSessionException When the session is already claimed or refreshing/minting fails.
     */
    public suspend fun getAccessToken(): String = ensureSession().accessToken

    /**
     * Rotates the opaque refresh token and updates the cached Bearer JWT.
     *
     * @return Freshly rotated [RefreshSessionResponse] from `POST /v1/sessions/refresh`.
     * @throws AnonSessionException When the session is already claimed or the refresh token is rejected.
     */
    public suspend fun refresh(): RefreshSessionResponse {
        val (startGen, storedRefresh, extraHeaders) = mutex.withLock {
            if (_claimed) {
                throw sessionAlreadyClaimedError()
            }
            val startGen = generation
            if (transport == SessionTransport.BEARER) {
                Triple(startGen, storage.getItem(storageKey), emptyMap())
            } else {
                Triple(startGen, null, cookieHeadersLocked())
            }
        }
        return executeRefresh(startGen, storedRefresh, extraHeaders)
    }

    private suspend fun refreshForGeneration(startGen: Long): RefreshSessionResponse {
        val (storedRefresh, extraHeaders) = mutex.withLock {
            if (_claimed) {
                throw sessionAlreadyClaimedError()
            }
            if (generation != startGen) {
                throw staleSessionOperationError()
            }
            if (transport == SessionTransport.BEARER) {
                storage.getItem(storageKey) to emptyMap()
            } else {
                null to cookieHeadersLocked()
            }
        }
        return executeRefresh(startGen, storedRefresh, extraHeaders)
    }

    private suspend fun executeRefresh(
        startGen: Long,
        storedRefresh: String?,
        extraHeaders: Map<String, String>,
    ): RefreshSessionResponse {
        val body = buildJsonObject {
            put("transport", transport.wireName)
            if (transport == SessionTransport.BEARER && !storedRefresh.isNullOrEmpty()) {
                put("refresh_token", storedRefresh)
            }
        }
        val res = http.request("POST", "/v1/sessions/refresh", body = body, extraHeaders = extraHeaders)
        val out = decodeBody(res.body, RefreshSessionResponse.serializer())
        val newCookie = if (transport == SessionTransport.COOKIE) {
            extractSetCookieValue(res.headers, "as_refresh")
        } else {
            null
        }
        commitIfCurrent(
            startGen = startGen,
            principalId = out.principalId,
            accessToken = out.accessToken,
            refreshToken = out.refreshToken,
            newCookieRefreshToken = newCookie,
            expiresAt = out.expiresAt,
        )
        return out
    }

    /**
     * Revokes the active anonymous refresh-token family on the server and clears local credentials.
     *
     * Local state and storage are always cleared even if the upstream revoke call fails.
     *
     * @throws AnonSessionException When the upstream revoke request fails.
     */
    public suspend fun revoke() {
        val (storedRefresh, extraHeaders) = mutex.withLock {
            val snapshot = if (transport == SessionTransport.BEARER) {
                storage.getItem(storageKey) to emptyMap()
            } else {
                null to cookieHeadersLocked()
            }
            generation++
            handoffGenerations.clear()
            _principalId = null
            accessToken = null
            expiresAt = 0L
            inflightSession = null
            cookieRefreshToken = null
            if (transport == SessionTransport.BEARER) {
                withContext(NonCancellable) {
                    storage.removeItem(storageKey)
                }
            }
            snapshot
        }
        val body = buildJsonObject {
            if (!storedRefresh.isNullOrEmpty()) {
                put("refresh_token", storedRefresh)
            }
        }
        http.request("POST", "/v1/sessions/revoke", body = body, extraHeaders = extraHeaders)
    }

    /**
     * Starts a same-browser OAuth redirect upgrade intent bound to the current anonymous session.
     *
     * @return [RedirectClaimStarted] containing ticket ID, opaque OAuth `state`, and expiry.
     * @throws AnonSessionException When the session cannot be established or the API rejects the request.
     */
    public suspend fun startRedirectUpgrade(): RedirectClaimStarted {
        ensureSession()
        val (storedRefresh, extraHeaders) = mutex.withLock {
            if (transport == SessionTransport.BEARER) {
                storage.getItem(storageKey) to emptyMap()
            } else {
                null to cookieHeadersLocked()
            }
        }
        val body = buildJsonObject {
            if (!storedRefresh.isNullOrEmpty()) {
                put("refresh_token", storedRefresh)
            }
        }
        val res = http.request("POST", "/v1/claims/redirect", body = body, extraHeaders = extraHeaders)
        return decodeBody(res.body, RedirectClaimStarted.serializer())
    }

    private fun generatePkcePair(): Pair<String, String> {
        val raw = ByteArray(32)
        secureRandom.nextBytes(raw)
        val secret = bytesToHex(raw)
        val challenge = bytesToHex(MessageDigest.getInstance("SHA-256").digest(secret.toByteArray(Charsets.UTF_8)))
        return secret to challenge
    }

    /**
     * Starts a PKCE cross-context handoff for CLIs, extensions, desktop/mobile apps, and AI agents.
     *
     * @return [ActiveHandoff] containing handoff ID, human claim code (`XXXX-YYYY`), local PKCE secret, and expiry.
     * @throws AnonSessionException When the anonymous session cannot be established or handoff creation fails.
     */
    public suspend fun startHandoff(): ActiveHandoff {
        ensureSession()
        val (secret, challengeHex) = generatePkcePair()
        val (startGen, storedRefresh, extraHeaders) = mutex.withLock {
            if (transport == SessionTransport.BEARER) {
                Triple(generation, storage.getItem(storageKey), emptyMap())
            } else {
                Triple(generation, null, cookieHeadersLocked())
            }
        }
        val body = buildJsonObject {
            put("code_challenge", challengeHex)
            if (!storedRefresh.isNullOrEmpty()) {
                put("refresh_token", storedRefresh)
            }
        }
        val res = http.request("POST", "/v1/claims/handoff", body = body, extraHeaders = extraHeaders)
        val started = decodeBody(res.body, HandoffClaimStarted.serializer())

        mutex.withLock {
            if (generation == startGen) {
                handoffGenerations[started.handoffId] = startGen
            }
        }

        return ActiveHandoff(
            handoffId = started.handoffId,
            claimCode = started.claimCode,
            handoffSecret = secret,
            expiresAt = started.expiresAt,
        )
    }

    /**
     * Polls a PKCE cross-context handoff using the locally retained [ActiveHandoff.handoffSecret].
     *
     * When [HandoffPollResponse.status] is [HandoffStatus.REDEEMED] and the handoff still belongs to the
     * active session generation, transitions this client into its terminal claimed state and clears
     * anonymous credentials.
     *
     * @param handoff Active handoff returned by [startHandoff].
     * @return Current [HandoffPollResponse] status and completed [ClaimOutcome] once redeemed.
     * @throws AnonSessionException When the PKCE secret fails verification or the handoff does not exist.
     */
    public suspend fun pollHandoff(handoff: ActiveHandoff): HandoffPollResponse {
        val expectedGen = mutex.withLock { handoffGenerations[handoff.handoffId] }
        val body = buildJsonObject {
            put("handoff_id", handoff.handoffId)
            put("handoff_secret", handoff.handoffSecret)
        }
        val res = http.request("POST", "/v1/claims/handoff/poll", body = body)
        val out = decodeBody(res.body, HandoffPollResponse.serializer())

        val claim = out.claim
        if (out.status == HandoffStatus.REDEEMED && claim != null) {
            mutex.withLock {
                if (expectedGen != null && generation == expectedGen) {
                    generation++
                    handoffGenerations.clear()
                    _principalId = claim.principalId
                    accessToken = null
                    expiresAt = 0L
                    _claimed = true
                    _claimOutcome = claim
                    inflightSession = null
                    cookieRefreshToken = null
                    if (transport == SessionTransport.BEARER) {
                        storage.removeItem(storageKey)
                    }
                }
            }
        }

        return out
    }

    /**
     * Polls a PKCE handoff until a human claims the session, the ticket expires, or the coroutine is cancelled.
     *
     * @param handoff Active handoff returned by [startHandoff].
     * @param options Polling interval configuration.
     * @return The completed [ClaimOutcome] once redeemed, or `null` when expired.
     * @throws AnonSessionException When polling fails with an API or network error.
     * @throws CancellationException When the calling coroutine is cancelled.
     */
    public suspend fun waitForHandoff(
        handoff: ActiveHandoff,
        options: WaitForHandoffOptions = WaitForHandoffOptions(),
    ): ClaimOutcome? {
        val intervalMs = if (options.intervalMs > 0L) options.intervalMs else 1_500L
        while (coroutineContext.isActive) {
            val res = pollHandoff(handoff)
            when (res.status) {
                HandoffStatus.REDEEMED -> return res.claim
                HandoffStatus.EXPIRED -> return null
                HandoffStatus.PENDING -> delay(intervalMs)
            }
        }
        return null
    }

    private fun <T> decodeBody(raw: String, serializer: kotlinx.serialization.DeserializationStrategy<T>): T =
        try {
            AnonJson.decodeFromString(serializer, raw)
        } catch (e: Exception) {
            throw AnonSessionException(502, "invalid_response", "Failed to decode JSON response: ${e.message}", cause = e)
        }

    private fun sessionAlreadyClaimedError(): AnonSessionException = AnonSessionException(
        status = 409,
        code = "session_already_claimed",
        message = "Anonymous session has already been claimed; authenticate with your full account provider or call reset()",
    )

    private fun staleSessionOperationError(): AnonSessionException = AnonSessionException(
        status = 409,
        code = "stale_session_operation",
        message = "Session state changed before this operation could complete",
    )
}
