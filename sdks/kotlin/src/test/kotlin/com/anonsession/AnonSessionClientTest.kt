package com.anonsession

import com.sun.net.httpserver.HttpServer
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.net.CookieManager
import java.net.InetSocketAddress
import java.net.http.HttpClient
import java.security.MessageDigest
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference

class AnonSessionClientTest {

    private fun readBody(ex: com.sun.net.httpserver.HttpExchange): String =
        ex.requestBody.readBytes().toString(Charsets.UTF_8)

    private fun respondJson(
        ex: com.sun.net.httpserver.HttpExchange,
        status: Int,
        body: String,
        headers: Map<String, String> = emptyMap(),
    ) {
        ex.responseHeaders.add("Content-Type", "application/json")
        headers.forEach { (k, v) -> ex.responseHeaders.add(k, v) }
        val bytes = body.toByteArray(Charsets.UTF_8)
        ex.sendResponseHeaders(status, bytes.size.toLong())
        ex.responseBody.use { it.write(bytes) }
    }

    @Test
    fun `coalesces concurrent ensureSession preserves identity on transient errors and falls back on definitive 401`() = runBlocking {
        val mintCalls = AtomicInteger(0)
        val refreshMode = AtomicReference("503")
        val now = System.currentTimeMillis() / 1000L

        val server = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)
        server.executor = Executors.newCachedThreadPool()
        server.createContext("/v1/sessions") { ex ->
            val n = mintCalls.incrementAndGet()
            Thread.sleep(60)
            respondJson(
                ex,
                200,
                """
                {
                  "principal_id": "prn_mint_$n",
                  "access_token": "jwt_mint_$n",
                  "refresh_token": "asr_mint_$n",
                  "token_type": "Bearer",
                  "expires_in": 900,
                  "expires_at": ${now + 900},
                  "alg": "ES256",
                  "deduped": false
                }
                """.trimIndent(),
            )
        }
        server.createContext("/v1/sessions/refresh") { ex ->
            when (refreshMode.get()) {
                "503" -> respondJson(
                    ex,
                    503,
                    """{"error":{"code":"temporarily_unavailable","message":"try later"}}""",
                    headers = mapOf("X-Request-Id" to "req_503", "Retry-After" to "12"),
                )
                "429" -> respondJson(
                    ex,
                    429,
                    """{"error":{"code":"rate_limited","message":"slow down"}}""",
                    headers = mapOf("Retry-After" to "5"),
                )
                "401" -> respondJson(
                    ex,
                    401,
                    """{"error":{"code":"refresh_token_expired","message":"expired"}}""",
                )
            }
        }
        server.start()

        try {
            val baseUrl = "http://127.0.0.1:${server.address.port}"
            val storage = MemoryStorage()
            val client = AnonSessionClient(
                ClientOptions(
                    baseUrl = baseUrl,
                    publishableKey = "pk_test",
                    storage = storage,
                ),
            )

            // 10 concurrent ensureSession calls coalesce to 1 mint
            val sessions = (1..10).map { async { client.ensureSession() } }.awaitAll()
            assertEquals(1, mintCalls.get())
            assertTrue(sessions.all { it.principalId == "prn_mint_1" })
            assertEquals("asr_mint_1", storage.getItem("anonsession.refresh_token"))

            // Force expiry via hydrate with past expiresAt, keep same principal
            client.hydrate("prn_mint_1", "jwt_old", "asr_mint_1", now - 10)

            // 503 must NOT replace identity or delete refresh token
            val err503 = assertThrows(AnonSessionException::class.java) {
                runBlocking { client.ensureSession() }
            }
            assertEquals(503, err503.status)
            assertEquals("req_503", err503.requestId)
            assertEquals(12L, err503.retryAfter)
            assertEquals("prn_mint_1", client.principalId)
            assertEquals("asr_mint_1", storage.getItem("anonsession.refresh_token"))
            assertEquals(1, mintCalls.get())

            // 429 must NOT replace identity
            refreshMode.set("429")
            val err429 = assertThrows(AnonSessionException::class.java) {
                runBlocking { client.ensureSession() }
            }
            assertEquals(429, err429.status)
            assertEquals(5L, err429.retryAfter)
            assertEquals("asr_mint_1", storage.getItem("anonsession.refresh_token"))
            assertEquals(1, mintCalls.get())

            // Definitive 401 refresh_token_expired clears old token and mints replacement
            refreshMode.set("401")
            val replacement = client.ensureSession()
            assertEquals(2, mintCalls.get())
            assertEquals("prn_mint_2", replacement.principalId)
            assertEquals("asr_mint_2", storage.getItem("anonsession.refresh_token"))
        } finally {
            server.stop(0)
        }
    }

    @Test
    fun `autoPow solves real sha256 challenge and mintEndpoint and turnstile work`() = runBlocking {
        val now = System.currentTimeMillis() / 1000L
        val powChallenge = "chl_auto_pow_test"
        val powDifficulty = 8

        val server = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)
        server.executor = Executors.newCachedThreadPool()
        server.createContext("/v1/challenges/pow") { ex ->
            respondJson(
                ex,
                200,
                """{"challenge":"$powChallenge","difficulty":$powDifficulty,"algorithm":"sha256-leading-zero-bits","expires_at":${now + 300}}""",
            )
        }
        server.createContext("/v1/sessions") { ex ->
            val obj = AnonJson.parseToJsonElement(readBody(ex)).jsonObject
            val turnstile = obj["turnstile_token"]?.jsonPrimitive?.contentOrNull
            val chal = obj["pow_challenge"]?.jsonPrimitive?.contentOrNull
            val nonce = obj["pow_nonce"]?.jsonPrimitive?.contentOrNull
            if (turnstile == "ts_valid") {
                respondJson(
                    ex,
                    200,
                    """{"principal_id":"prn_ts","access_token":"jwt_ts","refresh_token":"asr_ts","token_type":"Bearer","expires_in":900,"expires_at":${now + 900},"alg":"ES256","deduped":false}""",
                )
            } else if (chal == powChallenge && nonce != null) {
                val hash = MessageDigest.getInstance("SHA-256").digest("$chal:$nonce".toByteArray(Charsets.UTF_8))
                assertTrue(ProofOfWork.countLeadingZeroBits(hash) >= powDifficulty)
                respondJson(
                    ex,
                    200,
                    """{"principal_id":"prn_pow","access_token":"jwt_pow","refresh_token":"asr_pow","token_type":"Bearer","expires_in":900,"expires_at":${now + 900},"alg":"ES256","deduped":false}""",
                )
            } else {
                respondJson(ex, 403, """{"error":{"code":"pow_required","message":"solve pow"}}""")
            }
        }
        server.createContext("/api/proxy-mint") { ex ->
            respondJson(
                ex,
                200,
                """{"principal_id":"prn_proxy","access_token":"jwt_proxy","refresh_token":"asr_proxy","token_type":"Bearer","expires_in":900,"expires_at":${now + 900},"alg":"ES256","deduped":false}""",
            )
        }
        server.start()

        try {
            val baseUrl = "http://127.0.0.1:${server.address.port}"

            // autoPow flow
            val powClient = AnonSessionClient(ClientOptions(baseUrl = baseUrl, publishableKey = "pk_test"))
            assertEquals("prn_pow", powClient.ensureSession().principalId)

            // Turnstile flow
            val tsClient = AnonSessionClient(
                ClientOptions(
                    baseUrl = baseUrl,
                    publishableKey = "pk_test",
                    getTurnstileToken = { "ts_valid" },
                ),
            )
            assertEquals("prn_ts", tsClient.ensureSession().principalId)

            // mintEndpoint flow
            val proxyClient = AnonSessionClient(
                ClientOptions(
                    baseUrl = baseUrl,
                    publishableKey = "pk_test",
                    mintEndpoint = "$baseUrl/api/proxy-mint",
                ),
            )
            assertEquals("prn_proxy", proxyClient.ensureSession().principalId)
        } finally {
            server.stop(0)
        }
    }

    @Test
    fun `generation counter guards reset hydrate and handoff redemption`() = runBlocking {
        val now = System.currentTimeMillis() / 1000L
        val receivedChallenge = AtomicReference<String?>(null)

        val server = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)
        server.executor = Executors.newCachedThreadPool()
        server.createContext("/v1/sessions") { ex ->
            Thread.sleep(100)
            respondJson(
                ex,
                200,
                """{"principal_id":"prn_gen","access_token":"jwt_gen","refresh_token":"asr_gen","token_type":"Bearer","expires_in":900,"expires_at":${now + 900},"alg":"ES256","deduped":false}""",
            )
        }
        server.createContext("/v1/claims/handoff") { ex ->
            val obj = AnonJson.parseToJsonElement(readBody(ex)).jsonObject
            receivedChallenge.set(obj["code_challenge"]?.jsonPrimitive?.contentOrNull)
            respondJson(ex, 200, """{"handoff_id":"clm_h1","claim_code":"ABCD-EFGH","expires_at":${now + 600}}""")
        }
        server.createContext("/v1/claims/handoff/poll") { ex ->
            val obj = AnonJson.parseToJsonElement(readBody(ex)).jsonObject
            val secret = obj["handoff_secret"]!!.jsonPrimitive.content
            val expectedChallenge = bytesToHex(MessageDigest.getInstance("SHA-256").digest(secret.toByteArray(Charsets.UTF_8)))
            assertEquals(receivedChallenge.get(), expectedChallenge)
            respondJson(
                ex,
                200,
                """
                {
                  "status": "redeemed",
                  "claim": {
                    "outcome": "promoted",
                    "principal_id": "prn_gen",
                    "merged_from_principal_id": null,
                    "provider": "workos",
                    "provider_user_id": "usr_claimed",
                    "context_json": "{}",
                    "should_write_external_id": true,
                    "idempotent_replay": false
                  }
                }
                """.trimIndent(),
            )
        }
        server.start()

        try {
            val baseUrl = "http://127.0.0.1:${server.address.port}"
            val storage = MemoryStorage()
            val client = AnonSessionClient(ClientOptions(baseUrl = baseUrl, publishableKey = "pk_test", storage = storage))

            // Generation race: start ensureSession, call reset() while in-flight -> stale mint must not commit
            val inflight = async { client.ensureSession() }
            delay(30)
            client.reset()
            inflight.await()
            assertNull(client.principalId)
            assertNull(storage.getItem("anonsession.refresh_token"))

            // Hydrate switching principals without refreshToken clears old stored refresh token
            client.hydrate("prn_old", "jwt_1", "asr_old", now + 600)
            assertEquals("asr_old", storage.getItem("anonsession.refresh_token"))
            client.hydrate("prn_new", "jwt_2", null, now + 600)
            assertNull(storage.getItem("anonsession.refresh_token"))

            // Start & redeem PKCE handoff -> terminal claimed state
            client.hydrate("prn_gen", "jwt_gen", "asr_gen", now + 600)
            val handoff = client.startHandoff()
            assertEquals("ABCD-EFGH", handoff.claimCode)
            val poll = client.pollHandoff(handoff)
            assertEquals(HandoffStatus.REDEEMED, poll.status)
            assertTrue(client.isClaimed)
            assertNotNull(client.claimOutcome)
            assertNull(storage.getItem("anonsession.refresh_token"))

            // Terminal claimed state blocks ensureSession until reset()
            val claimedErr = assertThrows(AnonSessionException::class.java) {
                runBlocking { client.ensureSession() }
            }
            assertEquals(409, claimedErr.status)
            assertEquals("session_already_claimed", claimedErr.code)

            client.reset()
            assertFalse(client.isClaimed)
            assertNull(client.claimOutcome)
        } finally {
            server.stop(0)
        }
    }

    @Test
    fun `cookie transport isolates cookie jar per client and bearer client never stores cookies`() = runBlocking {
        val now = System.currentTimeMillis() / 1000L
        val lastCookieOnRefresh = AtomicReference<String?>(null)

        // Both bearer and cookie clients must reject a custom HttpClient with a CookieHandler
        val withCookieHandler = HttpClient.newBuilder().cookieHandler(CookieManager()).build()
        assertThrows(IllegalArgumentException::class.java) {
            AnonSessionClient(ClientOptions(publishableKey = "pk_test", transport = SessionTransport.BEARER, httpClient = withCookieHandler))
        }
        assertThrows(IllegalArgumentException::class.java) {
            AnonSessionClient(ClientOptions(publishableKey = "pk_test", transport = SessionTransport.COOKIE, httpClient = withCookieHandler))
        }

        val server = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)
        server.executor = Executors.newCachedThreadPool()
        val counter = AtomicInteger(0)
        server.createContext("/v1/sessions") { ex ->
            val id = counter.incrementAndGet()
            ex.responseHeaders.add("Set-Cookie", "unrelated=evil_cookie; Path=/")
            ex.responseHeaders.add("Set-Cookie", "as_refresh=cookie_val_$id; Path=/; HttpOnly")
            respondJson(
                ex,
                200,
                """{"principal_id":"prn_c$id","access_token":"jwt_c$id","refresh_token":null,"token_type":"Bearer","expires_in":900,"expires_at":${now + 900},"alg":"ES256","deduped":false}""",
            )
        }
        server.createContext("/api/proxy-cookie-mint") { ex ->
            ex.responseHeaders.add("Set-Cookie", "other_proxy=ignore; Path=/")
            ex.responseHeaders.add("Set-Cookie", "as_refresh=cookie_proxy_1; Path=/; HttpOnly")
            respondJson(
                ex,
                200,
                """{"principal_id":"prn_cproxy","access_token":"jwt_cproxy","refresh_token":null,"token_type":"Bearer","expires_in":900,"expires_at":${now + 900},"alg":"ES256","deduped":false}""",
            )
        }
        server.createContext("/v1/sessions/refresh") { ex ->
            lastCookieOnRefresh.set(ex.requestHeaders.getFirst("Cookie"))
            val cookie = ex.requestHeaders.getFirst("Cookie") ?: ""
            if (cookie.contains("as_refresh=")) {
                respondJson(
                    ex,
                    200,
                    """{"principal_id":"prn_refreshed","access_token":"jwt_ref","refresh_token":null,"token_type":"Bearer","expires_in":900,"expires_at":${now + 900},"alg":"ES256"}""",
                )
            } else {
                respondJson(ex, 401, """{"error":{"code":"missing_refresh_token","message":"missing"}}""")
            }
        }
        server.start()

        try {
            val baseUrl = "http://127.0.0.1:${server.address.port}"
            val cookieClientA = AnonSessionClient(
                ClientOptions(baseUrl = baseUrl, publishableKey = "pk_test", transport = SessionTransport.COOKIE),
            )
            val cookieClientB = AnonSessionClient(
                ClientOptions(baseUrl = baseUrl, publishableKey = "pk_test", transport = SessionTransport.COOKIE),
            )
            val bearerClient = AnonSessionClient(
                ClientOptions(baseUrl = baseUrl, publishableKey = "pk_test", transport = SessionTransport.BEARER),
            )

            // Cookie client A mints and stores only as_refresh=cookie_val_1
            assertEquals("prn_c1", cookieClientA.ensureSession().principalId)
            cookieClientA.refresh()
            assertEquals("as_refresh=cookie_val_1", lastCookieOnRefresh.get())

            // Cookie client B has isolated cookie state and gets cookie_val_2
            assertEquals("prn_c2", cookieClientB.ensureSession().principalId)
            cookieClientB.refresh()
            assertEquals("as_refresh=cookie_val_2", lastCookieOnRefresh.get())

            // reset() clears cookie-mode as_refresh
            cookieClientA.reset()
            lastCookieOnRefresh.set("sentinel")
            assertThrows(AnonSessionException::class.java) {
                runBlocking { cookieClientA.refresh() }
            }
            assertNull(lastCookieOnRefresh.get(), "reset() must clear cookie-mode as_refresh")
            assertEquals("prn_c3", cookieClientA.ensureSession().principalId)

            // mintEndpoint in cookie mode captures only as_refresh
            val cookieProxyClient = AnonSessionClient(
                ClientOptions(
                    baseUrl = baseUrl,
                    publishableKey = "pk_test",
                    transport = SessionTransport.COOKIE,
                    mintEndpoint = "$baseUrl/api/proxy-cookie-mint",
                ),
            )
            assertEquals("prn_cproxy", cookieProxyClient.ensureSession().principalId)
            cookieProxyClient.refresh()
            assertEquals("as_refresh=cookie_proxy_1", lastCookieOnRefresh.get())

            // Bearer client ignores Set-Cookie completely
            bearerClient.ensureSession()
            lastCookieOnRefresh.set(null)
            assertThrows(AnonSessionException::class.java) {
                runBlocking { bearerClient.refresh() }
            }
            assertNull(lastCookieOnRefresh.get())
        } finally {
            server.stop(0)
        }
    }

    @Test
    fun `cold hydrate clears old token initial hydrate and revoke detach inflight and principal change invalidates handoff`() = runBlocking {
        val now = System.currentTimeMillis() / 1000L

        // 1. Cold hydration without refreshToken clears prior persisted bearer refresh token
        val coldStorage = MemoryStorage()
        coldStorage.setItem("anonsession.refresh_token", "asr_prior_run")
        val coldClient = AnonSessionClient(ClientOptions(publishableKey = "pk_test", storage = coldStorage))
        coldClient.hydrate("prn_cold", "jwt_cold", null, now + 600)
        assertEquals("prn_cold", coldClient.principalId)
        assertNull(coldStorage.getItem("anonsession.refresh_token"))

        // Warm same-principal hydration without refreshToken preserves stored token
        coldClient.hydrate("prn_cold", "jwt_cold", "asr_cold", now + 600)
        coldClient.hydrate("prn_cold", "jwt_cold_2", null, now + 600)
        assertEquals("asr_cold", coldStorage.getItem("anonsession.refresh_token"))

        // 2. Initial hydrate invalidates in-flight mint
        val mint1Entered = CompletableDeferred<Unit>()
        val mint1Release = CountDownLatch(1)
        val revMintEntered = CompletableDeferred<Unit>()
        val revMintRelease = CountDownLatch(1)
        val cookieMintEntered = CompletableDeferred<Unit>()
        val cookieMintRelease = CountDownLatch(1)
        val revSeq = AtomicInteger(0)
        val lastCookie = AtomicReference<String?>(null)

        val server = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)
        server.executor = Executors.newCachedThreadPool()
        server.createContext("/hydrate/v1/sessions") { ex ->
            mint1Entered.complete(Unit)
            mint1Release.await(5, TimeUnit.SECONDS)
            respondJson(
                ex,
                200,
                """{"principal_id":"prn_stale","access_token":"jwt_stale","refresh_token":"asr_stale","token_type":"Bearer","expires_in":900,"expires_at":${now + 900},"alg":"ES256","deduped":false}""",
            )
        }
        server.createContext("/revoke/v1/sessions") { ex ->
            val n = revSeq.incrementAndGet()
            if (n == 1) {
                revMintEntered.complete(Unit)
                revMintRelease.await(5, TimeUnit.SECONDS)
            }
            respondJson(
                ex,
                200,
                """{"principal_id":"prn_rev_$n","access_token":"jwt_rev_$n","refresh_token":"asr_rev_$n","token_type":"Bearer","expires_in":900,"expires_at":${now + 900},"alg":"ES256","deduped":false}""",
            )
        }
        server.createContext("/revoke/v1/sessions/revoke") { ex ->
            ex.sendResponseHeaders(204, -1)
            ex.responseBody.close()
        }
        server.createContext("/cookie/v1/sessions") { ex ->
            cookieMintEntered.complete(Unit)
            cookieMintRelease.await(5, TimeUnit.SECONDS)
            ex.responseHeaders.add("Set-Cookie", "as_refresh=asr_stale_cookie; Path=/; HttpOnly")
            respondJson(
                ex,
                200,
                """{"principal_id":"prn_stale_c","access_token":"jwt_stale_c","refresh_token":null,"token_type":"Bearer","expires_in":900,"expires_at":${now + 900},"alg":"ES256","deduped":false}""",
            )
        }
        server.createContext("/cookie/v1/sessions/refresh") { ex ->
            lastCookie.set(ex.requestHeaders.getFirst("Cookie"))
            respondJson(ex, 401, """{"error":{"code":"missing_refresh_token","message":"missing"}}""")
        }
        server.createContext("/handoff/v1/claims/handoff") { ex ->
            respondJson(ex, 200, """{"handoff_id":"clm_h_old","claim_code":"AAAA-BBBB","expires_at":${now + 600}}""")
        }
        server.createContext("/handoff/v1/sessions/refresh") { ex ->
            respondJson(
                ex,
                200,
                """{"principal_id":"prn_B","access_token":"jwt_B","refresh_token":"asr_B","token_type":"Bearer","expires_in":900,"expires_at":${now + 900},"alg":"ES256"}""",
            )
        }
        server.createContext("/handoff/v1/claims/handoff/poll") { ex ->
            respondJson(
                ex,
                200,
                """
                {
                  "status": "redeemed",
                  "claim": {
                    "outcome": "promoted",
                    "principal_id": "prn_A_claimed",
                    "merged_from_principal_id": null,
                    "provider": "workos",
                    "provider_user_id": "usr_1",
                    "context_json": "{}",
                    "should_write_external_id": true,
                    "idempotent_replay": false
                  }
                }
                """.trimIndent(),
            )
        }
        server.start()

        try {
            val baseUrl = "http://127.0.0.1:${server.address.port}"

            // 2. Initial hydrate invalidates pending mint
            val hydrateStorage = MemoryStorage()
            val hydrateClient = AnonSessionClient(
                ClientOptions(baseUrl = "$baseUrl/hydrate", publishableKey = "pk_test", storage = hydrateStorage),
            )
            val staleJob = async { hydrateClient.ensureSession() }
            withTimeout(5_000L) { mint1Entered.await() }
            hydrateClient.hydrate("prn_hydrated", "jwt_hydrated", "asr_hydrated", now + 600)
            mint1Release.countDown()
            staleJob.await()
            assertEquals("prn_hydrated", hydrateClient.principalId)
            assertEquals("asr_hydrated", hydrateStorage.getItem("anonsession.refresh_token"))

            // 3. Post-revoke ensureSession must NOT join revoked inflight
            val revStorage = MemoryStorage()
            val revClient = AnonSessionClient(
                ClientOptions(baseUrl = "$baseUrl/revoke", publishableKey = "pk_test", storage = revStorage),
            )
            val revokedJob = async { revClient.ensureSession() }
            withTimeout(5_000L) { revMintEntered.await() }
            revClient.revoke()

            val freshSess = revClient.ensureSession()
            assertEquals("prn_rev_2", freshSess.principalId)
            revMintRelease.countDown()
            revokedJob.await()
            assertEquals("prn_rev_2", revClient.principalId)
            assertEquals("asr_rev_2", revStorage.getItem("anonsession.refresh_token"))

            // 4. Stale cookie-mode mint interrupted by reset() does NOT capture Set-Cookie
            val cookieClient = AnonSessionClient(
                ClientOptions(baseUrl = "$baseUrl/cookie", publishableKey = "pk_test", transport = SessionTransport.COOKIE),
            )
            val staleCookieJob = async { cookieClient.ensureSession() }
            withTimeout(5_000L) { cookieMintEntered.await() }
            cookieClient.reset()
            cookieMintRelease.countDown()
            staleCookieJob.await()

            lastCookie.set("sentinel")
            assertThrows(AnonSessionException::class.java) {
                runBlocking { cookieClient.refresh() }
            }
            assertNull(lastCookie.get(), "Stale cookie-mode mint must not capture Set-Cookie after reset()")

            // 5. Internal commit changing principal invalidates old handoffGenerations
            val handoffStorage = MemoryStorage()
            val handoffClient = AnonSessionClient(
                ClientOptions(baseUrl = "$baseUrl/handoff", publishableKey = "pk_test", storage = handoffStorage),
            )
            handoffClient.hydrate("prn_A", "jwt_A", "asr_A", now + 600)
            val handoffForA = handoffClient.startHandoff()

            // Refresh switches principal from prn_A to prn_B via commitIfCurrent
            val refreshed = handoffClient.refresh()
            assertEquals("prn_B", refreshed.principalId)
            assertEquals("asr_B", handoffStorage.getItem("anonsession.refresh_token"))

            // Redeemed poll for old handoffForA must NOT claim or clobber prn_B
            val pollRes = handoffClient.pollHandoff(handoffForA)
            assertEquals(HandoffStatus.REDEEMED, pollRes.status)
            assertFalse(handoffClient.isClaimed)
            assertEquals("prn_B", handoffClient.principalId)
            assertEquals("asr_B", handoffStorage.getItem("anonsession.refresh_token"))
        } finally {
            server.stop(0)
        }
    }

    @Test
    fun `delayed revoke does not clear newer session and stale ensureSession does not send new refresh token`() = runBlocking {
        val now = System.currentTimeMillis() / 1000L
        val enteredRevoke = CompletableDeferred<Unit>()
        val releaseRevoke = CountDownLatch(1)
        val revokedRefreshToken = AtomicReference<String?>(null)
        val refreshCalls = AtomicInteger(0)
        val mintCalls = AtomicInteger(0)

        val server = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)
        server.executor = Executors.newCachedThreadPool()
        server.createContext("/v1/sessions/revoke") { ex ->
            val obj = AnonJson.parseToJsonElement(readBody(ex)).jsonObject
            revokedRefreshToken.set(obj["refresh_token"]?.jsonPrimitive?.contentOrNull)
            enteredRevoke.complete(Unit)
            releaseRevoke.await(5, TimeUnit.SECONDS)
            ex.sendResponseHeaders(204, -1)
            ex.responseBody.close()
        }
        server.createContext("/v1/sessions/refresh") { ex ->
            refreshCalls.incrementAndGet()
            respondJson(
                ex,
                200,
                """{"principal_id":"prn_unexpected","access_token":"jwt_unexpected","refresh_token":"asr_unexpected","token_type":"Bearer","expires_in":900,"expires_at":${now + 900},"alg":"ES256"}""",
            )
        }
        server.createContext("/v1/sessions") { ex ->
            mintCalls.incrementAndGet()
            respondJson(
                ex,
                200,
                """{"principal_id":"prn_minted","access_token":"jwt_minted","refresh_token":"asr_minted","token_type":"Bearer","expires_in":900,"expires_at":${now + 900},"alg":"ES256","deduped":false}""",
            )
        }
        server.start()

        try {
            val baseUrl = "http://127.0.0.1:${server.address.port}"

            // 1. Delayed revoke() must NOT wipe a newer session hydrated while /v1/sessions/revoke is in flight
            val revokeStorage = MemoryStorage()
            val revokeClient = AnonSessionClient(
                ClientOptions(baseUrl = baseUrl, publishableKey = "pk_test", storage = revokeStorage),
            )
            revokeClient.hydrate("prn_old", "jwt_old", "asr_old", now + 600)

            val revokeJob = async { revokeClient.revoke() }
            withTimeout(5_000L) { enteredRevoke.await() }

            assertNull(revokeClient.principalId)
            assertNull(revokeStorage.getItem("anonsession.refresh_token"))

            revokeClient.hydrate("prn_newer", "jwt_newer", "asr_newer", now + 600)
            releaseRevoke.countDown()
            revokeJob.await()

            assertEquals("asr_old", revokedRefreshToken.get())
            assertEquals("prn_newer", revokeClient.principalId)
            assertEquals("jwt_newer", revokeClient.getAccessToken())
            assertEquals("asr_newer", revokeStorage.getItem("anonsession.refresh_token"))

            // 2. Stale ensureSession whose generation advances before refresh must NOT send the new session's refresh token
            val backingStorage = MemoryStorage()
            backingStorage.setItem("anonsession.refresh_token", "asr_stale_old")
            val firstGetEntered = CompletableDeferred<Unit>()
            val hydrateQueued = CompletableDeferred<Unit>()
            val getCalls = AtomicInteger(0)
            val racingStorage = object : TokenStorage {
                override suspend fun getItem(key: String): String? {
                    if (getCalls.incrementAndGet() == 1) {
                        firstGetEntered.complete(Unit)
                        hydrateQueued.await()
                        delay(20)
                    }
                    return backingStorage.getItem(key)
                }

                override suspend fun setItem(key: String, value: String) = backingStorage.setItem(key, value)

                override suspend fun removeItem(key: String) = backingStorage.removeItem(key)
            }

            val staleClient = AnonSessionClient(
                ClientOptions(baseUrl = baseUrl, publishableKey = "pk_test", storage = racingStorage),
            )

            val staleJob = async { runCatching { staleClient.ensureSession() } }
            withTimeout(5_000L) { firstGetEntered.await() }
            val hydrateJob = async(start = CoroutineStart.UNDISPATCHED) {
                hydrateQueued.complete(Unit)
                staleClient.hydrate("prn_fresh_hydrated", "jwt_fresh_hydrated", "asr_fresh_hydrated", now + 600)
            }

            val staleResult = staleJob.await()
            hydrateJob.await()

            val staleErr = staleResult.exceptionOrNull() as? AnonSessionException
            assertNotNull(staleErr)
            assertEquals(409, staleErr!!.status)
            assertEquals("stale_session_operation", staleErr.code)
            assertEquals(0, refreshCalls.get(), "Stale ensureSession must NOT send /v1/sessions/refresh")
            assertEquals(0, mintCalls.get(), "Stale ensureSession must NOT fall back to /v1/sessions")
            assertEquals("prn_fresh_hydrated", staleClient.principalId)
            assertEquals("asr_fresh_hydrated", backingStorage.getItem("anonsession.refresh_token"))
        } finally {
            server.stop(0)
        }
    }

    @Test
    fun `cancelling first caller during ensureSession does not cancel waiting callers`() = runBlocking {
        val now = System.currentTimeMillis() / 1000L
        val mintCalls = AtomicInteger(0)
        val mintEntered = CompletableDeferred<Unit>()
        val mintRelease = CountDownLatch(1)

        val server = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)
        server.executor = Executors.newCachedThreadPool()
        server.createContext("/v1/sessions") { ex ->
            val n = mintCalls.incrementAndGet()
            mintEntered.complete(Unit)
            mintRelease.await(5, TimeUnit.SECONDS)
            respondJson(
                ex,
                200,
                """{"principal_id":"prn_cancel_$n","access_token":"jwt_cancel_$n","refresh_token":"asr_cancel_$n","token_type":"Bearer","expires_in":900,"expires_at":${now + 900},"alg":"ES256","deduped":false}""",
            )
        }
        server.start()

        try {
            val baseUrl = "http://127.0.0.1:${server.address.port}"
            val storage = MemoryStorage()
            val client = AnonSessionClient(
                ClientOptions(baseUrl = baseUrl, publishableKey = "pk_test", storage = storage),
            )

            val leader = async { client.ensureSession() }
            withTimeout(5_000L) { mintEntered.await() }

            val follower = async { client.ensureSession() }
            delay(30)
            leader.cancelAndJoin()
            assertTrue(leader.isCancelled)

            mintRelease.countDown()
            val session = withTimeout(5_000L) { follower.await() }
            assertEquals("prn_cancel_1", session.principalId)
            assertEquals("jwt_cancel_1", session.accessToken)
            assertEquals(1, mintCalls.get())
            assertEquals("prn_cancel_1", client.principalId)
            assertEquals("asr_cancel_1", storage.getItem("anonsession.refresh_token"))
        } finally {
            mintRelease.countDown()
            server.stop(0)
        }
    }

    @Test
    fun `sends sessionType on mint autoPow retry and mintEndpoint`() = runBlocking {
        val now = System.currentTimeMillis() / 1000L
        val sessionBodies = java.util.Collections.synchronizedList(mutableListOf<JsonObject>())
        val proxyBodies = java.util.Collections.synchronizedList(mutableListOf<JsonObject>())
        val requirePow = AtomicBoolean(true)

        val server = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)
        server.executor = Executors.newCachedThreadPool()
        server.createContext("/v1/challenges/pow") { ex ->
            respondJson(
                ex,
                200,
                """{"challenge":"kt_st_pow","difficulty":4,"algorithm":"sha256-leading-zero-bits","expires_at":${now + 120}}""",
            )
        }
        server.createContext("/v1/sessions") { ex ->
            val obj = AnonJson.parseToJsonElement(readBody(ex)).jsonObject
            sessionBodies.add(obj)
            if (obj["session_type"]?.jsonPrimitive?.contentOrNull == "agent" &&
                obj["pow_nonce"] == null &&
                requirePow.getAndSet(false)
            ) {
                respondJson(ex, 403, """{"error":{"code":"pow_required","message":"PoW required"}}""")
                return@createContext
            }
            val st = obj["session_type"]?.jsonPrimitive?.contentOrNull
            val stJson = if (st != null) """"$st"""" else "null"
            respondJson(
                ex,
                200,
                """{"principal_id":"prn_st_kt","access_token":"jwt_st_kt","refresh_token":"asr_st_kt","token_type":"Bearer","expires_in":900,"expires_at":${now + 900},"alg":"ES256","deduped":false,"session_type":$stJson}""",
            )
        }
        server.createContext("/api/proxy-st") { ex ->
            val obj = AnonJson.parseToJsonElement(readBody(ex)).jsonObject
            proxyBodies.add(obj)
            respondJson(
                ex,
                200,
                """{"principal_id":"prn_proxy_kt","access_token":"jwt_proxy_kt","refresh_token":"asr_proxy_kt","token_type":"Bearer","expires_in":900,"expires_at":${now + 900},"alg":"ES256","deduped":false,"session_type":"human"}""",
            )
        }
        server.start()

        try {
            val baseUrl = "http://127.0.0.1:${server.address.port}"
            val agentClient = AnonSessionClient(
                ClientOptions(
                    baseUrl = baseUrl,
                    publishableKey = "pk_test",
                    sessionType = SessionType.AGENT,
                ),
            )
            assertEquals("prn_st_kt", agentClient.ensureSession().principalId)

            val proxyClient = AnonSessionClient(
                ClientOptions(
                    baseUrl = baseUrl,
                    publishableKey = "pk_test",
                    mintEndpoint = "$baseUrl/api/proxy-st",
                    sessionType = SessionType.HUMAN,
                ),
            )
            assertEquals("prn_proxy_kt", proxyClient.ensureSession().principalId)

            assertEquals(2, sessionBodies.size)
            assertEquals("agent", sessionBodies[0]["session_type"]?.jsonPrimitive?.contentOrNull)
            assertEquals("agent", sessionBodies[1]["session_type"]?.jsonPrimitive?.contentOrNull)
            assertNotNull(sessionBodies[1]["pow_nonce"])
            assertEquals(1, proxyBodies.size)
            assertEquals("human", proxyBodies[0]["session_type"]?.jsonPrimitive?.contentOrNull)
        } finally {
            server.stop(0)
        }
    }
}
