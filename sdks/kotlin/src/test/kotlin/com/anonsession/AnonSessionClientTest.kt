package com.anonsession

import com.sun.net.httpserver.HttpServer
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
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
import java.net.InetSocketAddress
import java.security.MessageDigest
import java.util.concurrent.Executors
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

        val server = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)
        server.executor = Executors.newCachedThreadPool()
        val counter = AtomicInteger(0)
        server.createContext("/v1/sessions") { ex ->
            val id = counter.incrementAndGet()
            respondJson(
                ex,
                200,
                """{"principal_id":"prn_c$id","access_token":"jwt_c$id","refresh_token":null,"token_type":"Bearer","expires_in":900,"expires_at":${now + 900},"alg":"ES256","deduped":false}""",
                headers = mapOf("Set-Cookie" to "as_refresh=cookie_val_$id; Path=/; HttpOnly"),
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

            // Cookie client A mints and stores cookie_val_1 in its own CookieManager
            assertEquals("prn_c1", cookieClientA.ensureSession().principalId)
            cookieClientA.refresh()
            assertTrue(lastCookieOnRefresh.get()?.contains("as_refresh=cookie_val_1") == true)

            // Cookie client B has an isolated jar and gets cookie_val_2
            assertEquals("prn_c2", cookieClientB.ensureSession().principalId)
            cookieClientB.refresh()
            assertTrue(lastCookieOnRefresh.get()?.contains("as_refresh=cookie_val_2") == true)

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
}
