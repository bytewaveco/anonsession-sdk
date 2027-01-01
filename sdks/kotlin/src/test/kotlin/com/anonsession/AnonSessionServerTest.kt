package com.anonsession

import com.sun.net.httpserver.HttpServer
import kotlinx.coroutines.runBlocking
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.put
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.math.BigInteger
import java.net.CookieManager
import java.net.InetSocketAddress
import java.net.http.HttpClient
import java.security.KeyPairGenerator
import java.security.SecureRandom
import java.security.Signature
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference

class AnonSessionServerTest {

    private fun bigIntToFixedBytes(value: BigInteger, size: Int): ByteArray {
        val raw = value.toByteArray()
        val out = ByteArray(size)
        val srcPos = if (raw.size > size) raw.size - size else 0
        val length = minOf(raw.size, size)
        raw.copyInto(out, destinationOffset = size - length, startIndex = srcPos, endIndex = srcPos + length)
        return out
    }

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
    fun `verifies local JWT resolves sessions with link caching and skips resolve for prn externalId`() = runBlocking {
        val kpg = KeyPairGenerator.getInstance("EC")
        kpg.initialize(ECGenParameterSpec("secp256r1"), SecureRandom())
        val kp = kpg.generateKeyPair()
        val pub = kp.public as ECPublicKey
        val jwk = JwkKey(
            kty = "EC",
            kid = "k_srv",
            alg = "ES256",
            use = "sig",
            crv = "P-256",
            x = base64UrlEncode(bigIntToFixedBytes(pub.w.affineX, 32)),
            y = base64UrlEncode(bigIntToFixedBytes(pub.w.affineY, 32)),
        )

        val resolveCalls = AtomicInteger(0)
        val server = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)
        server.executor = Executors.newCachedThreadPool()
        server.createContext("/v1/projects/prj_srv/.well-known/jwks.json") { ex ->
            respondJson(ex, 200, AnonJson.encodeToString(JwksDocument.serializer(), JwksDocument(listOf(jwk))))
        }
        server.createContext("/v1/principals/resolve") { ex ->
            resolveCalls.incrementAndGet()
            val body = AnonJson.parseToJsonElement(ex.requestBody.readBytes().toString(Charsets.UTF_8)).jsonObject
            val uid = body["provider_user_id"]!!.jsonPrimitive.content
            if (uid == "usr_linked") {
                respondJson(ex, 200, """{"found":true,"principal_id":"prn_linked_1","external_id_synced":true}""")
            } else {
                respondJson(ex, 200, """{"found":false,"principal_id":null,"external_id_synced":false}""")
            }
        }
        server.start()

        try {
            val baseUrl = "http://127.0.0.1:${server.address.port}"
            val iss = "$baseUrl/v1/projects/prj_srv"
            val now = System.currentTimeMillis() / 1000L

            val headerB64 = base64UrlEncode("""{"alg":"ES256","kid":"k_srv"}""".toByteArray())
            val payloadJson = AnonJson.encodeToString(
                JsonObject.serializer(),
                buildJsonObject {
                    put("iss", iss)
                    put("sub", "prn_guest_1")
                    put("aud", "prj_srv")
                    put("iat", now - 5)
                    put("exp", now + 600)
                    put("jti", "tok_1")
                    put("anon", true)
                    put("sid", "rfs_1")
                    put("ctx", buildJsonObject { put("role", "visitor") })
                },
            )
            val payloadB64 = base64UrlEncode(payloadJson.toByteArray())
            val sig = Signature.getInstance("SHA256withECDSAinP1363Format").run {
                initSign(kp.private)
                update("$headerB64.$payloadB64".toByteArray(Charsets.US_ASCII))
                sign()
            }
            val token = "$headerB64.$payloadB64.${base64UrlEncode(sig)}"

            val anonServer = AnonSessionServer(
                ServerOptions(
                    baseUrl = baseUrl,
                    projectId = "prj_srv",
                    secretKey = "sk_test",
                ),
            )

            // Standalone anonymous verification
            val anonSession = anonServer.resolve(mapOf("Authorization" to "Bearer $token"))
            assertTrue(anonSession is AnonymousSession)
            assertEquals("prn_guest_1", anonSession?.principalId)
            assertTrue(anonSession?.isAnonymous == true)

            // prn_ externalId skips /v1/principals/resolve completely and takes precedence over anonymous JWT
            val authDirect = anonServer.resolve(
                headers = mapOf("Authorization" to "Bearer $token"),
                authenticatedUser = AuthenticatedUserInput(
                    provider = "workos",
                    userId = "usr_fast",
                    externalId = "prn_fast_ext",
                ),
            )
            assertTrue(authDirect is AuthenticatedSession)
            assertEquals("prn_fast_ext", authDirect?.principalId)
            assertTrue((authDirect as AuthenticatedSession).principalLinked)
            assertEquals(0, resolveCalls.get())

            // Non-prn externalId resolves via API and caches for 60s
            val authLinked1 = anonServer.resolve(
                headers = null,
                authenticatedUser = AuthenticatedUserInput(
                    provider = "clerk",
                    userId = "usr_linked",
                    externalId = "legacy_99",
                ),
            ) as AuthenticatedSession
            assertEquals("prn_linked_1", authLinked1.principalId)
            assertTrue(authLinked1.principalLinked)
            assertEquals(1, resolveCalls.get())

            val authLinked2 = anonServer.resolve(
                headers = null,
                authenticatedUser = AuthenticatedUserInput(provider = "clerk", userId = "usr_linked"),
            ) as AuthenticatedSession
            assertEquals("prn_linked_1", authLinked2.principalId)
            assertEquals(1, resolveCalls.get(), "Second resolve within 60s must hit cache")

            // Unlinked user falls back to provider userId
            val authUnlinked = anonServer.resolve(
                headers = null,
                authenticatedUser = AuthenticatedUserInput(provider = "clerk", userId = "usr_new"),
            ) as AuthenticatedSession
            assertEquals("usr_new", authUnlinked.principalId)
            assertFalse(authUnlinked.principalLinked)
        } finally {
            server.stop(0)
        }
    }

    @Test
    fun `runs all four claim flows enforces cookie isolation verified email guard and replay hooks`() = runBlocking {
        val lastClaimBody = AtomicReference<JsonObject?>(null)
        val lastCookieHeader = AtomicReference<String?>(null)
        val lastRedirectBody = AtomicReference<JsonObject?>(null)
        val replayMode = AtomicBoolean(false)

        val server = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)
        server.executor = Executors.newCachedThreadPool()
        server.createContext("/v1/claims/redirect") { ex ->
            lastCookieHeader.set(ex.requestHeaders.getFirst("Cookie"))
            lastRedirectBody.set(AnonJson.parseToJsonElement(ex.requestBody.readBytes().toString(Charsets.UTF_8)).jsonObject)
            respondJson(ex, 200, """{"ticket_id":"clm_r1","state":"st_abc","expires_at":2000000000}""")
        }
        server.createContext("/v1/claims/deferred") { ex ->
            respondJson(ex, 200, """{"ticket_id":"clm_d1","deferred_token":"dct_xyz","expires_at":2000000000}""")
        }
        server.createContext("/v1/claims/complete") { ex ->
            lastCookieHeader.set(ex.requestHeaders.getFirst("Cookie"))
            val reqObj = AnonJson.parseToJsonElement(ex.requestBody.readBytes().toString(Charsets.UTF_8)).jsonObject
            lastClaimBody.set(reqObj)
            val mode = reqObj["mode"]!!.jsonPrimitive.content
            val isMerge = mode == "embedded"
            val outcome = if (isMerge) "merged" else "promoted"
            val mergedFrom = if (isMerge) """"prn_guest_old"""" else "null"
            respondJson(
                ex,
                200,
                """
                {
                  "outcome": "$outcome",
                  "principal_id": "prn_surviving",
                  "merged_from_principal_id": $mergedFrom,
                  "provider": "${reqObj["provider"]!!.jsonPrimitive.content}",
                  "provider_user_id": "${reqObj["provider_user_id"]!!.jsonPrimitive.content}",
                  "context_json": "{\"source\":\"$mode\"}",
                  "should_write_external_id": true,
                  "idempotent_replay": ${replayMode.get()}
                }
                """.trimIndent(),
                headers = mapOf("Set-Cookie" to "as_refresh=; Max-Age=0; Path=/; HttpOnly"),
            )
        }
        server.start()

        try {
            val baseUrl = "http://127.0.0.1:${server.address.port}"
            val promoteCount = AtomicInteger(0)
            val mergeCount = AtomicInteger(0)

            val anonServer = AnonSessionServer(
                ServerOptions(
                    baseUrl = baseUrl,
                    projectId = "prj_claims",
                    secretKey = "sk_test",
                    onPromote = { promoteCount.incrementAndGet() },
                    onMerge = { mergeCount.incrementAndGet() },
                ),
            )

            // Cookie isolation on startRedirectClaim: extracts only as_refresh, never forwards Cookie header
            val dirtyHeaders = mapOf("Cookie" to "session=secret_app_cookie; as_refresh=asr_only_this; csrf=tok")
            val started = anonServer.startRedirectClaim(dirtyHeaders)
            assertEquals("st_abc", started.state)
            assertNull(lastCookieHeader.get(), "Arbitrary Cookie headers must NEVER be forwarded upstream")
            assertEquals("asr_only_this", lastRedirectBody.get()?.get("refresh_token")?.jsonPrimitive?.contentOrNull)

            // Flow A: redirect
            val resA = anonServer.claim(
                headers = dirtyHeaders,
                options = ClaimOptions(provider = "workos", userId = "u1", state = "st_abc"),
            )
            assertEquals(ClaimOutcomeKind.PROMOTED, resA.outcome)
            assertEquals("prn_surviving", resA.principalId)
            assertNull(lastCookieHeader.get())
            assertEquals("redirect", lastClaimBody.get()?.get("mode")?.jsonPrimitive?.contentOrNull)
            assertEquals("asr_only_this", lastClaimBody.get()?.get("refresh_token")?.jsonPrimitive?.contentOrNull)
            assertNotNull(resA.clearCookieHeader)
            assertEquals(1, promoteCount.get())

            // Flow B: embedded -> triggers onMerge
            val resB = anonServer.claim(
                headers = dirtyHeaders,
                options = ClaimOptions(provider = "clerk", userId = "u2"),
            )
            assertEquals(ClaimOutcomeKind.MERGED, resB.outcome)
            assertEquals("prn_guest_old", resB.mergedFromPrincipalId)
            assertEquals("embedded", lastClaimBody.get()?.get("mode")?.jsonPrimitive?.contentOrNull)
            assertEquals(1, mergeCount.get())

            // Flow C: handoff
            val resC = anonServer.claim(
                headers = null,
                options = ClaimOptions(provider = "workos", userId = "u3", claimCode = "WXYZ-1234"),
            )
            assertEquals("handoff", lastClaimBody.get()?.get("mode")?.jsonPrimitive?.contentOrNull)
            assertEquals("WXYZ-1234", lastClaimBody.get()?.get("claim_code")?.jsonPrimitive?.contentOrNull)
            assertEquals(JsonPrimitive("handoff"), resC.context["source"])

            // Flow D: deferred with unverified email omits verified_email
            val deferred = anonServer.createDeferredClaim("prn_guest_1", CreateDeferredClaimOptions(ttlSeconds = 3600, expectedEmail = "alice@example.com"))
            assertEquals("dct_xyz", deferred.deferredToken)
            anonServer.claim(
                headers = null,
                options = ClaimOptions(
                    provider = "workos",
                    userId = "u4",
                    deferredToken = deferred.deferredToken,
                    email = "alice@example.com",
                    emailVerified = false,
                ),
            )
            assertEquals("deferred", lastClaimBody.get()?.get("mode")?.jsonPrimitive?.contentOrNull)
            assertNull(lastClaimBody.get()?.get("verified_email"), "Unverified email must NOT be forwarded as verified_email")

            // Flow D: deferred with verified email forwards verified_email
            anonServer.claim(
                headers = null,
                options = ClaimOptions(
                    provider = "workos",
                    userId = "u4",
                    deferredToken = deferred.deferredToken,
                    email = "alice@example.com",
                    emailVerified = true,
                ),
            )
            assertEquals("alice@example.com", lastClaimBody.get()?.get("verified_email")?.jsonPrimitive?.contentOrNull)
            assertEquals(false, lastClaimBody.get()?.get("skip_email_check")?.jsonPrimitive?.booleanOrNull)

            // Replay recovery: runHooksOnReplay defaults to true
            val beforeReplay = promoteCount.get()
            replayMode.set(true)
            anonServer.claim(
                headers = null,
                options = ClaimOptions(provider = "workos", userId = "u5", claimCode = "REPLAY-1"),
            )
            assertEquals(beforeReplay + 1, promoteCount.get())

            // Rejects HttpClient with CookieHandler
            val badClient = HttpClient.newBuilder().cookieHandler(CookieManager()).build()
            assertThrows(IllegalArgumentException::class.java) {
                AnonSessionServer(ServerOptions(baseUrl = baseUrl, projectId = "prj_x", secretKey = "sk_x", httpClient = badClient))
            }

            // Missing webhook secret throws 500 missing_webhook_secret
            val missingSecret = assertThrows(AnonSessionException::class.java) {
                anonServer.verifyWebhook(headers = emptyMap<String, String>(), rawBody = "{}")
            }
            assertEquals(500, missingSecret.status)
            assertEquals("missing_webhook_secret", missingSecret.code)
        } finally {
            server.stop(0)
        }
    }

    @Test
    fun `mintSession and getPrincipal preserve sessionType`() = runBlocking {
        val bodies = java.util.Collections.synchronizedList(mutableListOf<JsonObject>())
        val server = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)
        server.executor = Executors.newCachedThreadPool()
        server.createContext("/v1/sessions") { ex ->
            val raw = ex.requestBody.readBytes().toString(Charsets.UTF_8)
            val obj = AnonJson.parseToJsonElement(raw).jsonObject
            bodies.add(obj)
            val st = obj["session_type"]?.jsonPrimitive?.contentOrNull
            val stJson = if (st != null) """"$st"""" else "null"
            respondJson(
                ex,
                200,
                """{"principal_id":"prn_st_srv","access_token":"jwt_st_srv","refresh_token":"asr_st_srv","token_type":"Bearer","expires_in":900,"expires_at":1900000000,"alg":"ES256","deduped":false,"session_type":$stJson}""",
            )
        }
        server.createContext("/v1/principals/prn_st_srv") { ex ->
            respondJson(
                ex,
                200,
                """{"id":"prn_st_srv","project_id":"prj_st","status":"active","context_json":"{}","created_at":100,"last_seen_at":200,"expires_at":300,"session_type":"agent"}""",
            )
        }
        server.createContext("/v1/principals/prn_st_future") { ex ->
            respondJson(
                ex,
                200,
                """{"id":"prn_st_future","project_id":"prj_st","status":"active","context_json":"{}","created_at":100,"last_seen_at":200,"expires_at":300,"session_type":"future_label"}""",
            )
        }
        server.start()

        try {
            val baseUrl = "http://127.0.0.1:${server.address.port}"
            val anonServer = AnonSessionServer(
                ServerOptions(baseUrl = baseUrl, projectId = "prj_st", secretKey = "sk_st"),
            )

            val minted = anonServer.mintSession(ServerMintSessionOptions(sessionType = SessionType.HUMAN))
            assertEquals(SessionType.HUMAN, minted.session.sessionType)

            val mintedUnset = anonServer.mintSession()
            assertNull(mintedUnset.session.sessionType)

            val info = anonServer.getPrincipal("prn_st_srv")
            assertEquals(SessionType.AGENT, info.sessionType)

            val futureInfo = anonServer.getPrincipal("prn_st_future")
            assertNull(futureInfo.sessionType)

            assertEquals("human", bodies[0]["session_type"]?.jsonPrimitive?.contentOrNull)
            assertNull(bodies[1]["session_type"])
        } finally {
            server.stop(0)
        }
    }
}
