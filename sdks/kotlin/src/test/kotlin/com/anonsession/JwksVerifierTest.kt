package com.anonsession

import com.sun.net.httpserver.HttpServer
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import org.bouncycastle.jcajce.spec.MLDSAParameterSpec
import org.bouncycastle.jce.provider.BouncyCastleProvider
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.math.BigInteger
import java.net.CookieManager
import java.net.InetSocketAddress
import java.net.http.HttpClient
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.SecureRandom
import java.security.Signature
import java.security.interfaces.ECPublicKey
import java.security.interfaces.RSAPublicKey
import java.security.spec.ECGenParameterSpec
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference

class JwksVerifierTest {

    private val bcProvider = BouncyCastleProvider()

    private fun bigIntToFixedBytes(value: BigInteger, size: Int): ByteArray {
        val raw = value.toByteArray()
        val out = ByteArray(size)
        val srcPos = if (raw.size > size) raw.size - size else 0
        val length = minOf(raw.size, size)
        val dstPos = size - length
        raw.copyInto(out, destinationOffset = dstPos, startIndex = srcPos, endIndex = srcPos + length)
        return out
    }

    private fun bigIntUnsignedBytes(value: BigInteger): ByteArray {
        val raw = value.toByteArray()
        return if (raw.size > 1 && raw[0] == 0.toByte()) raw.copyOfRange(1, raw.size) else raw
    }

    private fun generateEs256(kid: String): Pair<KeyPair, JwkKey> {
        val kpg = KeyPairGenerator.getInstance("EC")
        kpg.initialize(ECGenParameterSpec("secp256r1"), SecureRandom())
        val kp = kpg.generateKeyPair()
        val pub = kp.public as ECPublicKey
        val jwk = JwkKey(
            kty = "EC",
            kid = kid,
            alg = "ES256",
            use = "sig",
            crv = "P-256",
            x = base64UrlEncode(bigIntToFixedBytes(pub.w.affineX, 32)),
            y = base64UrlEncode(bigIntToFixedBytes(pub.w.affineY, 32)),
        )
        return kp to jwk
    }

    private fun generateRs256(kid: String): Pair<KeyPair, JwkKey> {
        val kpg = KeyPairGenerator.getInstance("RSA")
        kpg.initialize(2048, SecureRandom())
        val kp = kpg.generateKeyPair()
        val pub = kp.public as RSAPublicKey
        val jwk = JwkKey(
            kty = "RSA",
            kid = kid,
            alg = "RS256",
            use = "sig",
            n = base64UrlEncode(bigIntUnsignedBytes(pub.modulus)),
            e = base64UrlEncode(bigIntUnsignedBytes(pub.publicExponent)),
        )
        return kp to jwk
    }

    private fun generateMlDsa(kid: String, alg: String): Pair<KeyPair, JwkKey> {
        val (spec, rawLen) = when (alg) {
            "ML-DSA-44" -> MLDSAParameterSpec.ml_dsa_44 to 1312
            "ML-DSA-65" -> MLDSAParameterSpec.ml_dsa_65 to 1952
            else -> error("Unsupported test ML-DSA alg: $alg")
        }
        val kpg = KeyPairGenerator.getInstance("ML-DSA", bcProvider)
        kpg.initialize(spec, SecureRandom())
        val kp = kpg.generateKeyPair()
        val spki = kp.public.encoded
        val rawPub = spki.copyOfRange(spki.size - rawLen, spki.size)
        val jwk = JwkKey(
            kty = "AKP",
            kid = kid,
            alg = alg,
            use = "sig",
            pub = base64UrlEncode(rawPub),
        )
        return kp to jwk
    }

    private fun signJwt(
        alg: String,
        kid: String,
        keyPair: KeyPair,
        payload: JsonObject,
    ): String {
        val headerJson = AnonJson.encodeToString(
            JsonObject.serializer(),
            buildJsonObject {
                put("alg", alg)
                put("kid", kid)
                put("typ", "JWT")
            },
        )
        val payloadJson = AnonJson.encodeToString(JsonObject.serializer(), payload)
        val headerB64 = base64UrlEncode(headerJson.toByteArray(Charsets.UTF_8))
        val payloadB64 = base64UrlEncode(payloadJson.toByteArray(Charsets.UTF_8))
        val signingInput = "$headerB64.$payloadB64".toByteArray(Charsets.US_ASCII)

        val sigBytes = when (alg) {
            "ES256" -> Signature.getInstance("SHA256withECDSAinP1363Format").run {
                initSign(keyPair.private)
                update(signingInput)
                sign()
            }
            "RS256" -> Signature.getInstance("SHA256withRSA").run {
                initSign(keyPair.private)
                update(signingInput)
                sign()
            }
            "ML-DSA-44", "ML-DSA-65" -> Signature.getInstance("ML-DSA", bcProvider).run {
                initSign(keyPair.private)
                update(signingInput)
                sign()
            }
            else -> error("Unsupported alg: $alg")
        }
        return "$headerB64.$payloadB64.${base64UrlEncode(sigBytes)}"
    }

    private fun anonPayload(
        iss: String,
        aud: String = "prj_test",
        sub: String = "prn_01950000",
        exp: Long = (System.currentTimeMillis() / 1000L) + 600L,
        anon: Boolean = true,
    ): JsonObject = buildJsonObject {
        put("iss", iss)
        put("sub", sub)
        put("aud", aud)
        put("iat", exp - 600L)
        put("exp", exp)
        put("jti", "tok_01950000")
        put("anon", anon)
        put("sid", "rfs_01950000")
        put("ctx", buildJsonObject { put("plan", "guest") })
    }

    @Test
    fun `verifies ES256 RS256 ML-DSA-44 and ML-DSA-65 and rejects algorithm confusion`() = runBlocking {
        val (esKp, esJwk) = generateEs256("k_es")
        val (rsKp, rsJwk) = generateRs256("k_rs")
        val (pq44Kp, pq44Jwk) = generateMlDsa("k_pq44", "ML-DSA-44")
        val (pq65Kp, pq65Jwk) = generateMlDsa("k_pq65", "ML-DSA-65")

        val jwksJson = AnonJson.encodeToString(
            JwksDocument.serializer(),
            JwksDocument(listOf(esJwk, rsJwk, pq44Jwk, pq65Jwk)),
        )

        val server = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)
        server.executor = Executors.newCachedThreadPool()
        val cookieReceived = AtomicReference<String?>(null)
        server.createContext("/jwks.json") { ex ->
            cookieReceived.set(ex.requestHeaders.getFirst("Cookie"))
            ex.responseHeaders.add("Content-Type", "application/jwk-set+json")
            ex.responseHeaders.add("Set-Cookie", "evil=1; Path=/")
            val bytes = jwksJson.toByteArray(Charsets.UTF_8)
            ex.sendResponseHeaders(200, bytes.size.toLong())
            ex.responseBody.use { it.write(bytes) }
        }
        server.start()

        try {
            val baseUrl = "http://127.0.0.1:${server.address.port}"
            val iss = "$baseUrl/v1/projects/prj_test"
            val verifier = JwksVerifier(
                JwksVerifierOptions(
                    jwksUrl = "$baseUrl/jwks.json",
                    expectedIssuer = iss,
                    expectedAudience = "prj_test",
                ),
            )

            // ES256
            val esToken = signJwt("ES256", "k_es", esKp, anonPayload(iss))
            val esClaims = verifier.verifyAnonToken(esToken)
            assertEquals("prn_01950000", esClaims.sub)
            assertEquals(listOf("prj_test"), esClaims.aud)
            assertEquals(true, esClaims.anon)
            assertEquals(JsonPrimitive("guest"), esClaims.ctx["plan"])

            // RS256 with array aud (both verifyAnonToken and generic verify preserve full aud list)
            val rsPayload = buildJsonObject {
                put("iss", iss)
                put("sub", "prn_rsa")
                put("aud", buildJsonArray { add(JsonPrimitive("other")); add(JsonPrimitive("prj_test")) })
                put("iat", (System.currentTimeMillis() / 1000L) - 10L)
                put("exp", (System.currentTimeMillis() / 1000L) + 600L)
                put("jti", "tok_rsa")
                put("anon", true)
                put("sid", "rfs_rsa")
                put("ctx", buildJsonObject {})
            }
            val rsToken = signJwt("RS256", "k_rs", rsKp, rsPayload)
            val rsClaims = verifier.verifyAnonToken(rsToken)
            assertEquals("prn_rsa", rsClaims.sub)
            assertEquals(listOf("other", "prj_test"), rsClaims.aud)
            val rsGenericClaims = verifier.verify(
                rsToken,
                AnonJwtClaims.serializer(),
                VerifyJwtOptions(requireAnon = true, requireExp = true),
            )
            assertEquals(listOf("other", "prj_test"), rsGenericClaims.aud)

            // ML-DSA-44
            val pq44Token = signJwt("ML-DSA-44", "k_pq44", pq44Kp, anonPayload(iss, sub = "prn_pq44"))
            val pq44Claims = verifier.verifyAnonToken(pq44Token)
            assertEquals("prn_pq44", pq44Claims.sub)

            // ML-DSA-65
            val pq65Token = signJwt("ML-DSA-65", "k_pq65", pq65Kp, anonPayload(iss, sub = "prn_pq65"))
            val pq65Claims = verifier.verifyAnonToken(pq65Token)
            assertEquals("prn_pq65", pq65Claims.sub)

            // Tampered ML-DSA signature rejected
            val parts = pq44Token.split('.')
            val rawSig = base64UrlDecode(parts[2])
            rawSig[0] = (rawSig[0].toInt() xor 0xFF).toByte()
            val tamperedPq = "${parts[0]}.${parts[1]}.${base64UrlEncode(rawSig)}"
            val badSig = assertThrows(AnonSessionException::class.java) {
                runBlocking { verifier.verifyAnonToken(tamperedPq) }
            }
            assertEquals("invalid_signature", badSig.code)

            // Non-64-byte ES256 signature rejected
            val esParts = esToken.split('.')
            val shortSig = "${esParts[0]}.${esParts[1]}.${base64UrlEncode(ByteArray(32))}"
            val badEsLen = assertThrows(AnonSessionException::class.java) {
                runBlocking { verifier.verifyAnonToken(shortSig) }
            }
            assertEquals("invalid_signature", badEsLen.code)

            // Disallowed alg: none, HS256, EdDSA
            for (badAlg in listOf("none", "HS256", "EdDSA")) {
                val fakeHeader = base64UrlEncode("""{"alg":"$badAlg","kid":"k_es"}""".toByteArray())
                val fakeToken = "$fakeHeader.${esParts[1]}.${esParts[2]}"
                val ex = assertThrows(AnonSessionException::class.java) {
                    runBlocking { verifier.verifyAnonToken(fakeToken) }
                }
                assertEquals("disallowed_alg", ex.code)
            }

            // Alg mismatch (header says RS256, JWK k_es is ES256)
            val mismatchHeader = base64UrlEncode("""{"alg":"RS256","kid":"k_es"}""".toByteArray())
            val mismatchEx = assertThrows(AnonSessionException::class.java) {
                runBlocking { verifier.verifyAnonToken("$mismatchHeader.${esParts[1]}.${esParts[2]}") }
            }
            assertEquals("alg_mismatch", mismatchEx.code)

            // Peek unverified claims
            val peek = peekUnverifiedJwtClaims(rsToken)
            assertEquals(iss, peek?.iss)
            assertEquals(listOf("other", "prj_test"), peek?.aud)
            assertEquals(true, peek?.anon)

            // Cookie isolation: refreshing keys again must NOT replay Set-Cookie
            verifier.refreshKeys()
            assertEquals(null, cookieReceived.get())
        } finally {
            server.stop(0)
        }
    }

    @Test
    fun `handles key rotation concurrent kid-miss and stale failure backoff`() = runBlocking {
        val (kp1, jwk1) = generateEs256("k1")
        val (kp2, jwk2) = generateEs256("k2")

        val mode = AtomicReference("k1")
        val fetchCount = AtomicInteger(0)

        val server = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)
        server.executor = Executors.newCachedThreadPool()
        server.createContext("/jwks.json") { ex ->
            fetchCount.incrementAndGet()
            when (mode.get()) {
                "k1" -> {
                    val body = AnonJson.encodeToString(JwksDocument.serializer(), JwksDocument(listOf(jwk1))).toByteArray()
                    ex.sendResponseHeaders(200, body.size.toLong())
                    ex.responseBody.use { it.write(body) }
                }
                "rotated" -> {
                    Thread.sleep(80)
                    val body = AnonJson.encodeToString(JwksDocument.serializer(), JwksDocument(listOf(jwk1, jwk2))).toByteArray()
                    ex.sendResponseHeaders(200, body.size.toLong())
                    ex.responseBody.use { it.write(body) }
                }
                "fail" -> {
                    val body = """{"error":"down"}""".toByteArray()
                    ex.sendResponseHeaders(500, body.size.toLong())
                    ex.responseBody.use { it.write(body) }
                }
            }
        }
        server.start()

        try {
            val baseUrl = "http://127.0.0.1:${server.address.port}"
            val iss = "$baseUrl/v1/projects/prj_rot"
            val verifier = JwksVerifier(
                JwksVerifierOptions(
                    jwksUrl = "$baseUrl/jwks.json",
                    expectedIssuer = iss,
                    expectedAudience = "prj_rot",
                    cacheTtlMs = 50L,
                    maxStaleMs = 60_000L,
                    kidMissCooldownMs = 30_000L,
                    failureBackoffMs = 60_000L,
                ),
            )

            // Warm cache with k1
            val t1 = signJwt("ES256", "k1", kp1, anonPayload(iss, aud = "prj_rot"))
            assertEquals("prn_01950000", verifier.verifyAnonToken(t1).sub)
            assertEquals(1, fetchCount.get())

            // Rotate to k2 and fire 16 concurrent verifications for k2 (no false unknown_kid race)
            mode.set("rotated")
            val t2 = signJwt("ES256", "k2", kp2, anonPayload(iss, aud = "prj_rot", sub = "prn_rot2"))
            val results = (1..16).map {
                async { verifier.verifyAnonToken(t2).sub }
            }.awaitAll()
            assertTrue(results.all { it == "prn_rot2" })
            assertEquals(2, fetchCount.get(), "Concurrent kid-miss callers must coalesce onto a single JWKS fetch")

            // Let cache go stale, then fail upstream and verify failure backoff prevents hammering
            delay(70)
            mode.set("fail")
            for (i in 1..5) {
                assertEquals("prn_rot2", verifier.verifyAnonToken(t2).sub)
            }
            assertEquals(3, fetchCount.get(), "Failure backoff must serve eligible stale keys without retrying every call")

            // Unknown kid during failureBackoff must NOT trigger a forced upstream fetch
            val unknownTok = signJwt("ES256", "k_unknown", kp1, anonPayload(iss, aud = "prj_rot", sub = "prn_unk"))
            val unkErr = assertThrows(AnonSessionException::class.java) {
                runBlocking { verifier.verifyAnonToken(unknownTok) }
            }
            assertEquals("unknown_kid", unkErr.code)
            assertEquals(3, fetchCount.get(), "Unknown kid must NOT bypass failureBackoff when eligible stale keys exist")

            // Even with kidMissCooldownMs = 0, failureBackoff must suppress forced refresh on unknown kid
            mode.set("k1")
            val zeroCdVerifier = JwksVerifier(
                JwksVerifierOptions(
                    jwksUrl = "$baseUrl/jwks.json",
                    expectedIssuer = iss,
                    expectedAudience = "prj_rot",
                    cacheTtlMs = 40L,
                    maxStaleMs = 60_000L,
                    kidMissCooldownMs = 0L,
                    failureBackoffMs = 60_000L,
                ),
            )
            assertEquals("prn_01950000", zeroCdVerifier.verifyAnonToken(t1).sub)
            val beforeOutage = fetchCount.get()
            delay(60)
            mode.set("fail")
            assertEquals("prn_01950000", zeroCdVerifier.verifyAnonToken(t1).sub)
            assertEquals(beforeOutage + 1, fetchCount.get())
            val zeroCdUnk = assertThrows(AnonSessionException::class.java) {
                runBlocking { zeroCdVerifier.verifyAnonToken(unknownTok) }
            }
            assertEquals("unknown_kid", zeroCdUnk.code)
            assertEquals(beforeOutage + 1, fetchCount.get(), "Unknown kid with kidMissCooldownMs=0 must still respect failureBackoff")
        } finally {
            server.stop(0)
        }
    }

    @Test
    fun `rejects custom httpClient with CookieHandler and supports pluggable verifyAlgorithm`() = runBlocking {
        val cookieClient = HttpClient.newBuilder().cookieHandler(CookieManager()).build()
        assertThrows(IllegalArgumentException::class.java) {
            JwksVerifier(JwksVerifierOptions(jwksUrl = "http://127.0.0.1/jwks.json", httpClient = cookieClient))
        }

        val server = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)
        server.executor = Executors.newCachedThreadPool()
        val fakeJwk = JwkKey(kty = "AKP", kid = "k_custom", alg = "ML-DSA-44", pub = base64UrlEncode(ByteArray(16)))
        val jwksBody = AnonJson.encodeToString(JwksDocument.serializer(), JwksDocument(listOf(fakeJwk))).toByteArray()
        server.createContext("/jwks.json") { ex ->
            ex.sendResponseHeaders(200, jwksBody.size.toLong())
            ex.responseBody.use { it.write(jwksBody) }
        }
        server.start()

        try {
            val baseUrl = "http://127.0.0.1:${server.address.port}"
            val iss = "$baseUrl/v1/projects/prj_custom"
            var customCalled = false
            val verifier = JwksVerifier(
                JwksVerifierOptions(
                    jwksUrl = "$baseUrl/jwks.json",
                    expectedIssuer = iss,
                    expectedAudience = "prj_custom",
                    verifyAlgorithm = { alg, jwk, _, _ ->
                        customCalled = (alg == "ML-DSA-44" && jwk.kid == "k_custom")
                        customCalled
                    },
                ),
            )
            val header = base64UrlEncode("""{"alg":"ML-DSA-44","kid":"k_custom"}""".toByteArray())
            val payload = base64UrlEncode(AnonJson.encodeToString(JsonObject.serializer(), anonPayload(iss, aud = "prj_custom")).toByteArray())
            val sig = base64UrlEncode("custom-sig".toByteArray())
            val claims = verifier.verifyAnonToken("$header.$payload.$sig")
            assertTrue(customCalled)
            assertEquals("prn_01950000", claims.sub)
        } finally {
            server.stop(0)
        }
    }

    @Test
    fun `cancelling first caller during key rotation or refreshKeys does not cancel waiting callers or poison backoff`() = runBlocking {
        val (kp1, jwk1) = generateEs256("k1")
        val (kp2, jwk2) = generateEs256("k2")

        val fetchCount = AtomicInteger(0)
        val rotationEntered = CompletableDeferred<Unit>()
        val rotationRelease = CountDownLatch(1)
        val explicitEntered = CompletableDeferred<Unit>()
        val explicitRelease = CountDownLatch(1)

        val server = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)
        server.executor = Executors.newCachedThreadPool()
        server.createContext("/jwks.json") { ex ->
            val n = fetchCount.incrementAndGet()
            val keys = when (n) {
                1 -> listOf(jwk1)
                2 -> {
                    rotationEntered.complete(Unit)
                    rotationRelease.await(5, TimeUnit.SECONDS)
                    listOf(jwk1, jwk2)
                }
                else -> {
                    explicitEntered.complete(Unit)
                    explicitRelease.await(5, TimeUnit.SECONDS)
                    listOf(jwk1, jwk2)
                }
            }
            val body = AnonJson.encodeToString(JwksDocument.serializer(), JwksDocument(keys)).toByteArray()
            ex.sendResponseHeaders(200, body.size.toLong())
            ex.responseBody.use { it.write(body) }
        }
        server.start()

        try {
            val baseUrl = "http://127.0.0.1:${server.address.port}"
            val iss = "$baseUrl/v1/projects/prj_cancel"
            val verifier = JwksVerifier(
                JwksVerifierOptions(
                    jwksUrl = "$baseUrl/jwks.json",
                    expectedIssuer = iss,
                    expectedAudience = "prj_cancel",
                    kidMissCooldownMs = 30_000L,
                    failureBackoffMs = 30_000L,
                ),
            )

            // Prime cache with k1
            verifier.refreshKeys()
            assertEquals(1, fetchCount.get())

            val tok2 = signJwt("ES256", "k2", kp2, anonPayload(iss, aud = "prj_cancel", sub = "prn_k2"))

            // First caller triggers unknown-kid rotation fetch; second caller joins; first caller is cancelled.
            val leader = async { verifier.verifyAnonToken(tok2) }
            withTimeout(5_000L) { rotationEntered.await() }

            val follower = async { verifier.verifyAnonToken(tok2) }
            delay(30)
            leader.cancelAndJoin()
            assertTrue(leader.isCancelled)

            rotationRelease.countDown()
            val followerClaims = withTimeout(5_000L) { follower.await() }
            assertEquals("prn_k2", followerClaims.sub)
            assertEquals(2, fetchCount.get())

            // Subsequent caller must also succeed (no failure backoff triggered).
            assertEquals("prn_k2", verifier.verifyAnonToken(tok2).sub)
            assertEquals(2, fetchCount.get())

            // Explicit refreshKeys(): cancelling first caller must not cancel second waiting caller.
            val refreshLeader = async { verifier.refreshKeys() }
            withTimeout(5_000L) { explicitEntered.await() }

            val refreshFollower = async { verifier.refreshKeys() }
            delay(30)
            refreshLeader.cancelAndJoin()
            assertTrue(refreshLeader.isCancelled)

            explicitRelease.countDown()
            withTimeout(5_000L) { refreshFollower.await() }
            assertEquals(3, fetchCount.get())
        } finally {
            rotationRelease.countDown()
            explicitRelease.countDown()
            server.stop(0)
        }
    }
}
