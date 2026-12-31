package com.anonsession

import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import kotlin.coroutines.coroutineContext
import kotlinx.serialization.DeserializationStrategy
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.longOrNull
import java.math.BigInteger
import java.net.URI
import java.net.http.HttpClient
import java.net.http.HttpRequest
import java.net.http.HttpResponse
import java.security.AlgorithmParameters
import java.security.GeneralSecurityException
import java.security.KeyFactory
import java.security.NoSuchAlgorithmException
import java.security.Provider
import java.security.Signature
import java.security.SignatureException
import java.security.spec.ECFieldFp
import java.security.spec.ECGenParameterSpec
import java.security.spec.ECParameterSpec
import java.security.spec.ECPoint
import java.security.spec.ECPublicKeySpec
import java.security.spec.RSAPublicKeySpec
import java.security.spec.X509EncodedKeySpec
import java.time.Duration
import java.util.Base64

/**
 * Single public key entry inside a JWKS document (supports RFC 7517 EC/RSA and RFC 9964 ML-DSA AKP keys).
 *
 * @property kty Key type (`"EC"`, `"RSA"`, or RFC 9964 `"AKP"` for ML-DSA).
 * @property kid Key identifier matched against the JWT header `kid`.
 * @property alg Intended signing algorithm (`"ES256"`, `"RS256"`, `"ML-DSA-44"`, `"ML-DSA-65"`).
 * @property use Intended key use (typically `"sig"`).
 * @property crv Elliptic curve name for EC keys (for example `"P-256"`).
 * @property x Base64url-encoded EC `x` coordinate.
 * @property y Base64url-encoded EC `y` coordinate.
 * @property n Base64url-encoded RSA modulus.
 * @property e Base64url-encoded RSA public exponent.
 * @property pub Base64url-encoded RFC 9964 AKP raw public key for `ML-DSA-44` (1312 bytes) or `ML-DSA-65` (1952 bytes).
 */
@Serializable
public data class JwkKey(
    val kty: String,
    val kid: String? = null,
    val alg: String? = null,
    @SerialName("use")
    val use: String? = null,
    val crv: String? = null,
    val x: String? = null,
    val y: String? = null,
    val n: String? = null,
    val e: String? = null,
    @SerialName("pub")
    val pub: String? = null,
)

/**
 * JSON Web Key Set (JWKS) response document returned by `/.well-known/jwks.json`.
 *
 * @property keys Active and retiring public keys published for the project.
 */
@Serializable
public data class JwksDocument(
    val keys: List<JwkKey> = emptyList(),
)

/**
 * Unverified JWT routing fields decoded strictly before cryptographic verification.
 *
 * Never trust returned values for authorization decisions; always verify cryptographically via [JwksVerifier].
 *
 * @property iss Unverified `iss` claim, if present.
 * @property aud Unverified `aud` claim normalized to a list, if present.
 * @property anon Unverified `anon` claim, if present.
 */
public data class UnverifiedJwtPeek(
    val iss: String? = null,
    val aud: List<String>? = null,
    val anon: Boolean? = null,
)

/**
 * Custom suspending signature verification callback for overriding or extending supported algorithms.
 */
public typealias CustomVerifyFn = suspend (
    alg: String,
    jwk: JwkKey,
    signingInput: ByteArray,
    signature: ByteArray,
) -> Boolean

/**
 * Per-call claim enforcement options for [JwksVerifier.verifyRaw] and [JwksVerifier.verify].
 *
 * @property requireAnon Require the verified JWT payload to include `anon == true`.
 * @property requireExp Require the verified JWT payload to include a numeric `exp` claim.
 * @property nowSec Optional wall-clock Unix timestamp override in seconds (primarily for deterministic tests).
 */
public data class VerifyJwtOptions(
    val requireAnon: Boolean = false,
    val requireExp: Boolean = false,
    val nowSec: Long? = null,
)

/**
 * Configuration options for [JwksVerifier].
 *
 * @property jwksUrl Project JWKS endpoint URL (`https://<host>/v1/projects/<project_id>/.well-known/jwks.json`).
 * @property expectedIssuer Optional expected `iss` claim enforced during verification.
 * @property expectedAudience Optional expected `aud` claim (typically the project ID `prj_...`).
 * @property cacheTtlMs In-memory JWKS cache lifetime in milliseconds (default: `300_000` / 5 minutes).
 * @property maxStaleMs Maximum age in milliseconds to serve cached keys if a refresh fails during an outage (default: `3_600_000` / 1 hour).
 * @property kidMissCooldownMs Minimum cooldown in milliseconds between forced refetches on unknown `kid` values (default: `30_000` / 30 seconds).
 * @property failureBackoffMs Minimum delay in milliseconds before retrying a failed upstream refresh while serving eligible stale keys (default: `30_000` / 30 seconds).
 * @property clockToleranceSec Allowed clock-skew leeway in seconds for `exp` / `nbf` checks (default: `30`).
 * @property httpClient Optional custom JDK [HttpClient] (must not have a `CookieHandler` attached).
 * @property requestTimeout Per-request HTTP timeout for JWKS fetches (default: `30` seconds).
 * @property verifyAlgorithm Optional custom signature verifier callback.
 */
public data class JwksVerifierOptions(
    val jwksUrl: String,
    val expectedIssuer: String? = null,
    val expectedAudience: String? = null,
    val cacheTtlMs: Long = 5 * 60_000L,
    val maxStaleMs: Long = 60 * 60_000L,
    val kidMissCooldownMs: Long = 30_000L,
    val failureBackoffMs: Long = 30_000L,
    val clockToleranceSec: Long = 30L,
    val httpClient: HttpClient? = null,
    val requestTimeout: Duration = DEFAULT_REQUEST_TIMEOUT,
    val verifyAlgorithm: CustomVerifyFn? = null,
)

private val ML_DSA_44_SPKI_PREFIX: ByteArray = byteArrayOf(
    0x30, 0x82.toByte(), 0x05, 0x32, 0x30, 0x0b, 0x06, 0x09,
    0x60, 0x86.toByte(), 0x48, 0x01, 0x65, 0x03, 0x04, 0x03,
    0x11, 0x03, 0x82.toByte(), 0x05, 0x21, 0x00,
)

private val ML_DSA_65_SPKI_PREFIX: ByteArray = byteArrayOf(
    0x30, 0x82.toByte(), 0x07, 0xb2.toByte(), 0x30, 0x0b, 0x06, 0x09,
    0x60, 0x86.toByte(), 0x48, 0x01, 0x65, 0x03, 0x04, 0x03,
    0x12, 0x03, 0x82.toByte(), 0x07, 0xa1.toByte(), 0x00,
)

private const val ML_DSA_44_RAW_PUB_LEN = 1312
private const val ML_DSA_65_RAW_PUB_LEN = 1952

private val P256_PARAMS: ECParameterSpec by lazy {
    val params = AlgorithmParameters.getInstance("EC")
    params.init(ECGenParameterSpec("secp256r1"))
    params.getParameterSpec(ECParameterSpec::class.java)
}

private val BOUNCY_CASTLE_PROVIDER: Provider? by lazy {
    try {
        val clazz = Class.forName("org.bouncycastle.jce.provider.BouncyCastleProvider")
        clazz.getDeclaredConstructor().newInstance() as Provider
    } catch (_: Throwable) {
        null
    }
}

/**
 * Decodes an RFC 4648 base64url string (with or without padding) into raw bytes.
 *
 * @param input Base64url-encoded ASCII string.
 * @return Decoded raw byte array.
 * @throws AnonSessionException With status `401` and code `"malformed_jwt"` when [input] is not valid base64url.
 */
public fun base64UrlDecode(input: String): ByteArray {
    val trimmed = input.trimEnd('=')
    if (trimmed.length % 4 == 1) {
        throw AnonSessionException(401, "malformed_jwt", "Invalid base64url length")
    }
    for (ch in trimmed) {
        val valid = (ch in 'A'..'Z') || (ch in 'a'..'z') || (ch in '0'..'9') || ch == '-' || ch == '_'
        if (!valid) {
            throw AnonSessionException(401, "malformed_jwt", "Invalid base64url character")
        }
    }
    return try {
        Base64.getUrlDecoder().decode(trimmed)
    } catch (e: IllegalArgumentException) {
        throw AnonSessionException(401, "malformed_jwt", "Invalid base64url encoding", cause = e)
    }
}

/**
 * Encodes raw bytes into an unpadded RFC 4648 base64url string.
 *
 * @param bytes Byte array to encode.
 * @return Unpadded base64url ASCII string.
 */
public fun base64UrlEncode(bytes: ByteArray): String =
    Base64.getUrlEncoder().withoutPadding().encodeToString(bytes)

/**
 * Decodes a compact JWT payload without verifying its signature strictly for pre-verification routing.
 *
 * Never trust returned values for authorization decisions; always verify cryptographically via [JwksVerifier].
 *
 * @param token Compact three-segment JWT string.
 * @return Minimal unverified routing fields, or `null` if [token] is not a well-formed JWT.
 */
public fun peekUnverifiedJwtClaims(token: String): UnverifiedJwtPeek? {
    val parts = token.split('.')
    if (parts.size != 3 || parts[1].isEmpty()) return null
    return try {
        val payloadJson = base64UrlDecode(parts[1]).toString(Charsets.UTF_8)
        val obj = AnonJson.parseToJsonElement(payloadJson) as? JsonObject ?: return null
        val iss = (obj["iss"] as? JsonPrimitive)?.takeIf { it.isString }?.contentOrNull
        val aud = when (val rawAud = obj["aud"]) {
            is JsonPrimitive -> if (rawAud.isString) listOf(rawAud.content) else null
            is JsonArray -> {
                val items = rawAud.mapNotNull { el ->
                    (el as? JsonPrimitive)?.takeIf { it.isString }?.content
                }
                if (items.size == rawAud.size) items else null
            }
            else -> null
        }
        val anon = (obj["anon"] as? JsonPrimitive)?.takeIf { !it.isString }?.booleanOrNull
        UnverifiedJwtPeek(iss = iss, aud = aud, anon = anon)
    } catch (_: Exception) {
        null
    }
}

/**
 * Verifies a JWS signature against a JWK for `ES256`, `RS256`, `ML-DSA-44`, or `ML-DSA-65`.
 *
 * @param alg Signing algorithm identifier from the JWT header.
 * @param jwk Matched public [JwkKey] from the project's JWKS.
 * @param signingInput ASCII bytes of `"<header_b64>.<payload_b64>"`.
 * @param signature Decoded raw signature bytes.
 * @return `true` if the cryptographic signature is valid; `false` otherwise.
 * @throws AnonSessionException With status `501` and code `"pqc_runtime_unsupported"` if verifying
 *   `ML-DSA-44` or `ML-DSA-65` on a runtime lacking both BouncyCastle and native JDK ML-DSA support.
 */
public fun verifySignatureWithKey(
    alg: String,
    jwk: JwkKey,
    signingInput: ByteArray,
    signature: ByteArray,
): Boolean = when (alg) {
    "ES256" -> verifyEs256(jwk, signingInput, signature)
    "RS256" -> verifyRs256(jwk, signingInput, signature)
    "ML-DSA-44" -> verifyMlDsa(alg, jwk, signingInput, signature, ML_DSA_44_RAW_PUB_LEN, ML_DSA_44_SPKI_PREFIX)
    "ML-DSA-65" -> verifyMlDsa(alg, jwk, signingInput, signature, ML_DSA_65_RAW_PUB_LEN, ML_DSA_65_SPKI_PREFIX)
    else -> false
}

private fun verifyEs256(jwk: JwkKey, signingInput: ByteArray, signature: ByteArray): Boolean {
    if (jwk.kty != "EC") return false
    if (jwk.crv != null && jwk.crv != "P-256") return false
    if (jwk.x.isNullOrEmpty() || jwk.y.isNullOrEmpty()) return false
    if (signature.size != 64) return false

    return try {
        val xBytes = base64UrlDecode(jwk.x)
        val yBytes = base64UrlDecode(jwk.y)
        if (xBytes.isEmpty() || xBytes.size > 32 || yBytes.isEmpty() || yBytes.size > 32) {
            return false
        }
        val x = BigInteger(1, xBytes)
        val y = BigInteger(1, yBytes)
        val curve = P256_PARAMS.curve
        val p = (curve.field as ECFieldFp).p
        if (x >= p || y >= p) return false
        val lhs = y.multiply(y).mod(p)
        val rhs = x.pow(3).add(curve.a.multiply(x)).add(curve.b).mod(p)
        if (lhs != rhs) return false

        val pubKey = KeyFactory.getInstance("EC").generatePublic(ECPublicKeySpec(ECPoint(x, y), P256_PARAMS))
        val verifier = Signature.getInstance("SHA256withECDSAinP1363Format")
        verifier.initVerify(pubKey)
        verifier.update(signingInput)
        verifier.verify(signature)
    } catch (_: Exception) {
        false
    }
}

private fun verifyRs256(jwk: JwkKey, signingInput: ByteArray, signature: ByteArray): Boolean {
    if (jwk.kty != "RSA") return false
    if (jwk.n.isNullOrEmpty() || jwk.e.isNullOrEmpty()) return false

    return try {
        val nBytes = base64UrlDecode(jwk.n)
        val eBytes = base64UrlDecode(jwk.e)
        if (nBytes.isEmpty() || eBytes.isEmpty()) return false
        val n = BigInteger(1, nBytes)
        val e = BigInteger(1, eBytes)
        if (e < BigInteger.TWO) return false

        val pubKey = KeyFactory.getInstance("RSA").generatePublic(RSAPublicKeySpec(n, e))
        val verifier = Signature.getInstance("SHA256withRSA")
        verifier.initVerify(pubKey)
        verifier.update(signingInput)
        verifier.verify(signature)
    } catch (_: Exception) {
        false
    }
}

private fun verifyMlDsa(
    alg: String,
    jwk: JwkKey,
    signingInput: ByteArray,
    signature: ByteArray,
    expectedRawPubLen: Int,
    spkiPrefix: ByteArray,
): Boolean {
    if (jwk.kty != "AKP" || jwk.pub.isNullOrEmpty()) return false
    val rawPub = try {
        base64UrlDecode(jwk.pub)
    } catch (_: Exception) {
        return false
    }
    if (rawPub.size != expectedRawPubLen) return false

    val spkiDer = ByteArray(spkiPrefix.size + rawPub.size)
    spkiPrefix.copyInto(spkiDer, destinationOffset = 0)
    rawPub.copyInto(spkiDer, destinationOffset = spkiPrefix.size)

    val bcProvider = BOUNCY_CASTLE_PROVIDER
    val (keyFactory, verifier) = try {
        if (bcProvider != null) {
            KeyFactory.getInstance("ML-DSA", bcProvider) to Signature.getInstance("ML-DSA", bcProvider)
        } else {
            KeyFactory.getInstance("ML-DSA") to Signature.getInstance("ML-DSA")
        }
    } catch (e: NoSuchAlgorithmException) {
        throw AnonSessionException(
            status = 501,
            code = "pqc_runtime_unsupported",
            message = "Runtime does not natively support $alg; include bcprov-jdk18on 1.80+, use Java 24+, or pass verifyAlgorithm",
            cause = e,
        )
    } catch (e: LinkageError) {
        throw AnonSessionException(
            status = 501,
            code = "pqc_runtime_unsupported",
            message = "Runtime does not natively support $alg; include bcprov-jdk18on 1.80+, use Java 24+, or pass verifyAlgorithm",
            cause = e,
        )
    }

    return try {
        val publicKey = keyFactory.generatePublic(X509EncodedKeySpec(spkiDer))
        verifier.initVerify(publicKey)
        verifier.update(signingInput)
        verifier.verify(signature)
    } catch (_: SignatureException) {
        false
    } catch (_: GeneralSecurityException) {
        false
    } catch (_: IllegalArgumentException) {
        false
    }
}

/**
 * Coroutine-safe, zero-hop local JWKS verifier supporting `ES256`, `RS256`, and Post-Quantum
 * FIPS 204 `ML-DSA-44` / `ML-DSA-65`.
 *
 * Caches keys in memory, coalesces concurrent JWKS refreshes via single-flight [CompletableDeferred],
 * rate-limits unknown-`kid` refetches, backs off failed upstream refreshes while serving bounded stale keys,
 * and uses strict cookie-isolated HTTP transport.
 *
 * @param options Verifier configuration options.
 */
public class JwksVerifier(
    options: JwksVerifierOptions,
) {
    private val jwksUrl: String = options.jwksUrl
    private val expectedIssuer: String? = options.expectedIssuer
    private val expectedAudience: String? = options.expectedAudience
    private val cacheTtlMs: Long = options.cacheTtlMs
    private val maxStaleMs: Long = options.maxStaleMs
    private val kidMissCooldownMs: Long = options.kidMissCooldownMs.coerceAtLeast(0L)
    private val failureBackoffMs: Long = options.failureBackoffMs.coerceAtLeast(0L)
    private val clockToleranceSec: Long = options.clockToleranceSec
    private val httpClient: HttpClient = validateIsolatedHttpClient(options.httpClient)
    private val requestTimeout: Duration = options.requestTimeout
    private val customVerify: CustomVerifyFn? = options.verifyAlgorithm
    private val sharedScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)

    private val mutex = Mutex()
    private var cachedKeys: Map<String, JwkKey> = emptyMap()
    private var cachedAtMs: Long? = null
    private var lastForcedRefreshMs: Long? = null
    private var lastFailedRefreshMs: Long? = null
    private var inflightRefresh: CompletableDeferred<Unit>? = null

    private fun monotonicMs(): Long = System.nanoTime() / 1_000_000L

    /**
     * Fetches and replaces the cached JWKS key map from `jwksUrl`, coalescing concurrent refreshes
     * into a single upstream request.
     *
     * @throws AnonSessionException With code `"jwks_fetch_failed"` when the JWKS endpoint fails or returns invalid JSON.
     * @throws CancellationException When the calling coroutine is cancelled.
     */
    public suspend fun refreshKeys() {
        val existing: CompletableDeferred<Unit>?
        val owned: CompletableDeferred<Unit>?
        mutex.withLock {
            if (inflightRefresh != null) {
                existing = inflightRefresh
                owned = null
            } else {
                coroutineContext.ensureActive()
                val created = CompletableDeferred<Unit>()
                inflightRefresh = created
                existing = null
                owned = created
            }
        }

        if (existing != null) {
            existing.await()
            return
        }

        executeRefresh(owned!!)
    }

    private fun startRefresh(flight: CompletableDeferred<Unit>) {
        sharedScope.launch {
            try {
                val fetched = fetchKeys()
                val now = monotonicMs()
                withContext(NonCancellable) {
                    mutex.withLock {
                        cachedKeys = fetched
                        cachedAtMs = now
                        lastFailedRefreshMs = null
                        if (inflightRefresh === flight) {
                            inflightRefresh = null
                        }
                    }
                }
                flight.complete(Unit)
            } catch (e: Throwable) {
                val now = monotonicMs()
                withContext(NonCancellable) {
                    mutex.withLock {
                        if (e !is CancellationException) {
                            lastFailedRefreshMs = now
                        }
                        if (inflightRefresh === flight) {
                            inflightRefresh = null
                        }
                    }
                }
                flight.completeExceptionally(e)
            }
        }
    }

    private suspend fun executeRefresh(flight: CompletableDeferred<Unit>) {
        startRefresh(flight)
        flight.await()
    }

    private suspend fun fetchKeys(): Map<String, JwkKey> {
        val uri = try {
            URI.create(jwksUrl)
        } catch (e: Exception) {
            throw AnonSessionException(500, "jwks_fetch_failed", "Invalid JWKS URL: ${e.message}", cause = e)
        }

        val request = HttpRequest.newBuilder(uri)
            .timeout(requestTimeout)
            .GET()
            .header("Accept", "application/jwk-set+json, application/json")
            .header("User-Agent", "anonsession-kotlin/$ANONSESSION_VERSION")
            .build()

        val response = try {
            httpClient.sendAsync(request, HttpResponse.BodyHandlers.ofString(Charsets.UTF_8))
                .awaitCancellable()
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            throw AnonSessionException(
                status = 503,
                code = "jwks_fetch_failed",
                message = "JWKS fetch failed: ${e.message ?: e::class.simpleName}",
                cause = e,
            )
        }

        val status = response.statusCode()
        if (status !in 200..299) {
            throw AnonSessionException(status, "jwks_fetch_failed", "JWKS fetch failed ($status)")
        }

        val doc = try {
            AnonJson.decodeFromString(JwksDocument.serializer(), response.body() ?: "")
        } catch (e: Exception) {
            throw AnonSessionException(
                status = 502,
                code = "jwks_fetch_failed",
                message = "JWKS JSON parse failed: ${e.message}",
                cause = e,
            )
        }

        return buildMap(doc.keys.size) {
            for (k in doc.keys) {
                val kid = k.kid
                if (!kid.isNullOrEmpty()) {
                    put(kid, k)
                }
            }
        }
    }

    private fun isInFailureBackoffLocked(now: Long): Boolean {
        val cachedAt = cachedAtMs ?: return false
        val lastFailed = lastFailedRefreshMs ?: return false
        if (cachedKeys.isEmpty()) return false
        val ageMs = now - cachedAt
        return ageMs <= maxStaleMs && (now - lastFailed) < failureBackoffMs
    }

    private suspend fun getKey(kid: String): JwkKey? {
        var fastHit: JwkKey? = null
        var normalExisting: CompletableDeferred<Unit>? = null
        var normalOwned: CompletableDeferred<Unit>? = null

        mutex.withLock {
            val now = monotonicMs()
            val hasKeys = cachedKeys.isNotEmpty()
            val ageMs = cachedAtMs?.let { now - it }
            val stale = ageMs == null || ageMs > cacheTtlMs
            val inFailureBackoff = isInFailureBackoffLocked(now)

            if (hasKeys && (!stale || inFailureBackoff)) {
                val hit = cachedKeys[kid]
                if (hit != null) {
                    fastHit = hit
                    return@withLock
                }
            }
            if ((!hasKeys || stale) && !inFailureBackoff) {
                val current = inflightRefresh
                if (current != null) {
                    normalExisting = current
                } else {
                    coroutineContext.ensureActive()
                    val created = CompletableDeferred<Unit>()
                    inflightRefresh = created
                    normalOwned = created
                }
            }
        }

        if (fastHit != null) return fastHit

        if (normalExisting != null || normalOwned != null) {
            try {
                if (normalExisting != null) {
                    normalExisting!!.await()
                } else {
                    executeRefresh(normalOwned!!)
                }
            } catch (e: CancellationException) {
                throw e
            } catch (e: Throwable) {
                val canServeStale = mutex.withLock {
                    val ageMs = cachedAtMs?.let { monotonicMs() - it }
                    cachedKeys.isNotEmpty() && ageMs != null && ageMs <= maxStaleMs
                }
                if (!canServeStale) {
                    throw e
                }
            }
        }

        var hitAfterNormal: JwkKey? = null
        var activeFlight: CompletableDeferred<Unit>? = null
        var ownedForced: CompletableDeferred<Unit>? = null

        mutex.withLock {
            val hit = cachedKeys[kid]
            if (hit != null) {
                hitAfterNormal = hit
                return@withLock
            }
            val current = inflightRefresh
            if (current != null) {
                activeFlight = current
            } else {
                val now = monotonicMs()
                val inFailureBackoff = isInFailureBackoffLocked(now)
                val cooldownElapsed = lastForcedRefreshMs == null || (now - lastForcedRefreshMs!!) >= kidMissCooldownMs
                if (!inFailureBackoff && cooldownElapsed) {
                    coroutineContext.ensureActive()
                    lastForcedRefreshMs = now
                    val created = CompletableDeferred<Unit>()
                    inflightRefresh = created
                    ownedForced = created
                }
            }
        }

        if (hitAfterNormal != null) return hitAfterNormal

        // Join an active refresh before applying kid-miss cooldown so concurrent callers
        // verifying a newly rotated key do not spuriously receive unknown_kid.
        if (activeFlight != null) {
            try {
                activeFlight!!.await()
            } catch (e: CancellationException) {
                throw e
            } catch (_: Throwable) {
                // Fall through to inspect cache / backoff / cooldown
            }

            var hitAfterJoin: JwkKey? = null
            var secondFlight: CompletableDeferred<Unit>? = null
            mutex.withLock {
                val hit = cachedKeys[kid]
                if (hit != null) {
                    hitAfterJoin = hit
                    return@withLock
                }
                val current = inflightRefresh
                if (current != null) {
                    secondFlight = current
                } else {
                    val now = monotonicMs()
                    val inFailureBackoff = isInFailureBackoffLocked(now)
                    val cooldownElapsed = lastForcedRefreshMs == null || (now - lastForcedRefreshMs!!) >= kidMissCooldownMs
                    if (!inFailureBackoff && cooldownElapsed) {
                        coroutineContext.ensureActive()
                        lastForcedRefreshMs = now
                        val created = CompletableDeferred<Unit>()
                        inflightRefresh = created
                        ownedForced = created
                    }
                }
            }

            if (hitAfterJoin != null) return hitAfterJoin
            if (secondFlight != null) {
                try {
                    secondFlight!!.await()
                } catch (e: CancellationException) {
                    throw e
                } catch (_: Throwable) {
                    return null
                }
                return mutex.withLock { cachedKeys[kid] }
            }
        }

        if (ownedForced != null) {
            try {
                executeRefresh(ownedForced!!)
            } catch (e: CancellationException) {
                throw e
            } catch (_: Throwable) {
                return null
            }
            return mutex.withLock { cachedKeys[kid] }
        }

        return null
    }

    /**
     * Verifies a compact JWS/JWT signature and validates header, expiry, not-before, issuer, audience,
     * subject, and optional `anon` claims, returning the decoded payload [JsonObject].
     *
     * @param token Compact three-segment JWT string (`header.payload.signature`).
     * @param options Optional per-call claim enforcement flags.
     * @return Verified and decoded JWT payload as a [JsonObject].
     * @throws AnonSessionException With status `401` on malformed JWT, disallowed algorithm, unknown `kid`,
     *   invalid signature, or claim policy failure; or `501` if PQC verification is unavailable.
     */
    public suspend fun verifyRaw(
        token: String,
        options: VerifyJwtOptions = VerifyJwtOptions(),
    ): JsonObject {
        val parts = token.split('.')
        if (parts.size != 3 || parts[0].isEmpty() || parts[1].isEmpty() || parts[2].isEmpty()) {
            throw AnonSessionException(401, "malformed_jwt", "JWT must have 3 segments")
        }

        val headerObj = try {
            AnonJson.parseToJsonElement(base64UrlDecode(parts[0]).toString(Charsets.UTF_8)) as? JsonObject
                ?: throw AnonSessionException(401, "malformed_jwt", "JWT header must be a JSON object")
        } catch (e: AnonSessionException) {
            throw e
        } catch (e: Exception) {
            throw AnonSessionException(401, "malformed_jwt", "JWT header is not valid base64url JSON", cause = e)
        }

        val headerAlg = (headerObj["alg"] as? JsonPrimitive)?.takeIf { it.isString }?.content
        val headerKid = (headerObj["kid"] as? JsonPrimitive)?.takeIf { it.isString }?.content

        when (val preCheck = AnonSessionPolicy.validateJwtHeaderPolicy(headerAlg, headerKid, null)) {
            is JwtHeaderPolicyResult.Rejected -> throw AnonSessionException(
                status = 401,
                code = preCheck.code,
                message = "Invalid JWT header (${preCheck.code})",
            )
            JwtHeaderPolicyResult.Ok -> Unit
        }

        val alg = headerAlg!!
        val kid = headerKid!!
        val jwk = getKey(kid) ?: throw AnonSessionException(401, "unknown_kid", "Unknown signing key: $kid")

        when (val jwkCheck = AnonSessionPolicy.validateJwtHeaderPolicy(alg, kid, jwk.alg)) {
            is JwtHeaderPolicyResult.Rejected -> throw AnonSessionException(
                status = 401,
                code = jwkCheck.code,
                message = "JWT alg does not match JWK alg",
            )
            JwtHeaderPolicyResult.Ok -> Unit
        }

        val signature = base64UrlDecode(parts[2])
        val signingInput = "${parts[0]}.${parts[1]}".toByteArray(Charsets.US_ASCII)
        val valid = if (customVerify != null) {
            customVerify.invoke(alg, jwk, signingInput, signature)
        } else {
            verifySignatureWithKey(alg, jwk, signingInput, signature)
        }

        if (!valid) {
            throw AnonSessionException(401, "invalid_signature", "JWT signature verification failed")
        }

        val payloadObj = try {
            AnonJson.parseToJsonElement(base64UrlDecode(parts[1]).toString(Charsets.UTF_8)) as? JsonObject
                ?: throw AnonSessionException(401, "malformed_jwt", "JWT payload must be a JSON object")
        } catch (e: AnonSessionException) {
            throw e
        } catch (e: Exception) {
            throw AnonSessionException(401, "malformed_jwt", "JWT payload is not valid base64url JSON", cause = e)
        }

        val audMatch = if (expectedAudience != null) {
            when (val rawAud = payloadObj["aud"]) {
                is JsonPrimitive -> rawAud.isString && rawAud.content == expectedAudience
                is JsonArray -> rawAud.any { el ->
                    el is JsonPrimitive && el.isString && el.content == expectedAudience
                }
                else -> false
            }
        } else {
            true
        }

        val exp = (payloadObj["exp"] as? JsonPrimitive)?.takeIf { !it.isString }?.longOrNull
        val nbf = (payloadObj["nbf"] as? JsonPrimitive)?.takeIf { !it.isString }?.longOrNull
        val iss = (payloadObj["iss"] as? JsonPrimitive)?.takeIf { it.isString }?.content
        val sub = (payloadObj["sub"] as? JsonPrimitive)?.takeIf { it.isString }?.content
        val anon = (payloadObj["anon"] as? JsonPrimitive)?.takeIf { !it.isString }?.booleanOrNull

        val nowSec = options.nowSec ?: (System.currentTimeMillis() / 1000L)
        val claimsCheck = AnonSessionPolicy.validateJwtClaimsPolicy(
            claims = JwtClaimsPolicyInput(
                exp = exp,
                nbf = nbf,
                iss = iss,
                audMatch = audMatch,
                sub = sub,
                anon = anon,
            ),
            config = JwtClaimsPolicyConfig(
                nowSec = nowSec,
                clockToleranceSec = clockToleranceSec,
                expectedIssuer = expectedIssuer,
                requireAudience = expectedAudience != null,
                requireAnon = options.requireAnon,
                requireExp = options.requireExp,
            ),
        )

        if (claimsCheck is JwtClaimsPolicyResult.Rejected) {
            throw AnonSessionException(
                status = 401,
                code = claimsCheck.code,
                message = "JWT claim validation failed (${claimsCheck.code})",
            )
        }

        return payloadObj
    }

    /**
     * Verifies a compact JWT and decodes its validated payload using [deserializer].
     *
     * @param T Target claims type.
     * @param token Compact three-segment JWT string.
     * @param deserializer Kotlinx serialization strategy for [T].
     * @param options Optional per-call claim enforcement flags.
     * @return Verified and deserialized claims object.
     * @throws AnonSessionException When verification or claims deserialization fails.
     */
    public suspend fun <T> verify(
        token: String,
        deserializer: DeserializationStrategy<T>,
        options: VerifyJwtOptions = VerifyJwtOptions(),
    ): T {
        val raw = verifyRaw(token, options)
        return try {
            AnonJson.decodeFromJsonElement(deserializer, raw)
        } catch (e: Exception) {
            throw AnonSessionException(401, "malformed_jwt", "JWT claims decode failed: ${e.message}", cause = e)
        }
    }

    /**
     * Verifies an AnonSession anonymous access JWT (enforcing `anon == true` and numeric `exp`)
     * and returns strongly typed [AnonJwtClaims].
     *
     * @param token Compact anonymous Bearer JWT string.
     * @param nowSec Optional wall-clock Unix timestamp override in seconds (primarily for deterministic tests).
     * @return Verified [AnonJwtClaims].
     * @throws AnonSessionException When verification or anonymous claim validation fails.
     */
    public suspend fun verifyAnonToken(token: String, nowSec: Long? = null): AnonJwtClaims {
        val raw = verifyRaw(
            token = token,
            options = VerifyJwtOptions(requireAnon = true, requireExp = true, nowSec = nowSec),
        )
        return try {
            AnonJson.decodeFromJsonElement(AnonJwtClaims.serializer(), raw)
        } catch (e: Exception) {
            throw AnonSessionException(401, "malformed_jwt", "Anonymous JWT claims decode failed: ${e.message}", cause = e)
        }
    }
}
