package com.anonsession

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.security.MessageDigest

class PolicyAndPowTest {

    @Test
    fun `allowed signing algorithms allowlist prevents confusion`() {
        assertEquals(listOf("ES256", "ML-DSA-44", "ML-DSA-65", "RS256"), AnonSessionPolicy.ALLOWED_SIGNING_ALGS)
        for (alg in AnonSessionPolicy.ALLOWED_SIGNING_ALGS) {
            assertTrue(AnonSessionPolicy.isAllowedSigningAlg(alg))
        }
        for (bad in listOf("", "none", "HS256", "EdDSA", "PS256", "ES384", "ML-DSA-87")) {
            assertFalse(AnonSessionPolicy.isAllowedSigningAlg(bad))
        }
    }

    @Test
    fun `validateJwtHeaderPolicy checks presence allowlist and jwk agreement`() {
        assertEquals(
            JwtHeaderPolicyResult.Rejected("missing_jwt_header"),
            AnonSessionPolicy.validateJwtHeaderPolicy(null, "k1", null),
        )
        assertEquals(
            JwtHeaderPolicyResult.Rejected("missing_jwt_header"),
            AnonSessionPolicy.validateJwtHeaderPolicy("ES256", "", null),
        )
        assertEquals(
            JwtHeaderPolicyResult.Rejected("disallowed_alg"),
            AnonSessionPolicy.validateJwtHeaderPolicy("HS256", "k1", null),
        )
        assertEquals(
            JwtHeaderPolicyResult.Rejected("alg_mismatch"),
            AnonSessionPolicy.validateJwtHeaderPolicy("ES256", "k1", "RS256"),
        )
        assertEquals(
            JwtHeaderPolicyResult.Ok,
            AnonSessionPolicy.validateJwtHeaderPolicy("ES256", "k1", "ES256"),
        )
        assertEquals(
            JwtHeaderPolicyResult.Ok,
            AnonSessionPolicy.validateJwtHeaderPolicy("ML-DSA-44", "k1", null),
        )
    }

    @Test
    fun `validateJwtClaimsPolicy enforces exp nbf iss aud sub anon and clamps negative tolerance`() {
        val base = JwtClaimsPolicyInput(
            exp = 1_000L,
            nbf = 900L,
            iss = "https://api.anonsession.com/v1/projects/prj_1",
            audMatch = true,
            sub = "prn_abc123",
            anon = true,
        )
        val cfg = JwtClaimsPolicyConfig(
            nowSec = 950L,
            clockToleranceSec = 30L,
            expectedIssuer = "https://api.anonsession.com/v1/projects/prj_1",
            requireAudience = true,
            requireAnon = true,
            requireExp = true,
        )

        assertEquals(JwtClaimsPolicyResult.Ok, AnonSessionPolicy.validateJwtClaimsPolicy(base, cfg))
        assertEquals(
            JwtClaimsPolicyResult.Rejected("missing_exp"),
            AnonSessionPolicy.validateJwtClaimsPolicy(base.copy(exp = null), cfg),
        )
        assertEquals(
            JwtClaimsPolicyResult.Ok,
            AnonSessionPolicy.validateJwtClaimsPolicy(base, cfg.copy(nowSec = 1_030L)),
        )
        assertEquals(
            JwtClaimsPolicyResult.Rejected("token_expired"),
            AnonSessionPolicy.validateJwtClaimsPolicy(base, cfg.copy(nowSec = 1_031L)),
        )
        // Negative clock tolerance clamps to 0
        assertEquals(
            JwtClaimsPolicyResult.Rejected("token_expired"),
            AnonSessionPolicy.validateJwtClaimsPolicy(base, cfg.copy(nowSec = 1_001L, clockToleranceSec = -10L)),
        )
        assertEquals(
            JwtClaimsPolicyResult.Rejected("token_not_yet_valid"),
            AnonSessionPolicy.validateJwtClaimsPolicy(base, cfg.copy(nowSec = 869L)),
        )
        assertEquals(
            JwtClaimsPolicyResult.Rejected("invalid_issuer"),
            AnonSessionPolicy.validateJwtClaimsPolicy(base.copy(iss = "https://evil.example"), cfg),
        )
        assertEquals(
            JwtClaimsPolicyResult.Rejected("invalid_audience"),
            AnonSessionPolicy.validateJwtClaimsPolicy(base.copy(audMatch = false), cfg),
        )
        assertEquals(
            JwtClaimsPolicyResult.Rejected("missing_subject"),
            AnonSessionPolicy.validateJwtClaimsPolicy(base.copy(sub = ""), cfg),
        )
        assertEquals(
            JwtClaimsPolicyResult.Rejected("not_anonymous"),
            AnonSessionPolicy.validateJwtClaimsPolicy(base.copy(anon = false), cfg),
        )
    }

    @Test
    fun `webhook timestamp replay window and refresh and pow and identity predicates`() {
        assertTrue(AnonSessionPolicy.isWebhookTimestampValid(1_000L, 1_300L, 300L))
        assertTrue(AnonSessionPolicy.isWebhookTimestampValid(1_300L, 1_000L, 300L))
        assertFalse(AnonSessionPolicy.isWebhookTimestampValid(1_000L, 1_301L, 300L))
        assertFalse(AnonSessionPolicy.isWebhookTimestampValid(0L, 1_000L, 300L))
        assertFalse(AnonSessionPolicy.isWebhookTimestampValid(1_000L, 1_000L, -1L))

        assertEquals(8, AnonSessionPolicy.leadingZeroBitsByte(0))
        assertEquals(7, AnonSessionPolicy.leadingZeroBitsByte(1))
        assertEquals(4, AnonSessionPolicy.leadingZeroBitsByte(0x0F))
        assertEquals(0, AnonSessionPolicy.leadingZeroBitsByte(0x80))
        assertEquals(20, AnonSessionPolicy.leadingZeroBits4(0, 0, 0x0F, 0xFF))
        assertEquals(32, AnonSessionPolicy.leadingZeroBits4(0, 0, 0, 0))

        assertTrue(AnonSessionPolicy.shouldRefreshAccessToken(false, 2_000L, 1_000L, 45L))
        assertTrue(AnonSessionPolicy.shouldRefreshAccessToken(true, 1_045L, 1_000L, 45L))
        assertFalse(AnonSessionPolicy.shouldRefreshAccessToken(true, 1_046L, 1_000L, 45L))
        assertFalse(AnonSessionPolicy.shouldRefreshAccessToken(true, 1_001L, 1_000L, -30L))

        assertTrue(
            AnonSessionPolicy.shouldRetryWithPow(
                AutoPowRetryContext(autoPow = true, hasTurnstileToken = false, status = 403, errorCode = "pow_required"),
            ),
        )
        assertTrue(
            AnonSessionPolicy.shouldRetryWithPow(
                AutoPowRetryContext(autoPow = true, hasTurnstileToken = false, status = 403, errorCode = "challenge_required"),
            ),
        )
        assertFalse(
            AnonSessionPolicy.shouldRetryWithPow(
                AutoPowRetryContext(autoPow = true, hasTurnstileToken = true, status = 403, errorCode = "challenge_required"),
            ),
        )
        assertFalse(
            AnonSessionPolicy.shouldRetryWithPow(
                AutoPowRetryContext(autoPow = false, hasTurnstileToken = false, status = 403, errorCode = "pow_required"),
            ),
        )

        assertEquals(SessionKind.AUTHENTICATED, AnonSessionPolicy.selectSessionKind(true, true))
        assertEquals(SessionKind.ANONYMOUS, AnonSessionPolicy.selectSessionKind(false, true))
        assertEquals(SessionKind.NONE, AnonSessionPolicy.selectSessionKind(false, false))

        assertTrue(AnonSessionPolicy.isDefinitiveRefreshAuthError(401, "refresh_token_expired"))
        assertTrue(AnonSessionPolicy.isDefinitiveRefreshAuthError(401, "refresh_token_reused"))
        assertTrue(AnonSessionPolicy.isDefinitiveRefreshAuthError(401, "principal_not_active"))
        assertFalse(AnonSessionPolicy.isDefinitiveRefreshAuthError(500, "refresh_token_expired"))
        assertFalse(AnonSessionPolicy.isDefinitiveRefreshAuthError(401, "internal_error"))

        assertEquals("a@b.com", AnonSessionPolicy.extractVerifiedEmail("a@b.com", true))
        assertNull(AnonSessionPolicy.extractVerifiedEmail("a@b.com", false))
        assertNull(AnonSessionPolicy.extractVerifiedEmail("", true))

        assertTrue(AnonSessionPolicy.isCanonicalPrincipalId("prn_019500"))
        assertFalse(AnonSessionPolicy.isCanonicalPrincipalId("prn_"))
        assertFalse(AnonSessionPolicy.isCanonicalPrincipalId("usr_123"))

        assertEquals("prn_ext", AnonSessionPolicy.resolveAuthenticatedPrincipalId("prn_ext", "prn_link", "usr_1"))
        assertEquals("prn_link", AnonSessionPolicy.resolveAuthenticatedPrincipalId("legacy_ext", "prn_link", "usr_1"))
        assertEquals("usr_1", AnonSessionPolicy.resolveAuthenticatedPrincipalId("legacy_ext", null, "usr_1"))
    }

    @Test
    fun `proof of work solves valid challenge and handles errors and cancellation`() = runBlocking {
        val challenge = "chl_test_kotlin_pow"
        val difficulty = 10
        val nonce = ProofOfWork.solveChallenge(challenge, difficulty, startNonce = 100L)
        assertTrue(nonce.toLong() >= 100L)

        val hash = MessageDigest.getInstance("SHA-256").digest("$challenge:$nonce".toByteArray(Charsets.UTF_8))
        assertTrue(ProofOfWork.countLeadingZeroBits(hash) >= difficulty)

        val badDiff = assertThrows(AnonSessionException::class.java) {
            runBlocking { ProofOfWork.solveChallenge(challenge, 0) }
        }
        assertEquals(400, badDiff.status)
        assertEquals("invalid_pow_difficulty", badDiff.code)

        val exhausted = assertThrows(AnonSessionException::class.java) {
            runBlocking { ProofOfWork.solveChallenge(challenge, 32, maxIterations = 50) }
        }
        assertEquals(500, exhausted.status)
        assertEquals("pow_exhausted", exhausted.code)

        // Cancellation test
        val job = async(Dispatchers.Default) {
            ProofOfWork.solveChallenge("chl_cancel_me", 32, maxIterations = 10_000_000)
        }
        delay(20)
        job.cancelAndJoin()
        assertTrue(job.isCancelled)
    }
}
