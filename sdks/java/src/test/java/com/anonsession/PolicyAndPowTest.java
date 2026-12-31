package com.anonsession;

import static org.junit.jupiter.api.Assertions.*;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.concurrent.atomic.AtomicBoolean;
import org.junit.jupiter.api.Test;

class PolicyAndPowTest {

    @Test
    void versionConstantMatchesRelease() {
        assertEquals("0.3.2", AnonSessionVersion.VERSION);
    }

    @Test
    void signingAlgAllowlistAndHeaderPolicy() {
        assertTrue(AnonSessionPolicy.isAllowedSigningAlg("ES256"));
        assertTrue(AnonSessionPolicy.isAllowedSigningAlg("RS256"));
        assertTrue(AnonSessionPolicy.isAllowedSigningAlg("ML-DSA-44"));
        assertTrue(AnonSessionPolicy.isAllowedSigningAlg("ML-DSA-65"));
        assertFalse(AnonSessionPolicy.isAllowedSigningAlg("HS256"));
        assertFalse(AnonSessionPolicy.isAllowedSigningAlg("none"));
        assertFalse(AnonSessionPolicy.isAllowedSigningAlg("EdDSA"));
        assertFalse(AnonSessionPolicy.isAllowedSigningAlg(""));
        assertFalse(AnonSessionPolicy.isAllowedSigningAlg(null));

        assertEquals("missing_jwt_header",
                AnonSessionPolicy.validateJwtHeaderPolicy(null, "k1", null).code());
        assertEquals("missing_jwt_header",
                AnonSessionPolicy.validateJwtHeaderPolicy("ES256", "", null).code());
        assertEquals("disallowed_alg",
                AnonSessionPolicy.validateJwtHeaderPolicy("HS256", "k1", null).code());
        assertEquals("alg_mismatch",
                AnonSessionPolicy.validateJwtHeaderPolicy("ES256", "k1", "RS256").code());
        assertTrue(AnonSessionPolicy.validateJwtHeaderPolicy("ML-DSA-44", "k1", "ML-DSA-44").ok());
        assertTrue(AnonSessionPolicy.validateJwtHeaderPolicy("ES256", "k1", null).ok());
    }

    @Test
    void claimsPolicyChecksAllRules() {
        var cfg = new AnonSessionPolicy.JwtClaimsPolicyConfig(
                1000L, 30L, "https://api.example/v1/projects/prj_1", true, true, true);

        assertEquals("missing_exp", AnonSessionPolicy.validateJwtClaimsPolicy(
                new AnonSessionPolicy.JwtClaimsPolicyInput(null, null, "https://api.example/v1/projects/prj_1", true, "prn_1", true),
                cfg).code());
        assertEquals("token_expired", AnonSessionPolicy.validateJwtClaimsPolicy(
                new AnonSessionPolicy.JwtClaimsPolicyInput(969L, null, "https://api.example/v1/projects/prj_1", true, "prn_1", true),
                cfg).code());
        assertTrue(AnonSessionPolicy.validateJwtClaimsPolicy(
                new AnonSessionPolicy.JwtClaimsPolicyInput(970L, null, "https://api.example/v1/projects/prj_1", true, "prn_1", true),
                cfg).ok());
        assertEquals("token_not_yet_valid", AnonSessionPolicy.validateJwtClaimsPolicy(
                new AnonSessionPolicy.JwtClaimsPolicyInput(2000L, 1031L, "https://api.example/v1/projects/prj_1", true, "prn_1", true),
                cfg).code());
        assertEquals("invalid_issuer", AnonSessionPolicy.validateJwtClaimsPolicy(
                new AnonSessionPolicy.JwtClaimsPolicyInput(2000L, null, "https://other", true, "prn_1", true),
                cfg).code());
        assertEquals("invalid_audience", AnonSessionPolicy.validateJwtClaimsPolicy(
                new AnonSessionPolicy.JwtClaimsPolicyInput(2000L, null, "https://api.example/v1/projects/prj_1", false, "prn_1", true),
                cfg).code());
        assertEquals("missing_subject", AnonSessionPolicy.validateJwtClaimsPolicy(
                new AnonSessionPolicy.JwtClaimsPolicyInput(2000L, null, "https://api.example/v1/projects/prj_1", true, "", true),
                cfg).code());
        assertEquals("not_anonymous", AnonSessionPolicy.validateJwtClaimsPolicy(
                new AnonSessionPolicy.JwtClaimsPolicyInput(2000L, null, "https://api.example/v1/projects/prj_1", true, "prn_1", false),
                cfg).code());
    }

    @Test
    void webhookRefreshPowSessionAndPrincipalPredicates() {
        assertTrue(AnonSessionPolicy.isWebhookTimestampValid(1000L, 1300L, 300L));
        assertTrue(AnonSessionPolicy.isWebhookTimestampValid(1300L, 1000L, 300L));
        assertFalse(AnonSessionPolicy.isWebhookTimestampValid(699L, 1000L, 300L));
        assertFalse(AnonSessionPolicy.isWebhookTimestampValid(0L, 100L, 300L));
        assertFalse(AnonSessionPolicy.isWebhookTimestampValid(100L, 100L, -1L));

        assertEquals(8, AnonSessionPolicy.leadingZeroBitsByte(0));
        assertEquals(7, AnonSessionPolicy.leadingZeroBitsByte(1));
        assertEquals(1, AnonSessionPolicy.leadingZeroBitsByte(0x7F));
        assertEquals(0, AnonSessionPolicy.leadingZeroBitsByte(0x80));
        assertEquals(20, AnonSessionPolicy.leadingZeroBits4(0, 0, 0x0F, 0xFF));
        assertEquals(32, AnonSessionPolicy.leadingZeroBits4(0, 0, 0, 0));

        assertTrue(AnonSessionPolicy.shouldRefreshAccessToken(false, 9999L, 1000L, 45L));
        assertTrue(AnonSessionPolicy.shouldRefreshAccessToken(true, 1045L, 1000L, 45L));
        assertFalse(AnonSessionPolicy.shouldRefreshAccessToken(true, 1046L, 1000L, 45L));

        assertTrue(AnonSessionPolicy.shouldRetryWithPow(
                new AnonSessionPolicy.AutoPowRetryContext(true, false, 403, "pow_required")));
        assertTrue(AnonSessionPolicy.shouldRetryWithPow(
                new AnonSessionPolicy.AutoPowRetryContext(true, false, 403, "challenge_required")));
        assertFalse(AnonSessionPolicy.shouldRetryWithPow(
                new AnonSessionPolicy.AutoPowRetryContext(true, true, 403, "challenge_required")));
        assertFalse(AnonSessionPolicy.shouldRetryWithPow(
                new AnonSessionPolicy.AutoPowRetryContext(false, false, 403, "pow_required")));

        assertEquals(SessionKind.AUTHENTICATED, AnonSessionPolicy.selectSessionKind(true, true));
        assertEquals(SessionKind.ANONYMOUS, AnonSessionPolicy.selectSessionKind(false, true));
        assertEquals(SessionKind.NONE, AnonSessionPolicy.selectSessionKind(false, false));

        assertTrue(AnonSessionPolicy.isDefinitiveRefreshAuthError(401, "refresh_token_expired"));
        assertTrue(AnonSessionPolicy.isDefinitiveRefreshAuthError(401, "refresh_token_reused"));
        assertFalse(AnonSessionPolicy.isDefinitiveRefreshAuthError(503, "refresh_token_expired"));
        assertFalse(AnonSessionPolicy.isDefinitiveRefreshAuthError(401, "other_error"));

        assertTrue(AnonSessionPolicy.canSendVerifiedEmail("a@b.com", true));
        assertFalse(AnonSessionPolicy.canSendVerifiedEmail("a@b.com", false));
        assertEquals("a@b.com", AnonSessionPolicy.extractVerifiedEmail("a@b.com", true));
        assertNull(AnonSessionPolicy.extractVerifiedEmail("a@b.com", false));

        assertTrue(AnonSessionPolicy.isCanonicalPrincipalId("prn_abc123"));
        assertFalse(AnonSessionPolicy.isCanonicalPrincipalId("prn_"));
        assertFalse(AnonSessionPolicy.isCanonicalPrincipalId("usr_abc123"));
        assertEquals("prn_ext", AnonSessionPolicy.resolveAuthenticatedPrincipalId("prn_ext", "prn_link", "usr_1"));
        assertEquals("prn_link", AnonSessionPolicy.resolveAuthenticatedPrincipalId("legacy_ext", "prn_link", "usr_1"));
        assertEquals("usr_1", AnonSessionPolicy.resolveAuthenticatedPrincipalId("legacy_ext", null, "usr_1"));
    }

    @Test
    void proofOfWorkSolvesAndValidatesInputs() throws Exception {
        String challenge = "test-challenge-java-sdk";
        String nonce = ProofOfWork.solveChallenge(challenge, 10);
        MessageDigest sha = MessageDigest.getInstance("SHA-256");
        byte[] digest = sha.digest((challenge + ":" + nonce).getBytes(StandardCharsets.UTF_8));
        assertTrue(ProofOfWork.countLeadingZeroBits(digest) >= 10);

        String offsetNonce = ProofOfWork.solveChallenge(challenge, 8, 100_000L, 5000L);
        assertTrue(Long.parseLong(offsetNonce) >= 5000L);

        AnonSessionException badDiff = assertThrows(
                AnonSessionException.class,
                () -> ProofOfWork.solveChallenge(challenge, 0));
        assertEquals("invalid_pow_difficulty", badDiff.getCode());

        AnonSessionException exhausted = assertThrows(
                AnonSessionException.class,
                () -> ProofOfWork.solveChallenge(challenge, 32, 10L, 0L));
        assertEquals("pow_exhausted", exhausted.getCode());

        AtomicBoolean cancelled = new AtomicBoolean(true);
        AnonSessionException aborted = assertThrows(
                AnonSessionException.class,
                () -> ProofOfWork.solveChallenge(challenge, 20, 100_000L, 0L, cancelled::get));
        assertEquals("pow_aborted", aborted.getCode());
    }
}
