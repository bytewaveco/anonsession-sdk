package com.anonsession;

import com.fasterxml.jackson.databind.JsonNode;
import java.io.IOException;
import java.math.BigInteger;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.security.AlgorithmParameters;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.ECFieldFp;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.ECParameterSpec;
import java.security.spec.ECPoint;
import java.security.spec.ECPublicKeySpec;
import java.security.spec.EllipticCurve;
import java.security.spec.RSAPublicKeySpec;
import java.time.Clock;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionException;

/**
 * Zero-hop local JWKS verifier supporting {@code ES256}, {@code RS256}, and pure-Java Post-Quantum
 * FIPS 204 {@code ML-DSA-44} / {@code ML-DSA-65}.
 *
 * <p>Caches keys in memory, coalesces concurrent refreshes via a single-flight
 * {@link CompletableFuture}, joins active refreshes on concurrent unknown-{@code kid} misses,
 * backs off failed refreshes while serving eligible stale keys, and is safe for concurrent use.
 */
public final class JwksVerifier {

    /**
     * Default in-memory JWKS cache lifetime ({@code 5 minutes}).
     */
    public static final long DEFAULT_CACHE_TTL_MS = 5 * 60_000L;

    /**
     * Default maximum stale age during upstream JWKS outages ({@code 1 hour}).
     */
    public static final long DEFAULT_MAX_STALE_MS = 60 * 60_000L;

    /**
     * Default minimum cooldown between forced refetches on unknown {@code kid} values ({@code 30 seconds}).
     */
    public static final long DEFAULT_KID_MISS_COOLDOWN_MS = 30_000L;

    /**
     * Default minimum delay before retrying a failed upstream refresh while serving eligible stale
     * keys ({@code 30 seconds}).
     */
    public static final long DEFAULT_FAILURE_BACKOFF_MS = 30_000L;

    /**
     * Default allowed clock-skew tolerance in seconds for {@code exp} / {@code nbf} checks ({@code 30}).
     */
    public static final long DEFAULT_CLOCK_TOLERANCE_SECONDS = 30L;

    private static final ECParameterSpec P256_SPEC = initP256Spec();

    private final String jwksUrl;
    private final String expectedIssuer;
    private final String expectedAudience;
    private final long cacheTtlMs;
    private final long maxStaleMs;
    private final long kidMissCooldownMs;
    private final long failureBackoffMs;
    private final long clockToleranceSeconds;
    private final HttpClient httpClient;
    private final Duration requestTimeout;
    private final AlgorithmVerifier customVerify;
    private final Clock clock;

    private final Object lock = new Object();
    private Map<String, JwkKey> cachedKeys = Collections.emptyMap();
    private Long cachedAtMs = null;
    private Long lastForcedRefreshMs = null;
    private Long lastFailedRefreshMs = null;
    private CompletableFuture<Void> inflightRefresh = null;

    private JwksVerifier(Builder builder) {
        this.jwksUrl = Objects.requireNonNull(builder.jwksUrl, "jwksUrl");
        this.expectedIssuer = builder.expectedIssuer;
        this.expectedAudience = builder.expectedAudience;
        this.cacheTtlMs = builder.cacheTtlMs;
        this.maxStaleMs = builder.maxStaleMs;
        this.kidMissCooldownMs = builder.kidMissCooldownMs;
        this.failureBackoffMs = builder.failureBackoffMs;
        this.clockToleranceSeconds = builder.clockToleranceSeconds;
        this.httpClient = AnonHttpClient.resolveHttpClient(builder.httpClient, false);
        this.requestTimeout = builder.requestTimeout;
        this.customVerify = builder.verifyAlgorithm;
        this.clock = builder.clock;
    }

    /**
     * Creates a new {@link Builder} for {@link JwksVerifier}.
     *
     * @param jwksUrl project JWKS endpoint URL ({@code https://<host>/v1/projects/<project_id>/.well-known/jwks.json}).
     * @return new builder instance.
     */
    public static Builder builder(String jwksUrl) {
        return new Builder(jwksUrl);
    }

    /**
     * Per-call claim enforcement options for {@link #verify}.
     *
     * @param requireAnon require the verified JWT payload to include {@code anon == true}.
     * @param requireExp require the verified JWT payload to include a finite numeric {@code exp} claim.
     * @param nowSeconds optional Unix timestamp override in seconds for deterministic tests, or {@code null}.
     */
    public record VerifyOptions(boolean requireAnon, boolean requireExp, Long nowSeconds) {

        /**
         * Default verification options without {@code anon} or {@code exp} requirement overrides.
         */
        public static final VerifyOptions DEFAULT = new VerifyOptions(false, false, null);

        /**
         * Verification options enforcing {@code anon == true} and a finite {@code exp} claim.
         */
        public static final VerifyOptions ANONYMOUS = new VerifyOptions(true, true, null);
    }

    /**
     * Builder for {@link JwksVerifier}.
     */
    public static final class Builder {
        private final String jwksUrl;
        private String expectedIssuer;
        private String expectedAudience;
        private long cacheTtlMs = DEFAULT_CACHE_TTL_MS;
        private long maxStaleMs = DEFAULT_MAX_STALE_MS;
        private long kidMissCooldownMs = DEFAULT_KID_MISS_COOLDOWN_MS;
        private long failureBackoffMs = DEFAULT_FAILURE_BACKOFF_MS;
        private long clockToleranceSeconds = DEFAULT_CLOCK_TOLERANCE_SECONDS;
        private HttpClient httpClient;
        private Duration requestTimeout = AnonHttpClient.DEFAULT_REQUEST_TIMEOUT;
        private AlgorithmVerifier verifyAlgorithm;
        private Clock clock = Clock.systemUTC();

        private Builder(String jwksUrl) {
            this.jwksUrl = Objects.requireNonNull(jwksUrl, "jwksUrl");
        }

        /**
         * Sets the required JWT {@code iss} claim value.
         *
         * @param expectedIssuer expected issuer URL, or {@code null}.
         * @return this builder.
         */
        public Builder expectedIssuer(String expectedIssuer) {
            this.expectedIssuer = expectedIssuer;
            return this;
        }

        /**
         * Sets the required JWT {@code aud} claim value (typically {@code prj_...}).
         *
         * @param expectedAudience expected audience, or {@code null}.
         * @return this builder.
         */
        public Builder expectedAudience(String expectedAudience) {
            this.expectedAudience = expectedAudience;
            return this;
        }

        /**
         * Sets the in-memory JWKS cache lifetime in milliseconds (default {@value #DEFAULT_CACHE_TTL_MS}).
         *
         * @param cacheTtlMs cache TTL in milliseconds (must be {@code >= 0}).
         * @return this builder.
         */
        public Builder cacheTtlMs(long cacheTtlMs) {
            if (cacheTtlMs < 0L) {
                throw new IllegalArgumentException("cacheTtlMs must be >= 0");
            }
            this.cacheTtlMs = cacheTtlMs;
            return this;
        }

        /**
         * Sets the maximum stale age in milliseconds during upstream outages (default {@value #DEFAULT_MAX_STALE_MS}).
         *
         * @param maxStaleMs maximum stale age in milliseconds (must be {@code >= 0}).
         * @return this builder.
         */
        public Builder maxStaleMs(long maxStaleMs) {
            if (maxStaleMs < 0L) {
                throw new IllegalArgumentException("maxStaleMs must be >= 0");
            }
            this.maxStaleMs = maxStaleMs;
            return this;
        }

        /**
         * Sets the minimum cooldown in milliseconds between forced unknown-{@code kid} refetches
         * (default {@value #DEFAULT_KID_MISS_COOLDOWN_MS}; set to {@code 0} to disable cooldown).
         *
         * @param kidMissCooldownMs cooldown in milliseconds (must be {@code >= 0}).
         * @return this builder.
         */
        public Builder kidMissCooldownMs(long kidMissCooldownMs) {
            if (kidMissCooldownMs < 0L) {
                throw new IllegalArgumentException("kidMissCooldownMs must be >= 0");
            }
            this.kidMissCooldownMs = kidMissCooldownMs;
            return this;
        }

        /**
         * Sets the minimum delay in milliseconds before retrying a failed upstream refresh while
         * serving eligible stale keys (default {@value #DEFAULT_FAILURE_BACKOFF_MS}).
         *
         * @param failureBackoffMs failure backoff in milliseconds (must be {@code >= 0}).
         * @return this builder.
         */
        public Builder failureBackoffMs(long failureBackoffMs) {
            if (failureBackoffMs < 0L) {
                throw new IllegalArgumentException("failureBackoffMs must be >= 0");
            }
            this.failureBackoffMs = failureBackoffMs;
            return this;
        }

        /**
         * Sets the allowed clock-skew tolerance in seconds for {@code exp}/{@code nbf} validation
         * (default {@value #DEFAULT_CLOCK_TOLERANCE_SECONDS}).
         *
         * @param clockToleranceSeconds clock tolerance in seconds.
         * @return this builder.
         */
        public Builder clockToleranceSeconds(long clockToleranceSeconds) {
            this.clockToleranceSeconds = clockToleranceSeconds;
            return this;
        }

        /**
         * Sets an optional custom {@link HttpClient} (must not have a {@link java.net.CookieHandler} attached).
         *
         * @param httpClient isolated {@link HttpClient}, or {@code null}.
         * @return this builder.
         */
        public Builder httpClient(HttpClient httpClient) {
            this.httpClient = httpClient;
            return this;
        }

        /**
         * Sets the per-request timeout for JWKS fetches (default {@code 30s}).
         *
         * @param requestTimeout per-request timeout duration.
         * @return this builder.
         */
        public Builder requestTimeout(Duration requestTimeout) {
            this.requestTimeout = Objects.requireNonNull(requestTimeout, "requestTimeout");
            return this;
        }

        /**
         * Sets an optional custom signature verifier callback overriding built-in verification.
         *
         * @param verifyAlgorithm custom {@link AlgorithmVerifier}, or {@code null}.
         * @return this builder.
         */
        public Builder verifyAlgorithm(AlgorithmVerifier verifyAlgorithm) {
            this.verifyAlgorithm = verifyAlgorithm;
            return this;
        }

        /**
         * Sets a custom {@link Clock} for deterministic time-based testing.
         *
         * @param clock clock instance.
         * @return this builder.
         */
        public Builder clock(Clock clock) {
            this.clock = Objects.requireNonNull(clock, "clock");
            return this;
        }

        /**
         * Builds the configured {@link JwksVerifier}.
         *
         * @return configured {@link JwksVerifier}.
         */
        public JwksVerifier build() {
            return new JwksVerifier(this);
        }
    }

    /**
     * Decodes an RFC 4648 base64url string (with or without padding) into raw bytes.
     *
     * @param input base64url-encoded string.
     * @return decoded byte array.
     * @throws AnonSessionException with status {@code 401} and code {@code "malformed_jwt"} on invalid encoding.
     */
    public static byte[] base64UrlDecode(String input) {
        if (input == null) {
            throw new AnonSessionException(401, "malformed_jwt", "Invalid base64url encoding");
        }
        String trimmed = input;
        while (trimmed.endsWith("=")) {
            trimmed = trimmed.substring(0, trimmed.length() - 1);
        }
        try {
            return Base64.getUrlDecoder().decode(trimmed);
        } catch (IllegalArgumentException e) {
            throw new AnonSessionException(401, "malformed_jwt", "Invalid base64url encoding", e);
        }
    }

    /**
     * Encodes raw bytes into an unpadded RFC 4648 base64url string.
     *
     * @param bytes byte array to encode.
     * @return unpadded base64url string.
     */
    public static String base64UrlEncode(byte[] bytes) {
        Objects.requireNonNull(bytes, "bytes");
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    /**
     * Decodes a compact JWT's payload without verifying its signature strictly for pre-verification
     * routing. Never trust returned values for authorization decisions.
     *
     * @param token compact three-segment JWT string.
     * @return minimal unverified routing fields, or {@code null} if {@code token} is malformed.
     */
    public static UnverifiedJwtPeek peekUnverifiedJwtClaims(String token) {
        if (token == null || token.isEmpty()) {
            return null;
        }
        String[] parts = token.split("\\.", -1);
        if (parts.length != 3 || parts[1].isEmpty()) {
            return null;
        }
        try {
            byte[] payloadBytes = base64UrlDecode(parts[1]);
            JsonNode root = JsonSupport.MAPPER.readTree(payloadBytes);
            if (root == null || !root.isObject()) {
                return null;
            }
            String iss = root.has("iss") && root.get("iss").isTextual() ? root.get("iss").asText() : null;
            List<String> aud = Collections.emptyList();
            JsonNode audNode = root.get("aud");
            if (audNode != null) {
                if (audNode.isTextual()) {
                    aud = List.of(audNode.asText());
                } else if (audNode.isArray()) {
                    List<String> list = new ArrayList<>();
                    boolean allStrings = true;
                    for (JsonNode item : audNode) {
                        if (!item.isTextual()) {
                            allStrings = false;
                            break;
                        }
                        list.add(item.asText());
                    }
                    if (allStrings) {
                        aud = list;
                    }
                }
            }
            Boolean anon = root.has("anon") && root.get("anon").isBoolean()
                    ? root.get("anon").asBoolean()
                    : null;
            return new UnverifiedJwtPeek(iss, aud, anon);
        } catch (Exception ignored) {
            return null;
        }
    }

    /**
     * Verifies a JWS signature against a {@link JwkKey} for {@code ES256}, {@code RS256},
     * {@code ML-DSA-44}, or {@code ML-DSA-65}.
     *
     * @param alg JWS algorithm identifier.
     * @param jwk matched public JWK entry.
     * @param signingInput UTF-8 bytes of {@code "<header>.<payload>"}.
     * @param signature raw decoded signature bytes.
     * @return {@code true} if the signature is valid.
     * @throws AnonSessionException with status {@code 501} and code {@code "pqc_runtime_unsupported"} if ML-DSA is requested without Bouncy Castle on the classpath.
     */
    public static boolean verifySignatureWithKey(
            String alg,
            JwkKey jwk,
            byte[] signingInput,
            byte[] signature) {
        if (alg == null || jwk == null || signingInput == null || signature == null) {
            return false;
        }
        return switch (alg) {
            case "ES256" -> verifyEs256(jwk, signingInput, signature);
            case "RS256" -> verifyRs256(jwk, signingInput, signature);
            case "ML-DSA-44", "ML-DSA-65" -> verifyMlDsa(alg, jwk, signingInput, signature);
            default -> false;
        };
    }

    private static boolean verifyEs256(JwkKey jwk, byte[] signingInput, byte[] signature) {
        if (jwk.x() == null || jwk.x().isEmpty()
                || jwk.y() == null || jwk.y().isEmpty()
                || signature.length != 64) {
            return false;
        }
        if (jwk.kty() != null && !"EC".equals(jwk.kty())) {
            return false;
        }
        if (jwk.crv() != null && !"P-256".equals(jwk.crv())) {
            return false;
        }
        byte[] xBytes;
        byte[] yBytes;
        try {
            xBytes = base64UrlDecode(jwk.x());
            yBytes = base64UrlDecode(jwk.y());
        } catch (AnonSessionException e) {
            return false;
        }
        if (xBytes.length == 0 || xBytes.length > 32 || yBytes.length == 0 || yBytes.length > 32) {
            return false;
        }

        BigInteger x = new BigInteger(1, xBytes);
        BigInteger y = new BigInteger(1, yBytes);
        if (!isPointOnP256Curve(x, y)) {
            return false;
        }

        try {
            ECPoint point = new ECPoint(x, y);
            ECPublicKeySpec keySpec = new ECPublicKeySpec(point, P256_SPEC);
            PublicKey publicKey = KeyFactory.getInstance("EC").generatePublic(keySpec);
            Signature verifier = Signature.getInstance("SHA256withECDSAinP1363Format");
            verifier.initVerify(publicKey);
            verifier.update(signingInput);
            return verifier.verify(signature);
        } catch (GeneralSecurityException | IllegalArgumentException e) {
            return false;
        }
    }

    private static boolean verifyRs256(JwkKey jwk, byte[] signingInput, byte[] signature) {
        if (jwk.n() == null || jwk.n().isEmpty()
                || jwk.e() == null || jwk.e().isEmpty()
                || signature.length == 0) {
            return false;
        }
        if (jwk.kty() != null && !"RSA".equals(jwk.kty())) {
            return false;
        }
        byte[] nBytes;
        byte[] eBytes;
        try {
            nBytes = base64UrlDecode(jwk.n());
            eBytes = base64UrlDecode(jwk.e());
        } catch (AnonSessionException e) {
            return false;
        }
        if (nBytes.length == 0 || eBytes.length == 0) {
            return false;
        }

        BigInteger n = new BigInteger(1, nBytes);
        BigInteger e = new BigInteger(1, eBytes);
        if (e.compareTo(BigInteger.TWO) < 0 || n.signum() <= 0) {
            return false;
        }

        try {
            PublicKey publicKey = KeyFactory.getInstance("RSA").generatePublic(new RSAPublicKeySpec(n, e));
            Signature verifier = Signature.getInstance("SHA256withRSA");
            verifier.initVerify(publicKey);
            verifier.update(signingInput);
            return verifier.verify(signature);
        } catch (GeneralSecurityException | IllegalArgumentException ex) {
            return false;
        }
    }

    private static boolean verifyMlDsa(String alg, JwkKey jwk, byte[] signingInput, byte[] signature) {
        if (jwk.pub() == null || jwk.pub().isEmpty()) {
            return false;
        }
        if (jwk.kty() != null && !"AKP".equals(jwk.kty())) {
            return false;
        }
        byte[] rawPub;
        try {
            rawPub = base64UrlDecode(jwk.pub());
        } catch (AnonSessionException e) {
            return false;
        }
        try {
            return MlDsaSupport.verify(alg, rawPub, signingInput, signature);
        } catch (LinkageError err) {
            throw new AnonSessionException(
                    501,
                    "pqc_runtime_unsupported",
                    "Bouncy Castle (bcprov-jdk18on) is required to verify " + alg
                            + " tokens, or supply a custom AlgorithmVerifier",
                    err);
        }
    }

    private static ECParameterSpec initP256Spec() {
        try {
            AlgorithmParameters params = AlgorithmParameters.getInstance("EC");
            params.init(new ECGenParameterSpec("secp256r1"));
            return params.getParameterSpec(ECParameterSpec.class);
        } catch (GeneralSecurityException e) {
            throw new ExceptionInInitializerError(e);
        }
    }

    private static boolean isPointOnP256Curve(BigInteger x, BigInteger y) {
        EllipticCurve curve = P256_SPEC.getCurve();
        BigInteger p = ((ECFieldFp) curve.getField()).getP();
        if (x.signum() < 0 || x.compareTo(p) >= 0 || y.signum() < 0 || y.compareTo(p) >= 0) {
            return false;
        }
        BigInteger lhs = y.multiply(y).mod(p);
        BigInteger rhs = x.pow(3)
                .add(curve.getA().multiply(x))
                .add(curve.getB())
                .mod(p);
        return lhs.equals(rhs);
    }

    /**
     * Fetches and replaces the cached JWKS key map from the configured endpoint, coalescing
     * concurrent refreshes into a single upstream request.
     *
     * @throws AnonSessionException when the JWKS endpoint returns a non-2xx status or cannot be parsed.
     */
    public void refreshKeys() {
        CompletableFuture<Void> existing;
        CompletableFuture<Void> owned = null;

        synchronized (lock) {
            if (inflightRefresh != null) {
                existing = inflightRefresh;
            } else {
                owned = new CompletableFuture<>();
                inflightRefresh = owned;
                existing = null;
            }
        }

        if (existing != null) {
            awaitFlight(existing);
            return;
        }

        executeRefresh(owned);
    }

    private void executeRefresh(CompletableFuture<Void> owned) {
        Map<String, JwkKey> fetched = null;
        RuntimeException failure = null;
        try {
            fetched = fetchKeys();
        } catch (RuntimeException e) {
            failure = e;
        }

        synchronized (lock) {
            long nowMs = clock.millis();
            if (failure == null) {
                cachedKeys = fetched;
                cachedAtMs = nowMs;
                lastFailedRefreshMs = null;
            } else {
                lastFailedRefreshMs = nowMs;
            }
            if (inflightRefresh == owned) {
                inflightRefresh = null;
            }
        }

        if (failure == null) {
            owned.complete(null);
        } else {
            owned.completeExceptionally(failure);
            throw failure;
        }
    }

    private void awaitFlight(CompletableFuture<Void> flight) {
        try {
            flight.join();
        } catch (CompletionException ce) {
            Throwable cause = ce.getCause();
            if (cause instanceof AnonSessionException ase) {
                throw ase;
            }
            if (cause instanceof RuntimeException re) {
                throw re;
            }
            throw new AnonSessionException(503, "jwks_fetch_failed", "JWKS fetch failed", cause);
        }
    }

    private Map<String, JwkKey> fetchKeys() {
        HttpRequest req = HttpRequest.newBuilder()
                .uri(URI.create(jwksUrl))
                .timeout(requestTimeout)
                .header("Accept", "application/jwk-set+json, application/json")
                .GET()
                .build();

        HttpResponse<byte[]> res;
        try {
            res = httpClient.send(req, HttpResponse.BodyHandlers.ofByteArray());
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new AnonSessionException(499, "jwks_fetch_failed", "JWKS fetch interrupted", e);
        } catch (IOException e) {
            throw new AnonSessionException(503, "jwks_fetch_failed", "JWKS fetch failed: " + e.getMessage(), e);
        }

        int status = res.statusCode();
        if (status < 200 || status >= 300) {
            throw new AnonSessionException(status, "jwks_fetch_failed", "JWKS fetch failed (" + status + ")");
        }

        JwksDocument doc;
        try {
            doc = JsonSupport.MAPPER.readValue(res.body(), JwksDocument.class);
        } catch (IOException e) {
            throw new AnonSessionException(502, "jwks_fetch_failed", "JWKS JSON parse failed: " + e.getMessage(), e);
        }

        Map<String, JwkKey> next = new HashMap<>();
        if (doc != null && doc.keys() != null) {
            for (JwkKey key : doc.keys()) {
                if (key != null && key.kid() != null && !key.kid().isEmpty()) {
                    next.put(key.kid(), key);
                }
            }
        }
        return Collections.unmodifiableMap(next);
    }

    private boolean isInFailureBackoffLocked(long nowMs) {
        if (cachedKeys.isEmpty() || cachedAtMs == null || lastFailedRefreshMs == null) {
            return false;
        }
        long ageMs = nowMs - cachedAtMs;
        return ageMs <= maxStaleMs && (nowMs - lastFailedRefreshMs) < failureBackoffMs;
    }

    private JwkKey getKey(String kid) {
        CompletableFuture<Void> normalExisting = null;
        CompletableFuture<Void> normalOwned = null;

        synchronized (lock) {
            long nowMs = clock.millis();
            boolean hasKeys = !cachedKeys.isEmpty();
            boolean stale = cachedAtMs == null || (nowMs - cachedAtMs) > cacheTtlMs;
            boolean inFailureBackoff = isInFailureBackoffLocked(nowMs);
            if (hasKeys && (!stale || inFailureBackoff)) {
                JwkKey hit = cachedKeys.get(kid);
                if (hit != null) {
                    return hit;
                }
            }
            if ((!hasKeys || stale) && !inFailureBackoff) {
                if (inflightRefresh != null) {
                    normalExisting = inflightRefresh;
                } else {
                    normalOwned = new CompletableFuture<>();
                    inflightRefresh = normalOwned;
                }
            }
        }

        if (normalExisting != null || normalOwned != null) {
            try {
                if (normalExisting != null) {
                    awaitFlight(normalExisting);
                } else {
                    executeRefresh(normalOwned);
                }
            } catch (RuntimeException err) {
                synchronized (lock) {
                    long nowMs = clock.millis();
                    boolean stillHasKeys = !cachedKeys.isEmpty();
                    boolean stillWithinMaxStale = cachedAtMs != null && (nowMs - cachedAtMs) <= maxStaleMs;
                    if (!stillHasKeys || !stillWithinMaxStale) {
                        throw err;
                    }
                }
            }
        }

        CompletableFuture<Void> activeFlight = null;
        CompletableFuture<Void> ownedForced = null;
        synchronized (lock) {
            JwkKey hit = cachedKeys.get(kid);
            if (hit != null) {
                return hit;
            }
            if (inflightRefresh != null) {
                activeFlight = inflightRefresh;
            } else {
                long nowMs = clock.millis();
                boolean inFailureBackoff = isInFailureBackoffLocked(nowMs);
                boolean cooldownElapsed = lastForcedRefreshMs == null
                        || (nowMs - lastForcedRefreshMs) >= kidMissCooldownMs;
                if (!inFailureBackoff && cooldownElapsed) {
                    lastForcedRefreshMs = nowMs;
                    ownedForced = new CompletableFuture<>();
                    inflightRefresh = ownedForced;
                }
            }
        }

        // Join an active refresh before applying kid-miss cooldown so concurrent callers
        // verifying a newly rotated key don't falsely receive unknown_kid.
        if (activeFlight != null) {
            try {
                awaitFlight(activeFlight);
            } catch (RuntimeException ignored) {
                // Fall through and inspect cache
            }
            CompletableFuture<Void> secondFlight = null;
            synchronized (lock) {
                JwkKey hit = cachedKeys.get(kid);
                if (hit != null) {
                    return hit;
                }
                if (inflightRefresh != null) {
                    secondFlight = inflightRefresh;
                } else {
                    long nowMs = clock.millis();
                    boolean inFailureBackoff = isInFailureBackoffLocked(nowMs);
                    boolean cooldownElapsed = lastForcedRefreshMs == null
                            || (nowMs - lastForcedRefreshMs) >= kidMissCooldownMs;
                    if (!inFailureBackoff && cooldownElapsed) {
                        lastForcedRefreshMs = nowMs;
                        ownedForced = new CompletableFuture<>();
                        inflightRefresh = ownedForced;
                    } else {
                        return null;
                    }
                }
            }
            if (secondFlight != null) {
                try {
                    awaitFlight(secondFlight);
                } catch (RuntimeException ignored) {
                    return null;
                }
                synchronized (lock) {
                    return cachedKeys.get(kid);
                }
            }
        }

        if (ownedForced != null) {
            try {
                executeRefresh(ownedForced);
                synchronized (lock) {
                    return cachedKeys.get(kid);
                }
            } catch (RuntimeException ignored) {
                return null;
            }
        }

        return null;
    }

    /**
     * Verifies a compact JWS/JWT signature and validates header, expiry, not-before, issuer,
     * audience, and subject claims, decoding the verified payload into {@code claimsType}.
     *
     * @param <T> target claims type.
     * @param token compact three-segment JWT string ({@code header.payload.signature}).
     * @param options per-call claim enforcement flags (defaults to {@link VerifyOptions#DEFAULT} when {@code null}).
     * @param claimsType class to deserialize the verified payload into.
     * @return verified and decoded claims instance.
     * @throws AnonSessionException when the token is malformed, uses a disallowed algorithm, fails signature verification, or violates claim policy.
     */
    public <T> T verify(String token, VerifyOptions options, Class<T> claimsType) {
        Objects.requireNonNull(claimsType, "claimsType");
        VerifyOptions opts = options == null ? VerifyOptions.DEFAULT : options;

        if (token == null || token.isEmpty()) {
            throw new AnonSessionException(401, "malformed_jwt", "JWT must have 3 segments");
        }
        String[] parts = token.split("\\.", -1);
        if (parts.length != 3 || parts[0].isEmpty() || parts[1].isEmpty() || parts[2].isEmpty()) {
            throw new AnonSessionException(401, "malformed_jwt", "JWT must have 3 segments");
        }

        byte[] headerBytes = base64UrlDecode(parts[0]);
        JsonNode headerNode;
        try {
            headerNode = JsonSupport.MAPPER.readTree(headerBytes);
        } catch (IOException e) {
            throw new AnonSessionException(401, "malformed_jwt", "JWT header is not valid base64url JSON", e);
        }
        if (headerNode == null || !headerNode.isObject()) {
            throw new AnonSessionException(401, "malformed_jwt", "JWT header is not valid base64url JSON");
        }

        String headerAlg = headerNode.has("alg") && headerNode.get("alg").isTextual()
                ? headerNode.get("alg").asText()
                : null;
        String headerKid = headerNode.has("kid") && headerNode.get("kid").isTextual()
                ? headerNode.get("kid").asText()
                : null;

        AnonSessionPolicy.PolicyResult preCheck =
                AnonSessionPolicy.validateJwtHeaderPolicy(headerAlg, headerKid, null);
        if (!preCheck.ok()) {
            throw new AnonSessionException(401, preCheck.code(), "Invalid JWT header (" + preCheck.code() + ")");
        }

        JwkKey jwk = getKey(headerKid);
        if (jwk == null) {
            throw new AnonSessionException(401, "unknown_kid", "Unknown signing key: " + headerKid);
        }

        AnonSessionPolicy.PolicyResult jwkCheck =
                AnonSessionPolicy.validateJwtHeaderPolicy(headerAlg, headerKid, jwk.alg());
        if (!jwkCheck.ok()) {
            throw new AnonSessionException(401, jwkCheck.code(), "JWT alg does not match JWK alg");
        }

        byte[] signature = base64UrlDecode(parts[2]);
        byte[] signingInput = (parts[0] + "." + parts[1]).getBytes(StandardCharsets.US_ASCII);

        boolean valid = customVerify != null
                ? customVerify.verify(headerAlg, jwk, signingInput, signature)
                : verifySignatureWithKey(headerAlg, jwk, signingInput, signature);
        if (!valid) {
            throw new AnonSessionException(401, "invalid_signature", "JWT signature verification failed");
        }

        byte[] payloadBytes = base64UrlDecode(parts[1]);
        JsonNode payloadNode;
        try {
            payloadNode = JsonSupport.MAPPER.readTree(payloadBytes);
        } catch (IOException e) {
            throw new AnonSessionException(401, "malformed_jwt", "JWT payload is not valid base64url JSON", e);
        }
        if (payloadNode == null || !payloadNode.isObject()) {
            throw new AnonSessionException(401, "malformed_jwt", "JWT payload is not valid base64url JSON");
        }

        boolean audMatch = true;
        if (expectedAudience != null && !expectedAudience.isEmpty()) {
            audMatch = false;
            JsonNode audNode = payloadNode.get("aud");
            if (audNode != null) {
                if (audNode.isTextual()) {
                    audMatch = expectedAudience.equals(audNode.asText());
                } else if (audNode.isArray()) {
                    for (JsonNode item : audNode) {
                        if (item.isTextual() && expectedAudience.equals(item.asText())) {
                            audMatch = true;
                            break;
                        }
                    }
                }
            }
        }

        Long exp = payloadNode.has("exp") && payloadNode.get("exp").isNumber()
                ? payloadNode.get("exp").longValue()
                : null;
        Long nbf = payloadNode.has("nbf") && payloadNode.get("nbf").isNumber()
                ? payloadNode.get("nbf").longValue()
                : null;
        String iss = payloadNode.has("iss") && payloadNode.get("iss").isTextual()
                ? payloadNode.get("iss").asText()
                : null;
        String sub = payloadNode.has("sub") && payloadNode.get("sub").isTextual()
                ? payloadNode.get("sub").asText()
                : null;
        Boolean anon = payloadNode.has("anon") && payloadNode.get("anon").isBoolean()
                ? payloadNode.get("anon").asBoolean()
                : null;

        long nowSec = opts.nowSeconds() != null ? opts.nowSeconds() : clock.instant().getEpochSecond();

        AnonSessionPolicy.PolicyResult claimsCheck = AnonSessionPolicy.validateJwtClaimsPolicy(
                new AnonSessionPolicy.JwtClaimsPolicyInput(exp, nbf, iss, audMatch, sub, anon),
                new AnonSessionPolicy.JwtClaimsPolicyConfig(
                        nowSec,
                        clockToleranceSeconds,
                        expectedIssuer,
                        expectedAudience != null && !expectedAudience.isEmpty(),
                        opts.requireAnon(),
                        opts.requireExp()));
        if (!claimsCheck.ok()) {
            throw new AnonSessionException(
                    401,
                    claimsCheck.code(),
                    "JWT claim validation failed (" + claimsCheck.code() + ")");
        }

        try {
            return JsonSupport.MAPPER.treeToValue(payloadNode, claimsType);
        } catch (IOException e) {
            throw new AnonSessionException(401, "malformed_jwt", "JWT claims decode failed: " + e.getMessage(), e);
        }
    }

    /**
     * Verifies a compact anonymous JWT (enforcing {@code anon == true} and {@code exp}) and returns
     * {@link AnonJwtClaims}.
     *
     * @param token compact anonymous JWT string.
     * @return verified {@link AnonJwtClaims}.
     * @throws AnonSessionException when verification or claim validation fails.
     */
    public AnonJwtClaims verifyAnonToken(String token) {
        return verify(token, VerifyOptions.ANONYMOUS, AnonJwtClaims.class);
    }
}
