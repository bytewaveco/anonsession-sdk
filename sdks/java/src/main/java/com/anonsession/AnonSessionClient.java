package com.anonsession;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Duration;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionException;
import java.util.function.Supplier;

/**
 * Thread-safe CLI, desktop, worker, and autonomous-agent client for AnonSession.
 *
 * <p>Coalesces concurrent {@link #ensureSession()} calls via a single-flight
 * {@link CompletableFuture}, guards in-flight completions against {@link #reset()},
 * {@link #revoke()}, and {@link #hydrate} using a monotonic generation counter, preserves visitor
 * identities across transient {@code 5xx}/{@code 429}/network errors, solves SHA-256 Proof-of-Work
 * challenges automatically, and supports PKCE cross-context human handoffs.
 */
public final class AnonSessionClient {

    /**
     * Default storage key used to persist the opaque refresh token in {@link SessionTransport#BEARER}
     * mode ({@code "anonsession.refresh_token"}).
     */
    public static final String DEFAULT_STORAGE_KEY = "anonsession.refresh_token";

    /**
     * Default early-refresh leeway in seconds ({@code 45}).
     */
    public static final long DEFAULT_REFRESH_LEEWAY_SECONDS = 45L;

    /**
     * Default PKCE handoff polling interval ({@code 1500ms}).
     */
    public static final Duration DEFAULT_HANDOFF_POLL_INTERVAL = Duration.ofMillis(1500);

    private static final SecureRandom SECURE_RANDOM = new SecureRandom();

    private final AnonHttpClient http;
    private final SessionTransport transport;
    private final SessionType sessionType;
    private final TokenStorage storage;
    private final String storageKey;
    private final long refreshLeewaySeconds;
    private final Supplier<String> turnstileTokenSupplier;
    private final boolean autoPow;
    private final String mintEndpoint;
    private final Clock clock;

    private final Object lock = new Object();
    private String principalId;
    private String accessToken;
    private long expiresAt;
    private boolean claimed;
    private ClaimOutcome claimOutcome;
    private long generation;
    private Map<String, Long> handoffGenerations = new HashMap<>();
    private CompletableFuture<ActiveAnonSession> inflightSession;
    private String cookieRefreshToken;

    private record MintedResult(MintSessionResponse response, String cookieRefreshToken) {
    }

    private AnonSessionClient(Builder builder) {
        this.transport = builder.transport;
        this.sessionType = builder.sessionType;
        this.http = new AnonHttpClient(
                builder.baseUrl,
                builder.publishableKey,
                builder.httpClient,
                false,
                builder.requestTimeout);
        this.storage = builder.storage != null ? builder.storage : new MemoryStorage();
        this.storageKey = builder.storageKey;
        this.refreshLeewaySeconds = builder.refreshLeewaySeconds;
        this.turnstileTokenSupplier = builder.turnstileTokenSupplier;
        this.autoPow = builder.autoPow;
        this.mintEndpoint = builder.mintEndpoint;
        this.clock = builder.clock;
    }

    /**
     * Creates a new {@link Builder} for {@link AnonSessionClient}.
     *
     * @param publishableKey project publishable key ({@code pk_...}).
     * @return new builder instance.
     */
    public static Builder builder(String publishableKey) {
        return new Builder(publishableKey);
    }

    /**
     * Builder for {@link AnonSessionClient}.
     */
    public static final class Builder {
        private final String publishableKey;
        private String baseUrl = AnonHttpClient.DEFAULT_BASE_URL;
        private SessionTransport transport = SessionTransport.BEARER;
        private SessionType sessionType;
        private TokenStorage storage;
        private String storageKey = DEFAULT_STORAGE_KEY;
        private long refreshLeewaySeconds = DEFAULT_REFRESH_LEEWAY_SECONDS;
        private Supplier<String> turnstileTokenSupplier;
        private boolean autoPow = true;
        private String mintEndpoint;
        private HttpClient httpClient;
        private Duration requestTimeout = AnonHttpClient.DEFAULT_REQUEST_TIMEOUT;
        private Clock clock = Clock.systemUTC();

        private Builder(String publishableKey) {
            this.publishableKey = Objects.requireNonNull(publishableKey, "publishableKey");
        }

        /**
         * Sets the AnonSession API base URL (default {@link AnonHttpClient#DEFAULT_BASE_URL}).
         *
         * @param baseUrl API base URL.
         * @return this builder.
         */
        public Builder baseUrl(String baseUrl) {
            this.baseUrl = baseUrl;
            return this;
        }

        /**
         * Sets the refresh-token transport mode (default {@link SessionTransport#BEARER}).
         *
         * @param transport transport mode.
         * @return this builder.
         */
        public Builder transport(SessionTransport transport) {
            this.transport = Objects.requireNonNull(transport, "transport");
            return this;
        }

        /**
         * Sets an optional session type ({@link SessionType#HUMAN} or {@link SessionType#AGENT})
         * sent on {@code POST /v1/sessions}.
         *
         * @param sessionType session type label, or {@code null} to omit.
         * @return this builder.
         */
        public Builder sessionType(SessionType sessionType) {
            this.sessionType = sessionType;
            return this;
        }

        /**
         * Sets the {@link TokenStorage} used to persist opaque refresh tokens in bearer mode
         * (defaults to {@link MemoryStorage}).
         *
         * @param storage token storage implementation.
         * @return this builder.
         */
        public Builder storage(TokenStorage storage) {
            this.storage = storage;
            return this;
        }

        /**
         * Sets the storage key name for the opaque refresh token (default {@value #DEFAULT_STORAGE_KEY}).
         *
         * @param storageKey storage key name.
         * @return this builder.
         */
        public Builder storageKey(String storageKey) {
            this.storageKey = Objects.requireNonNull(storageKey, "storageKey");
            return this;
        }

        /**
         * Sets how many seconds before expiry to refresh access tokens (default {@value #DEFAULT_REFRESH_LEEWAY_SECONDS}).
         *
         * @param refreshLeewaySeconds early-refresh buffer in seconds.
         * @return this builder.
         */
        public Builder refreshLeewaySeconds(long refreshLeewaySeconds) {
            this.refreshLeewaySeconds = refreshLeewaySeconds;
            return this;
        }

        /**
         * Sets an optional Cloudflare Turnstile token supplier invoked before minting.
         *
         * @param turnstileTokenSupplier supplier returning a Turnstile token or {@code null}.
         * @return this builder.
         */
        public Builder turnstileTokenSupplier(Supplier<String> turnstileTokenSupplier) {
            this.turnstileTokenSupplier = turnstileTokenSupplier;
            return this;
        }

        /**
         * Enables or disables automatic SHA-256 Proof-of-Work solving on {@code 403 pow_required}
         * or {@code 403 challenge_required} (default {@code true}).
         *
         * @param autoPow {@code true} to enable automatic PoW solving.
         * @return this builder.
         */
        public Builder autoPow(boolean autoPow) {
            this.autoPow = autoPow;
            return this;
        }

        /**
         * Sets an optional host-backend proxy URL that mints sessions server-side with {@code sk_...}
         * and returns a {@link MintSessionResponse} JSON body.
         *
         * @param mintEndpoint full proxy URL, or {@code null}.
         * @return this builder.
         */
        public Builder mintEndpoint(String mintEndpoint) {
            this.mintEndpoint = mintEndpoint;
            return this;
        }

        /**
         * Sets an optional custom {@link HttpClient}. Must not configure a
         * {@link java.net.CookieHandler}; cookie-mode {@code as_refresh} tokens are managed
         * explicitly inside {@link AnonSessionClient}.
         *
         * @param httpClient custom {@link HttpClient}, or {@code null}.
         * @return this builder.
         */
        public Builder httpClient(HttpClient httpClient) {
            this.httpClient = httpClient;
            return this;
        }

        /**
         * Sets the per-request HTTP timeout (default {@code 30s}).
         *
         * @param requestTimeout request timeout duration.
         * @return this builder.
         */
        public Builder requestTimeout(Duration requestTimeout) {
            this.requestTimeout = Objects.requireNonNull(requestTimeout, "requestTimeout");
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
         * Builds the configured {@link AnonSessionClient}.
         *
         * @return configured {@link AnonSessionClient}.
         */
        public AnonSessionClient build() {
            return new AnonSessionClient(this);
        }
    }

    /**
     * Returns the currently active or claimed canonical {@code prn_...} identifier, or {@code null}.
     *
     * @return current principal identifier, or {@code null}.
     */
    public String getPrincipalId() {
        synchronized (lock) {
            return principalId;
        }
    }

    /**
     * Reports whether this client's anonymous session has transitioned into a terminal claimed state.
     *
     * @return {@code true} if claimed.
     */
    public boolean isClaimed() {
        synchronized (lock) {
            return claimed;
        }
    }

    /**
     * Returns the completed {@link ClaimOutcome} if redeemed via handoff, or {@code null}.
     *
     * @return completed claim outcome, or {@code null}.
     */
    public ClaimOutcome getClaimOutcome() {
        synchronized (lock) {
            return claimOutcome;
        }
    }

    /**
     * Clears all local in-memory and persisted credentials (including terminal claimed state and
     * any cookie-mode {@code as_refresh} token) so a fresh anonymous session may be started
     * explicitly.
     */
    public void reset() {
        synchronized (lock) {
            generation++;
            handoffGenerations = new HashMap<>();
            principalId = null;
            accessToken = null;
            expiresAt = 0L;
            claimed = false;
            claimOutcome = null;
            inflightSession = null;
            cookieRefreshToken = null;
            if (transport == SessionTransport.BEARER) {
                storage.removeItem(storageKey);
            }
        }
    }

    /**
     * Requests a stateless SHA-256 Proof-of-Work challenge ({@code POST /v1/challenges/pow}).
     *
     * @return signed challenge string, required difficulty, algorithm, and expiry.
     * @throws AnonSessionException when the API rejects the request.
     */
    public PowChallengeResponse requestPowChallenge() {
        return http.request("POST", "/v1/challenges/pow", null, PowChallengeResponse.class, null).data();
    }

    /**
     * Loads an externally minted or refreshed session into the client.
     *
     * <p>Always invalidates any in-flight session acquisition and pending handoffs. When
     * {@code refreshToken} is absent in bearer mode, any previously stored refresh token is removed
     * unless the client already holds the exact same non-empty {@code principalId} in memory.
     *
     * @param principalId canonical principal identifier ({@code prn_...}).
     * @param accessToken short-lived Bearer JWT.
     * @param refreshToken opaque refresh token ({@code asr_...}), or {@code null} when absent.
     * @param expiresAt access token expiry Unix timestamp in seconds.
     */
    public void hydrate(String principalId, String accessToken, String refreshToken, long expiresAt) {
        Objects.requireNonNull(principalId, "principalId");
        Objects.requireNonNull(accessToken, "accessToken");

        synchronized (lock) {
            boolean samePrincipal = !this.claimed
                    && this.principalId != null
                    && !this.principalId.isEmpty()
                    && this.principalId.equals(principalId);
            generation++;
            handoffGenerations = new HashMap<>();
            inflightSession = null;
            this.principalId = principalId;
            this.accessToken = accessToken;
            this.expiresAt = expiresAt;
            this.claimed = false;
            this.claimOutcome = null;

            if (transport == SessionTransport.BEARER) {
                if (refreshToken != null && !refreshToken.isEmpty()) {
                    storage.setItem(storageKey, refreshToken);
                } else if (!samePrincipal) {
                    storage.removeItem(storageKey);
                }
            } else if (!samePrincipal) {
                this.cookieRefreshToken = null;
            }
        }
    }

    private void commitIfCurrent(
            long startGen,
            String newPrincipalId,
            String newAccessToken,
            String newRefreshToken,
            String newCookieRefreshToken,
            long newExpiresAt) {
        synchronized (lock) {
            if (claimed) {
                throw sessionAlreadyClaimedError();
            }
            if (generation != startGen) {
                return;
            }
            boolean principalChanged = this.principalId != null
                    && !this.principalId.isEmpty()
                    && !this.principalId.equals(newPrincipalId);
            if (principalChanged) {
                generation++;
                handoffGenerations = new HashMap<>();
            }
            this.principalId = newPrincipalId;
            this.accessToken = newAccessToken;
            this.expiresAt = newExpiresAt;

            if (transport == SessionTransport.BEARER) {
                if (newRefreshToken != null && !newRefreshToken.isEmpty()) {
                    storage.setItem(storageKey, newRefreshToken);
                } else if (principalChanged) {
                    storage.removeItem(storageKey);
                }
            } else {
                if (newCookieRefreshToken != null) {
                    this.cookieRefreshToken = newCookieRefreshToken.isEmpty() ? null : newCookieRefreshToken;
                } else if (principalChanged) {
                    this.cookieRefreshToken = null;
                }
            }
        }
    }

    private Map<String, String> cookieHeadersLocked() {
        if (transport == SessionTransport.COOKIE
                && cookieRefreshToken != null
                && !cookieRefreshToken.isEmpty()) {
            return Map.of("Cookie", "as_refresh=" + cookieRefreshToken);
        }
        return null;
    }

    private MintedResult mintFreshSession() {
        if (mintEndpoint != null && !mintEndpoint.isEmpty()) {
            return mintViaEndpoint();
        }

        String turnstileToken = turnstileTokenSupplier != null ? turnstileTokenSupplier.get() : null;
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("transport", transport.getValue());
        if (sessionType != null) {
            body.put("session_type", sessionType.getValue());
        }
        if (turnstileToken != null && !turnstileToken.isEmpty()) {
            body.put("turnstile_token", turnstileToken);
        }

        try {
            AnonHttpClient.Response<MintSessionResponse> res =
                    http.request("POST", "/v1/sessions", body, MintSessionResponse.class, null);
            String cookie = transport == SessionTransport.COOKIE
                    ? AnonHttpClient.extractSetCookieValue(res.headers(), "as_refresh")
                    : null;
            return new MintedResult(res.data(), cookie);
        } catch (AnonSessionException err) {
            boolean shouldPow = AnonSessionPolicy.shouldRetryWithPow(
                    new AnonSessionPolicy.AutoPowRetryContext(
                            autoPow,
                            turnstileToken != null && !turnstileToken.isEmpty(),
                            err.getStatus(),
                            err.getCode()));
            if (!shouldPow) {
                throw err;
            }

            PowChallengeResponse pow = requestPowChallenge();
            String nonce = ProofOfWork.solveChallenge(pow.challenge(), pow.difficulty());
            Map<String, Object> retryBody = new LinkedHashMap<>();
            retryBody.put("transport", transport.getValue());
            if (sessionType != null) {
                retryBody.put("session_type", sessionType.getValue());
            }
            retryBody.put("pow_challenge", pow.challenge());
            retryBody.put("pow_nonce", nonce);
            AnonHttpClient.Response<MintSessionResponse> retryRes =
                    http.request("POST", "/v1/sessions", retryBody, MintSessionResponse.class, null);
            String retryCookie = transport == SessionTransport.COOKIE
                    ? AnonHttpClient.extractSetCookieValue(retryRes.headers(), "as_refresh")
                    : null;
            return new MintedResult(retryRes.data(), retryCookie);
        }
    }

    private MintedResult mintViaEndpoint() {
        byte[] payload;
        try {
            Map<String, Object> epBody = new LinkedHashMap<>();
            epBody.put("transport", transport.getValue());
            if (sessionType != null) {
                epBody.put("session_type", sessionType.getValue());
            }
            payload = JsonSupport.MAPPER.writeValueAsBytes(epBody);
        } catch (IOException e) {
            throw new AnonSessionException(400, "invalid_request", "Failed to serialize mintEndpoint body", e);
        }

        HttpRequest req = HttpRequest.newBuilder()
                .uri(URI.create(mintEndpoint))
                .timeout(http.getRequestTimeout())
                .header("Content-Type", "application/json")
                .header("Accept", "application/json")
                .POST(HttpRequest.BodyPublishers.ofByteArray(payload))
                .build();

        HttpResponse<byte[]> res;
        try {
            res = http.getHttpClient().send(req, HttpResponse.BodyHandlers.ofByteArray());
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new AnonSessionException(499, "request_interrupted", "mintEndpoint request interrupted", e);
        } catch (IOException e) {
            throw new AnonSessionException(503, "network_error", "mintEndpoint failed: " + e.getMessage(), e);
        }

        int status = res.statusCode();
        byte[] raw = res.body() == null ? new byte[0] : res.body();
        if (status < 200 || status >= 300) {
            String msg = raw.length == 0
                    ? "mintEndpoint failed (" + status + ")"
                    : new String(raw, StandardCharsets.UTF_8);
            throw new AnonSessionException(status, "mint_endpoint_" + status, msg);
        }

        MintSessionResponse decoded;
        try {
            decoded = JsonSupport.MAPPER.readValue(raw, MintSessionResponse.class);
        } catch (IOException e) {
            throw new AnonSessionException(502, "invalid_response", "Invalid mintEndpoint JSON: " + e.getMessage(), e);
        }
        String cookie = transport == SessionTransport.COOKIE
                ? AnonHttpClient.extractSetCookieValue(res.headers(), "as_refresh")
                : null;
        return new MintedResult(decoded, cookie);
    }

    /**
     * Ensures an active anonymous session exists, coalescing concurrent calls into a single
     * network flight and refreshing or minting as needed.
     *
     * <p>Only falls through from refresh to mint on definitive {@code 401} refresh-token
     * authentication errors; transient {@code 5xx}, {@code 429}, and network failures are rethrown
     * so existing visitor identities are never silently replaced.
     *
     * @return active canonical principal ID, Bearer JWT, and expiry timestamp.
     * @throws AnonSessionException when the session is already claimed or refreshing/minting fails.
     */
    public ActiveAnonSession ensureSession() {
        CompletableFuture<ActiveAnonSession> existing;
        CompletableFuture<ActiveAnonSession> owned = null;
        long startGen;

        synchronized (lock) {
            if (claimed) {
                throw sessionAlreadyClaimedError();
            }
            long nowSec = clock.instant().getEpochSecond();
            boolean hasToken = accessToken != null && !accessToken.isEmpty()
                    && principalId != null && !principalId.isEmpty();
            if (!AnonSessionPolicy.shouldRefreshAccessToken(hasToken, expiresAt, nowSec, refreshLeewaySeconds)) {
                return new ActiveAnonSession(principalId, accessToken, expiresAt);
            }
            if (inflightSession != null) {
                existing = inflightSession;
                startGen = generation;
            } else {
                startGen = generation;
                owned = new CompletableFuture<>();
                inflightSession = owned;
                existing = null;
            }
        }

        if (existing != null) {
            return awaitSessionFlight(existing);
        }

        ActiveAnonSession result = null;
        RuntimeException failure = null;
        try {
            result = acquireSession(startGen);
        } catch (RuntimeException e) {
            failure = e;
        }

        synchronized (lock) {
            if (inflightSession == owned) {
                inflightSession = null;
            }
        }

        if (failure == null) {
            owned.complete(result);
            return result;
        } else {
            owned.completeExceptionally(failure);
            throw failure;
        }
    }

    private ActiveAnonSession awaitSessionFlight(CompletableFuture<ActiveAnonSession> flight) {
        try {
            return flight.join();
        } catch (CompletionException ce) {
            Throwable cause = ce.getCause();
            if (cause instanceof AnonSessionException ase) {
                throw ase;
            }
            if (cause instanceof RuntimeException re) {
                throw re;
            }
            throw new AnonSessionException(503, "session_error", "Session acquisition failed", cause);
        }
    }

    private ActiveAnonSession acquireSession(long startGen) {
        boolean hasRefresh;
        synchronized (lock) {
            if (claimed) {
                throw sessionAlreadyClaimedError();
            }
            if (generation != startGen) {
                throw staleSessionOperationError();
            }
            if (transport == SessionTransport.BEARER) {
                String storedRefresh = storage.getItem(storageKey);
                if (claimed) {
                    throw sessionAlreadyClaimedError();
                }
                if (generation != startGen) {
                    throw staleSessionOperationError();
                }
                hasRefresh = storedRefresh != null && !storedRefresh.isEmpty();
            } else {
                hasRefresh = cookieRefreshToken != null && !cookieRefreshToken.isEmpty();
            }
        }

        if (hasRefresh) {
            try {
                RefreshSessionResponse refreshed = refreshForGeneration(startGen);
                return new ActiveAnonSession(
                        refreshed.principalId(),
                        refreshed.accessToken(),
                        refreshed.expiresAt());
            } catch (AnonSessionException err) {
                if (!AnonSessionPolicy.isDefinitiveRefreshAuthError(err.getStatus(), err.getCode())) {
                    throw err;
                }
                synchronized (lock) {
                    if (claimed) {
                        throw sessionAlreadyClaimedError();
                    }
                    if (generation != startGen) {
                        throw err;
                    }
                    if (transport == SessionTransport.BEARER) {
                        storage.removeItem(storageKey);
                    } else {
                        cookieRefreshToken = null;
                    }
                }
            }
        }

        synchronized (lock) {
            if (claimed) {
                throw sessionAlreadyClaimedError();
            }
            if (generation != startGen) {
                throw staleSessionOperationError();
            }
        }

        MintedResult minted = mintFreshSession();
        MintSessionResponse data = minted.response();
        commitIfCurrent(
                startGen,
                data.principalId(),
                data.accessToken(),
                data.refreshToken(),
                minted.cookieRefreshToken(),
                data.expiresAt());
        return new ActiveAnonSession(data.principalId(), data.accessToken(), data.expiresAt());
    }

    /**
     * Returns a valid short-lived Bearer JWT, coalescing concurrent refreshes.
     *
     * @return signed Bearer access JWT string.
     * @throws AnonSessionException when the session is claimed or acquiring a token fails.
     */
    public String getAccessToken() {
        return ensureSession().accessToken();
    }

    /**
     * Rotates the opaque refresh token and updates the cached Bearer JWT.
     *
     * @return freshly rotated {@link RefreshSessionResponse}.
     * @throws AnonSessionException when the session is claimed or refresh fails.
     */
    public RefreshSessionResponse refresh() {
        long startGen;
        String refreshToken = null;
        Map<String, String> extraHeaders = null;
        synchronized (lock) {
            if (claimed) {
                throw sessionAlreadyClaimedError();
            }
            startGen = generation;
            if (transport == SessionTransport.BEARER) {
                refreshToken = storage.getItem(storageKey);
                if (claimed) {
                    throw sessionAlreadyClaimedError();
                }
                if (generation != startGen) {
                    throw staleSessionOperationError();
                }
            } else {
                extraHeaders = cookieHeadersLocked();
            }
        }
        return executeRefresh(startGen, refreshToken, extraHeaders);
    }

    private RefreshSessionResponse refreshForGeneration(long startGen) {
        String refreshToken = null;
        Map<String, String> extraHeaders = null;
        synchronized (lock) {
            if (claimed) {
                throw sessionAlreadyClaimedError();
            }
            if (generation != startGen) {
                throw staleSessionOperationError();
            }
            if (transport == SessionTransport.BEARER) {
                refreshToken = storage.getItem(storageKey);
                if (claimed) {
                    throw sessionAlreadyClaimedError();
                }
                if (generation != startGen) {
                    throw staleSessionOperationError();
                }
            } else {
                extraHeaders = cookieHeadersLocked();
            }
        }
        return executeRefresh(startGen, refreshToken, extraHeaders);
    }

    private RefreshSessionResponse executeRefresh(
            long startGen,
            String refreshToken,
            Map<String, String> extraHeaders) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("transport", transport.getValue());
        if (transport == SessionTransport.BEARER && refreshToken != null && !refreshToken.isEmpty()) {
            body.put("refresh_token", refreshToken);
        }
        AnonHttpClient.Response<RefreshSessionResponse> res = http
                .request("POST", "/v1/sessions/refresh", body, RefreshSessionResponse.class, extraHeaders);
        RefreshSessionResponse out = res.data();
        String newCookie = transport == SessionTransport.COOKIE
                ? AnonHttpClient.extractSetCookieValue(res.headers(), "as_refresh")
                : null;
        commitIfCurrent(startGen, out.principalId(), out.accessToken(), out.refreshToken(), newCookie, out.expiresAt());
        return out;
    }

    /**
     * Revokes the active anonymous refresh-token family on the server and clears local credentials.
     *
     * @throws AnonSessionException if the upstream revoke call fails (local credentials are still cleared).
     */
    public void revoke() {
        Map<String, Object> body = new LinkedHashMap<>();
        Map<String, String> extraHeaders;
        synchronized (lock) {
            if (transport == SessionTransport.BEARER) {
                String rt = storage.getItem(storageKey);
                if (rt != null && !rt.isEmpty()) {
                    body.put("refresh_token", rt);
                }
                extraHeaders = null;
            } else {
                extraHeaders = cookieHeadersLocked();
            }
            generation++;
            handoffGenerations = new HashMap<>();
            principalId = null;
            accessToken = null;
            expiresAt = 0L;
            inflightSession = null;
            cookieRefreshToken = null;
            if (transport == SessionTransport.BEARER) {
                storage.removeItem(storageKey);
            }
        }

        http.request("POST", "/v1/sessions/revoke", body, Void.class, extraHeaders);
    }

    /**
     * Starts a same-browser OAuth redirect upgrade intent bound to the current anonymous session.
     *
     * @return redirect claim ticket and opaque OAuth {@code state} parameter.
     * @throws AnonSessionException when the session cannot be established or the API rejects the request.
     */
    public RedirectClaimStarted startRedirectUpgrade() {
        ensureSession();
        Map<String, Object> body = new LinkedHashMap<>();
        Map<String, String> extraHeaders;
        synchronized (lock) {
            if (transport == SessionTransport.BEARER) {
                String rt = storage.getItem(storageKey);
                if (rt != null && !rt.isEmpty()) {
                    body.put("refresh_token", rt);
                }
                extraHeaders = null;
            } else {
                extraHeaders = cookieHeadersLocked();
            }
        }
        return http.request("POST", "/v1/claims/redirect", body, RedirectClaimStarted.class, extraHeaders).data();
    }

    /**
     * Starts a PKCE cross-context handoff for CLIs, extensions, desktop apps, and AI agents.
     *
     * @return {@link ActiveHandoff} containing the handoff ID, human claim code, locally retained PKCE secret, and expiry.
     * @throws AnonSessionException when the session cannot be established or handoff creation fails.
     */
    public ActiveHandoff startHandoff() {
        ensureSession();
        String[] pkce = generatePkcePair();
        String secret = pkce[0];
        String challengeHex = pkce[1];

        Map<String, Object> body = new LinkedHashMap<>();
        body.put("code_challenge", challengeHex);
        long startGen;
        Map<String, String> extraHeaders;
        synchronized (lock) {
            startGen = generation;
            if (transport == SessionTransport.BEARER) {
                String rt = storage.getItem(storageKey);
                if (rt != null && !rt.isEmpty()) {
                    body.put("refresh_token", rt);
                }
                extraHeaders = null;
            } else {
                extraHeaders = cookieHeadersLocked();
            }
        }

        HandoffClaimStarted started = http
                .request("POST", "/v1/claims/handoff", body, HandoffClaimStarted.class, extraHeaders)
                .data();

        synchronized (lock) {
            if (generation == startGen) {
                handoffGenerations.put(started.handoffId(), startGen);
            }
        }

        return new ActiveHandoff(started.handoffId(), started.claimCode(), secret, started.expiresAt());
    }

    /**
     * Polls a PKCE cross-context handoff using the locally retained {@code handoffSecret}.
     *
     * <p>When {@code status == HandoffStatus.REDEEMED} and the handoff still belongs to the active
     * session generation, transitions this client into its terminal claimed state and clears
     * anonymous credentials.
     *
     * @param handoff active handoff returned by {@link #startHandoff()}.
     * @return current {@link HandoffPollResponse}.
     * @throws AnonSessionException when polling fails.
     */
    public HandoffPollResponse pollHandoff(ActiveHandoff handoff) {
        Objects.requireNonNull(handoff, "handoff");
        Long expectedGen;
        synchronized (lock) {
            expectedGen = handoffGenerations.get(handoff.handoffId());
        }

        Map<String, Object> body = new LinkedHashMap<>();
        body.put("handoff_id", handoff.handoffId());
        body.put("handoff_secret", handoff.handoffSecret());

        HandoffPollResponse out = http
                .request("POST", "/v1/claims/handoff/poll", body, HandoffPollResponse.class, null)
                .data();

        if (out.status() == HandoffStatus.REDEEMED && out.claim() != null) {
            synchronized (lock) {
                if (expectedGen != null && generation == expectedGen) {
                    generation++;
                    handoffGenerations = new HashMap<>();
                    principalId = out.claim().principalId();
                    accessToken = null;
                    expiresAt = 0L;
                    claimed = true;
                    claimOutcome = out.claim();
                    inflightSession = null;
                    cookieRefreshToken = null;
                    if (transport == SessionTransport.BEARER) {
                        storage.removeItem(storageKey);
                    }
                }
            }
        }

        return out;
    }

    /**
     * Polls a PKCE handoff using the default {@code 1500ms} interval until redeemed, expired, or
     * interrupted.
     *
     * @param handoff active handoff returned by {@link #startHandoff()}.
     * @return completed {@link ClaimOutcome} when redeemed, or {@code null} if expired or interrupted.
     */
    public ClaimOutcome waitForHandoff(ActiveHandoff handoff) {
        return waitForHandoff(handoff, DEFAULT_HANDOFF_POLL_INTERVAL, null);
    }

    /**
     * Polls a PKCE handoff at {@code interval} until redeemed, expired, {@code maxWait} elapses, or
     * the calling thread is interrupted.
     *
     * @param handoff active handoff returned by {@link #startHandoff()}.
     * @param interval polling delay (defaults to {@link #DEFAULT_HANDOFF_POLL_INTERVAL} when {@code null} or non-positive).
     * @param maxWait optional maximum total wait duration, or {@code null} for no client-side deadline.
     * @return completed {@link ClaimOutcome} when redeemed, or {@code null} if expired, timed out, or interrupted.
     */
    public ClaimOutcome waitForHandoff(ActiveHandoff handoff, Duration interval, Duration maxWait) {
        Duration sleepDuration = (interval == null || interval.isZero() || interval.isNegative())
                ? DEFAULT_HANDOFF_POLL_INTERVAL
                : interval;
        long deadlineMs = (maxWait != null && !maxWait.isNegative())
                ? clock.millis() + maxWait.toMillis()
                : Long.MAX_VALUE;

        while (!Thread.currentThread().isInterrupted()) {
            HandoffPollResponse res = pollHandoff(handoff);
            if (res.status() == HandoffStatus.REDEEMED) {
                return res.claim();
            }
            if (res.status() == HandoffStatus.EXPIRED) {
                return null;
            }
            if (clock.millis() >= deadlineMs) {
                return null;
            }
            try {
                Thread.sleep(sleepDuration.toMillis());
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                return null;
            }
        }
        return null;
    }

    private static String[] generatePkcePair() {
        byte[] raw = new byte[32];
        SECURE_RANDOM.nextBytes(raw);
        String secret = Webhooks.bytesToHex(raw);
        try {
            MessageDigest sha256 = MessageDigest.getInstance("SHA-256");
            byte[] digest = sha256.digest(secret.getBytes(StandardCharsets.US_ASCII));
            return new String[] { secret, Webhooks.bytesToHex(digest) };
        } catch (NoSuchAlgorithmException e) {
            throw new AnonSessionException(500, "crypto_unavailable", "SHA-256 unavailable", e);
        }
    }

    private static AnonSessionException sessionAlreadyClaimedError() {
        return new AnonSessionException(
                409,
                "session_already_claimed",
                "Anonymous session has already been claimed; authenticate with your full account provider or call reset()");
    }

    private static AnonSessionException staleSessionOperationError() {
        return new AnonSessionException(
                409,
                "stale_session_operation",
                "Session state changed before this operation could complete");
    }
}
