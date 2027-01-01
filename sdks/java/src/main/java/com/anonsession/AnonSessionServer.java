package com.anonsession;

import java.io.IOException;
import java.net.http.HttpClient;
import java.net.http.HttpHeaders;
import java.time.Clock;
import java.time.Duration;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.Consumer;

/**
 * Non-invasive, provider-agnostic server SDK for AnonSession.
 *
 * <p>Verifies anonymous JWTs locally with zero network hops ({@link #verifyToken},
 * {@link #verifyHeaders}, {@link #verifyRequest}), pairs with any existing auth library (or no auth
 * at all) via {@link #resolve} / {@link #resolveHeaders}, executes all four atomic claim flows via
 * {@link #claim}, and verifies signed webhook events via {@link #verifyWebhook} /
 * {@link #handleWebhook}.
 */
public final class AnonSessionServer {

    private static final long RESOLVED_LINK_CACHE_TTL_MS = 60_000L;

    private final AnonHttpClient http;
    private final JwksVerifier jwks;
    private final String webhookSecret;
    private final Consumer<PromoteHookEvent> onPromote;
    private final Consumer<MergeHookEvent> onMerge;
    private final boolean runHooksOnReplay;
    private final Clock clock;
    private final ConcurrentHashMap<String, CachedLink> resolvedLinkCache = new ConcurrentHashMap<>();

    private record CachedLink(String principalId, long cachedAtMs) {
    }

    private AnonSessionServer(Builder builder) {
        String normalizedBase = (builder.baseUrl == null || builder.baseUrl.isBlank())
                ? AnonHttpClient.DEFAULT_BASE_URL
                : builder.baseUrl.trim();
        while (normalizedBase.endsWith("/")) {
            normalizedBase = normalizedBase.substring(0, normalizedBase.length() - 1);
        }

        String issuer = (builder.expectedIssuer == null || builder.expectedIssuer.isEmpty())
                ? normalizedBase + "/v1/projects/" + builder.projectId
                : builder.expectedIssuer;

        HttpClient isolatedClient = AnonHttpClient.resolveHttpClient(builder.httpClient, false);
        this.http = new AnonHttpClient(
                normalizedBase,
                builder.secretKey,
                isolatedClient,
                false,
                builder.requestTimeout);
        this.jwks = JwksVerifier.builder(normalizedBase + "/v1/projects/" + builder.projectId + "/.well-known/jwks.json")
                .expectedIssuer(issuer)
                .expectedAudience(builder.projectId)
                .httpClient(isolatedClient)
                .requestTimeout(builder.requestTimeout)
                .verifyAlgorithm(builder.verifyAlgorithm)
                .clock(builder.clock)
                .build();
        this.webhookSecret = builder.webhookSecret;
        this.onPromote = builder.onPromote;
        this.onMerge = builder.onMerge;
        this.runHooksOnReplay = builder.runHooksOnReplay;
        this.clock = builder.clock;
    }

    /**
     * Creates a new {@link Builder} for {@link AnonSessionServer}.
     *
     * @param projectId project identifier ({@code prj_...}).
     * @param secretKey project secret key ({@code sk_...}).
     * @return new builder instance.
     */
    public static Builder builder(String projectId, String secretKey) {
        return new Builder(projectId, secretKey);
    }

    /**
     * Builder for {@link AnonSessionServer}.
     */
    public static final class Builder {
        private final String projectId;
        private final String secretKey;
        private String baseUrl = AnonHttpClient.DEFAULT_BASE_URL;
        private String expectedIssuer;
        private String webhookSecret;
        private Consumer<PromoteHookEvent> onPromote;
        private Consumer<MergeHookEvent> onMerge;
        private boolean runHooksOnReplay = true;
        private HttpClient httpClient;
        private Duration requestTimeout = AnonHttpClient.DEFAULT_REQUEST_TIMEOUT;
        private AlgorithmVerifier verifyAlgorithm;
        private Clock clock = Clock.systemUTC();

        private Builder(String projectId, String secretKey) {
            this.projectId = Objects.requireNonNull(projectId, "projectId");
            this.secretKey = Objects.requireNonNull(secretKey, "secretKey");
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
         * Overrides the expected JWT {@code iss} claim (default {@code "{baseUrl}/v1/projects/{projectId}"}).
         *
         * @param expectedIssuer expected issuer URL.
         * @return this builder.
         */
        public Builder expectedIssuer(String expectedIssuer) {
            this.expectedIssuer = expectedIssuer;
            return this;
        }

        /**
         * Sets the default webhook signing secret ({@code whsec_...}) used by
         * {@link #verifyWebhook} and {@link #handleWebhook}.
         *
         * @param webhookSecret webhook signing secret.
         * @return this builder.
         */
        public Builder webhookSecret(String webhookSecret) {
            this.webhookSecret = webhookSecret;
            return this;
        }

        /**
         * Sets an optional hook invoked when a new account promotes an anonymous principal.
         *
         * @param onPromote promote hook callback.
         * @return this builder.
         */
        public Builder onPromote(Consumer<PromoteHookEvent> onPromote) {
            this.onPromote = onPromote;
            return this;
        }

        /**
         * Sets an optional hook invoked when a guest principal merges into an existing account.
         *
         * @param onMerge merge hook callback.
         * @return this builder.
         */
        public Builder onMerge(Consumer<MergeHookEvent> onMerge) {
            this.onMerge = onMerge;
            return this;
        }

        /**
         * Controls whether {@code onPromote} and {@code onMerge} hooks run on idempotent claim
         * replays (default {@code true} so transient database failures recover cleanly on retry).
         *
         * @param runHooksOnReplay {@code true} to run hooks on replays; {@code false} to skip.
         * @return this builder.
         */
        public Builder runHooksOnReplay(boolean runHooksOnReplay) {
            this.runHooksOnReplay = runHooksOnReplay;
            return this;
        }

        /**
         * Sets an optional custom {@link HttpClient} (must not attach a {@link java.net.CookieHandler}
         * to prevent cross-visitor cookie leakage).
         *
         * @param httpClient isolated {@link HttpClient}, or {@code null}.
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
         * Sets an optional custom signature verifier callback for {@link JwksVerifier}.
         *
         * @param verifyAlgorithm custom {@link AlgorithmVerifier}, or {@code null}.
         * @return this builder.
         */
        public Builder verifyAlgorithm(AlgorithmVerifier verifyAlgorithm) {
            this.verifyAlgorithm = verifyAlgorithm;
            return this;
        }

        /**
         * Sets a custom {@link Clock} for deterministic cache/JWT testing.
         *
         * @param clock clock instance.
         * @return this builder.
         */
        public Builder clock(Clock clock) {
            this.clock = Objects.requireNonNull(clock, "clock");
            return this;
        }

        /**
         * Builds the configured {@link AnonSessionServer}.
         *
         * @return configured {@link AnonSessionServer}.
         */
        public AnonSessionServer build() {
            return new AnonSessionServer(this);
        }
    }

    /**
     * Options for server-side session minting via {@link #mintSession}.
     *
     * @param transport refresh-token transport mode (defaults to {@link SessionTransport#BEARER} when {@code null}).
     * @param context optional trusted server-controlled context stamped into the signed JWT {@code ctx} claim (max 512 bytes serialized).
     * @param dedupeKey optional deterministic deduplication key returning the same active principal across reconnects.
     * @param sessionType optional session type ({@link SessionType#HUMAN} or {@link SessionType#AGENT}) recorded on the minted principal.
     */
    public record MintSessionOptions(
            SessionTransport transport,
            Map<String, Object> context,
            String dedupeKey,
            SessionType sessionType) {

        /**
         * Backward-compatible constructor defaulting {@code sessionType} to {@code null}.
         *
         * @param transport refresh-token transport mode.
         * @param context optional trusted server-controlled context.
         * @param dedupeKey optional deterministic deduplication key.
         */
        public MintSessionOptions(SessionTransport transport, Map<String, Object> context, String dedupeKey) {
            this(transport, context, dedupeKey, null);
        }

        /**
         * Default mint options ({@link SessionTransport#BEARER}, no context, no dedupe key, no session type).
         */
        public static final MintSessionOptions DEFAULT = new MintSessionOptions(SessionTransport.BEARER, null, null, null);
    }

    /**
     * Options for {@link #startRedirectClaim}.
     *
     * @param refreshToken explicit opaque refresh token override when not read from the {@code as_refresh} cookie, or {@code null}.
     */
    public record StartRedirectClaimOptions(String refreshToken) {

        /**
         * Default options reading {@code as_refresh} from incoming request headers.
         */
        public static final StartRedirectClaimOptions DEFAULT = new StartRedirectClaimOptions(null);
    }

    /**
     * Options for {@link #createDeferredClaim}.
     *
     * @param ttlSeconds optional custom deferred claim token lifetime in seconds, or {@code null}.
     * @param expectedEmail optional expected email address enforced on redemption, or {@code null}.
     */
    public record CreateDeferredClaimOptions(Long ttlSeconds, String expectedEmail) {

        /**
         * Default options using project TTL and no email restriction.
         */
        public static final CreateDeferredClaimOptions DEFAULT = new CreateDeferredClaimOptions(null, null);
    }

    /**
     * Options passed to {@link #claim} across all four claim flows ({@code redirect},
     * {@code embedded}, {@code handoff}, {@code deferred}).
     */
    public static final class ClaimOptions {
        private final String provider;
        private final String userId;
        private final String externalId;
        private final String email;
        private final boolean emailVerified;
        private final String state;
        private final String claimCode;
        private final String deferredToken;
        private final boolean skipEmailCheck;
        private final String refreshToken;

        private ClaimOptions(Builder builder) {
            this.provider = builder.provider;
            this.userId = builder.userId;
            this.externalId = builder.externalId;
            this.email = builder.email;
            this.emailVerified = builder.emailVerified;
            this.state = builder.state;
            this.claimCode = builder.claimCode;
            this.deferredToken = builder.deferredToken;
            this.skipEmailCheck = builder.skipEmailCheck;
            this.refreshToken = builder.refreshToken;
        }

        /**
         * Creates a new builder for {@link ClaimOptions}.
         *
         * @param provider auth provider slug (for example {@code "workos"}, {@code "clerk"}, {@code "twitch"}).
         * @param userId user identifier assigned by your auth system.
         * @return new builder instance.
         */
        public static Builder builder(String provider, String userId) {
            return new Builder(provider, userId);
        }

        /**
         * Returns the auth provider slug.
         *
         * @return provider slug.
         */
        public String getProvider() {
            return provider;
        }

        /**
         * Returns the upstream provider user identifier.
         *
         * @return provider user ID.
         */
        public String getUserId() {
            return userId;
        }

        /**
         * Returns the optional canonical {@code prn_...} external ID, or {@code null}.
         *
         * @return external ID, or {@code null}.
         */
        public String getExternalId() {
            return externalId;
        }

        /**
         * Returns the user email address, or {@code null}.
         *
         * @return email address, or {@code null}.
         */
        public String getEmail() {
            return email;
        }

        /**
         * Reports whether the auth provider verified ownership of {@link #getEmail()}.
         *
         * @return {@code true} if verified.
         */
        public boolean isEmailVerified() {
            return emailVerified;
        }

        /**
         * Returns the Flow A ({@code redirect}) opaque OAuth {@code state}, or {@code null}.
         *
         * @return OAuth state, or {@code null}.
         */
        public String getState() {
            return state;
        }

        /**
         * Returns the Flow C ({@code handoff}) human-entered claim code, or {@code null}.
         *
         * @return claim code, or {@code null}.
         */
        public String getClaimCode() {
            return claimCode;
        }

        /**
         * Returns the Flow D ({@code deferred}) one-time deferred claim token, or {@code null}.
         *
         * @return deferred token, or {@code null}.
         */
        public String getDeferredToken() {
            return deferredToken;
        }

        /**
         * Reports whether the Flow D expected-email check should be bypassed.
         *
         * @return {@code true} to skip email verification.
         */
        public boolean isSkipEmailCheck() {
            return skipEmailCheck;
        }

        /**
         * Returns an explicit opaque refresh token override for Flow A/B, or {@code null}.
         *
         * @return explicit refresh token, or {@code null}.
         */
        public String getRefreshToken() {
            return refreshToken;
        }

        /**
         * Builder for {@link ClaimOptions}.
         */
        public static final class Builder {
            private final String provider;
            private final String userId;
            private String externalId;
            private String email;
            private boolean emailVerified;
            private String state;
            private String claimCode;
            private String deferredToken;
            private boolean skipEmailCheck;
            private String refreshToken;

            private Builder(String provider, String userId) {
                this.provider = Objects.requireNonNull(provider, "provider");
                this.userId = Objects.requireNonNull(userId, "userId");
            }

            /**
             * Sets the optional canonical {@code prn_...} external ID already stored on the provider.
             *
             * @param externalId external ID, or {@code null}.
             * @return this builder.
             */
            public Builder externalId(String externalId) {
                this.externalId = externalId;
                return this;
            }

            /**
             * Sets the user's email address.
             *
             * @param email email address, or {@code null}.
             * @return this builder.
             */
            public Builder email(String email) {
                this.email = email;
                return this;
            }

            /**
             * Sets whether the auth provider verified ownership of {@code email}.
             *
             * @param emailVerified {@code true} if verified.
             * @return this builder.
             */
            public Builder emailVerified(boolean emailVerified) {
                this.emailVerified = emailVerified;
                return this;
            }

            /**
             * Sets the Flow A ({@code redirect}) opaque OAuth {@code state} parameter.
             *
             * @param state OAuth state.
             * @return this builder.
             */
            public Builder state(String state) {
                this.state = state;
                return this;
            }

            /**
             * Sets the Flow C ({@code handoff}) human-entered claim code ({@code XXXX-YYYY}).
             *
             * @param claimCode claim code.
             * @return this builder.
             */
            public Builder claimCode(String claimCode) {
                this.claimCode = claimCode;
                return this;
            }

            /**
             * Sets the Flow D ({@code deferred}) one-time claim token ({@code dct_...}).
             *
             * @param deferredToken deferred claim token.
             * @return this builder.
             */
            public Builder deferredToken(String deferredToken) {
                this.deferredToken = deferredToken;
                return this;
            }

            /**
             * Sets whether to bypass the Flow D {@code expected_email} guard.
             *
             * @param skipEmailCheck {@code true} to bypass.
             * @return this builder.
             */
            public Builder skipEmailCheck(boolean skipEmailCheck) {
                this.skipEmailCheck = skipEmailCheck;
                return this;
            }

            /**
             * Sets an explicit opaque refresh token override for Flow A/B when not read from the
             * {@code as_refresh} cookie.
             *
             * @param refreshToken opaque refresh token.
             * @return this builder.
             */
            public Builder refreshToken(String refreshToken) {
                this.refreshToken = refreshToken;
                return this;
            }

            /**
             * Builds an immutable {@link ClaimOptions}.
             *
             * @return configured {@link ClaimOptions}.
             */
            public ClaimOptions build() {
                return new ClaimOptions(this);
            }
        }
    }

    /**
     * Optional per-call overrides for {@link #verifyWebhook} and {@link #handleWebhook}.
     *
     * @param secret optional webhook secret override (defaults to server-configured {@code webhookSecret}).
     * @param toleranceSeconds optional replay tolerance in seconds (defaults to {@code 300}).
     * @param nowSeconds optional Unix timestamp override in seconds, or {@code null}.
     */
    public record ServerWebhookOptions(String secret, Long toleranceSeconds, Long nowSeconds) {

        /**
         * Default webhook options using the server's configured secret and 300-second replay window.
         */
        public static final ServerWebhookOptions DEFAULT = new ServerWebhookOptions(null, null, null);
    }

    /**
     * Verifies an anonymous Bearer JWT locally against the cached project JWKS, enforcing
     * {@code anon == true}, {@code exp}, {@code iss}, and {@code aud}.
     *
     * @param token compact anonymous JWT string.
     * @return verified {@link AnonJwtClaims}.
     * @throws AnonSessionException when verification or claim validation fails.
     */
    public AnonJwtClaims verifyToken(String token) {
        return jwks.verifyAnonToken(token);
    }

    /**
     * Extracts and locally verifies an anonymous {@code Authorization: Bearer} JWT from incoming
     * HTTP headers with zero upstream hops.
     *
     * @param headers incoming HTTP headers map, or {@code null}.
     * @return verified {@link AnonymousSession}, or {@code null} when missing or invalid.
     */
    public AnonymousSession verifyHeaders(Map<String, List<String>> headers) {
        String bearer = AnonHttpClient.extractBearerFromHeaders(headers);
        if (bearer == null) {
            return null;
        }
        try {
            AnonJwtClaims claims = verifyToken(bearer);
            return new AnonymousSession(claims.sub(), claims.ctx(), claims.exp(), claims);
        } catch (AnonSessionException ignored) {
            return null;
        }
    }

    /**
     * Extracts and locally verifies an anonymous {@code Authorization: Bearer} JWT from incoming
     * HTTP request headers.
     *
     * @param headers incoming HTTP headers map, or {@code null}.
     * @return verified {@link AnonymousSession}, or {@code null} when missing or invalid.
     */
    public AnonymousSession verifyRequest(Map<String, List<String>> headers) {
        return verifyHeaders(headers);
    }

    /**
     * Extracts and locally verifies an anonymous {@code Authorization: Bearer} JWT from JDK
     * {@link HttpHeaders}.
     *
     * @param headers incoming JDK {@link HttpHeaders}, or {@code null}.
     * @return verified {@link AnonymousSession}, or {@code null} when missing or invalid.
     */
    public AnonymousSession verifyRequest(HttpHeaders headers) {
        return headers == null ? null : verifyHeaders(headers.map());
    }

    /**
     * Resolves a single canonical {@link AppSession} by pairing an optional authenticated user with
     * AnonSession's local JWKS verification and {@code provider_links} graph.
     *
     * <p>Authenticated users always take precedence over anonymous tokens. Pass {@code null} for
     * {@code authenticatedUser} on guest-only routes.
     *
     * @param headers incoming HTTP headers map, or {@code null}.
     * @param authenticatedUser optional authenticated user resolved by your auth stack, or {@code null}.
     * @return unified {@link AppSession}, or {@code null} when neither an authenticated nor anonymous session is present.
     * @throws AnonSessionException when resolving an uncached provider link fails without a stale entry.
     */
    public AppSession resolveHeaders(
            Map<String, List<String>> headers,
            AuthenticatedUserInput authenticatedUser) {
        if (authenticatedUser != null
                && AnonSessionPolicy.selectSessionKind(true, false) == SessionKind.AUTHENTICATED) {
            String canonicalExt = AnonSessionPolicy.isCanonicalPrincipalId(authenticatedUser.externalId())
                    ? authenticatedUser.externalId()
                    : null;

            String resolvedLink = canonicalExt != null
                    ? null
                    : resolveCanonicalPrincipalId(authenticatedUser.provider(), authenticatedUser.userId());

            String principalId = AnonSessionPolicy.resolveAuthenticatedPrincipalId(
                    canonicalExt,
                    resolvedLink,
                    authenticatedUser.userId());

            AuthenticatedSession authSession = new AuthenticatedSession(
                    principalId,
                    canonicalExt != null || (resolvedLink != null && !resolvedLink.isEmpty()),
                    authenticatedUser.provider(),
                    authenticatedUser.userId(),
                    authenticatedUser.orgId(),
                    authenticatedUser.email());
            return AppSession.ofAuthenticated(authSession);
        }

        AnonymousSession guest = verifyHeaders(headers);
        return guest == null ? null : AppSession.ofAnonymous(guest);
    }

    /**
     * Resolves a single canonical {@link AppSession} from incoming HTTP request headers and an
     * optional authenticated user.
     *
     * @param headers incoming HTTP headers map, or {@code null}.
     * @param authenticatedUser optional authenticated user, or {@code null}.
     * @return unified {@link AppSession}, or {@code null}.
     * @throws AnonSessionException when provider link resolution fails without a stale fallback.
     */
    public AppSession resolve(
            Map<String, List<String>> headers,
            AuthenticatedUserInput authenticatedUser) {
        return resolveHeaders(headers, authenticatedUser);
    }

    /**
     * Resolves a single canonical {@link AppSession} from JDK {@link HttpHeaders} and an optional
     * authenticated user.
     *
     * @param headers incoming JDK {@link HttpHeaders}, or {@code null}.
     * @param authenticatedUser optional authenticated user, or {@code null}.
     * @return unified {@link AppSession}, or {@code null}.
     * @throws AnonSessionException when provider link resolution fails without a stale fallback.
     */
    public AppSession resolve(HttpHeaders headers, AuthenticatedUserInput authenticatedUser) {
        return resolveHeaders(headers == null ? null : headers.map(), authenticatedUser);
    }

    /**
     * Mints an anonymous session from a trusted backend using {@code sk_...} (bypasses Turnstile,
     * PoW, and IP rate limits).
     *
     * @param options optional transport, context, and dedupe key (defaults to {@link MintSessionOptions#DEFAULT} when {@code null}).
     * @return minted session credentials paired with any {@code Set-Cookie} header.
     * @throws AnonSessionException when minting fails.
     */
    public MintedSession mintSession(MintSessionOptions options) {
        MintSessionOptions opts = options == null ? MintSessionOptions.DEFAULT : options;
        SessionTransport transport = opts.transport() == null ? SessionTransport.BEARER : opts.transport();

        Map<String, Object> body = new LinkedHashMap<>();
        body.put("transport", transport.getValue());
        if (opts.sessionType() != null) {
            body.put("session_type", opts.sessionType().getValue());
        }
        if (opts.context() != null) {
            body.put("context_json", serializeContext(opts.context()));
        }
        if (opts.dedupeKey() != null && !opts.dedupeKey().isEmpty()) {
            body.put("dedupe_key", opts.dedupeKey());
        }

        AnonHttpClient.Response<MintSessionResponse> res =
                http.request("POST", "/v1/sessions", body, MintSessionResponse.class, null);
        String setCookie = res.headers().firstValue("set-cookie").orElse(null);
        return new MintedSession(res.data(), setCookie);
    }

    /**
     * Shallow-merges server-controlled {@code context_json} on an active anonymous principal.
     *
     * @param principalId target anonymous principal identifier ({@code prn_...}).
     * @param contextPatch JSON context patch to merge (max 512 bytes serialized result).
     * @return updated {@link PrincipalInfo}.
     * @throws AnonSessionException when the principal is not found or context exceeds limits.
     */
    public PrincipalInfo updateContext(String principalId, Map<String, Object> contextPatch) {
        Objects.requireNonNull(principalId, "principalId");
        Objects.requireNonNull(contextPatch, "contextPatch");
        Map<String, Object> body = Map.of("context_json", serializeContext(contextPatch));
        return http
                .request("PATCH", "/v1/principals/" + principalId + "/context", body, PrincipalInfo.class, null)
                .data();
    }

    /**
     * Fetches status, merge pointer, and metadata for a principal.
     *
     * @param principalId target principal identifier ({@code prn_...}).
     * @return {@link PrincipalInfo} record from AnonSession.
     * @throws AnonSessionException when the principal does not exist.
     */
    public PrincipalInfo getPrincipal(String principalId) {
        Objects.requireNonNull(principalId, "principalId");
        return http.request("GET", "/v1/principals/" + principalId, null, PrincipalInfo.class, null).data();
    }

    /**
     * Revokes a principal and all of its active refresh-token families.
     *
     * @param principalId target principal identifier ({@code prn_...}).
     * @throws AnonSessionException when revocation fails.
     */
    public void revokePrincipal(String principalId) {
        Objects.requireNonNull(principalId, "principalId");
        http.request("POST", "/v1/principals/" + principalId + "/revoke", null, Void.class, null);
    }

    /**
     * Resolves a {@code (provider, userId)} pair to its canonical AnonSession {@code principal_id}
     * via {@code POST /v1/principals/resolve}.
     *
     * @param provider auth provider slug.
     * @param userId user identifier in your auth system.
     * @return {@link ResolveProviderResponse}.
     * @throws AnonSessionException when the API request fails.
     */
    public ResolveProviderResponse resolveProviderUser(String provider, String userId) {
        Objects.requireNonNull(provider, "provider");
        Objects.requireNonNull(userId, "userId");
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("provider", provider);
        body.put("provider_user_id", userId);
        return http.request("POST", "/v1/principals/resolve", body, ResolveProviderResponse.class, null).data();
    }

    /**
     * Starts a Flow A redirect claim intent bound to the visitor's anonymous session.
     *
     * <p>Extracts only {@code as_refresh} from {@code headers} into the JSON {@code refresh_token}
     * field and never forwards arbitrary incoming {@code Cookie} headers to AnonSession.
     *
     * @param headers incoming HTTP headers carrying the {@code as_refresh} cookie, or {@code null}.
     * @param options optional explicit refresh token override (defaults to {@link StartRedirectClaimOptions#DEFAULT} when {@code null}).
     * @return {@link RedirectClaimStarted} containing ticket ID, OAuth {@code state}, and expiry.
     * @throws AnonSessionException when the API request fails.
     */
    public RedirectClaimStarted startRedirectClaim(
            Map<String, List<String>> headers,
            StartRedirectClaimOptions options) {
        StartRedirectClaimOptions opts = options == null ? StartRedirectClaimOptions.DEFAULT : options;
        String refreshToken = opts.refreshToken();
        if (refreshToken == null || refreshToken.isEmpty()) {
            refreshToken = AnonHttpClient.extractCookieFromHeaders(headers, "as_refresh");
        }
        Map<String, Object> body = new LinkedHashMap<>();
        if (refreshToken != null && !refreshToken.isEmpty()) {
            body.put("refresh_token", refreshToken);
        }
        return http.request("POST", "/v1/claims/redirect", body, RedirectClaimStarted.class, null).data();
    }

    /**
     * Creates a Flow D long-lived deferred claim token ({@code dct_...}) suitable for receipt
     * emails or SMS links.
     *
     * @param principalId active anonymous principal identifier ({@code prn_...}).
     * @param options optional TTL and expected email guard (defaults to {@link CreateDeferredClaimOptions#DEFAULT} when {@code null}).
     * @return {@link DeferredClaimCreated} containing ticket ID, one-time deferred token, and expiry.
     * @throws AnonSessionException when the API request fails.
     */
    public DeferredClaimCreated createDeferredClaim(
            String principalId,
            CreateDeferredClaimOptions options) {
        Objects.requireNonNull(principalId, "principalId");
        CreateDeferredClaimOptions opts = options == null ? CreateDeferredClaimOptions.DEFAULT : options;

        Map<String, Object> body = new LinkedHashMap<>();
        body.put("principal_id", principalId);
        if (opts.ttlSeconds() != null && opts.ttlSeconds() > 0L) {
            body.put("ttl_seconds", opts.ttlSeconds());
        }
        if (opts.expectedEmail() != null && !opts.expectedEmail().isEmpty()) {
            body.put("expected_email", opts.expectedEmail());
        }
        return http.request("POST", "/v1/claims/deferred", body, DeferredClaimCreated.class, null).data();
    }

    /**
     * Atomically claims an anonymous principal across any of the four claim flows:
     *
     * <ul>
     *   <li>Set {@code state} for Flow A ({@code redirect}).
     *   <li>Set {@code claimCode} for Flow C ({@code handoff}).
     *   <li>Set {@code deferredToken} for Flow D ({@code deferred}).
     *   <li>Leave all three unset for Flow B ({@code embedded}), reading only {@code as_refresh}
     *       from {@code headers} or {@code opts.getRefreshToken()}.
     * </ul>
     *
     * <p>Never forwards arbitrary incoming {@code Cookie} headers to AnonSession.
     *
     * @param headers incoming HTTP request headers, or {@code null} for handoff/deferred flows.
     * @param options authenticated user details and flow-specific claim proof.
     * @return normalized {@link ClaimResult}.
     * @throws AnonSessionException when proof validation, email verification, or claim completion fails.
     */
    public ClaimResult claim(Map<String, List<String>> headers, ClaimOptions options) {
        Objects.requireNonNull(options, "options");
        String refreshToken = options.getRefreshToken();
        if (refreshToken == null || refreshToken.isEmpty()) {
            refreshToken = AnonHttpClient.extractCookieFromHeaders(headers, "as_refresh");
        }

        boolean providerHadExternalId = AnonSessionPolicy.isCanonicalPrincipalId(options.getExternalId());
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("provider", options.getProvider());
        body.put("provider_user_id", options.getUserId());
        body.put("provider_had_external_id", providerHadExternalId);

        if (options.getState() != null && !options.getState().isEmpty()) {
            body.put("mode", ClaimMode.REDIRECT.getValue());
            body.put("state", options.getState());
            if (refreshToken != null && !refreshToken.isEmpty()) {
                body.put("refresh_token", refreshToken);
            }
        } else if (options.getClaimCode() != null && !options.getClaimCode().isEmpty()) {
            body.put("mode", ClaimMode.HANDOFF.getValue());
            body.put("claim_code", options.getClaimCode());
        } else if (options.getDeferredToken() != null && !options.getDeferredToken().isEmpty()) {
            body.put("mode", ClaimMode.DEFERRED.getValue());
            body.put("deferred_token", options.getDeferredToken());
            body.put("skip_email_check", options.isSkipEmailCheck());
            if (AnonSessionPolicy.canSendVerifiedEmail(options.getEmail(), options.isEmailVerified())) {
                body.put("verified_email", options.getEmail());
            }
        } else {
            body.put("mode", ClaimMode.EMBEDDED.getValue());
            if (refreshToken != null && !refreshToken.isEmpty()) {
                body.put("refresh_token", refreshToken);
            }
        }

        AnonHttpClient.Response<ClaimOutcome> res =
                http.request("POST", "/v1/claims/complete", body, ClaimOutcome.class, null);
        ClaimOutcome outcome = res.data();
        Map<String, Object> parsedContext = JsonSupport.parseContextJson(outcome.contextJson());

        resolvedLinkCache.put(
                options.getProvider() + ":" + options.getUserId(),
                new CachedLink(outcome.principalId(), clock.millis()));

        if (!outcome.idempotentReplay() || runHooksOnReplay) {
            if (outcome.outcome() == ClaimOutcomeKind.PROMOTED && onPromote != null) {
                onPromote.accept(new PromoteHookEvent(
                        outcome.principalId(),
                        options.getProvider(),
                        options.getUserId(),
                        parsedContext,
                        outcome.shouldWriteExternalId(),
                        outcome));
            } else if (outcome.outcome() == ClaimOutcomeKind.MERGED
                    && outcome.mergedFromPrincipalId() != null
                    && !outcome.mergedFromPrincipalId().isEmpty()
                    && onMerge != null) {
                onMerge.accept(new MergeHookEvent(
                        outcome.mergedFromPrincipalId(),
                        outcome.principalId(),
                        options.getProvider(),
                        options.getUserId(),
                        parsedContext,
                        outcome));
            }
        }

        String clearCookieHeader = res.headers().firstValue("set-cookie").orElse(null);
        return new ClaimResult(
                outcome.outcome(),
                outcome.principalId(),
                outcome.mergedFromPrincipalId(),
                outcome.provider(),
                outcome.providerUserId(),
                parsedContext,
                outcome.shouldWriteExternalId(),
                outcome.idempotentReplay(),
                clearCookieHeader,
                outcome);
    }

    /**
     * Verifies an incoming webhook request using the server's configured {@code webhookSecret} (or
     * an override in {@code options}).
     *
     * @param headers incoming HTTP headers.
     * @param rawBody exact raw request body bytes received over the wire.
     * @param options optional secret and replay-window overrides (defaults to {@link ServerWebhookOptions#DEFAULT} when {@code null}).
     * @return verified {@link WebhookEvent}.
     * @throws AnonSessionException when no secret is configured, signature verification fails, or payload is malformed.
     */
    public WebhookEvent verifyWebhook(
            Map<String, List<String>> headers,
            byte[] rawBody,
            ServerWebhookOptions options) {
        Webhooks.VerifyWebhookOptions verifyOpts = resolveWebhookOptions(options);
        return Webhooks.verifyWebhookRequest(headers, rawBody, verifyOpts);
    }

    /**
     * Verifies an incoming webhook request and dispatches it to typed {@link Webhooks.WebhookHandlers}.
     *
     * @param headers incoming HTTP headers.
     * @param rawBody exact raw request body bytes received over the wire.
     * @param options optional secret and replay-window overrides (defaults to {@link ServerWebhookOptions#DEFAULT} when {@code null}).
     * @param handlers optional typed webhook callbacks, or {@code null}.
     * @return verified {@link WebhookEvent} after handlers complete.
     * @throws AnonSessionException when no secret is configured, signature verification fails, or payload is malformed.
     */
    public WebhookEvent handleWebhook(
            Map<String, List<String>> headers,
            byte[] rawBody,
            ServerWebhookOptions options,
            Webhooks.WebhookHandlers handlers) {
        Webhooks.VerifyWebhookOptions verifyOpts = resolveWebhookOptions(options);
        return Webhooks.handleWebhook(headers, rawBody, verifyOpts, handlers);
    }

    private Webhooks.VerifyWebhookOptions resolveWebhookOptions(ServerWebhookOptions options) {
        ServerWebhookOptions opts = options == null ? ServerWebhookOptions.DEFAULT : options;
        String secret = (opts.secret() != null && !opts.secret().isEmpty())
                ? opts.secret()
                : webhookSecret;
        if (secret == null || secret.isEmpty()) {
            throw new AnonSessionException(
                    500,
                    "missing_webhook_secret",
                    "Configure webhookSecret on AnonSessionServer.Builder or pass secret in ServerWebhookOptions");
        }
        return new Webhooks.VerifyWebhookOptions(secret, opts.toleranceSeconds(), opts.nowSeconds());
    }

    private String resolveCanonicalPrincipalId(String provider, String userId) {
        String key = provider + ":" + userId;
        long nowMs = clock.millis();
        CachedLink hit = resolvedLinkCache.get(key);
        if (hit != null && (nowMs - hit.cachedAtMs()) < RESOLVED_LINK_CACHE_TTL_MS) {
            return hit.principalId();
        }

        try {
            ResolveProviderResponse res = resolveProviderUser(provider, userId);
            if (res.found() && res.principalId() != null && !res.principalId().isEmpty()) {
                resolvedLinkCache.put(key, new CachedLink(res.principalId(), clock.millis()));
                return res.principalId();
            }
            return null;
        } catch (RuntimeException err) {
            if (hit != null) {
                return hit.principalId();
            }
            throw err;
        }
    }

    private static String serializeContext(Map<String, Object> context) {
        try {
            return JsonSupport.MAPPER.writeValueAsString(context);
        } catch (IOException e) {
            throw new AnonSessionException(400, "invalid_context", "Failed to serialize context: " + e.getMessage(), e);
        }
    }
}
