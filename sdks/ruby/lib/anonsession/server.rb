# frozen_string_literal: true

require "json"
require_relative "error"
require_relative "http"
require_relative "jwks"
require_relative "policy"
require_relative "types"
require_relative "webhook"

module AnonSession
  # Non-invasive, provider-agnostic server SDK for AnonSession.
  #
  # Verifies anonymous JWTs locally with zero network hops across `ES256`, `RS256`, and
  # Post-Quantum `ML-DSA-44` / `ML-DSA-65`, pairs with any existing auth library (WorkOS,
  # Clerk, Devise, OmniAuth, Rodauth, custom auth, or no auth at all) via {#resolve},
  # executes all four atomic claim flows via {#claim}, and verifies signed webhook events
  # via {#verify_webhook} / {#handle_webhook}.
  #
  # Never persists or forwards cookies across requests.
  #
  # @example Creating a server instance in Rails or Sinatra
  #   anon = AnonSession::Server.new(
  #     project_id: ENV.fetch("ANONSESSION_PROJECT_ID"),
  #     secret_key: ENV.fetch("ANONSESSION_SECRET_KEY"),
  #     webhook_secret: ENV["ANONSESSION_WEBHOOK_SECRET"]
  #   )
  #   guest = anon.verify_request(request)
  class Server
    # TTL in milliseconds for the in-memory `provider_links` resolution cache (60 seconds).
    #
    # @return [Integer]
    LINK_CACHE_TTL_MS = 60 * 1000

    # Underlying local {JwksVerifier} instance.
    #
    # @return [JwksVerifier]
    attr_reader :jwks

    # Creates a provider-agnostic {AnonSession::Server} bound to your project.
    #
    # @param project_id [String] Project identifier (`prj_...`) used for JWKS discovery and JWT `aud`.
    # @param secret_key [String] Project secret key (`sk_...`) used for privileged server-side calls.
    # @param base_url [String] AnonSession API base URL (default: {DEFAULT_BASE_URL}).
    # @param expected_issuer [String, nil] Optional JWT `iss` override (default: `"#{base_url}/v1/projects/#{project_id}"`).
    # @param webhook_secret [String, nil] Optional default webhook signing secret (`whsec_...`).
    # @param on_promote [#call, nil] Optional hook invoked with {PromoteHookEvent} on promoted claims.
    # @param on_merge [#call, nil] Optional hook invoked with {MergeHookEvent} on merged claims.
    # @param run_hooks_on_replay [Boolean] Whether to run promote/merge hooks on idempotent claim replays (default: `true`).
    # @param verify_algorithm [#call, nil] Optional custom signature verifier override for {JwksVerifier}.
    # @param open_timeout [Numeric] HTTP open timeout in seconds (default: `10`).
    # @param read_timeout [Numeric] HTTP read timeout in seconds (default: `30`).
    # @param jwks_cache_ttl_ms [Integer] JWKS cache TTL in milliseconds (default: `300_000`).
    # @param jwks_max_stale_ms [Integer] JWKS maximum stale fallback age in milliseconds (default: `3_600_000`).
    # @param jwks_kid_miss_cooldown_ms [Integer] JWKS kid-miss cooldown in milliseconds (default: `30_000`).
    # @param jwks_failure_backoff_ms [Integer] JWKS failure backoff in milliseconds (default: `30_000`).
    # @param clock_tolerance_seconds [Integer] JWT `exp`/`nbf` clock-skew tolerance in seconds (default: `30`).
    def initialize(
      project_id:,
      secret_key:,
      base_url: DEFAULT_BASE_URL,
      expected_issuer: nil,
      webhook_secret: nil,
      on_promote: nil,
      on_merge: nil,
      run_hooks_on_replay: true,
      verify_algorithm: nil,
      open_timeout: DEFAULT_OPEN_TIMEOUT,
      read_timeout: DEFAULT_READ_TIMEOUT,
      jwks_cache_ttl_ms: JwksVerifier::DEFAULT_CACHE_TTL_MS,
      jwks_max_stale_ms: JwksVerifier::DEFAULT_MAX_STALE_MS,
      jwks_kid_miss_cooldown_ms: JwksVerifier::DEFAULT_KID_MISS_COOLDOWN_MS,
      jwks_failure_backoff_ms: JwksVerifier::DEFAULT_FAILURE_BACKOFF_MS,
      clock_tolerance_seconds: JwksVerifier::DEFAULT_CLOCK_TOLERANCE_SECONDS
    )
      resolved_base = (base_url.nil? || base_url.empty? ? DEFAULT_BASE_URL : base_url).sub(%r{/+\z}, "")
      @http = HttpClient.new(
        api_key: secret_key,
        base_url: resolved_base,
        persist_cookies: false,
        open_timeout: open_timeout,
        read_timeout: read_timeout
      )
      jwks_http = HttpClient.new(
        api_key: "",
        base_url: resolved_base,
        persist_cookies: false,
        open_timeout: open_timeout,
        read_timeout: read_timeout
      )
      @jwks = JwksVerifier.new(
        jwks_url: "#{resolved_base}/v1/projects/#{project_id}/.well-known/jwks.json",
        expected_issuer: expected_issuer || "#{resolved_base}/v1/projects/#{project_id}",
        expected_audience: project_id,
        cache_ttl_ms: jwks_cache_ttl_ms,
        max_stale_ms: jwks_max_stale_ms,
        kid_miss_cooldown_ms: jwks_kid_miss_cooldown_ms,
        failure_backoff_ms: jwks_failure_backoff_ms,
        clock_tolerance_seconds: clock_tolerance_seconds,
        verify_algorithm: verify_algorithm,
        http_client: jwks_http
      )
      @webhook_secret = webhook_secret
      @on_promote = on_promote
      @on_merge = on_merge
      @run_hooks_on_replay = run_hooks_on_replay == true

      @cache_mutex = Mutex.new
      @resolved_link_cache = {}
    end

    # Verifies an anonymous Bearer JWT locally against the cached project JWKS, enforcing
    # `anon == true` (or `kind == "anon"`), `exp`, `iss`, and `aud`.
    #
    # @param token [String] Compact anonymous JWT string.
    # @param now_sec [Integer, nil] Optional current Unix timestamp override for deterministic tests.
    # @return [AnonJwtClaims] Verified anonymous JWT claims.
    # @raise [AnonSession::Error] When malformed, expired, not anonymous, or signature verification fails.
    def verify_token(token, now_sec: nil)
      @jwks.verify_anon_token(token, now_sec: now_sec)
    end

    # Extracts and locally verifies an anonymous `Authorization: Bearer` JWT from HTTP headers
    # (Hash, Rack env, or header map) with zero upstream hops.
    #
    # @param headers [Hash, Object, nil] Incoming HTTP headers or Rack env.
    # @param now_sec [Integer, nil] Optional current Unix timestamp override for deterministic tests.
    # @return [AnonymousSession, nil] Verified anonymous session, or `nil` when absent or invalid.
    def verify_headers(headers, now_sec: nil)
      bearer = HttpHelpers.extract_bearer_from_headers(headers)
      return nil if bearer.nil? || bearer.empty?

      claims = verify_token(bearer, now_sec: now_sec)
      AnonymousSession.new(
        kind: "anonymous",
        principal_id: claims.sub,
        is_anonymous: true,
        context: claims.ctx,
        expires_at: claims.exp,
        claims: claims
      )
    rescue Error
      nil
    end

    # Extracts and locally verifies an anonymous `Authorization: Bearer` JWT from an incoming
    # HTTP request object (Rack/Rails/Sinatra/WEBrick request or Hash).
    #
    # @param request [Object, Hash, nil] Incoming HTTP request.
    # @param now_sec [Integer, nil] Optional current Unix timestamp override for deterministic tests.
    # @return [AnonymousSession, nil] Verified anonymous session, or `nil` when absent or invalid.
    def verify_request(request, now_sec: nil)
      return nil if request.nil?

      verify_headers(request, now_sec: now_sec)
    end

    # Resolves a single canonical session ({AuthenticatedSession} or {AnonymousSession}) from
    # incoming headers and an optional authenticated user from your existing auth library.
    #
    # Authenticated users always take precedence over anonymous Bearer tokens. When
    # `authenticated_user.external_id` is already prefixed with `prn_`, `/v1/principals/resolve`
    # is skipped completely. Otherwise, the `provider_links` mapping is cached for 60 seconds with
    # stale fallback on upstream outage.
    #
    # @param headers [Hash, Object, nil] Incoming HTTP headers or Rack env.
    # @param authenticated_user [AuthenticatedUserInput, Hash, nil] Optional authenticated user
    #   (may also be passed via the `authenticated_user:` keyword argument).
    # @param now_sec [Integer, nil] Optional current Unix timestamp override for deterministic tests.
    # @return [AuthenticatedSession, AnonymousSession, nil] Resolved session or `nil`.
    def resolve_headers(headers, authenticated_user = nil, now_sec: nil, **kwargs)
      if authenticated_user.nil? && !kwargs.empty?
        if kwargs.key?(:authenticated_user)
          authenticated_user = kwargs.delete(:authenticated_user)
        elsif kwargs.key?(:provider) || kwargs.key?("provider")
          authenticated_user = kwargs
          kwargs = {}
        end
      end
      raise ArgumentError, "unknown keywords: #{kwargs.keys.join(", ")}" unless kwargs.empty?

      auth_user = AuthenticatedUserInput.coerce(authenticated_user)

      if auth_user && Policy.select_session_kind(
        has_provider_user: true,
        has_valid_anon_claims: false
      ) == "authenticated"
        canonical_ext = Policy.canonical_principal_id?(auth_user.external_id) ? auth_user.external_id : nil
        resolved_link = if Policy.should_resolve_provider_link?(auth_user.external_id)
                          resolve_canonical_principal_id(auth_user.provider, auth_user.user_id)
                        end
        principal_id = Policy.select_canonical_user_id(canonical_ext, resolved_link, auth_user.user_id)

        return AuthenticatedSession.new(
          kind: "authenticated",
          principal_id: principal_id,
          principal_linked: !canonical_ext.nil? || (!resolved_link.nil? && !resolved_link.empty?),
          is_anonymous: false,
          provider: auth_user.provider,
          user_id: auth_user.user_id,
          org_id: auth_user.org_id,
          email: auth_user.email
        )
      end

      verify_headers(headers, now_sec: now_sec)
    end

    # Resolves a single canonical session ({AuthenticatedSession} or {AnonymousSession}) from
    # an incoming HTTP request and an optional authenticated user.
    #
    # @param request [Object, Hash, nil] Incoming HTTP request.
    # @param authenticated_user [AuthenticatedUserInput, Hash, nil] Optional authenticated user
    #   (may also be passed via the `authenticated_user:` keyword argument).
    # @param now_sec [Integer, nil] Optional current Unix timestamp override for deterministic tests.
    # @return [AuthenticatedSession, AnonymousSession, nil] Resolved session or `nil`.
    def resolve(request, authenticated_user = nil, now_sec: nil, **kwargs)
      resolve_headers(request, authenticated_user, now_sec: now_sec, **kwargs)
    end

    # Mints an anonymous session from a trusted backend using `sk_...` (bypasses Turnstile, PoW,
    # and IP rate limits).
    #
    # @param transport [String] Refresh token transport (`"bearer"` default or `"cookie"`).
    # @param session_type [String, nil] Optional session type (`"human"` or `"agent"`) recorded on the principal.
    # @param context [Hash, nil] Trusted server-controlled JSON context stamped into JWT `ctx` (max 512 bytes).
    # @param dedupe_key [String, nil] Deterministic deduplication key returning the same active principal.
    # @return [MintedSession] Minted session paired with any `Set-Cookie` header to forward to the browser.
    # @raise [AnonSession::Error] When the API rejects the secret key or context payload.
    def mint_session(transport: "bearer", session_type: nil, context: nil, dedupe_key: nil)
      body = { "transport" => transport.to_s }
      unless session_type.nil?
        st = session_type.to_s
        unless SESSION_TYPES.include?(st)
          raise ArgumentError, "Unsupported session_type: #{session_type.inspect} (expected 'human' or 'agent')"
        end

        body["session_type"] = st
      end
      body["context_json"] = JSON.generate(context) unless context.nil?
      body["dedupe_key"] = dedupe_key unless dedupe_key.nil? || dedupe_key.empty?

      res = @http.request("POST", "/v1/sessions", body: body)
      MintedSession.new(
        session: MintSessionResponse.from_hash(res[:data] || {}),
        set_cookie: res[:set_cookie]
      )
    end

    # Shallow-merges server-controlled `context_json` stored on an active anonymous principal.
    #
    # @param principal_id [String] Target anonymous principal identifier (`prn_...`).
    # @param context [Hash] JSON context patch to merge (max 512 bytes serialized result).
    # @return [PrincipalInfo] Updated principal metadata.
    # @raise [AnonSession::Error] When the principal is not found or context exceeds size limits.
    def update_context(principal_id, context)
      res = @http.request(
        "PATCH",
        "/v1/principals/#{principal_id}/context",
        body: { "context_json" => JSON.generate(context) }
      )
      PrincipalInfo.from_hash(res[:data] || {})
    end

    # Fetches status, merge pointer, and metadata for a principal (`GET /v1/principals/:id`).
    #
    # @param principal_id [String] Target principal identifier (`prn_...`).
    # @return [PrincipalInfo] Principal record from AnonSession.
    # @raise [AnonSession::Error] When the principal does not exist.
    def get_principal(principal_id)
      res = @http.request("GET", "/v1/principals/#{principal_id}")
      PrincipalInfo.from_hash(res[:data] || {})
    end

    # Revokes a principal and all of its active refresh-token families (`POST /v1/principals/:id/revoke`).
    #
    # @param principal_id [String] Target principal identifier (`prn_...`).
    # @return [void]
    # @raise [AnonSession::Error] When revocation fails.
    def revoke_principal(principal_id)
      @http.request("POST", "/v1/principals/#{principal_id}/revoke")
      nil
    end

    # Resolves a `(provider, user_id)` pair to its canonical AnonSession `principal_id`
    # via `POST /v1/principals/resolve`.
    #
    # @param provider [String] Auth provider slug (e.g. `"workos"`, `"clerk"`, `"twitch"`).
    # @param user_id [String] User identifier in your auth system.
    # @return [ResolveProviderResponse] Resolution response indicating whether a link exists.
    # @raise [AnonSession::Error] When the API request fails.
    def resolve_provider_user(provider, user_id)
      res = @http.request(
        "POST",
        "/v1/principals/resolve",
        body: {
          "provider" => provider.to_s,
          "provider_user_id" => user_id.to_s
        }
      )
      ResolveProviderResponse.from_hash(res[:data] || {})
    end

    # Starts a Flow A redirect claim intent bound to the visitor's anonymous session family and
    # returns an opaque `state` parameter to pass through your existing OAuth redirect flow.
    #
    # Extracts ONLY `as_refresh` from incoming headers into JSON `refresh_token` and NEVER forwards
    # unrelated incoming `Cookie` headers to AnonSession.
    #
    # @param request_or_headers [Object, Hash, nil] Incoming request or headers carrying `as_refresh`, or `nil`.
    # @param refresh_token [String, nil] Explicit opaque refresh token override when not read from `as_refresh`.
    # @return [RedirectClaimStarted] Created redirect claim ticket and opaque `state`.
    # @raise [AnonSession::Error] When starting the redirect claim fails.
    def start_redirect_claim(request_or_headers = nil, refresh_token: nil)
      token = extract_safe_refresh_token(request_or_headers, refresh_token)
      body = {}
      body["refresh_token"] = token if token && !token.empty?

      res = @http.request("POST", "/v1/claims/redirect", body: body)
      RedirectClaimStarted.from_hash(res[:data] || {})
    end

    # Creates a Flow D long-lived deferred claim token (`dct_...`) suitable for receipt emails or SMS links.
    #
    # @param principal_id [String] Active anonymous principal identifier (`prn_...`).
    # @param ttl_seconds [Integer, nil] Optional custom token lifetime in seconds.
    # @param expected_email [String, nil] Optional expected email enforced on redemption.
    # @return [DeferredClaimCreated] Ticket ID, one-time `deferred_token`, and expiry timestamp.
    # @raise [AnonSession::Error] When deferred claim creation fails.
    def create_deferred_claim(principal_id, ttl_seconds: nil, expected_email: nil)
      body = { "principal_id" => principal_id.to_s }
      body["ttl_seconds"] = ttl_seconds.to_i if ttl_seconds&.to_i&.positive?
      body["expected_email"] = expected_email if expected_email && !expected_email.empty?

      res = @http.request("POST", "/v1/claims/deferred", body: body)
      DeferredClaimCreated.from_hash(res[:data] || {})
    end

    # Atomically claims an anonymous principal into your authenticated user account across any of
    # the four claim flows:
    # - Flow A (`redirect`): pass `state:`.
    # - Flow C (`handoff`): pass `claim_code:`.
    # - Flow D (`deferred`): pass `deferred_token:`.
    # - Flow B (`embedded`): omit all three; reads `as_refresh` from `request_or_headers` or `refresh_token:`.
    #
    # NEVER forwards unrelated incoming `Cookie` headers to AnonSession. Only sends `verified_email`
    # when {Policy.can_send_verified_email?} returns `true`. Runs `on_promote`/`on_merge` hooks
    # (including on idempotent replays by default so transient DB failures recover on retry).
    #
    # @param request_or_headers [Object, Hash, nil] Incoming request or headers (used to extract `as_refresh`), or `nil`.
    # @param provider [String] Auth provider slug (e.g. `"workos"`, `"clerk"`, `"devise"`).
    # @param user_id [String] User identifier in your auth system.
    # @param external_id [String, nil] Optional canonical `prn_...` already stored on provider's `external_id`.
    # @param email [String, nil] Optional user email address.
    # @param email_verified [Boolean] Whether your auth provider verified ownership of `email`.
    # @param state [String, nil] Flow A (`redirect`) opaque OAuth `state`.
    # @param claim_code [String, nil] Flow C (`handoff`) human-entered claim code (`XXXX-YYYY`).
    # @param deferred_token [String, nil] Flow D (`deferred`) one-time claim token (`dct_...`).
    # @param skip_email_check [Boolean] Flow D (`deferred`): bypass `expected_email` guard when `true`.
    # @param refresh_token [String, nil] Explicit opaque refresh token override for Flow A/B.
    # @return [ClaimResult] Normalized claim result with parsed `context` and `clear_cookie_header`.
    # @raise [AnonSession::Error] When claim completion fails.
    def claim(
      request_or_headers = nil,
      provider:,
      user_id:,
      external_id: nil,
      email: nil,
      email_verified: false,
      state: nil,
      claim_code: nil,
      deferred_token: nil,
      skip_email_check: false,
      refresh_token: nil
    )
      token = extract_safe_refresh_token(request_or_headers, refresh_token)
      provider_had_external_id = Policy.canonical_principal_id?(external_id)

      body = {
        "provider" => provider.to_s,
        "provider_user_id" => user_id.to_s,
        "provider_had_external_id" => provider_had_external_id
      }

      if state && !state.empty?
        body["mode"] = "redirect"
        body["state"] = state
        body["refresh_token"] = token if token && !token.empty?
      elsif claim_code && !claim_code.empty?
        body["mode"] = "handoff"
        body["claim_code"] = claim_code
      elsif deferred_token && !deferred_token.empty?
        body["mode"] = "deferred"
        body["deferred_token"] = deferred_token
        body["skip_email_check"] = skip_email_check == true
        body["verified_email"] = email if Policy.can_send_verified_email?(email, email_verified)
      else
        body["mode"] = "embedded"
        body["refresh_token"] = token if token && !token.empty?
      end

      res = @http.request("POST", "/v1/claims/complete", body: body)
      outcome = ClaimOutcome.from_hash(res[:data] || {})
      context = Webhook.parse_context_json(outcome.context_json)

      @cache_mutex.synchronize do
        @resolved_link_cache["#{provider}:#{user_id}"] = {
          principal_id: outcome.principal_id,
          cached_at_ms: monotonic_ms
        }
      end

      if !outcome.idempotent_replay || @run_hooks_on_replay
        if outcome.outcome == "promoted" && @on_promote
          @on_promote.call(
            PromoteHookEvent.new(
              principal_id: outcome.principal_id,
              provider: provider.to_s,
              user_id: user_id.to_s,
              context: context,
              should_write_external_id: outcome.should_write_external_id,
              outcome: outcome
            )
          )
        elsif outcome.outcome == "merged" && outcome.merged_from_principal_id && @on_merge
          @on_merge.call(
            MergeHookEvent.new(
              from_principal_id: outcome.merged_from_principal_id,
              to_principal_id: outcome.principal_id,
              provider: provider.to_s,
              user_id: user_id.to_s,
              context: context,
              outcome: outcome
            )
          )
        end
      end

      ClaimResult.new(
        outcome: outcome.outcome,
        principal_id: outcome.principal_id,
        merged_from_principal_id: outcome.merged_from_principal_id,
        provider: outcome.provider,
        user_id: outcome.provider_user_id,
        context: context,
        should_write_external_id: outcome.should_write_external_id,
        idempotent_replay: outcome.idempotent_replay,
        clear_cookie_header: res[:set_cookie],
        raw: outcome
      )
    end

    # Verifies an incoming `X-AnonSession-Signature` webhook request using the configured
    # `webhook_secret` (or per-call `secret:` override).
    #
    # @param headers [Hash, Object] Incoming HTTP headers, Rack env, or request object.
    # @param raw_body [String] Exact raw request body bytes received over the wire.
    # @param secret [String, nil] Optional webhook secret override.
    # @param tolerance_sec [Integer] Maximum allowed timestamp drift in seconds (default: `300`).
    # @param now_sec [Integer, nil] Optional current Unix timestamp override for deterministic tests.
    # @return [PrincipalPromotedWebhookEvent, PrincipalMergedWebhookEvent, PrincipalExpiredWebhookEvent]
    # @raise [AnonSession::Error] With `500 missing_webhook_secret`, `401 invalid_webhook_signature`,
    #   or `400 invalid_webhook_payload`/`unknown_webhook_event`.
    def verify_webhook(headers:, raw_body:, secret: nil, tolerance_sec: Webhook::DEFAULT_TOLERANCE_SECONDS,
                       now_sec: nil)
      resolved_secret = resolve_webhook_secret!(secret)
      Webhook.verify_webhook_request(
        headers: headers,
        raw_body: raw_body,
        secret: resolved_secret,
        tolerance_sec: tolerance_sec,
        now_sec: now_sec
      )
    end

    # Verifies an incoming `X-AnonSession-Signature` webhook request and dispatches it to typed handlers.
    #
    # @param headers [Hash, Object] Incoming HTTP headers, Rack env, or request object.
    # @param raw_body [String] Exact raw request body bytes received over the wire.
    # @param secret [String, nil] Optional webhook secret override.
    # @param tolerance_sec [Integer] Maximum allowed timestamp drift in seconds (default: `300`).
    # @param now_sec [Integer, nil] Optional current Unix timestamp override for deterministic tests.
    # @param on_promoted [#call, nil] Handler for `principal.promoted`.
    # @param on_merged [#call, nil] Handler for `principal.merged`.
    # @param on_expired [#call, nil] Handler for `principal.expired`.
    # @param on_event [#call, nil] Catch-all handler invoked after any specific handler.
    # @return [PrincipalPromotedWebhookEvent, PrincipalMergedWebhookEvent, PrincipalExpiredWebhookEvent]
    # @raise [AnonSession::Error] When secret is missing, signature fails, or payload is malformed.
    def handle_webhook(
      headers:,
      raw_body:,
      secret: nil,
      tolerance_sec: Webhook::DEFAULT_TOLERANCE_SECONDS,
      now_sec: nil,
      on_promoted: nil,
      on_merged: nil,
      on_expired: nil,
      on_event: nil
    )
      resolved_secret = resolve_webhook_secret!(secret)
      Webhook.handle_webhook(
        headers: headers,
        raw_body: raw_body,
        secret: resolved_secret,
        tolerance_sec: tolerance_sec,
        now_sec: now_sec,
        on_promoted: on_promoted,
        on_merged: on_merged,
        on_expired: on_expired,
        on_event: on_event
      )
    end

    private

    def monotonic_ms
      Process.clock_gettime(Process::CLOCK_MONOTONIC, :millisecond)
    end

    def extract_safe_refresh_token(request_or_headers, explicit_refresh_token)
      return explicit_refresh_token if explicit_refresh_token && !explicit_refresh_token.empty?
      return nil if request_or_headers.nil?

      cookie_name = "as_refresh"
      return nil unless Policy.safe_cookie_forward?(cookie_name)

      HttpHelpers.extract_cookie_from_headers(request_or_headers, cookie_name)
    end

    def resolve_webhook_secret!(override)
      resolved = override && !override.empty? ? override : @webhook_secret
      return resolved if resolved && !resolved.empty?

      raise Error.new(
        status: 500,
        code: "missing_webhook_secret",
        message: "Pass webhook_secret to AnonSession::Server.new or secret: to verify_webhook/handle_webhook"
      )
    end

    def resolve_canonical_principal_id(provider, user_id)
      cache_key = "#{provider}:#{user_id}"
      hit = @cache_mutex.synchronize { @resolved_link_cache[cache_key] }

      return hit[:principal_id] if hit && (monotonic_ms - hit[:cached_at_ms]) < LINK_CACHE_TTL_MS

      begin
        res = resolve_provider_user(provider, user_id)
        if res.found && res.principal_id && !res.principal_id.empty?
          @cache_mutex.synchronize do
            @resolved_link_cache[cache_key] = {
              principal_id: res.principal_id,
              cached_at_ms: monotonic_ms
            }
          end
          return res.principal_id
        end

        nil
      rescue StandardError => e
        return hit[:principal_id] if hit

        raise e
      end
    end
  end
end
