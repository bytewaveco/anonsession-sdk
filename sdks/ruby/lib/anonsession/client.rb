# frozen_string_literal: true

require "digest"
require "securerandom"
require_relative "error"
require_relative "http"
require_relative "policy"
require_relative "pow"
require_relative "types"

module AnonSession
  # Thread-safe in-memory refresh-token storage adapter for `transport: "bearer"` clients.
  #
  # Custom storage adapters must implement `#get_item(key)`, `#set_item(key, value)`,
  # and `#remove_item(key)`.
  class MemoryStorage
    # Creates an empty thread-safe {MemoryStorage}.
    def initialize
      @mutex = Mutex.new
      @store = {}
    end

    # Reads a stored value by key, returning `nil` when absent.
    #
    # @param key [String] Storage key name.
    # @return [String, nil] Stored string value or `nil`.
    def get_item(key)
      @mutex.synchronize { @store[key] }
    end

    # Persists a string value under `key`.
    #
    # @param key [String] Storage key name.
    # @param value [String] Value to store.
    # @return [void]
    def set_item(key, value)
      @mutex.synchronize { @store[key] = value }
      nil
    end

    # Removes any stored value under `key`.
    #
    # @param key [String] Storage key name.
    # @return [void]
    def remove_item(key)
      @mutex.synchronize { @store.delete(key) }
      nil
    end
  end

  # Thread-safe CLI, worker, desktop, and autonomous-agent client for AnonSession.
  #
  # Coalesces concurrent {#ensure_session} calls via `Mutex` + `ConditionVariable`, guards
  # in-flight mutations against {#reset}/{#revoke}/{#hydrate}/{#poll_handoff} races with a
  # session generation counter, preserves visitor identities across transient `5xx`/`429`/network
  # refresh failures, solves SHA-256 Proof-of-Work challenges automatically, and supports PKCE
  # cross-context handoffs.
  #
  # @example Creating a bearer client and acquiring an anonymous session
  #   client = AnonSession::Client.new(publishable_key: ENV.fetch("ANONSESSION_PK"))
  #   session = client.ensure_session
  #   puts session.principal_id
  class Client
    # Default bearer refresh-token storage key.
    #
    # @return [String]
    DEFAULT_STORAGE_KEY = "anonsession.refresh_token"

    # Default early-refresh leeway in seconds (45 seconds).
    #
    # @return [Integer]
    DEFAULT_REFRESH_LEEWAY_SEC = 45

    # Default polling interval in seconds for {#wait_for_handoff} (1.5 seconds).
    #
    # @return [Float]
    DEFAULT_HANDOFF_POLL_INTERVAL_SEC = 1.5

    # Internal single-flight coordination record for {#ensure_session}.
    #
    # @api private
    class InflightSession
      attr_accessor :done, :session, :error

      def initialize
        @done = false
        @session = nil
        @error = nil
      end
    end
    private_constant :InflightSession

    # Refresh token transport mode (`"bearer"` or `"cookie"`).
    #
    # @return [String]
    attr_reader :transport

    # Optional session type label (`"human"` or `"agent"`), or `nil`.
    #
    # @return [String, nil]
    attr_reader :session_type

    # Creates a configured {AnonSession::Client}.
    #
    # @param publishable_key [String] Project publishable key (`pk_...`).
    # @param base_url [String] AnonSession API base URL (default: {DEFAULT_BASE_URL}).
    # @param transport [String] Refresh token transport: `"bearer"` (default) or `"cookie"`.
    # @param session_type [String, nil] Optional session type (`"human"` or `"agent"`) sent on `POST /v1/sessions`.
    # @param storage [#get_item, #set_item, #remove_item, nil] Bearer refresh token storage (defaults to {MemoryStorage}).
    # @param storage_key [String] Storage key name for the opaque refresh token (default: `"anonsession.refresh_token"`).
    # @param refresh_leeway_sec [Integer] Refresh access tokens this many seconds before expiry (default: `45`).
    # @param get_turnstile_token [#call, nil] Optional Cloudflare Turnstile token provider callable.
    # @param auto_pow [Boolean] Automatically solve SHA-256 Proof-of-Work on `403 pow_required`/`challenge_required` (default: `true`).
    # @param mint_endpoint [String, nil] Optional host-backend proxy URL returning a `MintSessionResponse` JSON body.
    # @param open_timeout [Numeric] HTTP open timeout in seconds (default: `10`).
    # @param read_timeout [Numeric] HTTP read timeout in seconds (default: `30`).
    # @raise [ArgumentError] If `transport` is not `"bearer"` or `"cookie"`.
    def initialize(
      publishable_key:,
      base_url: DEFAULT_BASE_URL,
      transport: "bearer",
      session_type: nil,
      storage: nil,
      storage_key: DEFAULT_STORAGE_KEY,
      refresh_leeway_sec: DEFAULT_REFRESH_LEEWAY_SEC,
      get_turnstile_token: nil,
      auto_pow: true,
      mint_endpoint: nil,
      open_timeout: DEFAULT_OPEN_TIMEOUT,
      read_timeout: DEFAULT_READ_TIMEOUT
    )
      transport_str = transport.to_s
      unless SESSION_TRANSPORTS.include?(transport_str)
        raise ArgumentError, "Unsupported transport: #{transport.inspect} (expected 'bearer' or 'cookie')"
      end

      @transport = transport_str
      @session_type = session_type&.to_s
      if !@session_type.nil? && !SESSION_TYPES.include?(@session_type)
        raise ArgumentError, "Unsupported session_type: #{session_type.inspect} (expected 'human' or 'agent')"
      end

      @storage = storage || MemoryStorage.new
      @storage_key = storage_key.to_s
      @refresh_leeway_sec = refresh_leeway_sec.to_i
      @get_turnstile_token = get_turnstile_token
      @auto_pow = auto_pow == true
      @mint_endpoint = mint_endpoint
      @http = HttpClient.new(
        api_key: publishable_key,
        base_url: base_url,
        persist_cookies: (@transport == "cookie"),
        open_timeout: open_timeout,
        read_timeout: read_timeout
      )

      @mutex = Mutex.new
      @cv = ConditionVariable.new
      @principal_id = nil
      @access_token = nil
      @expires_at = 0
      @claimed = false
      @claim_outcome = nil
      @generation = 0
      @handoff_generations = {}
      @inflight = nil
    end

    # Returns the currently active or claimed canonical principal identifier (`prn_...`), or `nil`.
    #
    # @return [String, nil]
    def principal_id
      @mutex.synchronize { @principal_id }
    end

    # Returns `true` once this client's anonymous session has transitioned to its terminal claimed state.
    #
    # @return [Boolean]
    def claimed?
      @mutex.synchronize { Policy.terminal_client_state?(@claimed) }
    end

    # Returns the completed {ClaimOutcome} if this client's session was redeemed via handoff, or `nil`.
    #
    # @return [ClaimOutcome, nil]
    def claim_outcome
      @mutex.synchronize { @claim_outcome }
    end

    # Clears all local in-memory and persisted credentials (including terminal claimed state) so a
    # fresh anonymous session may be started explicitly.
    #
    # Increments the session generation counter so any in-flight refresh or mint cannot overwrite
    # the reset state.
    #
    # @return [void]
    def reset
      @mutex.synchronize do
        @generation += 1
        @handoff_generations = {}
        @principal_id = nil
        @access_token = nil
        @expires_at = 0
        @claimed = false
        @claim_outcome = nil
        @inflight = nil
        @storage.remove_item(@storage_key) if @transport == "bearer"
        @http.cookie_jar&.clear
      end
      nil
    end

    # Requests a stateless SHA-256 Proof-of-Work challenge for this project (`POST /v1/challenges/pow`).
    #
    # @return [PowChallengeResponse] Signed challenge string, required difficulty, algorithm, and expiry.
    # @raise [AnonSession::Error] When the API rejects the publishable key or request.
    def request_pow_challenge
      res = @http.request("POST", "/v1/challenges/pow")
      PowChallengeResponse.from_hash(res[:data] || {})
    end

    # Hydrates the client with an externally minted or refreshed session.
    #
    # Always increments the session generation counter, clears pending handoff bindings, and detaches
    # any in-flight acquisition so older requests cannot overwrite the hydrated session.
    # When `refresh_token` is absent in bearer mode, any stored refresh token is removed unless the
    # client already holds that exact same non-empty `principal_id` in memory.
    #
    # @param session [MintSessionResponse, RefreshSessionResponse, Hash, nil] Optional session object to unpack.
    # @param principal_id [String, nil] Canonical principal ID (`prn_...`).
    # @param access_token [String, nil] Short-lived signed Bearer JWT.
    # @param refresh_token [String, nil] Optional opaque refresh token (`asr_...`).
    # @param expires_at [Integer, nil] Access token expiry Unix timestamp in seconds.
    # @return [void]
    def hydrate(session = nil, principal_id: nil, access_token: nil, refresh_token: nil, expires_at: nil)
      pid, tok, rt, exp = unpack_hydrate_args(session, principal_id, access_token, refresh_token, expires_at)

      @mutex.synchronize do
        same_principal = !@principal_id.nil? && !@principal_id.empty? && @principal_id == pid
        @generation += 1
        @handoff_generations = {}
        @inflight = nil
        @principal_id = pid
        @access_token = tok
        @expires_at = exp.to_i
        @claimed = false
        @claim_outcome = nil

        if @transport == "bearer"
          if rt && !rt.empty?
            @storage.set_item(@storage_key, rt)
          elsif !same_principal
            @storage.remove_item(@storage_key)
          end
        elsif !same_principal
          @http.cookie_jar&.clear
        end
      end
      nil
    end

    # Ensures an active anonymous session exists, coalescing concurrent calls into a single
    # network request and refreshing or minting as needed.
    #
    # Only falls through from refresh to mint on definitive `401` refresh-token authentication
    # failures ({Policy.definitive_refresh_failure?}); transient `5xx`, `429`, and network errors
    # are re-raised so existing visitor identities are never silently replaced.
    #
    # @return [ActiveAnonSession] Active principal ID, Bearer JWT, and expiry timestamp.
    # @raise [AnonSession::Error] With `409 session_already_claimed` if already claimed, or on
    #   transient refresh / mint failures.
    def ensure_session
      flight = nil
      is_leader = false
      start_gen = 0

      @mutex.synchronize do
        raise_claimed_error! if Policy.terminal_client_state?(@claimed)

        now_sec = Time.now.to_i
        has_token = !@access_token.nil? && !@access_token.empty? && !@principal_id.nil? && !@principal_id.empty?
        unless Policy.should_attempt_session_refresh?(
          has_token: has_token,
          expires_at: @expires_at,
          now_sec: now_sec,
          leeway_sec: @refresh_leeway_sec
        )
          return ActiveAnonSession.new(
            principal_id: @principal_id,
            access_token: @access_token,
            expires_at: @expires_at
          )
        end

        if @inflight
          flight = @inflight
        else
          start_gen = @generation
          flight = InflightSession.new
          @inflight = flight
          is_leader = true
        end
      end

      unless is_leader
        @mutex.synchronize do
          @cv.wait(@mutex) until flight.done
        end
        raise flight.error if flight.error

        return flight.session
      end

      begin
        session = acquire_session(start_gen)
        @mutex.synchronize do
          flight.session = session
          flight.done = true
          @inflight = nil if @inflight.equal?(flight)
          @cv.broadcast
        end
        session
      rescue StandardError => e
        @mutex.synchronize do
          flight.error = e
          flight.done = true
          @inflight = nil if @inflight.equal?(flight)
          @cv.broadcast
        end
        raise
      end
    end

    # Returns a valid short-lived Bearer JWT, coalescing concurrent refresh calls into one request.
    #
    # @return [String] Signed Bearer access JWT.
    # @raise [AnonSession::Error] When already claimed or refreshing/minting fails.
    def get_access_token
      ensure_session.access_token
    end

    # Rotates the opaque refresh token and updates the cached Bearer JWT.
    #
    # @return [RefreshSessionResponse] Freshly rotated session payload from `POST /v1/sessions/refresh`.
    # @raise [AnonSession::Error] When already claimed or refresh fails.
    def refresh
      start_gen = 0
      refresh_token = nil
      extra_headers = nil
      @mutex.synchronize do
        raise_claimed_error! if Policy.terminal_client_state?(@claimed)
        start_gen = @generation
        if @transport == "bearer"
          refresh_token = @storage.get_item(@storage_key)
        else
          extra_headers = cookie_headers_locked
        end
      end
      refresh_with_snapshot(start_gen, refresh_token: refresh_token, extra_headers: extra_headers)
    end

    # Revokes the active anonymous refresh-token family on the server and clears local credentials,
    # cookie state, pending handoffs, and any attached in-flight session acquisition.
    #
    # Atomically snapshots active credentials, clears local state, and advances the generation
    # counter before sending `POST /v1/sessions/revoke` so newer sessions hydrated or minted while
    # the network request is in flight are never cleared.
    #
    # @return [void]
    def revoke
      body = {}
      extra_headers = nil
      @mutex.synchronize do
        if @transport == "bearer"
          rt = @storage.get_item(@storage_key)
          body["refresh_token"] = rt if rt && !rt.empty?
        else
          extra_headers = cookie_headers_locked
        end

        @generation += 1
        @handoff_generations = {}
        @principal_id = nil
        @access_token = nil
        @expires_at = 0
        @inflight = nil
        @storage.remove_item(@storage_key) if @transport == "bearer"
        @http.cookie_jar&.clear
      end

      @http.request("POST", "/v1/sessions/revoke", body: body, extra_headers: extra_headers)
      nil
    end

    # Starts a same-browser OAuth redirect upgrade intent bound to the current anonymous session.
    #
    # @return [RedirectClaimStarted] Redirect claim ticket and opaque OAuth `state` parameter.
    # @raise [AnonSession::Error] When the anonymous session cannot be established or API rejects the request.
    def start_redirect_upgrade
      ensure_session
      body = {}
      extra_headers = nil
      @mutex.synchronize do
        if @transport == "bearer"
          rt = @storage.get_item(@storage_key)
          body["refresh_token"] = rt if rt && !rt.empty?
        else
          extra_headers = cookie_headers_locked
        end
      end

      res = @http.request("POST", "/v1/claims/redirect", body: body, extra_headers: extra_headers)
      RedirectClaimStarted.from_hash(res[:data] || {})
    end

    # Starts a PKCE cross-context handoff for CLIs, extensions, mobile apps, and autonomous agents.
    #
    # Generates a 32-byte random hex PKCE secret retained locally and sends its SHA-256 hex digest
    # as `code_challenge` to `POST /v1/claims/handoff`.
    #
    # @return [ActiveHandoff] Handoff ID, short human claim code (`XXXX-YYYY`), PKCE secret, and expiry.
    # @raise [AnonSession::Error] When the anonymous session cannot be established or handoff creation fails.
    def start_handoff
      ensure_session

      secret = SecureRandom.hex(32)
      challenge_hex = Digest::SHA256.hexdigest(secret)

      body = { "code_challenge" => challenge_hex }
      extra_headers = nil
      start_gen = @mutex.synchronize do
        if @transport == "bearer"
          rt = @storage.get_item(@storage_key)
          body["refresh_token"] = rt if rt && !rt.empty?
        else
          extra_headers = cookie_headers_locked
        end
        @generation
      end

      res = @http.request("POST", "/v1/claims/handoff", body: body, extra_headers: extra_headers)
      started = HandoffClaimStarted.from_hash(res[:data] || {})

      @mutex.synchronize do
        @handoff_generations[started.handoff_id] = start_gen if @generation == start_gen
      end

      ActiveHandoff.new(
        handoff_id: started.handoff_id,
        claim_code: started.claim_code,
        handoff_secret: secret,
        expires_at: started.expires_at
      )
    end

    # Polls a PKCE cross-context handoff using the locally retained `handoff_secret`.
    #
    # When `status == "redeemed"` and the handoff still belongs to the current session generation,
    # transitions this client into its terminal claimed state and clears anonymous credentials and cookies.
    #
    # @param handoff [ActiveHandoff, Hash] Handoff object or hash containing `handoff_id` and `handoff_secret`.
    # @return [HandoffPollResponse] Current handoff status (`"pending"`, `"redeemed"`, `"expired"`) and claim outcome.
    # @raise [AnonSession::Error] When PKCE verification fails or the handoff does not exist.
    def poll_handoff(handoff)
      handoff_id = handoff.is_a?(Hash) ? (handoff[:handoff_id] || handoff["handoff_id"]) : handoff.handoff_id
      handoff_secret = if handoff.is_a?(Hash)
                         handoff[:handoff_secret] || handoff["handoff_secret"]
                       else
                         handoff.handoff_secret
                       end

      expected_gen = nil
      has_gen = false
      @mutex.synchronize do
        if @handoff_generations.key?(handoff_id)
          expected_gen = @handoff_generations[handoff_id]
          has_gen = true
        end
      end

      res = @http.request(
        "POST",
        "/v1/claims/handoff/poll",
        body: {
          "handoff_id" => handoff_id,
          "handoff_secret" => handoff_secret
        }
      )
      polled = HandoffPollResponse.from_hash(res[:data] || {})

      if polled.status == "redeemed" && polled.claim
        @mutex.synchronize do
          if has_gen && @generation == expected_gen
            @generation += 1
            @handoff_generations = {}
            @principal_id = polled.claim.principal_id
            @access_token = nil
            @expires_at = 0
            @claimed = true
            @claim_outcome = polled.claim
            @inflight = nil
            @storage.remove_item(@storage_key) if @transport == "bearer"
            @http.cookie_jar&.clear
          end
        end
      end

      polled
    end

    # Polls a PKCE handoff on an interval until redeemed, expired, timed out, or canceled.
    #
    # @param handoff [ActiveHandoff, Hash] Active handoff returned by {#start_handoff}.
    # @param interval_sec [Numeric] Delay in seconds between poll attempts (default: `1.5`).
    # @param timeout_sec [Numeric, nil] Optional maximum total wait time in seconds.
    # @yieldreturn [Boolean] Optional cancellation check block; returning truthy stops polling.
    # @return [ClaimOutcome, nil] Completed {ClaimOutcome} once redeemed, or `nil` if expired/canceled/timed out.
    def wait_for_handoff(handoff, interval_sec: DEFAULT_HANDOFF_POLL_INTERVAL_SEC, timeout_sec: nil)
      interval = interval_sec.to_f
      interval = DEFAULT_HANDOFF_POLL_INTERVAL_SEC if interval <= 0
      deadline = timeout_sec ? (Process.clock_gettime(Process::CLOCK_MONOTONIC) + timeout_sec.to_f) : nil

      loop do
        return nil if block_given? && yield
        return nil if deadline && Process.clock_gettime(Process::CLOCK_MONOTONIC) >= deadline

        res = poll_handoff(handoff)
        return res.claim if res.status == "redeemed"
        return nil if res.status == "expired"

        sleep_for = interval
        if deadline
          remaining = deadline - Process.clock_gettime(Process::CLOCK_MONOTONIC)
          return nil if remaining <= 0

          sleep_for = remaining if remaining < sleep_for
        end
        sleep(sleep_for)
      end
    end

    private

    def raise_claimed_error!
      raise Error.new(
        status: 409,
        code: "session_already_claimed",
        message: "Anonymous session has already been claimed; " \
                 "authenticate with your full account provider or call reset()"
      )
    end

    def raise_stale_generation_error!
      raise Error.new(
        status: 409,
        code: "stale_session_operation",
        message: "Session changed while operation was in progress"
      )
    end

    def unpack_hydrate_args(session, principal_id, access_token, refresh_token, expires_at)
      if session.is_a?(MintSessionResponse) || session.is_a?(RefreshSessionResponse)
        [session.principal_id, session.access_token, session.refresh_token, session.expires_at]
      elsif session.is_a?(Hash)
        [
          (session[:principal_id] || session["principal_id"]).to_s,
          (session[:access_token] || session["access_token"]).to_s,
          session[:refresh_token] || session["refresh_token"],
          (session[:expires_at] || session["expires_at"]).to_i
        ]
      else
        [principal_id.to_s, access_token.to_s, refresh_token, expires_at.to_i]
      end
    end

    def cookie_headers_locked
      return nil unless @transport == "cookie"

      cookie_hdr = @http.cookie_jar&.cookie_header
      cookie_hdr = nil if cookie_hdr.nil? || cookie_hdr.empty?
      { "Cookie" => cookie_hdr }
    end

    def commit_if_current(
      start_gen,
      principal_id:,
      access_token:,
      refresh_token:,
      expires_at:,
      refresh_cookie_present: false,
      refresh_cookie: nil
    )
      @mutex.synchronize do
        raise_claimed_error! if Policy.terminal_client_state?(@claimed)
        return nil unless @generation == start_gen

        principal_changed = !@principal_id.nil? && !@principal_id.empty? && @principal_id != principal_id
        if principal_changed
          @generation += 1
          @handoff_generations = {}
        end
        @principal_id = principal_id
        @access_token = access_token
        @expires_at = expires_at.to_i

        if @transport == "bearer"
          if refresh_token && !refresh_token.empty?
            @storage.set_item(@storage_key, refresh_token)
          elsif principal_changed
            @storage.remove_item(@storage_key)
          end
        elsif @transport == "cookie"
          if refresh_cookie_present
            @http.cookie_jar&.set_refresh_cookie(refresh_cookie)
          elsif principal_changed
            @http.cookie_jar&.clear
          end
        end
      end
      nil
    end

    def acquire_session(start_gen)
      stored_refresh = nil
      @mutex.synchronize do
        raise_claimed_error! if Policy.terminal_client_state?(@claimed)
        raise_stale_generation_error! unless @generation == start_gen

        stored_refresh = @storage.get_item(@storage_key) if @transport == "bearer"
      end

      if @transport == "cookie" || (stored_refresh && !stored_refresh.empty?)
        begin
          refreshed = refresh_for_generation(start_gen)
          return ActiveAnonSession.new(
            principal_id: refreshed.principal_id,
            access_token: refreshed.access_token,
            expires_at: refreshed.expires_at
          )
        rescue Error => e
          raise e unless Policy.definitive_refresh_failure?(e.status, e.code)

          claimed_now = false
          gen_matches = false
          @mutex.synchronize do
            claimed_now = Policy.terminal_client_state?(@claimed)
            gen_matches = (@generation == start_gen)
            if !claimed_now && gen_matches
              @storage.remove_item(@storage_key) if @transport == "bearer"
              @http.cookie_jar&.clear
            end
          end
          raise_claimed_error! if claimed_now
          raise_stale_generation_error! unless gen_matches
        end
      end

      @mutex.synchronize do
        raise_claimed_error! if Policy.terminal_client_state?(@claimed)
        raise_stale_generation_error! unless @generation == start_gen
      end

      minted, refresh_cookie_present, refresh_cookie = mint_fresh_session
      commit_if_current(
        start_gen,
        principal_id: minted.principal_id,
        access_token: minted.access_token,
        refresh_token: minted.refresh_token,
        expires_at: minted.expires_at,
        refresh_cookie_present: refresh_cookie_present,
        refresh_cookie: refresh_cookie
      )
      ActiveAnonSession.new(
        principal_id: minted.principal_id,
        access_token: minted.access_token,
        expires_at: minted.expires_at
      )
    end

    def refresh_for_generation(start_gen)
      refresh_token = nil
      extra_headers = nil
      @mutex.synchronize do
        raise_claimed_error! if Policy.terminal_client_state?(@claimed)
        raise_stale_generation_error! unless @generation == start_gen

        if @transport == "bearer"
          refresh_token = @storage.get_item(@storage_key)
        else
          extra_headers = cookie_headers_locked
        end
      end

      refresh_with_snapshot(start_gen, refresh_token: refresh_token, extra_headers: extra_headers)
    end

    def refresh_with_snapshot(start_gen, refresh_token:, extra_headers:)
      body = { "transport" => @transport }
      body["refresh_token"] = refresh_token if @transport == "bearer" && refresh_token && !refresh_token.empty?

      res = @http.request("POST", "/v1/sessions/refresh", body: body, extra_headers: extra_headers)
      refreshed = RefreshSessionResponse.from_hash(res[:data] || {})
      commit_if_current(
        start_gen,
        principal_id: refreshed.principal_id,
        access_token: refreshed.access_token,
        refresh_token: refreshed.refresh_token,
        expires_at: refreshed.expires_at,
        refresh_cookie_present: res[:refresh_cookie_present] == true,
        refresh_cookie: res[:refresh_cookie]
      )
      refreshed
    end

    def mint_fresh_session
      if @mint_endpoint && !@mint_endpoint.empty?
        begin
          ep_body = { "transport" => @transport }
          ep_body["session_type"] = @session_type unless @session_type.nil?
          res = @http.request_url("POST", @mint_endpoint, body: ep_body)
          return [
            MintSessionResponse.from_hash(res[:data] || {}),
            res[:refresh_cookie_present] == true,
            res[:refresh_cookie]
          ]
        rescue Error => e
          raise Error.new(
            status: e.status,
            code: "mint_endpoint_#{e.status}",
            message: e.message,
            request_id: e.request_id,
            retry_after: e.retry_after
          )
        end
      end

      turnstile_token = @get_turnstile_token&.call
      body = { "transport" => @transport }
      body["session_type"] = @session_type unless @session_type.nil?
      body["turnstile_token"] = turnstile_token if turnstile_token && !turnstile_token.empty?

      begin
        res = @http.request("POST", "/v1/sessions", body: body)
        [
          MintSessionResponse.from_hash(res[:data] || {}),
          res[:refresh_cookie_present] == true,
          res[:refresh_cookie]
        ]
      rescue Error => e
        if Policy.should_retry_with_pow?(
          auto_pow: @auto_pow,
          has_turnstile_token: !turnstile_token.nil? && !turnstile_token.empty?,
          status: e.status,
          error_code: e.code
        )
          pow = request_pow_challenge
          nonce = Pow.solve_pow_challenge(pow.challenge, pow.difficulty)
          retry_body = {
            "transport" => @transport,
            "pow_challenge" => pow.challenge,
            "pow_nonce" => nonce
          }
          retry_body["session_type"] = @session_type unless @session_type.nil?
          retry_res = @http.request(
            "POST",
            "/v1/sessions",
            body: retry_body
          )
          return [
            MintSessionResponse.from_hash(retry_res[:data] || {}),
            retry_res[:refresh_cookie_present] == true,
            retry_res[:refresh_cookie]
          ]
        end

        raise
      end
    end
  end
end
