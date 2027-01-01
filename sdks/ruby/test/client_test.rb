# frozen_string_literal: true

require "digest"
require_relative "test_helper"

class ClientTest < Minitest::Test
  include TestHelpers

  def test_single_flight_auto_pow_refresh_preservation_generation_races_and_handoff
    mu = Mutex.new
    mint_count = 0
    refresh_count = 0
    fail_refresh_status = nil
    fail_refresh_code = nil
    slow_mint_entered = Queue.new
    slow_mint_release = Queue.new
    slow_mint_enabled = false
    last_code_challenge = nil

    handler = lambda do |req, res|
      body = req.body && !req.body.empty? ? JSON.parse(req.body) : {}
      res["Content-Type"] = "application/json"

      case req.path
      when "/v1/challenges/pow"
        res.body = JSON.generate(
          challenge: "ruby-client-pow",
          difficulty: 8,
          algorithm: "sha256-leading-zero-bits",
          expires_at: Time.now.to_i + 120
        )
      when "/v1/sessions"
        is_slow = mu.synchronize do
          if slow_mint_enabled
            slow_mint_enabled = false
            true
          else
            false
          end
        end
        if is_slow
          slow_mint_entered << true
          slow_mint_release.pop
        end

        if body["pow_nonce"].nil? && body["turnstile_token"].nil?
          res.status = 403
          res.body = JSON.generate(error: { code: "pow_required", message: "Solve PoW" })
          next
        end

        if body["pow_nonce"]
          digest = Digest::SHA256.digest("#{body["pow_challenge"]}:#{body["pow_nonce"]}")
          if AnonSession::Pow.count_leading_zero_bits(digest) < 8
            res.status = 403
            res.body = JSON.generate(error: { code: "invalid_pow", message: "Invalid PoW" })
            next
          end
        end

        n = mu.synchronize { mint_count += 1 }
        res.body = JSON.generate(
          principal_id: "prn_#{n}",
          access_token: "jwt_mint_#{n}",
          refresh_token: "asr_mint_#{n}",
          token_type: "Bearer",
          expires_in: 600,
          expires_at: Time.now.to_i + 600,
          alg: "ES256",
          deduped: false
        )
      when "/v1/sessions/refresh"
        err_status, err_code = mu.synchronize { [fail_refresh_status, fail_refresh_code] }
        if err_status
          res.status = err_status
          res.body = JSON.generate(error: { code: err_code, message: "refresh failed" })
          next
        end

        n = mu.synchronize { refresh_count += 1 }
        res.body = JSON.generate(
          principal_id: "prn_1",
          access_token: "jwt_ref_#{n}",
          refresh_token: "asr_ref_#{n}",
          token_type: "Bearer",
          expires_in: 600,
          expires_at: Time.now.to_i + 600,
          alg: "ES256"
        )
      when "/v1/sessions/revoke"
        res.body = JSON.generate(ok: true)
      when "/v1/claims/handoff"
        mu.synchronize { last_code_challenge = body["code_challenge"] }
        res.body = JSON.generate(
          handoff_id: "clm_h1",
          claim_code: "WXYZ-9876",
          expires_at: Time.now.to_i + 300
        )
      when "/v1/claims/handoff/poll"
        res.body = JSON.generate(
          status: "redeemed",
          claim: {
            outcome: "promoted",
            principal_id: "prn_claimed_1",
            merged_from_principal_id: nil,
            provider: "workos",
            provider_user_id: "usr_99",
            context_json: "{}",
            should_write_external_id: true,
            idempotent_replay: false
          }
        )
      else
        res.status = 404
      end
    end

    with_mock_server(handler) do |base_url|
      storage = AnonSession::MemoryStorage.new
      client = AnonSession::Client.new(
        base_url: base_url,
        publishable_key: "pk_test",
        storage: storage
      )

      # 1. Single-flight concurrent ensure_session coalesces into 1 PoW-solved mint
      threads = 4.times.map { Thread.new { client.get_access_token } }
      tokens = threads.map(&:value)
      assert_equal(1, mu.synchronize { mint_count })
      assert_equal %w[jwt_mint_1 jwt_mint_1 jwt_mint_1 jwt_mint_1], tokens
      assert_equal "prn_1", client.principal_id

      # 2. Transient 500 & 429 refresh errors MUST preserve identity and NOT mint replacement
      client.hydrate(principal_id: "prn_1", access_token: "expired", refresh_token: "asr_mint_1",
                     expires_at: Time.now.to_i - 10)
      mu.synchronize do
        fail_refresh_status = 500
        fail_refresh_code = "internal_error"
      end
      err500 = assert_raises(AnonSession::Error) { client.ensure_session }
      assert_equal 500, err500.status
      assert_equal(1, mu.synchronize { mint_count })
      assert_equal "asr_mint_1", storage.get_item(AnonSession::Client::DEFAULT_STORAGE_KEY)

      mu.synchronize do
        fail_refresh_status = 429
        fail_refresh_code = "rate_limited"
      end
      err429 = assert_raises(AnonSession::Error) { client.ensure_session }
      assert_equal 429, err429.status
      assert_equal(1, mu.synchronize { mint_count })
      assert_equal "asr_mint_1", storage.get_item(AnonSession::Client::DEFAULT_STORAGE_KEY)

      # 3. Definitive 401 refresh failure falls back to minting a fresh session
      mu.synchronize do
        fail_refresh_status = 401
        fail_refresh_code = "refresh_token_expired"
      end
      session_after_401 = client.ensure_session
      assert_equal "prn_2", session_after_401.principal_id
      assert_equal(2, mu.synchronize { mint_count })
      mu.synchronize do
        fail_refresh_status = nil
        fail_refresh_code = nil
      end

      # 4. hydrate switching principal without replacement refresh_token clears old refresh_token
      client.hydrate(principal_id: "prn_switched", access_token: "jwt_switched", expires_at: Time.now.to_i + 600)
      assert_nil storage.get_item(AnonSession::Client::DEFAULT_STORAGE_KEY)

      # 5. Generation counter guards reset() against an in-flight mint
      client.reset
      mu.synchronize { slow_mint_enabled = true }
      inflight = Thread.new do
        client.ensure_session
      rescue AnonSession::Error
        nil
      end
      slow_mint_entered.pop
      client.reset
      slow_mint_release << true
      inflight.join
      assert_nil client.principal_id
      assert_nil storage.get_item(AnonSession::Client::DEFAULT_STORAGE_KEY)
      mu.synchronize { slow_mint_enabled = false }

      # 6. PKCE handoff + terminal claimed state
      client.ensure_session
      handoff = client.start_handoff
      assert_equal 64, handoff.handoff_secret.length
      assert_equal(Digest::SHA256.hexdigest(handoff.handoff_secret), mu.synchronize { last_code_challenge })

      polled = client.poll_handoff(handoff)
      assert_equal "redeemed", polled.status
      assert client.claimed?
      assert_equal "prn_claimed_1", client.principal_id
      assert_equal "promoted", client.claim_outcome.outcome
      assert_nil storage.get_item(AnonSession::Client::DEFAULT_STORAGE_KEY)

      err_claimed = assert_raises(AnonSession::Error) { client.ensure_session }
      assert_equal 409, err_claimed.status
      assert_equal "session_already_claimed", err_claimed.code

      # Explicit reset clears terminal claimed state
      client.reset
      refute client.claimed?
    end
  end

  def test_mint_endpoint_and_turnstile_token_provider
    seen_paths = []
    seen_turnstile = nil

    handler = lambda do |req, res|
      seen_paths << req.path
      body = req.body && !req.body.empty? ? JSON.parse(req.body) : {}
      seen_turnstile = body["turnstile_token"] if body.key?("turnstile_token")
      res["Content-Type"] = "application/json"
      res.body = JSON.generate(
        principal_id: "prn_proxy",
        access_token: "jwt_proxy",
        refresh_token: "asr_proxy",
        expires_at: Time.now.to_i + 600
      )
    end

    with_mock_server(handler) do |base_url|
      proxy_client = AnonSession::Client.new(
        base_url: base_url,
        publishable_key: "pk_test",
        mint_endpoint: "#{base_url}/api/anon/session"
      )
      sess = proxy_client.ensure_session
      assert_equal "prn_proxy", sess.principal_id
      assert_equal ["/api/anon/session"], seen_paths

      turnstile_client = AnonSession::Client.new(
        base_url: base_url,
        publishable_key: "pk_test",
        get_turnstile_token: -> { "cf_turnstile_tok_123" }
      )
      turnstile_client.ensure_session
      assert_equal "cf_turnstile_tok_123", seen_turnstile
    end
  end

  def test_revoke_and_wait_for_handoff_and_stale_handoff_generation_guard
    mu = Mutex.new
    poll_count = 0
    revoked = false

    handler = lambda do |req, res|
      res["Content-Type"] = "application/json"
      case req.path
      when "/v1/sessions"
        res.body = JSON.generate(
          principal_id: "prn_h1",
          access_token: "jwt_h1",
          refresh_token: "asr_h1",
          expires_at: Time.now.to_i + 600
        )
      when "/v1/sessions/revoke"
        mu.synchronize { revoked = true }
        res.body = JSON.generate(ok: true)
      when "/v1/claims/redirect"
        res.body = JSON.generate(ticket_id: "clm_r1", state: "st_r1", expires_at: Time.now.to_i + 300)
      when "/v1/claims/handoff"
        res.body = JSON.generate(handoff_id: "clm_w1", claim_code: "AAAA-BBBB", expires_at: Time.now.to_i + 300)
      when "/v1/claims/handoff/poll"
        n = mu.synchronize { poll_count += 1 }
        res.body = if n == 1
                     JSON.generate(status: "pending", claim: nil)
                   else
                     JSON.generate(
                       status: "redeemed",
                       claim: {
                         outcome: "promoted",
                         principal_id: "prn_h1",
                         provider: "clerk",
                         provider_user_id: "u_h1",
                         context_json: "{}"
                       }
                     )
                   end
      else
        res.status = 404
      end
    end

    with_mock_server(handler) do |base_url|
      storage = AnonSession::MemoryStorage.new
      client = AnonSession::Client.new(base_url: base_url, publishable_key: "pk_test", storage: storage)

      red = client.start_redirect_upgrade
      assert_equal "st_r1", red.state

      # Stale handoff from before revoke() MUST NOT transition the new session to claimed
      old_handoff = client.start_handoff
      client.revoke
      assert(mu.synchronize { revoked })
      assert_nil client.principal_id
      assert_nil storage.get_item(AnonSession::Client::DEFAULT_STORAGE_KEY)

      # Re-mint a new session, poll the old handoff -> must NOT mark new session claimed
      client.ensure_session
      mu.synchronize { poll_count = 1 } # next poll returns redeemed
      client.poll_handoff(old_handoff)
      refute client.claimed?, "stale handoff from prior generation must not claim new session"

      # Fresh handoff via wait_for_handoff transitions cleanly after pending -> redeemed
      mu.synchronize { poll_count = 0 }
      fresh_handoff = client.start_handoff
      outcome = client.wait_for_handoff(fresh_handoff, interval_sec: 0.01, timeout_sec: 2.0)
      assert_equal "promoted", outcome.outcome
      assert client.claimed?
    end
  end

  class BlockingSetStorage
    attr_reader :set_entered, :release_set

    def initialize
      @mutex = Mutex.new
      @store = {}
      @set_entered = Queue.new
      @release_set = Queue.new
      @block_once = true
    end

    def get_item(key)
      @mutex.synchronize { @store[key] }
    end

    def set_item(key, value)
      should_block = @mutex.synchronize do
        if @block_once
          @block_once = false
          true
        else
          false
        end
      end
      if should_block
        @set_entered << true
        @release_set.pop
      end
      @mutex.synchronize { @store[key] = value }
      nil
    end

    def remove_item(key)
      @mutex.synchronize { @store.delete(key) }
      nil
    end
  end

  def test_cold_hydrate_initial_hydrate_revoke_detach_storage_race_and_principal_change_handoff
    # 1. Cold hydrate without refresh_token MUST clear prior persisted bearer refresh token
    cold_storage = AnonSession::MemoryStorage.new
    cold_storage.set_item(AnonSession::Client::DEFAULT_STORAGE_KEY, "asr_prior_user")
    cold_client = AnonSession::Client.new(publishable_key: "pk_test", storage: cold_storage)
    cold_client.hydrate(principal_id: "prn_cold_new", access_token: "jwt_cold_new", expires_at: Time.now.to_i + 600)
    assert_nil cold_storage.get_item(AnonSession::Client::DEFAULT_STORAGE_KEY)

    # Hydrating the SAME already-in-memory non-empty principal without refresh_token preserves stored token
    cold_storage.set_item(AnonSession::Client::DEFAULT_STORAGE_KEY, "asr_same_user")
    cold_client.hydrate(principal_id: "prn_cold_new", access_token: "jwt_same_2", expires_at: Time.now.to_i + 600)
    assert_equal "asr_same_user", cold_storage.get_item(AnonSession::Client::DEFAULT_STORAGE_KEY)

    mu = Mutex.new
    mint_seq = 0
    block_next_mint = false
    mint_entered = Queue.new
    mint_release = Queue.new

    handler = lambda do |req, res|
      res["Content-Type"] = "application/json"
      case req.path
      when "/v1/sessions"
        n, should_block = mu.synchronize do
          mint_seq += 1
          blk = block_next_mint
          block_next_mint = false
          [mint_seq, blk]
        end
        if should_block
          mint_entered << true
          mint_release.pop
        end
        res.cookies << WEBrick::Cookie.new("as_refresh", "asr_cookie_m_#{n}")
        res.body = JSON.generate(
          principal_id: "prn_m_#{n}",
          access_token: "jwt_m_#{n}",
          refresh_token: "asr_m_#{n}",
          expires_at: Time.now.to_i + 600
        )
      when "/v1/sessions/refresh"
        res.body = JSON.generate(
          principal_id: "prn_ref_changed",
          access_token: "jwt_ref_changed",
          refresh_token: "asr_ref_changed",
          expires_at: Time.now.to_i + 600
        )
      when "/v1/sessions/revoke"
        res.body = JSON.generate(ok: true)
      when "/v1/claims/handoff"
        res.body = JSON.generate(handoff_id: "clm_orig", claim_code: "ORIG-1234", expires_at: Time.now.to_i + 300)
      when "/v1/claims/handoff/poll"
        res.body = JSON.generate(
          status: "redeemed",
          claim: {
            outcome: "promoted",
            principal_id: "prn_old_claimed",
            provider: "workos",
            provider_user_id: "u_old",
            context_json: "{}"
          }
        )
      else
        res.status = 404
      end
    end

    with_mock_server(handler) do |base_url|
      # 2. Initial hydrate on cold client MUST invalidate in-flight mint
      st_hydrate = AnonSession::MemoryStorage.new
      c_hydrate = AnonSession::Client.new(base_url: base_url, publishable_key: "pk_test", storage: st_hydrate)
      mu.synchronize { block_next_mint = true }
      t_mint = Thread.new { c_hydrate.ensure_session }
      mint_entered.pop
      c_hydrate.hydrate(
        principal_id: "prn_hydrated",
        access_token: "jwt_hydrated",
        refresh_token: "asr_hydrated",
        expires_at: Time.now.to_i + 600
      )
      mint_release << true
      t_mint.join
      assert_equal "prn_hydrated", c_hydrate.principal_id
      assert_equal "asr_hydrated", st_hydrate.get_item(AnonSession::Client::DEFAULT_STORAGE_KEY)

      # 3. Revoke MUST detach inflight so post-revoke ensure_session starts a fresh flight
      st_revoke = AnonSession::MemoryStorage.new
      c_revoke = AnonSession::Client.new(base_url: base_url, publishable_key: "pk_test", storage: st_revoke)
      mu.synchronize { block_next_mint = true }
      t_pre1 = Thread.new { c_revoke.ensure_session }
      mint_entered.pop
      t_pre2 = Thread.new { c_revoke.ensure_session }
      sleep 0.02

      c_revoke.revoke

      # While flight 1 is STILL blocked, post-revoke ensure_session MUST NOT join flight 1
      t_post = Thread.new { c_revoke.ensure_session }
      post_sess = t_post.value
      refute_nil post_sess

      # Unblock flight 1 -> pre-revoke callers finish, post-revoke state stays intact
      mint_release << true
      pre1 = t_pre1.value
      pre2 = t_pre2.value
      assert_equal pre1.principal_id, pre2.principal_id
      refute_equal pre1.principal_id, post_sess.principal_id
      assert_equal post_sess.principal_id, c_revoke.principal_id

      # 4. Concurrent delayed storage set_item vs reset MUST serialize atomically under @mutex
      blocking_st = BlockingSetStorage.new
      c_race = AnonSession::Client.new(base_url: base_url, publishable_key: "pk_test", storage: blocking_st)
      t_ensure = Thread.new { c_race.ensure_session }
      blocking_st.set_entered.pop
      t_reset = Thread.new { c_race.reset }
      sleep 0.02
      blocking_st.release_set << true
      t_ensure.join
      t_reset.join
      assert_nil c_race.principal_id
      assert_nil blocking_st.get_item(AnonSession::Client::DEFAULT_STORAGE_KEY)

      # 5. Internal commit changing principal MUST invalidate old handoff_generations
      c_handoff = AnonSession::Client.new(base_url: base_url, publishable_key: "pk_test")
      orig = c_handoff.ensure_session
      old_handoff = c_handoff.start_handoff
      ref = c_handoff.refresh
      refute_equal orig.principal_id, ref.principal_id
      c_handoff.poll_handoff(old_handoff)
      refute c_handoff.claimed?, "old handoff must not hijack newly committed principal"
      assert_equal ref.principal_id, c_handoff.principal_id
    end
  end

  def test_delayed_revoke_does_not_clear_newer_hydrated_or_minted_session
    mu = Mutex.new
    mint_seq = 0
    revoke_entered = Queue.new
    revoke_release = Queue.new
    revoked_tokens = []
    revoked_cookies = []

    handler = lambda do |req, res|
      body = req.body && !req.body.empty? ? JSON.parse(req.body) : {}
      res["Content-Type"] = "application/json"

      case req.path
      when "/v1/sessions"
        n = mu.synchronize { mint_seq += 1 }
        res.cookies << WEBrick::Cookie.new("as_refresh", "asr_cookie_#{n}")
        res.body = JSON.generate(
          principal_id: "prn_minted_#{n}",
          access_token: "jwt_minted_#{n}",
          refresh_token: "asr_minted_#{n}",
          expires_at: Time.now.to_i + 600
        )
      when "/v1/sessions/refresh"
        if req["Cookie"].nil? || req["Cookie"].empty?
          res.status = 401
          res.body = JSON.generate(error: { code: "missing_refresh_token", message: "missing" })
          next
        end
        res.body = JSON.generate(
          principal_id: "prn_cookie_ref",
          access_token: "jwt_ref_#{req["Cookie"]}",
          expires_at: Time.now.to_i + 600
        )
      when "/v1/sessions/revoke"
        mu.synchronize do
          revoked_tokens << body["refresh_token"]
          revoked_cookies << req["Cookie"]
        end
        revoke_entered << true
        revoke_release.pop
        res.body = JSON.generate(ok: true)
      else
        res.status = 404
      end
    end

    with_mock_server(handler) do |base_url|
      # 1. Bearer: Hydrate while /v1/sessions/revoke is blocked in flight
      storage = AnonSession::MemoryStorage.new
      client = AnonSession::Client.new(base_url: base_url, publishable_key: "pk_test", storage: storage)
      client.hydrate(
        principal_id: "prn_old",
        access_token: "jwt_old",
        refresh_token: "asr_old",
        expires_at: Time.now.to_i + 600
      )

      t_revoke = Thread.new { client.revoke }
      revoke_entered.pop

      client.hydrate(
        principal_id: "prn_hydrated_newer",
        access_token: "jwt_hydrated_newer",
        refresh_token: "asr_hydrated_newer",
        expires_at: Time.now.to_i + 600
      )
      revoke_release << true
      t_revoke.join

      assert_equal "prn_hydrated_newer", client.principal_id
      assert_equal "asr_hydrated_newer", storage.get_item(AnonSession::Client::DEFAULT_STORAGE_KEY)
      assert_equal "jwt_hydrated_newer", client.ensure_session.access_token

      # 2. Bearer: Mint a newer session while /v1/sessions/revoke is blocked in flight
      t_revoke2 = Thread.new { client.revoke }
      revoke_entered.pop

      minted_newer = client.ensure_session
      revoke_release << true
      t_revoke2.join

      assert_equal minted_newer.principal_id, client.principal_id
      assert_equal "asr_minted_1", storage.get_item(AnonSession::Client::DEFAULT_STORAGE_KEY)

      # 3. Cookie mode: Mint a newer cookie session while /v1/sessions/revoke is blocked in flight
      cookie_client = AnonSession::Client.new(base_url: base_url, publishable_key: "pk_test", transport: "cookie")
      cookie_client.ensure_session

      t_revoke_cookie = Thread.new { cookie_client.revoke }
      revoke_entered.pop

      newer_cookie_sess = cookie_client.ensure_session
      revoke_release << true
      t_revoke_cookie.join

      assert_equal newer_cookie_sess.principal_id, cookie_client.principal_id
      ref = cookie_client.refresh
      assert_equal "jwt_ref_as_refresh=asr_cookie_3", ref.access_token

      mu.synchronize do
        assert_equal ["asr_old", "asr_hydrated_newer", nil], revoked_tokens
        assert_equal [nil, nil, "as_refresh=asr_cookie_2"], revoked_cookies
      end
    end
  end

  def test_stale_ensure_session_does_not_refresh_newer_session_token
    mu = Mutex.new
    seen_refresh_tokens = []
    mint_calls = 0

    handler = lambda do |req, res|
      body = req.body && !req.body.empty? ? JSON.parse(req.body) : {}
      res["Content-Type"] = "application/json"

      case req.path
      when "/v1/sessions/refresh"
        mu.synchronize { seen_refresh_tokens << body["refresh_token"] }
        res.body = JSON.generate(
          principal_id: "prn_ref",
          access_token: "jwt_ref",
          refresh_token: "asr_ref",
          expires_at: Time.now.to_i + 600
        )
      when "/v1/sessions"
        mu.synchronize { mint_calls += 1 }
        res.body = JSON.generate(
          principal_id: "prn_mint",
          access_token: "jwt_mint",
          refresh_token: "asr_mint",
          expires_at: Time.now.to_i + 600
        )
      else
        res.status = 404
      end
    end

    with_mock_server(handler) do |base_url|
      # 1. Generation changes before refresh_for_generation reads credentials
      storage = AnonSession::MemoryStorage.new
      client = AnonSession::Client.new(base_url: base_url, publishable_key: "pk_test", storage: storage)
      client.hydrate(
        principal_id: "prn_old",
        access_token: "jwt_expired",
        refresh_token: "asr_old",
        expires_at: Time.now.to_i - 10
      )

      entered = Queue.new
      release = Queue.new
      client.singleton_class.prepend(Module.new do
        define_method(:refresh_for_generation) do |start_gen|
          entered << true
          release.pop
          super(start_gen)
        end
      end)

      t_stale = Thread.new do
        client.ensure_session
        nil
      rescue AnonSession::Error => e
        e
      end

      entered.pop
      client.hydrate(
        principal_id: "prn_new",
        access_token: "jwt_new",
        refresh_token: "asr_new",
        expires_at: Time.now.to_i + 600
      )
      release << true

      err = t_stale.value
      assert_instance_of AnonSession::Error, err
      assert_equal 409, err.status
      assert_equal "stale_session_operation", err.code
      assert_empty(mu.synchronize { seen_refresh_tokens })
      assert_equal(0, mu.synchronize { mint_calls })
      assert_equal "prn_new", client.principal_id
      assert_equal "asr_new", storage.get_item(AnonSession::Client::DEFAULT_STORAGE_KEY)

      # 2. Generation changes before acquire_session reads storage / mints
      storage2 = AnonSession::MemoryStorage.new
      client2 = AnonSession::Client.new(base_url: base_url, publishable_key: "pk_test", storage: storage2)

      entered2 = Queue.new
      release2 = Queue.new
      client2.singleton_class.prepend(Module.new do
        define_method(:acquire_session) do |start_gen|
          entered2 << true
          release2.pop
          super(start_gen)
        end
      end)

      t_stale2 = Thread.new do
        client2.ensure_session
        nil
      rescue AnonSession::Error => e
        e
      end

      entered2.pop
      client2.hydrate(
        principal_id: "prn_hydrated_early",
        access_token: "jwt_hydrated_early",
        refresh_token: "asr_hydrated_early",
        expires_at: Time.now.to_i + 600
      )
      release2 << true

      err2 = t_stale2.value
      assert_instance_of AnonSession::Error, err2
      assert_equal 409, err2.status
      assert_equal "stale_session_operation", err2.code
      assert_empty(mu.synchronize { seen_refresh_tokens })
      assert_equal(0, mu.synchronize { mint_calls })
      assert_equal "prn_hydrated_early", client2.principal_id
      assert_equal "asr_hydrated_early", storage2.get_item(AnonSession::Client::DEFAULT_STORAGE_KEY)
    end
  end

  def test_session_type_sent_on_mint_pow_retry_and_mint_endpoint
    mu = Mutex.new
    seen_bodies = []
    pow_required = true

    handler = lambda do |req, res|
      body = req.body && !req.body.empty? ? JSON.parse(req.body) : {}
      res["Content-Type"] = "application/json"

      case req.path
      when "/v1/challenges/pow"
        res.body = JSON.generate(
          challenge: "rb-st-pow",
          difficulty: 4,
          algorithm: "sha256-leading-zero-bits",
          expires_at: Time.now.to_i + 120
        )
      when "/v1/sessions", "/api/proxy-mint"
        mu.synchronize { seen_bodies << [req.path, body] }
        if req.path == "/v1/sessions" && body["session_type"] == "agent" && body["pow_nonce"].nil?
          need_pow = mu.synchronize do
            flag = pow_required
            pow_required = false
            flag
          end
          if need_pow
            res.status = 403
            res.body = JSON.generate(error: { code: "pow_required", message: "PoW required" })
            next
          end
        end
        res.body = JSON.generate(
          principal_id: "prn_st_1",
          access_token: "jwt_st_1",
          refresh_token: "asr_st_1",
          expires_at: Time.now.to_i + 600,
          session_type: body["session_type"]
        )
      else
        res.status = 404
      end
    end

    with_mock_server(handler) do |base_url|
      agent_client = AnonSession::Client.new(
        base_url: base_url,
        publishable_key: "pk_test",
        session_type: "agent"
      )
      agent_client.ensure_session

      proxy_client = AnonSession::Client.new(
        base_url: base_url,
        publishable_key: "pk_test",
        mint_endpoint: "#{base_url}/api/proxy-mint",
        session_type: "human"
      )
      proxy_client.ensure_session

      assert_raises(ArgumentError) do
        AnonSession::Client.new(base_url: base_url, publishable_key: "pk_test", session_type: "bot")
      end
    end

    assert_equal 3, seen_bodies.length
    assert_equal "agent", seen_bodies[0][1]["session_type"]
    assert_equal "agent", seen_bodies[1][1]["session_type"]
    refute_nil seen_bodies[1][1]["pow_nonce"]
    assert_equal ["/api/proxy-mint", { "transport" => "bearer", "session_type" => "human" }], seen_bodies[2]
  end
end
