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
end
