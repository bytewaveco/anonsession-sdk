# frozen_string_literal: true

require_relative "test_helper"

class HttpCookieIsolationTest < Minitest::Test
  include TestHelpers

  def test_cookie_client_persists_only_as_refresh_while_bearer_and_server_isolate_cookies
    mu = Mutex.new
    seen_cookies = []
    seen_bodies = []

    handler = lambda do |req, res|
      mu.synchronize { seen_cookies << req["Cookie"] }
      body = req.body && !req.body.empty? ? JSON.parse(req.body) : {}
      mu.synchronize { seen_bodies << body }

      case req.path
      when "/v1/sessions"
        # Server sets BOTH an unrelated cookie and as_refresh
        res.cookies << WEBrick::Cookie.new("unrelated_cookie", "should_ignore")
        res.cookies << WEBrick::Cookie.new("as_refresh", "asr_cookie_val_1")
        res["Content-Type"] = "application/json"
        res.body = JSON.generate(
          principal_id: "prn_cookie",
          access_token: "jwt_1",
          refresh_token: body["transport"] == "bearer" ? "asr_bearer_1" : nil,
          expires_at: Time.now.to_i + 600
        )
      when "/v1/sessions/refresh"
        if (body["transport"] == "cookie") && req["Cookie"] != "as_refresh=asr_cookie_val_1"
          res.status = 401
          res["Content-Type"] = "application/json"
          res.body = JSON.generate(error: { code: "missing_refresh_token", message: "missing cookie" })
          next
        end
        res["Content-Type"] = "application/json"
        res.body = JSON.generate(
          principal_id: "prn_cookie",
          access_token: "jwt_2",
          refresh_token: body["transport"] == "bearer" ? "asr_bearer_2" : nil,
          expires_at: Time.now.to_i + 600
        )
      when "/v1/claims/redirect"
        res["Content-Type"] = "application/json"
        res.body = JSON.generate(ticket_id: "clm_1", state: "st_1", expires_at: Time.now.to_i + 300)
      when "/v1/claims/complete"
        res["Content-Type"] = "application/json"
        res.body = JSON.generate(
          outcome: "promoted",
          principal_id: "prn_cookie",
          provider: "clerk",
          provider_user_id: "u_1",
          context_json: "{}"
        )
      else
        res.status = 404
      end
    end

    with_mock_server(handler) do |base_url|
      # 1. Cookie-transport client persists ONLY as_refresh and sends it on refresh
      cookie_client = AnonSession::Client.new(
        base_url: base_url,
        publishable_key: "pk_test",
        transport: "cookie"
      )
      cookie_client.ensure_session
      ref = cookie_client.refresh
      assert_equal "jwt_2", ref.access_token

      # Check no unrelated cookie was ever sent
      mu.synchronize do
        refute(seen_cookies.any? { |c| c&.include?("unrelated_cookie") })
        assert_includes seen_cookies, "as_refresh=asr_cookie_val_1"
        seen_cookies.clear
      end

      # 2. Bearer-transport client NEVER stores or forwards Set-Cookie
      bearer_client = AnonSession::Client.new(
        base_url: base_url,
        publishable_key: "pk_test",
        transport: "bearer"
      )
      bearer_client.ensure_session
      bearer_client.refresh

      mu.synchronize do
        assert seen_cookies.all?(&:nil?), "bearer client leaked cookies: #{seen_cookies.inspect}"
        seen_cookies.clear
      end

      # 3. Server NEVER stores Set-Cookie across requests AND never forwards unrelated Cookie headers
      server = AnonSession::Server.new(
        base_url: base_url,
        project_id: "prj_1",
        secret_key: "sk_test"
      )
      server.mint_session(transport: "cookie")
      server.mint_session(transport: "cookie")

      incoming_headers = {
        "Cookie" => "rails_session=top_secret; as_refresh=asr_visitor_99; csrf=xyz"
      }
      server.start_redirect_claim(incoming_headers)
      server.claim(incoming_headers, provider: "clerk", user_id: "u_1")

      mu.synchronize do
        assert seen_cookies.all?(&:nil?), "server leaked Cookie headers: #{seen_cookies.inspect}"
        redirect_body = seen_bodies[-2]
        claim_body = seen_bodies[-1]
        assert_equal "asr_visitor_99", redirect_body["refresh_token"]
        assert_equal "asr_visitor_99", claim_body["refresh_token"]
      end
    end
  end

  def test_error_captures_request_id_and_retry_after
    handler = lambda do |_req, res|
      res.status = 429
      res["Content-Type"] = "application/json"
      res["X-Request-Id"] = "req_abc123"
      res["Retry-After"] = "42"
      res.body = JSON.generate(error: { code: "rate_limited", message: "Slow down" })
    end

    with_mock_server(handler) do |base_url|
      client = AnonSession::Client.new(base_url: base_url, publishable_key: "pk_test")
      err = assert_raises(AnonSession::Error) { client.ensure_session }
      assert_equal 429, err.status
      assert_equal "rate_limited", err.code
      assert_equal "Slow down", err.message
      assert_equal "req_abc123", err.request_id
      assert_equal 42, err.retry_after
    end
  end

  def test_cookie_mode_reset_revoke_handoff_and_stale_flight_cookie_isolation
    mu = Mutex.new
    mint_num = 0
    block_next_mint = false
    mint_entered = Queue.new
    mint_release = Queue.new
    seen_refresh_cookies = []

    handler = lambda do |req, res|
      res["Content-Type"] = "application/json"
      case req.path
      when "/v1/sessions"
        n, should_block = mu.synchronize do
          mint_num += 1
          blk = block_next_mint
          block_next_mint = false
          [mint_num, blk]
        end
        if should_block
          mint_entered << true
          mint_release.pop
        end
        res.cookies << WEBrick::Cookie.new("as_refresh", "asr_c_#{n}")
        res.body = JSON.generate(
          principal_id: "prn_c_#{n}",
          access_token: "jwt_c_#{n}",
          expires_at: Time.now.to_i + 600
        )
      when "/v1/sessions/refresh"
        mu.synchronize { seen_refresh_cookies << req["Cookie"] }
        if req["Cookie"].nil? || req["Cookie"].empty?
          res.status = 401
          res.body = JSON.generate(error: { code: "missing_refresh_token", message: "missing" })
          next
        end
        res.body = JSON.generate(
          principal_id: "prn_c_ref",
          access_token: "jwt_c_ref",
          expires_at: Time.now.to_i + 600
        )
      when "/v1/sessions/revoke"
        res.body = JSON.generate(ok: true)
      when "/v1/claims/handoff"
        res.body = JSON.generate(handoff_id: "clm_c1", claim_code: "COOK-9999", expires_at: Time.now.to_i + 300)
      when "/v1/claims/handoff/poll"
        res.body = JSON.generate(
          status: "redeemed",
          claim: {
            outcome: "promoted",
            principal_id: "prn_claimed_c",
            provider: "clerk",
            provider_user_id: "u_c",
            context_json: "{}"
          }
        )
      else
        res.status = 404
      end
    end

    with_mock_server(handler) do |base_url|
      client = AnonSession::Client.new(
        base_url: base_url,
        publishable_key: "pk_test",
        transport: "cookie"
      )

      # 1. Cookie-mode reset clears isolated cookie jar
      client.ensure_session
      assert_equal "jwt_c_ref", client.refresh.access_token
      client.reset
      err = assert_raises(AnonSession::Error) { client.refresh }
      assert_equal 401, err.status

      # 2. Stale cookie-mode mint finishing after reset MUST NOT commit Set-Cookie into jar
      mu.synchronize { block_next_mint = true }
      t_stale = Thread.new { client.ensure_session }
      mint_entered.pop
      client.reset
      mint_release << true
      t_stale.join
      assert_nil client.principal_id
      err_stale = assert_raises(AnonSession::Error) { client.refresh }
      assert_equal 401, err_stale.status

      # 3. Cookie-mode revoke clears isolated cookie jar
      client.ensure_session
      client.revoke
      err_rev = assert_raises(AnonSession::Error) { client.refresh }
      assert_equal 401, err_rev.status

      # 4. Cookie-mode redeemed handoff clears isolated cookie jar
      client.ensure_session
      handoff = client.start_handoff
      client.poll_handoff(handoff)
      assert client.claimed?
      client.reset
      err_handoff = assert_raises(AnonSession::Error) { client.refresh }
      assert_equal 401, err_handoff.status
    end
  end
end
