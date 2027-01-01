# frozen_string_literal: true

require_relative "test_helper"

class ServerTest < Minitest::Test
  include TestHelpers

  def test_verify_resolve_link_cache_stale_fallback_principals_and_all_four_claim_flows
    es_jwk, es_sign = generate_es256_key(kid: "kid-srv")
    mu = Mutex.new
    resolve_calls = 0
    fail_resolve = false
    claim_bodies = []
    revoked_ids = []
    mock_base = nil

    handler = lambda do |req, res|
      body = req.body && !req.body.empty? ? JSON.parse(req.body) : {}
      res["Content-Type"] = "application/json"

      case req.path
      when "/v1/projects/prj_1/.well-known/jwks.json"
        res.body = JSON.generate(keys: [jwk_to_h(es_jwk)])
      when "/v1/principals/resolve"
        should_fail = mu.synchronize do
          resolve_calls += 1
          fail_resolve
        end
        if should_fail
          res.status = 503
          res.body = JSON.generate(error: { code: "upstream_down", message: "down" })
        else
          res.body = JSON.generate(found: true, principal_id: "prn_linked_42", external_id_synced: false)
        end
      when "/v1/sessions"
        res.cookies << WEBrick::Cookie.new("as_refresh", "asr_srv_mint")
        res.body = JSON.generate(
          principal_id: "prn_srv_1",
          access_token: "jwt_srv_1",
          refresh_token: body["transport"] == "bearer" ? "asr_srv_1" : nil,
          expires_at: Time.now.to_i + 600,
          deduped: body["dedupe_key"] == "twitch:123"
        )
      when "/v1/principals/prn_srv_1/context"
        res.body = JSON.generate(
          id: "prn_srv_1",
          project_id: "prj_1",
          status: "active",
          context_json: body["context_json"],
          created_at: 100,
          last_seen_at: 101,
          expires_at: 999
        )
      when "/v1/principals/prn_srv_1"
        res.body = JSON.generate(
          id: "prn_srv_1",
          project_id: "prj_1",
          status: "active",
          context_json: '{"step":2}',
          created_at: 100,
          last_seen_at: 101,
          expires_at: 999
        )
      when "/v1/principals/prn_srv_1/revoke"
        mu.synchronize { revoked_ids << "prn_srv_1" }
        res.body = JSON.generate(ok: true)
      when "/v1/claims/redirect"
        res.body = JSON.generate(ticket_id: "clm_red", state: "st_red_1", expires_at: Time.now.to_i + 300)
      when "/v1/claims/deferred"
        res.body = JSON.generate(ticket_id: "clm_def", deferred_token: "dct_tok_1", expires_at: Time.now.to_i + 86_400)
      when "/v1/claims/complete"
        mu.synchronize { claim_bodies << body }
        res.cookies << WEBrick::Cookie.new("as_refresh", "")
        case body["mode"]
        when "redirect", "embedded", "handoff"
          res.body = JSON.generate(
            outcome: "promoted",
            principal_id: "prn_guest_1",
            merged_from_principal_id: nil,
            provider: body["provider"],
            provider_user_id: body["provider_user_id"],
            context_json: '{"tier":"starter"}',
            should_write_external_id: true,
            idempotent_replay: false
          )
        when "deferred"
          res.body = JSON.generate(
            outcome: "merged",
            principal_id: "prn_existing_99",
            merged_from_principal_id: "prn_guest_1",
            provider: body["provider"],
            provider_user_id: body["provider_user_id"],
            context_json: '{"receipt":"r_1"}',
            should_write_external_id: false,
            idempotent_replay: true
          )
        end
      else
        res.status = 404
      end
    end

    with_mock_server(handler) do |base_url|
      mock_base = base_url
      promoted_events = []
      merged_events = []

      server = AnonSession::Server.new(
        base_url: base_url,
        project_id: "prj_1",
        secret_key: "sk_test",
        webhook_secret: "whsec_srv_1",
        on_promote: ->(ev) { promoted_events << ev },
        on_merge: ->(ev) { merged_events << ev }
      )

      now = Time.now.to_i
      guest_jwt = build_jwt(
        header: { alg: "ES256", kid: "kid-srv" },
        payload: {
          "sub" => "prn_guest_1",
          "iss" => "#{base_url}/v1/projects/prj_1",
          "aud" => "prj_1",
          "exp" => now + 300,
          "anon" => true,
          "ctx" => { "role" => "viewer" }
        },
        signer: es_sign
      )

      # verify_token / verify_headers / verify_request (Rack env support)
      assert_equal "prn_guest_1", server.verify_token(guest_jwt, now_sec: now).sub
      rack_env = { "HTTP_AUTHORIZATION" => "Bearer #{guest_jwt}" }
      anon_sess = server.verify_request(rack_env, now_sec: now)
      assert anon_sess.anonymous?
      assert_equal "prn_guest_1", anon_sess.principal_id
      assert_equal({ "role" => "viewer" }, anon_sess.context)

      # resolve with nil user returns anonymous session
      resolved_guest = server.resolve(rack_env, nil, now_sec: now)
      assert_equal "anonymous", resolved_guest.kind
      assert_equal "prn_guest_1", resolved_guest.principal_id

      # resolve with prn_ external_id skips /v1/principals/resolve completely
      resolved_direct = server.resolve_headers(
        rack_env,
        AnonSession::AuthenticatedUserInput.new(provider: "workos", user_id: "u_direct", external_id: "prn_direct_1")
      )
      assert resolved_direct.authenticated?
      assert_equal "prn_direct_1", resolved_direct.principal_id
      assert_equal true, resolved_direct.principal_linked
      assert_equal(0, mu.synchronize { resolve_calls })

      # resolve with non-prn external_id queries /v1/principals/resolve and caches for 60s
      resolved_link = server.resolve_headers(
        rack_env,
        { provider: "workos", user_id: "u_linked", external_id: "legacy_id" }
      )
      assert_equal "prn_linked_42", resolved_link.principal_id
      assert_equal true, resolved_link.principal_linked

      # Second call hits 60s cache (no additional network call)
      server.resolve_headers(rack_env, { provider: "workos", user_id: "u_linked" })
      assert_equal(1, mu.synchronize { resolve_calls })

      # Expire cached entry timestamp artificially and fail upstream -> stale fallback returns prn_linked_42
      server.instance_variable_get(:@resolved_link_cache)["workos:u_linked"][:cached_at_ms] -= 120_000
      mu.synchronize { fail_resolve = true }
      resolved_stale = server.resolve_headers(rack_env, { provider: "workos", user_id: "u_linked" })
      assert_equal "prn_linked_42", resolved_stale.principal_id
      assert_equal(2, mu.synchronize { resolve_calls })
      mu.synchronize { fail_resolve = false }

      # mint_session, update_context, get_principal, revoke_principal
      minted = server.mint_session(transport: "bearer", context: { step: 1 }, dedupe_key: "twitch:123")
      assert_equal "prn_srv_1", minted.session.principal_id
      assert_equal true, minted.session.deduped

      updated = server.update_context("prn_srv_1", { step: 2 })
      assert_equal '{"step":2}', updated.context_json
      fetched = server.get_principal("prn_srv_1")
      assert_equal "active", fetched.status
      server.revoke_principal("prn_srv_1")
      assert_equal(["prn_srv_1"], mu.synchronize { revoked_ids })

      # Start redirect & create deferred claims
      red = server.start_redirect_claim({ "Cookie" => "as_refresh=asr_r1; app=secret" })
      assert_equal "st_red_1", red.state
      deferred = server.create_deferred_claim("prn_srv_1", ttl_seconds: 3600, expected_email: "a@example.com")
      assert_equal "dct_tok_1", deferred.deferred_token

      # All 4 claim flows
      # Flow A: redirect
      res_a = server.claim(
        { "Cookie" => "as_refresh=asr_r1" },
        provider: "workos", user_id: "u_a", state: "st_red_1"
      )
      assert_equal "promoted", res_a.outcome
      assert_equal({ "tier" => "starter" }, res_a.context)

      # Flow B: embedded
      res_b = server.claim(
        { "Cookie" => "as_refresh=asr_r2" },
        provider: "clerk", user_id: "u_b"
      )
      assert_equal "promoted", res_b.outcome

      # Flow C: handoff
      res_c = server.claim(nil, provider: "clerk", user_id: "u_c", claim_code: "ABCD-1234")
      assert_equal "promoted", res_c.outcome

      # Flow D: deferred with unverified email omits verified_email AND runs on_merge on replay
      res_d_unverified = server.claim(
        nil,
        provider: "clerk",
        user_id: "u_d",
        deferred_token: "dct_tok_1",
        email: "unverified@example.com",
        email_verified: false
      )
      assert_equal "merged", res_d_unverified.outcome
      assert_equal "prn_guest_1", res_d_unverified.merged_from_principal_id
      assert_equal "prn_existing_99", res_d_unverified.principal_id
      assert_equal true, res_d_unverified.idempotent_replay

      # Flow D with verified email includes verified_email
      server.claim(
        nil,
        provider: "clerk",
        user_id: "u_d",
        deferred_token: "dct_tok_1",
        email: "verified@example.com",
        email_verified: true
      )

      bodies = mu.synchronize { claim_bodies.dup }
      assert_equal(%w[redirect embedded handoff deferred deferred], bodies.map { |b| b["mode"] })
      refute bodies[3].key?("verified_email"), "unverified email must not be sent"
      assert_equal "verified@example.com", bodies[4]["verified_email"]

      assert_equal 3, promoted_events.length
      assert_equal 2, merged_events.length

      # run_hooks_on_replay: false suppresses replay hooks
      no_replay_calls = 0
      server_no_replay = AnonSession::Server.new(
        base_url: mock_base,
        project_id: "prj_1",
        secret_key: "sk_test",
        run_hooks_on_replay: false,
        on_merge: ->(_ev) { no_replay_calls += 1 }
      )
      server_no_replay.claim(nil, provider: "clerk", user_id: "u_d", deferred_token: "dct_tok_1")
      assert_equal 0, no_replay_calls

      # Server verify_webhook & handle_webhook
      wh_body = JSON.generate(principal_ids: ["prn_exp_1"])
      wh_headers = {
        "X-AnonSession-Signature" => sign_webhook(secret: "whsec_srv_1", timestamp: now, raw_body: wh_body),
        "X-AnonSession-Event" => "principal.expired"
      }
      wh_ev = server.verify_webhook(headers: wh_headers, raw_body: wh_body, now_sec: now)
      assert_equal ["prn_exp_1"], wh_ev.principal_ids

      dispatched = nil
      server.handle_webhook(
        headers: wh_headers,
        raw_body: wh_body,
        now_sec: now,
        on_expired: ->(ev) { dispatched = ev.principal_ids }
      )
      assert_equal ["prn_exp_1"], dispatched
    end
  end

  def test_server_mint_session_and_get_principal_session_type
    seen_bodies = []

    handler = lambda do |req, res|
      res["Content-Type"] = "application/json"
      case req.path
      when "/v1/sessions"
        body = JSON.parse(req.body)
        seen_bodies << body
        res.body = JSON.generate(
          principal_id: "prn_st_srv",
          access_token: "jwt_st_srv",
          refresh_token: "asr_st_srv",
          expires_at: Time.now.to_i + 600,
          session_type: body["session_type"]
        )
      when "/v1/principals/prn_st_srv"
        res.body = JSON.generate(
          id: "prn_st_srv",
          project_id: "prj_1",
          status: "active",
          context_json: "{}",
          created_at: 1000,
          last_seen_at: 1000,
          expires_at: 2000,
          session_type: "agent"
        )
      else
        res.status = 404
      end
    end

    with_mock_server(handler) do |base_url|
      server = AnonSession::Server.new(base_url: base_url, project_id: "prj_1", secret_key: "sk_test")
      minted = server.mint_session(session_type: "agent")
      assert_equal "agent", minted.session.session_type

      minted_unset = server.mint_session
      assert_nil minted_unset.session.session_type

      info = server.get_principal("prn_st_srv")
      assert_equal "agent", info.session_type

      assert_raises(ArgumentError) { server.mint_session(session_type: "bot") }
    end

    assert_equal "agent", seen_bodies[0]["session_type"]
    refute seen_bodies[1].key?("session_type")
  end
end
