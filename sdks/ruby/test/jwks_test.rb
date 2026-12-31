# frozen_string_literal: true

require_relative "test_helper"

class JwksTest < Minitest::Test
  include TestHelpers

  def test_es256_rs256_mldsa_and_alg_confusion
    es_jwk, es_sign = generate_es256_key(kid: "kid-es")
    rs_jwk, rs_sign = generate_rs256_key(kid: "kid-rs")
    pq44_pub = "A".b * 1312
    pq65_pub = "B".b * 1952
    pq44_jwk = AnonSession::JwkKey.new(
      kty: "AKP", kid: "kid-44", alg: "ML-DSA-44", use: "sig",
      pub: AnonSession::Jwks.base64url_encode(pq44_pub)
    )
    pq65_jwk = AnonSession::JwkKey.new(
      kty: "AKP", kid: "kid-65", alg: "ML-DSA-65", use: "sig",
      pub: AnonSession::Jwks.base64url_encode(pq65_pub)
    )

    jwks_json = JSON.generate(keys: [es_jwk, rs_jwk, pq44_jwk, pq65_jwk].map { |k| jwk_to_h(k) })
    handler = lambda do |_req, res|
      res["Content-Type"] = "application/jwk-set+json"
      res.body = jwks_json
    end

    with_mock_server(handler) do |base_url|
      now = Time.now.to_i
      base_payload = {
        "sub" => "prn_test_1",
        "pid" => "prn_test_1",
        "iss" => "#{base_url}/v1/projects/prj_1",
        "aud" => "prj_1",
        "iat" => now,
        "exp" => now + 300,
        "jti" => "tok_123",
        "anon" => true,
        "kind" => "anon",
        "sid" => "rfs_1",
        "ctx" => { "plan" => "guest" }
      }

      verifier = AnonSession::JwksVerifier.new(
        jwks_url: "#{base_url}/.well-known/jwks.json",
        expected_issuer: "#{base_url}/v1/projects/prj_1",
        expected_audience: "prj_1"
      )

      # Real ES256 verification
      es_tok = build_jwt(header: { alg: "ES256", kid: "kid-es", typ: "JWT" }, payload: base_payload, signer: es_sign)
      claims_es = verifier.verify_anon_token(es_tok, now_sec: now)
      assert_equal "prn_test_1", claims_es.sub
      assert_equal "prn_test_1", claims_es.pid
      assert_equal "anon", claims_es.kind
      assert_equal "tok_123", claims_es.jti
      assert_equal true, claims_es.anon
      assert_equal({ "plan" => "guest" }, claims_es.ctx)

      # Unverified peek
      peek = AnonSession::Jwks.peek_unverified_jwt_claims(es_tok)
      assert_equal "#{base_url}/v1/projects/prj_1", peek.iss
      assert_equal "prj_1", peek.aud
      assert_equal true, peek.anon

      # Real RS256 verification
      rs_tok = build_jwt(header: { alg: "RS256", kid: "kid-rs", typ: "JWT" }, payload: base_payload, signer: rs_sign)
      claims_rs = verifier.verify_anon_token(rs_tok, now_sec: now)
      assert_equal "prn_test_1", claims_rs.sub

      # Tampered ES256 signature must fail
      parts = es_tok.split(".")
      bad_sig = AnonSession::Jwks.base64url_encode("\x01".b * 64)
      tampered = "#{parts[0]}.#{parts[1]}.#{bad_sig}"
      err_sig = assert_raises(AnonSession::Error) { verifier.verify_anon_token(tampered, now_sec: now) }
      assert_equal 401, err_sig.status
      assert_equal "invalid_signature", err_sig.code

      # Algorithm confusion: RS256 header against ES256 JWK -> alg_mismatch
      mismatch_tok = build_jwt(header: { alg: "RS256", kid: "kid-es" }, payload: base_payload, signer: rs_sign)
      err_mismatch = assert_raises(AnonSession::Error) { verifier.verify_anon_token(mismatch_tok, now_sec: now) }
      assert_equal "alg_mismatch", err_mismatch.code

      # Disallowed algorithms: none, HS256, EdDSA
      %w[none HS256 EdDSA].each do |bad_alg|
        bad_tok = build_jwt(
          header: { alg: bad_alg, kid: "kid-es" },
          payload: base_payload,
          signer: ->(_) { "sig".b }
        )
        err_alg = assert_raises(AnonSession::Error) { verifier.verify_anon_token(bad_tok, now_sec: now) }
        assert_equal 401, err_alg.status
        assert_equal "disallowed_alg", err_alg.code
      end

      # Native ML-DSA: OpenSSL 3.5+ rejects invalid signatures with 401 invalid_signature;
      # runtimes without OpenSSL 3.5+ raise 501 pqc_runtime_unsupported
      pq44_tok = build_jwt(
        header: { alg: "ML-DSA-44", kid: "kid-44" },
        payload: base_payload,
        signer: ->(msg) { "pq44-sig:#{msg}".b }
      )
      pq65_tok = build_jwt(
        header: { alg: "ML-DSA-65", kid: "kid-65" },
        payload: base_payload,
        signer: ->(msg) { "pq65-sig:#{msg}".b }
      )
      err_pqc = assert_raises(AnonSession::Error) { verifier.verify_anon_token(pq44_tok, now_sec: now) }
      assert_includes [401, 501], err_pqc.status
      assert_includes %w[invalid_signature pqc_runtime_unsupported], err_pqc.code

      # Pluggable verify_algorithm supports ML-DSA-44 and ML-DSA-65 cleanly
      custom_verifier = AnonSession::JwksVerifier.new(
        jwks_url: "#{base_url}/.well-known/jwks.json",
        expected_issuer: "#{base_url}/v1/projects/prj_1",
        expected_audience: "prj_1",
        verify_algorithm: lambda { |alg, jwk, signing_input, sig|
          if alg == "ML-DSA-44"
            jwk.kty == "AKP" && AnonSession::Jwks.base64url_decode(jwk.pub).bytesize == 1312 &&
              sig == "pq44-sig:#{signing_input}".b
          elsif alg == "ML-DSA-65"
            jwk.kty == "AKP" && AnonSession::Jwks.base64url_decode(jwk.pub).bytesize == 1952 &&
              sig == "pq65-sig:#{signing_input}".b
          else
            AnonSession::Jwks.verify_signature_with_key(alg, jwk, signing_input, sig)
          end
        }
      )

      assert_equal "prn_test_1", custom_verifier.verify_anon_token(pq44_tok, now_sec: now).sub
      assert_equal "prn_test_1", custom_verifier.verify_anon_token(pq65_tok, now_sec: now).sub
    end
  end

  def test_claims_validation_exp_nbf_iss_aud_clock_tolerance_and_kind
    es_jwk, es_sign = generate_es256_key(kid: "kid-claims")
    jwks_json = JSON.generate(keys: [jwk_to_h(es_jwk)])
    handler = lambda do |_req, res|
      res["Content-Type"] = "application/json"
      res.body = jwks_json
    end

    with_mock_server(handler) do |base_url|
      now = 1_700_000_000
      verifier = AnonSession::JwksVerifier.new(
        jwks_url: "#{base_url}/jwks",
        expected_issuer: "https://issuer.example/v1/projects/prj_1",
        expected_audience: "prj_1",
        clock_tolerance_seconds: 30
      )

      valid_payload = {
        "sub" => "prn_1",
        "iss" => "https://issuer.example/v1/projects/prj_1",
        "aud" => %w[other prj_1],
        "exp" => now - 30, # within 30s tolerance
        "nbf" => now + 30, # within 30s tolerance
        "kind" => "anon"
      }
      tok_ok = build_jwt(header: { alg: "ES256", kid: "kid-claims" }, payload: valid_payload, signer: es_sign)
      assert_equal "prn_1", verifier.verify_anon_token(tok_ok, now_sec: now).sub

      # Expired beyond tolerance
      tok_exp = build_jwt(
        header: { alg: "ES256", kid: "kid-claims" },
        payload: valid_payload.merge("exp" => now - 31),
        signer: es_sign
      )
      err = assert_raises(AnonSession::Error) { verifier.verify_anon_token(tok_exp, now_sec: now) }
      assert_equal "token_expired", err.code

      # nbf beyond tolerance
      tok_nbf = build_jwt(
        header: { alg: "ES256", kid: "kid-claims" },
        payload: valid_payload.merge("nbf" => now + 31),
        signer: es_sign
      )
      err = assert_raises(AnonSession::Error) { verifier.verify_anon_token(tok_nbf, now_sec: now) }
      assert_equal "token_not_yet_valid", err.code

      # Wrong issuer
      tok_iss = build_jwt(
        header: { alg: "ES256", kid: "kid-claims" },
        payload: valid_payload.merge("iss" => "https://evil.example"),
        signer: es_sign
      )
      err = assert_raises(AnonSession::Error) { verifier.verify_anon_token(tok_iss, now_sec: now) }
      assert_equal "invalid_issuer", err.code

      # Wrong audience
      tok_aud = build_jwt(
        header: { alg: "ES256", kid: "kid-claims" },
        payload: valid_payload.merge("aud" => "prj_other"),
        signer: es_sign
      )
      err = assert_raises(AnonSession::Error) { verifier.verify_anon_token(tok_aud, now_sec: now) }
      assert_equal "invalid_audience", err.code

      # Non-anonymous kind
      tok_non_anon = build_jwt(
        header: { alg: "ES256", kid: "kid-claims" },
        payload: valid_payload.merge("kind" => "user", "anon" => false),
        signer: es_sign
      )
      err = assert_raises(AnonSession::Error) { verifier.verify_anon_token(tok_non_anon, now_sec: now) }
      assert_equal "not_anonymous", err.code
    end
  end

  def test_key_rotation_concurrent_kid_miss_and_stale_failure_backoff
    es1, es1_sign = generate_es256_key(kid: "kid-1")
    es2, es2_sign = generate_es256_key(kid: "kid-2")

    state_mu = Mutex.new
    keys = [es1]
    fail_upstream = false
    slow_refresh = false
    fetch_count = 0

    entered_queue = Queue.new
    release_queue = Queue.new

    handler = lambda do |_req, res|
      cur_keys = nil
      should_fail = false
      is_slow = false
      state_mu.synchronize do
        fetch_count += 1
        cur_keys = keys.dup
        should_fail = fail_upstream
        is_slow = slow_refresh
      end

      if is_slow
        entered_queue << true
        release_queue.pop
      end

      if should_fail
        res.status = 503
        res.body = "unavailable"
      else
        res["Content-Type"] = "application/jwk-set+json"
        res.body = JSON.generate(keys: cur_keys.map { |k| jwk_to_h(k) })
      end
    end

    with_mock_server(handler) do |base_url|
      verifier = AnonSession::JwksVerifier.new(
        jwks_url: "#{base_url}/.well-known/jwks.json",
        cache_ttl_ms: 50,
        max_stale_ms: 3_600_000,
        kid_miss_cooldown_ms: 30_000,
        failure_backoff_ms: 5_000
      )

      now = Time.now.to_i
      tok1 = build_jwt(
        header: { alg: "ES256", kid: "kid-1" },
        payload: { "sub" => "prn_1", "exp" => now + 300, "anon" => true },
        signer: es1_sign
      )
      tok2 = build_jwt(
        header: { alg: "ES256", kid: "kid-2" },
        payload: { "sub" => "prn_2", "exp" => now + 300, "anon" => true },
        signer: es2_sign
      )

      # Initial prime with kid-1
      assert_equal "prn_1", verifier.verify_anon_token(tok1, now_sec: now).sub

      # Rotate to include kid-2, make refresh slow, launch two concurrent callers verifying kid-2
      state_mu.synchronize do
        keys = [es1, es2]
        slow_refresh = true
      end

      t1 = Thread.new { verifier.verify_anon_token(tok2, now_sec: now).sub }
      entered_queue.pop # Ensure t1 is in flight on the forced kid-miss refresh

      # Second concurrent caller must await active in-flight refresh instead of failing unknown_kid
      t2 = Thread.new { verifier.verify_anon_token(tok2, now_sec: now).sub }
      sleep 0.03
      release_queue << true

      assert_equal "prn_2", t1.value
      assert_equal "prn_2", t2.value

      # Let cache TTL expire and make upstream fail; stale keys must be served and backoff prevents hammering
      state_mu.synchronize do
        slow_refresh = false
        fail_upstream = true
      end
      sleep 0.07

      before_fetches = state_mu.synchronize { fetch_count }
      5.times do
        assert_equal "prn_1", verifier.verify_anon_token(tok1, now_sec: now).sub
      end
      after_fetches = state_mu.synchronize { fetch_count }
      assert_equal 1, after_fetches - before_fetches, "expected exactly 1 upstream attempt during failure backoff"
    end
  end

  def test_concurrent_24_thread_kid_miss_and_failure_backoff_on_unknown_kid
    es1, es1_sign = generate_es256_key(kid: "kid-1")
    es2, es2_sign = generate_es256_key(kid: "kid-2")

    state_mu = Mutex.new
    keys = [es1]
    fail_upstream = false
    fetch_count = 0

    handler = lambda do |_req, res|
      cur_keys, should_fail = state_mu.synchronize do
        fetch_count += 1
        [keys.dup, fail_upstream]
      end

      if should_fail
        res.status = 503
        res.body = "unavailable"
      else
        res["Content-Type"] = "application/jwk-set+json"
        res.body = JSON.generate(keys: cur_keys.map { |k| jwk_to_h(k) })
      end
    end

    with_mock_server(handler) do |base_url|
      verifier = AnonSession::JwksVerifier.new(
        jwks_url: "#{base_url}/.well-known/jwks.json",
        cache_ttl_ms: 60_000,
        max_stale_ms: 3_600_000,
        kid_miss_cooldown_ms: 30_000,
        failure_backoff_ms: 5_000
      )

      now = Time.now.to_i
      tok1 = build_jwt(
        header: { alg: "ES256", kid: "kid-1" },
        payload: { "sub" => "prn_1", "exp" => now + 300, "anon" => true },
        signer: es1_sign
      )
      tok2 = build_jwt(
        header: { alg: "ES256", kid: "kid-2" },
        payload: { "sub" => "prn_2", "exp" => now + 300, "anon" => true },
        signer: es2_sign
      )
      tok_unknown = build_jwt(
        header: { alg: "ES256", kid: "kid-unknown" },
        payload: { "sub" => "prn_3", "exp" => now + 300, "anon" => true },
        signer: es2_sign
      )

      # Prime with kid-1
      assert_equal "prn_1", verifier.verify_anon_token(tok1, now_sec: now).sub

      # Rotate to include kid-2 and fire 24 concurrent threads simultaneously
      state_mu.synchronize { keys = [es1, es2] }
      before_rotate = state_mu.synchronize { fetch_count }

      gate_mu = Mutex.new
      gate_cv = ConditionVariable.new
      go = false
      ready_count = 0

      threads = 24.times.map do
        Thread.new do
          gate_mu.synchronize do
            ready_count += 1
            gate_cv.wait(gate_mu) until go
          end
          verifier.verify_anon_token(tok2, now_sec: now).sub
        end
      end

      loop do
        break if gate_mu.synchronize { ready_count == 24 }

        sleep 0.002
      end
      gate_mu.synchronize do
        go = true
        gate_cv.broadcast
      end

      results = threads.map(&:value)
      assert_equal Array.new(24, "prn_2"), results
      assert_equal 1, state_mu.synchronize { fetch_count } - before_rotate

      # Verify failure_backoff is respected on unknown kid even when kid_miss_cooldown_ms == 0
      backoff_verifier = AnonSession::JwksVerifier.new(
        jwks_url: "#{base_url}/.well-known/jwks.json",
        cache_ttl_ms: 40,
        max_stale_ms: 3_600_000,
        kid_miss_cooldown_ms: 0,
        failure_backoff_ms: 5_000
      )
      assert_equal "prn_1", backoff_verifier.verify_anon_token(tok1, now_sec: now).sub

      state_mu.synchronize { fail_upstream = true }
      sleep 0.06

      before_fail = state_mu.synchronize { fetch_count }
      assert_equal "prn_1", backoff_verifier.verify_anon_token(tok1, now_sec: now).sub
      assert_equal 1, state_mu.synchronize { fetch_count } - before_fail

      after_fail = state_mu.synchronize { fetch_count }
      5.times do
        err = assert_raises(AnonSession::Error) { backoff_verifier.verify_anon_token(tok_unknown, now_sec: now) }
        assert_equal "unknown_kid", err.code
      end
      assert_equal after_fail, state_mu.synchronize { fetch_count },
                   "unknown kid must not trigger upstream refresh while in failure_backoff"
    end
  end
end
