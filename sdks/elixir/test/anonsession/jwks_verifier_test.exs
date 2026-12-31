defmodule AnonSession.JwksVerifierTest do
  use ExUnit.Case, async: true

  alias AnonSession.Error
  alias AnonSession.JwksVerifier
  alias AnonSession.TestCryptoHelper

  @jwks_url "https://api.test.local/v1/projects/prj_1/.well-known/jwks.json"
  @issuer "https://api.test.local/v1/projects/prj_1"

  test "verifies real ES256 and RS256 JWTs and rejects alg confusion and tampering" do
    {es_jwk, es_sign} = TestCryptoHelper.new_es256_key("kid-es")
    {rs_jwk, rs_sign} = TestCryptoHelper.new_rs256_key("kid-rs")

    http_client = fn %{url: @jwks_url} ->
      {:ok,
       %{
         status: 200,
         headers: [{"content-type", "application/json"}],
         body: Jason.encode!(%{"keys" => [es_jwk, rs_jwk]})
       }}
    end

    opts = [
      jwks_url: @jwks_url,
      expected_issuer: @issuer,
      expected_audience: "prj_1",
      http_client: http_client
    ]

    {:ok, verifier} = start_supervised({JwksVerifier, opts})
    now = System.system_time(:second)

    base_payload = %{
      "sub" => "prn_test_1",
      "iss" => @issuer,
      "aud" => "prj_1",
      "exp" => now + 300,
      "iat" => now,
      "jti" => "tok_1",
      "anon" => true,
      "ctx" => %{"tier" => "guest"}
    }

    es_hdr = %{"alg" => "ES256", "kid" => "kid-es"}
    rs_hdr = %{"alg" => "RS256", "kid" => "kid-rs"}
    es_tok = TestCryptoHelper.make_jwt(es_hdr, base_payload, es_sign)
    rs_tok = TestCryptoHelper.make_jwt(rs_hdr, base_payload, rs_sign)

    assert {:ok, es_claims} = JwksVerifier.verify_anon_token(verifier, es_tok)
    assert es_claims["sub"] == "prn_test_1"
    assert es_claims["ctx"] == %{"tier" => "guest"}

    assert {:ok, rs_claims} = JwksVerifier.verify_anon_token(verifier, rs_tok)
    assert rs_claims["sub"] == "prn_test_1"

    # Array aud support
    aud_list_payload = Map.put(base_payload, "aud", ["other", "prj_1"])
    aud_tok = TestCryptoHelper.make_jwt(es_hdr, aud_list_payload, es_sign)
    assert {:ok, _} = JwksVerifier.verify_anon_token(verifier, aud_tok)

    # Peek unverified claims
    peek = JwksVerifier.peek_unverified_jwt_claims(aud_tok)
    assert peek == %{iss: @issuer, aud: ["other", "prj_1"], anon: true}

    # Tampered signature rejected
    [h, p, _s] = String.split(es_tok, ".")
    bad_sig = JwksVerifier.base64url_encode(:binary.copy(<<1>>, 64))

    assert {:error, %Error{status: 401, code: "invalid_signature"}} =
             JwksVerifier.verify_anon_token(verifier, "#{h}.#{p}.#{bad_sig}")

    # Wrong ES256 signature length rejected
    short_sig = JwksVerifier.base64url_encode(<<1, 2, 3>>)

    assert {:error, %Error{status: 401, code: "invalid_signature"}} =
             JwksVerifier.verify_anon_token(verifier, "#{h}.#{p}.#{short_sig}")

    # Algorithm mismatch (JWT claims RS256 against ES256 JWK)
    mismatch_hdr = %{"alg" => "RS256", "kid" => "kid-es"}
    mismatch_tok = TestCryptoHelper.make_jwt(mismatch_hdr, base_payload, rs_sign)

    assert {:error, %Error{status: 401, code: "alg_mismatch"}} =
             JwksVerifier.verify_anon_token(verifier, mismatch_tok)

    # Disallowed algorithms rejected before touching JWKS
    for bad_alg <- ["none", "HS256", "EdDSA"] do
      bad_hdr = %{"alg" => bad_alg, "kid" => "kid-es"}
      bad_tok = TestCryptoHelper.make_jwt(bad_hdr, base_payload, fn _ -> "sig" end)

      assert {:error, %Error{status: 401, code: "disallowed_alg"}} =
               JwksVerifier.verify_anon_token(verifier, bad_tok)
    end

    # Expired token past 30s clock tolerance rejected
    expired_payload = Map.put(base_payload, "exp", now - 35)
    exp_tok = TestCryptoHelper.make_jwt(es_hdr, expired_payload, es_sign)

    assert {:error, %Error{status: 401, code: "token_expired"}} =
             JwksVerifier.verify_anon_token(verifier, exp_tok)

    # Mandatory anonymous JWT checks cannot be disabled via opts
    non_anon_payload = Map.put(base_payload, "anon", false)
    non_anon_tok = TestCryptoHelper.make_jwt(es_hdr, non_anon_payload, es_sign)

    assert {:error, %Error{status: 401, code: "not_anonymous"}} =
             JwksVerifier.verify_anon_token(verifier, non_anon_tok, require_anon: false)

    no_exp_payload = Map.delete(base_payload, "exp")
    no_exp_tok = TestCryptoHelper.make_jwt(es_hdr, no_exp_payload, es_sign)

    assert {:error, %Error{status: 401, code: "missing_exp"}} =
             JwksVerifier.verify_anon_token(verifier, no_exp_tok, require_exp: false)
  end

  test "supports RFC 9964 ML-DSA-44 and ML-DSA-65 via verify_algorithm and returns 501 otherwise" do
    {es_jwk, es_sign} = TestCryptoHelper.new_es256_key("kid-es")
    {pq44_jwk, pq44_sign} = TestCryptoHelper.new_mldsa_key("kid-44", "ML-DSA-44")
    {pq65_jwk, pq65_sign} = TestCryptoHelper.new_mldsa_key("kid-65", "ML-DSA-65")

    bad_len_jwk = %{
      "kty" => "AKP",
      "kid" => "kid-44-bad",
      "alg" => "ML-DSA-44",
      "pub" => JwksVerifier.base64url_encode(<<1, 2, 3>>)
    }

    http_client = fn _req ->
      {:ok,
       %{
         status: 200,
         headers: [],
         body: Jason.encode!(%{"keys" => [es_jwk, pq44_jwk, pq65_jwk, bad_len_jwk]})
       }}
    end

    now = System.system_time(:second)
    payload = %{"sub" => "prn_pq", "exp" => now + 300, "anon" => true}

    hdr44 = %{"alg" => "ML-DSA-44", "kid" => "kid-44"}
    hdr65 = %{"alg" => "ML-DSA-65", "kid" => "kid-65"}
    hdr_es = %{"alg" => "ES256", "kid" => "kid-es"}
    hdr_bad = %{"alg" => "ML-DSA-44", "kid" => "kid-44-bad"}

    tok44 = TestCryptoHelper.make_jwt(hdr44, payload, pq44_sign)
    tok65 = TestCryptoHelper.make_jwt(hdr65, payload, pq65_sign)
    tok_es = TestCryptoHelper.make_jwt(hdr_es, payload, es_sign)
    tok_bad = TestCryptoHelper.make_jwt(hdr_bad, payload, pq44_sign)

    # Without custom verify_algorithm: ML-DSA returns 501 on OTP without native ML-DSA
    default_opts = [jwks_url: @jwks_url, http_client: http_client]
    default_spec = %{id: :default_pqc, start: {JwksVerifier, :start_link, [default_opts]}}
    {:ok, default_verifier} = start_supervised(default_spec)

    # Wrong raw key byte length fails validation before runtime check
    assert {:error, %Error{status: 401, code: "invalid_signature"}} =
             JwksVerifier.verify_anon_token(default_verifier, tok_bad)

    assert {:error, %Error{status: status, code: code}} =
             JwksVerifier.verify_anon_token(default_verifier, tok44)

    assert status in [401, 501]
    assert code in ["invalid_signature", "pqc_runtime_unsupported"]

    # With pluggable verify_algorithm delegating ES256 to :default
    custom_verify = fn
      alg, %{"kty" => "AKP", "pub" => pub}, input, sig when alg in ["ML-DSA-44", "ML-DSA-65"] ->
        {:ok, raw_pub} = JwksVerifier.base64url_decode(pub)
        expected = :crypto.mac(:hmac, :sha256, raw_pub, alg <> ":" <> input)
        expected == sig

      _alg, _jwk, _signing_input, _sig ->
        :default
    end

    custom_opts = [
      jwks_url: @jwks_url,
      http_client: http_client,
      verify_algorithm: custom_verify
    ]

    custom_spec = %{id: :custom_pqc, start: {JwksVerifier, :start_link, [custom_opts]}}
    {:ok, custom_verifier} = start_supervised(custom_spec)

    assert {:ok, %{"sub" => "prn_pq"}} = JwksVerifier.verify_anon_token(custom_verifier, tok44)
    assert {:ok, %{"sub" => "prn_pq"}} = JwksVerifier.verify_anon_token(custom_verifier, tok65)
    assert {:ok, %{"sub" => "prn_pq"}} = JwksVerifier.verify_anon_token(custom_verifier, tok_es)
  end

  test "coalesces concurrent kid-miss rotation and applies failure backoff on stale fallback" do
    {es1, es1_sign} = TestCryptoHelper.new_es256_key("kid-1")
    {es2, es2_sign} = TestCryptoHelper.new_es256_key("kid-2")

    {:ok, mock_state} =
      Agent.start_link(fn ->
        %{
          keys: [es1],
          fail_upstream: false,
          gate_owner: nil,
          fetches: 0
        }
      end)

    http_client = fn _req ->
      {keys, fail?, gate_owner} =
        Agent.get_and_update(mock_state, fn st ->
          next = %{st | fetches: st.fetches + 1}
          {{next.keys, next.fail_upstream, next.gate_owner}, next}
        end)

      if gate_owner do
        send(gate_owner, {:jwks_fetch_entered, self()})

        receive do
          :release_jwks_fetch -> :ok
        after
          5_000 -> :ok
        end
      end

      if fail? do
        {:ok, %{status: 503, headers: [], body: "unavailable"}}
      else
        {:ok, %{status: 200, headers: [], body: Jason.encode!(%{"keys" => keys})}}
      end
    end

    opts = [
      jwks_url: @jwks_url,
      cache_ttl_ms: 40,
      max_stale_ms: 60_000,
      kid_miss_cooldown_ms: 30_000,
      failure_backoff_ms: 5_000,
      http_client: http_client
    ]

    {:ok, verifier} = start_supervised({JwksVerifier, opts})
    now = System.system_time(:second)
    p1 = %{"sub" => "prn_1", "exp" => now + 300, "anon" => true}
    p2 = %{"sub" => "prn_2", "exp" => now + 300, "anon" => true}
    tok1 = TestCryptoHelper.make_jwt(%{"alg" => "ES256", "kid" => "kid-1"}, p1, es1_sign)
    tok2 = TestCryptoHelper.make_jwt(%{"alg" => "ES256", "kid" => "kid-2"}, p2, es2_sign)

    # Initial prime with kid-1
    assert {:ok, %{"sub" => "prn_1"}} = JwksVerifier.verify_anon_token(verifier, tok1)

    # Rotate keys to include kid-2, gate the refresh, and fire two concurrent callers
    parent = self()
    Agent.update(mock_state, fn st -> %{st | keys: [es1, es2], gate_owner: parent} end)

    t1 = Task.async(fn -> JwksVerifier.verify_anon_token(verifier, tok2) end)
    assert_receive {:jwks_fetch_entered, fetch_pid}, 1_000

    # Second concurrent caller arrives while first kid-miss refresh is in flight
    t2 = Task.async(fn -> JwksVerifier.verify_anon_token(verifier, tok2) end)
    Process.sleep(15)
    send(fetch_pid, :release_jwks_fetch)

    assert {:ok, %{"sub" => "prn_2"}} = Task.await(t1, 5_000)
    assert {:ok, %{"sub" => "prn_2"}} = Task.await(t2, 5_000)
    assert Agent.get(mock_state, & &1.fetches) == 2

    # Expire cache TTL and fail upstream; stale keys must be served with failure backoff
    Agent.update(mock_state, fn st -> %{st | gate_owner: nil, fail_upstream: true} end)
    Process.sleep(55)

    before_fetches = Agent.get(mock_state, & &1.fetches)

    for _ <- 1..5 do
      assert {:ok, %{"sub" => "prn_1"}} = JwksVerifier.verify_anon_token(verifier, tok1)
    end

    after_fetches = Agent.get(mock_state, & &1.fetches)
    assert after_fetches - before_fetches == 1

    # Unknown kid during failure_backoff must NOT hammer failing upstream even with cooldown 0
    backoff_opts = [
      jwks_url: @jwks_url,
      cache_ttl_ms: 20,
      max_stale_ms: 60_000,
      kid_miss_cooldown_ms: 0,
      failure_backoff_ms: 5_000,
      http_client: http_client
    ]

    Agent.update(mock_state, fn st -> %{st | keys: [es1], fail_upstream: false} end)
    backoff_spec = %{id: :backoff_kid_miss, start: {JwksVerifier, :start_link, [backoff_opts]}}
    {:ok, backoff_verifier} = start_supervised(backoff_spec)

    assert {:ok, %{"sub" => "prn_1"}} = JwksVerifier.verify_anon_token(backoff_verifier, tok1)

    Agent.update(mock_state, fn st -> %{st | fail_upstream: true} end)
    Process.sleep(30)

    # First call after TTL attempts refresh, fails, enters failure_backoff, serves stale kid-1
    fetches_before_outage = Agent.get(mock_state, & &1.fetches)
    assert {:ok, %{"sub" => "prn_1"}} = JwksVerifier.verify_anon_token(backoff_verifier, tok1)
    assert Agent.get(mock_state, & &1.fetches) == fetches_before_outage + 1

    # Unknown kid-2 during failure_backoff must fail locally with unknown_kid and ZERO fetches
    assert {:error, %Error{status: 401, code: "unknown_kid"}} =
             JwksVerifier.verify_anon_token(backoff_verifier, tok2)

    assert Agent.get(mock_state, & &1.fetches) == fetches_before_outage + 1
  end
end
