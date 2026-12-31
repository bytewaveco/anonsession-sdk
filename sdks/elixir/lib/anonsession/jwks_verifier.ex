defmodule AnonSession.JwksVerifier do
  @moduledoc """
  Zero-hop local JWKS verifier GenServer supporting `ES256`, `RS256`, and RFC 9964
  Post-Quantum `ML-DSA-44` / `ML-DSA-65`.

  Caches keys in memory, coalesces concurrent refreshes without blocking the GenServer
  mailbox, rate-limits unknown-`kid` refetches, backs off failed refreshes while serving
  eligible stale keys, and runs cryptographic verification in the calling process.
  """

  use GenServer

  alias AnonSession.Error
  alias AnonSession.Http
  alias AnonSession.Policy

  @default_cache_ttl_ms 300_000
  @default_max_stale_ms 3_600_000
  @default_kid_miss_cooldown_ms 30_000
  @default_failure_backoff_ms 30_000
  @default_clock_tolerance_sec 30
  @default_call_timeout_ms 35_000

  @mldsa44_pub_len 1312
  @mldsa65_pub_len 1952

  @type verify_algorithm_fn ::
          (String.t(), map(), binary(), binary() ->
             boolean() | {:ok, boolean()} | {:error, Error.t()} | :default)

  @type verifier :: GenServer.server()

  @doc """
  Starts an `AnonSession.JwksVerifier` GenServer.

  ## Options

  - `:jwks_url` (required) — Project JWKS endpoint URL.
  - `:expected_issuer` — Optional required `iss` claim.
  - `:expected_audience` — Optional required `aud` claim (typically `prj_...`).
  - `:cache_ttl_ms` — Key cache lifetime in ms (default: `300_000`).
  - `:max_stale_ms` — Max age to serve stale keys during outages (default: `3_600_000`).
  - `:kid_miss_cooldown_ms` — Cooldown between unknown-`kid` refreshes (default: `30_000`).
  - `:failure_backoff_ms` — Backoff after failed refresh with stale keys (default: `30_000`).
  - `:clock_tolerance_seconds` — Clock-skew leeway for `exp`/`nbf` (default: `30`).
  - `:http_client` — Custom HTTP transport function (defaults to `AnonSession.Http`).
  - `:verify_algorithm` — Custom signature verifier callback for PQC or custom algs.
  - `:name` — Optional GenServer registration name.
  """
  @spec start_link(keyword()) :: GenServer.on_start()
  def start_link(opts) when is_list(opts) do
    {gen_opts, verifier_opts} = Keyword.split(opts, [:name])
    GenServer.start_link(__MODULE__, verifier_opts, gen_opts)
  end

  @doc """
  Fetches and replaces the cached JWKS key map, coalescing concurrent refreshes.
  """
  @spec refresh_keys(verifier(), timeout()) :: :ok | {:error, Error.t()}
  def refresh_keys(verifier, timeout \\ @default_call_timeout_ms) do
    GenServer.call(verifier, :refresh_keys, timeout)
  end

  @doc """
  Verifies a compact JWS/JWT signature and validates header and claim policies.

  ## Options

  - `:require_anon` — Require `anon == true` in claims (default: `false`).
  - `:require_exp` — Require numeric `exp` claim (default: `false`).
  - `:now_sec` — Override current Unix timestamp in seconds (for tests).
  - `:timeout` — GenServer call timeout in ms (default: `35_000`).
  """
  @spec verify(verifier(), String.t(), keyword()) :: {:ok, map()} | {:error, Error.t()}
  def verify(verifier, token, opts \\ []) when is_binary(token) do
    timeout = Keyword.get(opts, :timeout, @default_call_timeout_ms)

    with {:ok, {h_b64, p_b64, s_b64, alg, kid}} <- parse_jwt_header(token),
         {:ok, {jwk, cfg}} <- GenServer.call(verifier, {:get_key, kid}, timeout),
         :ok <- check_jwk_alg(alg, kid, jwk),
         {:ok, sig} <- decode_signature(s_b64),
         :ok <- verify_jws_signature(cfg.verify_algorithm, alg, jwk, h_b64, p_b64, sig),
         {:ok, claims} <- decode_payload(p_b64) do
      validate_claims(claims, cfg, opts)
    end
  end

  @doc """
  Verifies an anonymous Bearer JWT enforcing both `anon == true` and numeric `exp`.
  """
  @spec verify_anon_token(verifier(), String.t(), keyword()) ::
          {:ok, map()} | {:error, Error.t()}
  def verify_anon_token(verifier, token, opts \\ []) when is_binary(token) do
    merged = Keyword.merge(opts, require_anon: true, require_exp: true)
    verify(verifier, token, merged)
  end

  @doc """
  Decodes an RFC 4648 base64url string (with or without padding) into raw bytes.
  """
  @spec base64url_decode(String.t()) :: {:ok, binary()} | {:error, Error.t()}
  def base64url_decode(input) when is_binary(input) do
    trimmed = String.trim_trailing(input, "=")

    case Base.url_decode64(trimmed, padding: false) do
      {:ok, bytes} -> {:ok, bytes}
      :error -> {:error, Error.new(401, "malformed_jwt", "Invalid base64url encoding")}
    end
  end

  @doc """
  Encodes raw bytes into an unpadded RFC 4648 base64url string.
  """
  @spec base64url_encode(binary()) :: String.t()
  def base64url_encode(bytes) when is_binary(bytes) do
    Base.url_encode64(bytes, padding: false)
  end

  @doc """
  Decodes a compact JWT payload without verifying its signature strictly for
  pre-verification routing. Never trust returned values for authorization decisions.
  """
  @spec peek_unverified_jwt_claims(String.t()) :: map() | nil
  def peek_unverified_jwt_claims(token) when is_binary(token) do
    case String.split(token, ".") do
      [_, payload_b64, _] when payload_b64 != "" ->
        with {:ok, raw} <- base64url_decode(payload_b64),
             {:ok, parsed} when is_map(parsed) <- Jason.decode(raw) do
          %{
            iss: if(is_binary(parsed["iss"]), do: parsed["iss"], else: nil),
            aud: extract_peek_aud(parsed["aud"]),
            anon: if(is_boolean(parsed["anon"]), do: parsed["anon"], else: nil)
          }
        else
          _ -> nil
        end

      _ ->
        nil
    end
  end

  @doc """
  Verifies a JWS signature against a JWK for `ES256`, `RS256`, `ML-DSA-44`, or `ML-DSA-65`.

  Returns `{:ok, true}`, `{:ok, false}`, or `{:error, %AnonSession.Error{status: 501}}`
  when verifying `ML-DSA-44` or `ML-DSA-65` on an OTP runtime without native ML-DSA support.
  """
  @spec verify_signature_with_key(String.t(), map(), binary(), binary()) ::
          {:ok, boolean()} | {:error, Error.t()}
  def verify_signature_with_key("ES256", jwk, signing_input, signature)
      when is_map(jwk) and is_binary(signing_input) and is_binary(signature) do
    x_b64 = Map.get(jwk, "x")
    y_b64 = Map.get(jwk, "y")

    with true <- byte_size(signature) == 64,
         true <- is_binary(x_b64) and is_binary(y_b64),
         {:ok, x} when byte_size(x) == 32 <- base64url_decode(x_b64),
         {:ok, y} when byte_size(y) == 32 <- base64url_decode(y_b64) do
      point = <<0x04, x::binary-size(32), y::binary-size(32)>>
      der_sig = p1363_to_der(signature)
      {:ok, safe_crypto_verify(:ecdsa, :sha256, signing_input, der_sig, [point, :secp256r1])}
    else
      _ -> {:ok, false}
    end
  end

  def verify_signature_with_key("RS256", jwk, signing_input, signature)
      when is_map(jwk) and is_binary(signing_input) and is_binary(signature) do
    n_b64 = Map.get(jwk, "n")
    e_b64 = Map.get(jwk, "e")

    with true <- byte_size(signature) > 0,
         true <- is_binary(n_b64) and is_binary(e_b64),
         {:ok, n_bin} when byte_size(n_bin) > 0 <- base64url_decode(n_b64),
         {:ok, e_bin} when byte_size(e_bin) > 0 <- base64url_decode(e_b64),
         true <- :binary.decode_unsigned(e_bin) >= 2 do
      {:ok, safe_crypto_verify(:rsa, :sha256, signing_input, signature, [e_bin, n_bin])}
    else
      _ -> {:ok, false}
    end
  end

  def verify_signature_with_key(alg, jwk, signing_input, signature)
      when alg in ["ML-DSA-44", "ML-DSA-65"] and is_map(jwk) do
    expected_len = if alg == "ML-DSA-44", do: @mldsa44_pub_len, else: @mldsa65_pub_len
    kty = Map.get(jwk, "kty")
    pub_b64 = Map.get(jwk, "pub")

    with true <- is_binary(signing_input) and is_binary(signature),
         true <- kty == "AKP" and is_binary(pub_b64),
         {:ok, raw_pub} when byte_size(raw_pub) == expected_len <- base64url_decode(pub_b64) do
      verify_native_mldsa(alg, raw_pub, signing_input, signature)
    else
      _ -> {:ok, false}
    end
  end

  def verify_signature_with_key(_alg, _jwk, _signing_input, _signature), do: {:ok, false}

  @doc """
  Converts a 64-byte IEEE P1363 `(r || s)` ES256 signature into ASN.1 DER format.
  """
  @spec p1363_to_der(<<_::512>>) :: binary()
  def p1363_to_der(<<r::binary-size(32), s::binary-size(32)>>) do
    r_der = encode_asn1_integer(r)
    s_der = encode_asn1_integer(s)
    seq = r_der <> s_der
    <<0x30, byte_size(seq), seq::binary>>
  end

  # GenServer callbacks

  @impl true
  def init(opts) do
    jwks_url = Keyword.fetch!(opts, :jwks_url)

    state = %{
      jwks_url: jwks_url,
      expected_issuer: Keyword.get(opts, :expected_issuer),
      expected_audience: Keyword.get(opts, :expected_audience),
      cache_ttl_ms: Keyword.get(opts, :cache_ttl_ms, @default_cache_ttl_ms),
      max_stale_ms: Keyword.get(opts, :max_stale_ms, @default_max_stale_ms),
      kid_miss_cooldown_ms:
        Keyword.get(opts, :kid_miss_cooldown_ms, @default_kid_miss_cooldown_ms),
      failure_backoff_ms: Keyword.get(opts, :failure_backoff_ms, @default_failure_backoff_ms),
      clock_tolerance_seconds:
        Keyword.get(opts, :clock_tolerance_seconds, @default_clock_tolerance_sec),
      http_client: Keyword.get(opts, :http_client, &Http.default_http_client/1),
      verify_algorithm: Keyword.get(opts, :verify_algorithm),
      keys: %{},
      cached_at_ms: nil,
      last_forced_refresh_ms: nil,
      last_failed_refresh_ms: nil,
      inflight: nil,
      waiters: []
    }

    {:ok, state}
  end

  @impl true
  def handle_call(:refresh_keys, from, state) do
    state = enqueue_waiter(state, {from, :refresh})

    if state.inflight != nil do
      {:noreply, state}
    else
      {:noreply, start_refresh(state)}
    end
  end

  def handle_call({:get_key, kid}, from, state) do
    now = System.monotonic_time(:millisecond)
    has_keys = map_size(state.keys) > 0
    age = if state.cached_at_ms, do: now - state.cached_at_ms, else: nil
    stale = is_nil(age) or age > state.cache_ttl_ms
    within_max_stale = not is_nil(age) and age <= state.max_stale_ms

    in_failure_backoff =
      has_keys and
        within_max_stale and
        not is_nil(state.last_failed_refresh_ms) and
        now - state.last_failed_refresh_ms < state.failure_backoff_ms

    cond do
      has_keys and (not stale or in_failure_backoff) and Map.has_key?(state.keys, kid) ->
        {:reply, {:ok, {Map.fetch!(state.keys, kid), verifier_config(state)}}, state}

      (not has_keys or stale) and not in_failure_backoff ->
        next = enqueue_waiter(state, {from, {:get_key, kid, :stale_or_empty}})
        next = if next.inflight == nil, do: start_refresh(next), else: next
        {:noreply, next}

      state.inflight != nil ->
        next = enqueue_waiter(state, {from, {:get_key, kid, :join_inflight}})
        {:noreply, next}

      not in_failure_backoff and can_force_refresh?(state, now) ->
        next =
          state
          |> Map.put(:last_forced_refresh_ms, now)
          |> enqueue_waiter({from, {:get_key, kid, :kid_miss}})
          |> start_refresh()

        {:noreply, next}

      true ->
        {:reply, {:error, unknown_kid_error(kid)}, state}
    end
  end

  @impl true
  def handle_info({:jwks_fetch_done, pid, result}, %{inflight: {pid, ref}} = state) do
    Process.demonitor(ref, [:flush])
    {:noreply, finish_refresh(state, result)}
  end

  def handle_info({:DOWN, ref, :process, pid, reason}, %{inflight: {pid, ref}} = state) do
    err = Error.new(503, "jwks_fetch_failed", "JWKS fetch task crashed: #{inspect(reason)}")
    {:noreply, finish_refresh(state, {:error, err})}
  end

  def handle_info(_msg, state), do: {:noreply, state}

  # Internal refresh helpers

  defp enqueue_waiter(state, waiter) do
    %{state | waiters: [waiter | state.waiters]}
  end

  defp can_force_refresh?(%{last_forced_refresh_ms: nil}, _now), do: true

  defp can_force_refresh?(state, now) do
    now - state.last_forced_refresh_ms >= state.kid_miss_cooldown_ms
  end

  defp start_refresh(state) do
    parent = self()
    url = state.jwks_url
    http_client = state.http_client

    {pid, ref} =
      spawn_monitor(fn ->
        result =
          try do
            fetch_jwks(url, http_client)
          rescue
            e ->
              {:error, Error.new(503, "jwks_fetch_failed", Exception.message(e))}
          end

        send(parent, {:jwks_fetch_done, self(), result})
      end)

    %{state | inflight: {pid, ref}}
  end

  defp finish_refresh(state, result) do
    now = System.monotonic_time(:millisecond)
    waiters = Enum.reverse(state.waiters)

    next_state =
      case result do
        {:ok, next_keys} ->
          %{
            state
            | keys: next_keys,
              cached_at_ms: now,
              last_failed_refresh_ms: nil,
              inflight: nil,
              waiters: []
          }

        {:error, _err} ->
          %{
            state
            | last_failed_refresh_ms: now,
              inflight: nil,
              waiters: []
          }
      end

    cfg = verifier_config(next_state)

    Enum.each(waiters, fn {from, kind} ->
      reply = resolve_waiter(kind, result, next_state, cfg, now)
      GenServer.reply(from, reply)
    end)

    next_state
  end

  defp resolve_waiter(:refresh, {:ok, _keys}, _state, _cfg, _now), do: :ok
  defp resolve_waiter(:refresh, {:error, err}, _state, _cfg, _now), do: {:error, err}

  defp resolve_waiter({:get_key, kid, :stale_or_empty}, {:ok, _keys}, state, cfg, _now) do
    case Map.fetch(state.keys, kid) do
      {:ok, jwk} -> {:ok, {jwk, cfg}}
      :error -> {:error, unknown_kid_error(kid)}
    end
  end

  defp resolve_waiter({:get_key, kid, :stale_or_empty}, {:error, err}, state, cfg, now) do
    stale_ok =
      map_size(state.keys) > 0 and
        not is_nil(state.cached_at_ms) and
        now - state.cached_at_ms <= state.max_stale_ms

    if stale_ok do
      case Map.fetch(state.keys, kid) do
        {:ok, jwk} -> {:ok, {jwk, cfg}}
        :error -> {:error, unknown_kid_error(kid)}
      end
    else
      {:error, err}
    end
  end

  defp resolve_waiter({:get_key, kid, mode}, _result, state, cfg, _now)
       when mode in [:join_inflight, :kid_miss] do
    case Map.fetch(state.keys, kid) do
      {:ok, jwk} -> {:ok, {jwk, cfg}}
      :error -> {:error, unknown_kid_error(kid)}
    end
  end

  defp verifier_config(state) do
    %{
      expected_issuer: state.expected_issuer,
      expected_audience: state.expected_audience,
      clock_tolerance_seconds: state.clock_tolerance_seconds,
      verify_algorithm: state.verify_algorithm
    }
  end

  defp fetch_jwks(url, http_client) do
    req = %{
      method: :get,
      url: url,
      headers: [{"accept", "application/jwk-set+json, application/json"}],
      body: nil
    }

    case http_client.(req) do
      {:ok, %{status: status, body: raw_body}} when status >= 200 and status < 300 ->
        case Jason.decode(raw_body || "") do
          {:ok, %{"keys" => raw_keys}} when is_list(raw_keys) ->
            keys =
              Enum.reduce(raw_keys, %{}, fn
                %{"kid" => kid} = jwk, acc when is_binary(kid) and kid != "" ->
                  Map.put(acc, kid, jwk)

                _, acc ->
                  acc
              end)

            {:ok, keys}

          {:ok, _} ->
            {:ok, %{}}

          {:error, reason} ->
            {:error,
             Error.new(502, "jwks_fetch_failed", "JWKS JSON parse failed: #{inspect(reason)}")}
        end

      {:ok, %{status: status}} ->
        {:error, Error.new(status, "jwks_fetch_failed", "JWKS fetch failed (#{status})")}

      {:error, %Error{} = err} ->
        {:error, err}

      {:error, reason} ->
        {:error, Error.new(503, "jwks_fetch_failed", "JWKS fetch failed: #{inspect(reason)}")}
    end
  end

  # JWT parsing & validation helpers

  defp parse_jwt_header(token) do
    case String.split(token, ".") do
      [h_b64, p_b64, s_b64] when h_b64 != "" and p_b64 != "" and s_b64 != "" ->
        with {:ok, raw_header} <- base64url_decode(h_b64),
             {:ok, header} when is_map(header) <- decode_json_header(raw_header),
             :ok <- check_pre_header(header) do
          {:ok, {h_b64, p_b64, s_b64, header["alg"], header["kid"]}}
        end

      _ ->
        {:error, Error.new(401, "malformed_jwt", "JWT must have 3 segments")}
    end
  end

  defp decode_json_header(raw_header) do
    case Jason.decode(raw_header) do
      {:ok, map} when is_map(map) ->
        {:ok, map}

      _ ->
        {:error, Error.new(401, "malformed_jwt", "JWT header is not valid base64url JSON")}
    end
  end

  defp check_pre_header(header) do
    alg = if is_binary(header["alg"]), do: header["alg"], else: nil
    kid = if is_binary(header["kid"]), do: header["kid"], else: nil

    case Policy.validate_jwt_header_policy(alg, kid, nil) do
      :ok -> :ok
      {:error, code} -> {:error, Error.new(401, code, "Invalid JWT header (#{code})")}
    end
  end

  defp check_jwk_alg(alg, kid, jwk) do
    jwk_alg = if is_binary(jwk["alg"]), do: jwk["alg"], else: nil

    case Policy.validate_jwt_header_policy(alg, kid, jwk_alg) do
      :ok -> :ok
      {:error, code} -> {:error, Error.new(401, code, "JWT alg does not match JWK alg")}
    end
  end

  defp decode_signature(s_b64) do
    case base64url_decode(s_b64) do
      {:ok, sig} -> {:ok, sig}
      {:error, _} -> {:error, Error.new(401, "malformed_jwt", "JWT signature is not base64url")}
    end
  end

  defp verify_jws_signature(custom_fn, alg, jwk, h_b64, p_b64, sig) do
    do_verify_jws_signature(custom_fn, alg, jwk, h_b64 <> "." <> p_b64, sig)
  end

  defp do_verify_jws_signature(nil, alg, jwk, signing_input, sig) do
    case verify_signature_with_key(alg, jwk, signing_input, sig) do
      {:ok, true} -> :ok
      {:ok, false} -> {:error, Error.new(401, "invalid_signature", "JWT signature failed")}
      {:error, %Error{} = err} -> {:error, err}
    end
  end

  defp do_verify_jws_signature(custom_fn, alg, jwk, signing_input, sig)
       when is_function(custom_fn, 4) do
    case custom_fn.(alg, jwk, signing_input, sig) do
      true -> :ok
      {:ok, true} -> :ok
      false -> {:error, Error.new(401, "invalid_signature", "JWT signature failed")}
      {:ok, false} -> {:error, Error.new(401, "invalid_signature", "JWT signature failed")}
      {:error, %Error{} = err} -> {:error, err}
      :default -> do_verify_jws_signature(nil, alg, jwk, signing_input, sig)
    end
  end

  defp decode_payload(p_b64) do
    with {:ok, raw_payload} <- base64url_decode(p_b64),
         {:ok, claims} when is_map(claims) <- Jason.decode(raw_payload) do
      {:ok, claims}
    else
      _ -> {:error, Error.new(401, "malformed_jwt", "JWT payload is not valid base64url JSON")}
    end
  end

  defp validate_claims(claims, cfg, opts) do
    now_sec = Keyword.get(opts, :now_sec, System.system_time(:second))
    require_anon = Keyword.get(opts, :require_anon, false)
    require_exp = Keyword.get(opts, :require_exp, false)

    expected_aud = cfg.expected_audience
    aud_match = audience_matches?(Map.get(claims, "aud"), expected_aud)

    policy_input = %{
      exp: numeric_claim(Map.get(claims, "exp")),
      nbf: numeric_claim(Map.get(claims, "nbf")),
      iss: string_claim(Map.get(claims, "iss")),
      aud_match: aud_match,
      sub: string_claim(Map.get(claims, "sub")),
      anon: boolean_claim(Map.get(claims, "anon"))
    }

    policy_cfg = %{
      now_sec: now_sec,
      clock_tolerance_sec: cfg.clock_tolerance_seconds,
      expected_issuer: cfg.expected_issuer,
      require_audience: is_binary(expected_aud) and expected_aud != "",
      require_anon: require_anon,
      require_exp: require_exp
    }

    case Policy.validate_jwt_claims_policy(policy_input, policy_cfg) do
      :ok ->
        {:ok, claims}

      {:error, code} ->
        {:error, Error.new(401, code, "JWT claim validation failed (#{code})")}
    end
  end

  defp audience_matches?(_aud, nil), do: true
  defp audience_matches?(_aud, ""), do: true
  defp audience_matches?(aud, expected) when is_binary(aud), do: aud == expected
  defp audience_matches?(aud, expected) when is_list(aud), do: expected in aud
  defp audience_matches?(_aud, _expected), do: false

  defp extract_peek_aud(aud) when is_binary(aud), do: [aud]

  defp extract_peek_aud(aud) when is_list(aud) do
    if Enum.all?(aud, &is_binary/1), do: aud, else: nil
  end

  defp extract_peek_aud(_), do: nil

  defp numeric_claim(val) when is_number(val), do: val
  defp numeric_claim(_), do: nil

  defp string_claim(val) when is_binary(val), do: val
  defp string_claim(_), do: nil

  defp boolean_claim(val) when is_boolean(val), do: val
  defp boolean_claim(_), do: nil

  defp unknown_kid_error(kid) do
    Error.new(401, "unknown_kid", "Unknown signing key: #{kid}")
  end

  defp safe_crypto_verify(alg, digest, signing_input, sig, key) do
    try do
      :crypto.verify(alg, digest, signing_input, sig, key)
    rescue
      _ -> false
    end
  end

  defp verify_native_mldsa(alg, raw_pub, signing_input, signature) do
    otp_alg = if alg == "ML-DSA-44", do: :mldsa44, else: :mldsa65
    supported = :crypto.supports(:public_keys)

    if otp_alg in supported do
      {:ok, safe_crypto_verify(otp_alg, :none, signing_input, signature, raw_pub)}
    else
      {:error,
       Error.new(
         501,
         "pqc_runtime_unsupported",
         "Runtime does not natively support #{alg}; pass :verify_algorithm to AnonSession.JwksVerifier"
       )}
    end
  end

  defp encode_asn1_integer(bin) do
    trimmed = strip_leading_zeros(bin)

    encoded =
      case trimmed do
        <<first, _::binary>> when first >= 0x80 -> <<0x00, trimmed::binary>>
        _ -> trimmed
      end

    <<0x02, byte_size(encoded), encoded::binary>>
  end

  defp strip_leading_zeros(<<0, rest::binary>>) when byte_size(rest) > 0 do
    strip_leading_zeros(rest)
  end

  defp strip_leading_zeros(bin), do: bin
end
