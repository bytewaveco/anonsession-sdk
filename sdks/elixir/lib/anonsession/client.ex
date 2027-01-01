defmodule AnonSession.Client do
  @moduledoc """
  GenServer client for AnonSession suitable for CLIs, background workers, desktop apps,
  and autonomous agents.

  Provides single-flight coalesced `ensure_session/1`, generation-guarded `reset/1`,
  `revoke/1`, and `hydrate/2`, isolated per-client cookie jar for `:cookie` transport,
  definitive-401-only refresh fallback (preserving identity across transient 5xx/429/network
  errors), automatic SHA-256 Proof-of-Work solving, Turnstile hooks, and PKCE handoffs.
  """

  use GenServer

  alias AnonSession.Error
  alias AnonSession.HandoffSession
  alias AnonSession.Http
  alias AnonSession.Policy
  alias AnonSession.Pow
  alias AnonSession.SessionResult

  @default_refresh_leeway_sec 45
  @default_call_timeout_ms 60_000

  @type client :: GenServer.server()
  @type transport :: :bearer | :cookie
  @type session_type :: :human | :agent | String.t()

  @doc """
  Starts an `AnonSession.Client` GenServer.

  ## Options

  - `:publishable_key` (required) — Project publishable key (`pk_...`).
  - `:base_url` — AnonSession API base URL (default: `"https://api.anonsession.com"`).
  - `:transport` — `:bearer` (default) or `:cookie` (isolated per-client cookie jar).
  - `:session_type` — Optional self-reported session type label (`:human` / `"human"` or
    `:agent` / `"agent"`) sent on `POST /v1/sessions`. Display metadata only; not an
    authorization check.
  - `:refresh_leeway_seconds` — Early-refresh leeway in seconds (default: `45`).
  - `:auto_pow` — Automatically solve PoW challenges on 403 `pow_required` /
    `challenge_required` (default: `true`).
  - `:mint_endpoint` — Optional backend proxy URL returning a mint response JSON body.
  - `:get_turnstile_token` — Optional 0-arity function returning a Turnstile token.
  - `:http_client` — Custom HTTP transport function.
  - `:storage` — Optional map with `:get`, `:put`, `:delete` callbacks for bearer persistence.
  - `:name` — Optional GenServer registration name.
  """
  @spec start_link(keyword()) :: GenServer.on_start()
  def start_link(opts) when is_list(opts) do
    {gen_opts, client_opts} = Keyword.split(opts, [:name])
    GenServer.start_link(__MODULE__, client_opts, gen_opts)
  end

  @doc """
  Returns the currently active or claimed canonical principal ID (`prn_...`), or `nil`.
  """
  @spec principal_id(client()) :: String.t() | nil
  def principal_id(client), do: GenServer.call(client, :principal_id)

  @doc """
  Returns `true` once this client's anonymous session has transitioned to a terminal
  claimed state via `poll_handoff/2`.
  """
  @spec claimed?(client()) :: boolean()
  def claimed?(client), do: GenServer.call(client, :claimed?)

  @doc """
  Returns the completed claim outcome map if redeemed via handoff, otherwise `nil`.
  """
  @spec claim_outcome(client()) :: map() | nil
  def claim_outcome(client), do: GenServer.call(client, :claim_outcome)

  @doc """
  Clears all in-memory and persisted credentials (including terminal claimed state)
  and advances the generation counter so in-flight refreshes or mints cannot overwrite
  the reset state.
  """
  @spec reset(client()) :: :ok
  def reset(client), do: GenServer.call(client, :reset)

  @doc """
  Hydrates the client with an externally minted or refreshed session map or
  `AnonSession.SessionResult`.

  When switching to a different `principal_id` without a replacement `refresh_token`,
  any previously persisted refresh token or cookie is cleared so the old principal
  cannot overwrite the new one.
  """
  @spec hydrate(client(), SessionResult.t() | map()) :: :ok
  def hydrate(client, session) when is_map(session) do
    GenServer.call(client, {:hydrate, normalize_hydrate_input(session)})
  end

  @doc """
  Requests a stateless SHA-256 Proof-of-Work challenge (`POST /v1/challenges/pow`).
  """
  @spec request_pow_challenge(client()) :: {:ok, map()} | {:error, Error.t()}
  def request_pow_challenge(client) do
    snap = GenServer.call(client, :snapshot)
    do_request_pow_challenge(snap)
  end

  @doc """
  Ensures an active anonymous session exists, coalescing concurrent calls into a
  single network refresh or mint operation.

  Only falls through from refresh to mint on definitive `401` refresh-token
  authentication errors; transient `5xx`, `429`, and network errors are returned
  without replacing existing visitor identities.
  """
  @spec ensure_session(client(), timeout()) :: {:ok, SessionResult.t()} | {:error, Error.t()}
  def ensure_session(client, timeout \\ @default_call_timeout_ms) do
    GenServer.call(client, :ensure_session, timeout)
  end

  @doc """
  Returns a valid short-lived Bearer JWT, coalescing concurrent refresh calls.
  """
  @spec get_access_token(client(), timeout()) :: {:ok, String.t()} | {:error, Error.t()}
  def get_access_token(client, timeout \\ @default_call_timeout_ms) do
    with {:ok, %SessionResult{access_token: token}} <- ensure_session(client, timeout) do
      {:ok, token}
    end
  end

  @doc """
  Rotates the opaque refresh token and updates the cached Bearer JWT.
  """
  @spec refresh(client()) :: {:ok, SessionResult.t()} | {:error, Error.t()}
  def refresh(client) do
    with {:ok, start_gen} <- GenServer.call(client, :begin_refresh),
         {:ok, session, cookie_upd} <- refresh_for_generation(client, start_gen),
         msg = {:commit_session, start_gen, session, cookie_upd},
         :ok <- GenServer.call(client, msg) do
      {:ok, session}
    end
  end

  @doc """
  Revokes the active anonymous refresh-token family on the server and clears all
  local credentials.
  """
  @spec revoke(client()) :: :ok | {:error, Error.t()}
  def revoke(client) do
    snap = GenServer.call(client, :begin_revoke)

    body =
      if snap.transport == :bearer and is_binary(snap.refresh_token) and snap.refresh_token != "" do
        %{refresh_token: snap.refresh_token}
      else
        %{}
      end

    headers = cookie_headers_for_snapshot(snap)

    case api_post(snap, "/v1/sessions/revoke", body, headers) do
      {:ok, _} -> :ok
      {:error, err} -> {:error, err}
    end
  end

  @doc """
  Starts a same-browser OAuth redirect upgrade intent bound to the current anonymous
  session (`POST /v1/claims/redirect`).
  """
  @spec start_redirect_upgrade(client()) :: {:ok, map()} | {:error, Error.t()}
  def start_redirect_upgrade(client) do
    with {:ok, _session} <- ensure_session(client) do
      snap = GenServer.call(client, :snapshot)

      body =
        if snap.transport == :bearer and snap.refresh_token do
          %{refresh_token: snap.refresh_token}
        else
          %{}
        end

      headers = cookie_headers_for_snapshot(snap)

      case api_post(snap, "/v1/claims/redirect", body, headers) do
        {:ok, %{data: data}} when is_map(data) ->
          {:ok, data}

        {:ok, _} ->
          {:error, Error.new(502, "invalid_response", "Invalid redirect claim response")}

        {:error, err} ->
          {:error, err}
      end
    end
  end

  @doc """
  Starts a PKCE cross-context claim handoff (`POST /v1/claims/handoff`), returning
  an `AnonSession.HandoffSession` with a 64-hex-char client secret whose SHA-256 hex
  digest was registered as `code_challenge`.
  """
  @spec start_handoff(client()) :: {:ok, HandoffSession.t()} | {:error, Error.t()}
  def start_handoff(client) do
    with {:ok, _session} <- ensure_session(client) do
      snap = GenServer.call(client, :snapshot)
      {secret, challenge_hex} = generate_pkce_pair()

      body =
        if snap.transport == :bearer and snap.refresh_token do
          %{code_challenge: challenge_hex, refresh_token: snap.refresh_token}
        else
          %{code_challenge: challenge_hex}
        end

      headers = cookie_headers_for_snapshot(snap)

      case api_post(snap, "/v1/claims/handoff", body, headers) do
        {:ok, %{data: data}} when is_map(data) ->
          handoff_id = Map.get(data, "handoff_id")
          :ok = GenServer.call(client, {:register_handoff, snap.generation, handoff_id})

          {:ok,
           %HandoffSession{
             handoff_id: handoff_id,
             claim_code: Map.get(data, "claim_code"),
             handoff_secret: secret,
             expires_at: Map.get(data, "expires_at")
           }}

        {:ok, _} ->
          {:error, Error.new(502, "invalid_response", "Invalid handoff start response")}

        {:error, err} ->
          {:error, err}
      end
    end
  end

  @doc """
  Polls a PKCE cross-context handoff (`POST /v1/claims/handoff/poll`).

  When `"status"` is `"redeemed"` and the handoff belongs to the current session
  generation, transitions the client to its terminal `:claimed` state and clears
  anonymous credentials.
  """
  @spec poll_handoff(client(), HandoffSession.t() | map()) ::
          {:ok, map()} | {:error, Error.t()}
  def poll_handoff(client, handoff) when is_map(handoff) do
    handoff_id = Map.get(handoff, :handoff_id) || Map.get(handoff, "handoff_id")
    handoff_secret = Map.get(handoff, :handoff_secret) || Map.get(handoff, "handoff_secret")
    {snap, expected_gen} = GenServer.call(client, {:begin_poll_handoff, handoff_id})

    body = %{
      handoff_id: handoff_id,
      handoff_secret: handoff_secret
    }

    case api_post(snap, "/v1/claims/handoff/poll", body, []) do
      {:ok, %{data: data}} when is_map(data) ->
        status = Map.get(data, "status")
        claim = Map.get(data, "claim")

        if status == "redeemed" and is_map(claim) do
          :ok = GenServer.call(client, {:commit_handoff_claimed, expected_gen, claim})
        end

        {:ok, %{status: status, claim: claim}}

      {:ok, _} ->
        {:error, Error.new(502, "invalid_response", "Invalid handoff poll response")}

      {:error, err} ->
        {:error, err}
    end
  end

  @doc """
  Polls a PKCE handoff on a fixed interval until redeemed, expired, or `:max_attempts`
  is reached.

  ## Options

  - `:interval_ms` — Delay between poll requests in ms (default: `1_500`).
  - `:max_attempts` — Optional maximum poll iterations before returning `{:ok, nil}`.
  """
  @spec wait_for_handoff(client(), HandoffSession.t() | map(), keyword()) ::
          {:ok, map() | nil} | {:error, Error.t()}
  def wait_for_handoff(client, handoff, opts \\ []) do
    interval_ms = Keyword.get(opts, :interval_ms, 1_500)
    max_attempts = Keyword.get(opts, :max_attempts)
    do_wait_for_handoff(client, handoff, interval_ms, max_attempts, 1)
  end

  # GenServer callbacks

  @impl true
  def init(opts) do
    publishable_key = Keyword.fetch!(opts, :publishable_key)
    transport = Keyword.get(opts, :transport, :bearer)
    storage = Keyword.get(opts, :storage)
    initial_refresh = read_storage_token(transport, storage)

    state = %{
      base_url: Http.normalize_base_url(Keyword.get(opts, :base_url)),
      publishable_key: publishable_key,
      transport: transport,
      session_type: normalize_session_type(Keyword.get(opts, :session_type)),
      refresh_leeway_seconds:
        Keyword.get(opts, :refresh_leeway_seconds, @default_refresh_leeway_sec),
      auto_pow: Keyword.get(opts, :auto_pow, true),
      mint_endpoint: Keyword.get(opts, :mint_endpoint),
      get_turnstile_token: Keyword.get(opts, :get_turnstile_token),
      http_client: Keyword.get(opts, :http_client, &Http.default_http_client/1),
      storage: storage,
      principal_id: nil,
      access_token: nil,
      expires_at: 0,
      refresh_token: initial_refresh,
      cookie_refresh_token: nil,
      claimed: false,
      claim_outcome: nil,
      generation: 0,
      handoff_generations: %{},
      inflight_ensure: nil,
      stale_inflight: %{}
    }

    {:ok, state}
  end

  @impl true
  def handle_call(:principal_id, _from, state) do
    {:reply, state.principal_id, state}
  end

  def handle_call(:claimed?, _from, state) do
    {:reply, state.claimed, state}
  end

  def handle_call(:claim_outcome, _from, state) do
    {:reply, state.claim_outcome, state}
  end

  def handle_call(:snapshot, _from, state) do
    {:reply, build_snapshot(state), state}
  end

  def handle_call(:reset, _from, state) do
    delete_storage_token(state.transport, state.storage)
    state = detach_inflight_as_stale(state)

    next = %{
      state
      | generation: state.generation + 1,
        handoff_generations: %{},
        principal_id: nil,
        access_token: nil,
        expires_at: 0,
        refresh_token: nil,
        cookie_refresh_token: nil,
        claimed: false,
        claim_outcome: nil
    }

    {:reply, :ok, next}
  end

  def handle_call({:hydrate, input}, _from, state) do
    new_prn = input.principal_id

    same_principal =
      is_binary(state.principal_id) and state.principal_id != "" and
        state.principal_id == new_prn

    state = detach_inflight_as_stale(state)

    {next_refresh, next_cookie} =
      update_credentials_on_hydrate(state, input.refresh_token, same_principal)

    next = %{
      state
      | generation: state.generation + 1,
        handoff_generations: %{},
        principal_id: new_prn,
        access_token: input.access_token,
        expires_at: input.expires_at || 0,
        refresh_token: next_refresh,
        cookie_refresh_token: next_cookie,
        claimed: false,
        claim_outcome: nil
    }

    {:reply, :ok, next}
  end

  def handle_call(:ensure_session, from, state) do
    now_sec = System.system_time(:second)
    has_token = is_binary(state.access_token) and is_binary(state.principal_id)
    exp = state.expires_at
    leeway = state.refresh_leeway_seconds
    needs_refresh = Policy.should_refresh_access_token?(has_token, exp, now_sec, leeway)

    cond do
      state.claimed ->
        {:reply, {:error, claimed_error()}, state}

      not needs_refresh ->
        sess = %SessionResult{
          principal_id: state.principal_id,
          access_token: state.access_token,
          expires_at: state.expires_at
        }

        {:reply, {:ok, sess}, state}

      state.inflight_ensure != nil ->
        {pid, ref, start_gen, waiters} = state.inflight_ensure
        {:noreply, %{state | inflight_ensure: {pid, ref, start_gen, [from | waiters]}}}

      true ->
        start_gen = state.generation
        parent = self()

        {pid, ref} =
          spawn_monitor(fn ->
            res =
              try do
                acquire_session(parent, start_gen)
              rescue
                e ->
                  {:error, Error.new(503, "network_error", Exception.message(e))}
              end

            send(parent, {:ensure_done, self(), res})
          end)

        {:noreply, %{state | inflight_ensure: {pid, ref, start_gen, [from]}}}
    end
  end

  def handle_call({:snapshot_for_generation, start_gen}, _from, state) do
    cond do
      state.claimed ->
        {:reply, {:error, claimed_error()}, state}

      state.generation != start_gen ->
        {:reply, {:error, stale_operation_error()}, state}

      true ->
        {:reply, {:ok, build_snapshot(state)}, state}
    end
  end

  def handle_call({:check_before_mint, start_gen}, _from, state) do
    cond do
      state.claimed ->
        {:reply, {:error, claimed_error()}, state}

      state.generation != start_gen ->
        {:reply, {:error, stale_operation_error()}, state}

      true ->
        delete_storage_token(state.transport, state.storage)
        next = %{state | refresh_token: nil, cookie_refresh_token: nil}
        {:reply, {:ok, build_snapshot(next)}, next}
    end
  end

  def handle_call(:begin_refresh, _from, state) do
    if state.claimed do
      {:reply, {:error, claimed_error()}, state}
    else
      {:reply, {:ok, state.generation}, state}
    end
  end

  def handle_call({:commit_session, start_gen, session, cookie_update}, _from, state) do
    case apply_commit(state, start_gen, session, cookie_update) do
      {:ok, next} -> {:reply, :ok, next}
      {:error, err} -> {:reply, {:error, err}, state}
    end
  end

  def handle_call(:begin_revoke, _from, state) do
    snap = build_snapshot(state)
    delete_storage_token(state.transport, state.storage)
    state = detach_inflight_as_stale(state)

    next = %{
      state
      | generation: state.generation + 1,
        handoff_generations: %{},
        principal_id: nil,
        access_token: nil,
        expires_at: 0,
        refresh_token: nil,
        cookie_refresh_token: nil
    }

    {:reply, snap, next}
  end

  def handle_call({:register_handoff, start_gen, handoff_id}, _from, state) do
    next =
      if state.generation == start_gen and is_binary(handoff_id) do
        handoffs = Map.put(state.handoff_generations, handoff_id, start_gen)
        %{state | handoff_generations: handoffs}
      else
        state
      end

    {:reply, :ok, next}
  end

  def handle_call({:begin_poll_handoff, handoff_id}, _from, state) do
    expected_gen = Map.get(state.handoff_generations, handoff_id)
    {:reply, {build_snapshot(state), expected_gen}, state}
  end

  def handle_call({:commit_handoff_claimed, expected_gen, claim}, _from, state) do
    if not is_nil(expected_gen) and state.generation == expected_gen do
      delete_storage_token(state.transport, state.storage)
      state = detach_inflight_as_stale(state)

      next = %{
        state
        | generation: state.generation + 1,
          handoff_generations: %{},
          principal_id: Map.get(claim, "principal_id"),
          access_token: nil,
          expires_at: 0,
          refresh_token: nil,
          cookie_refresh_token: nil,
          claimed: true,
          claim_outcome: claim
      }

      {:reply, :ok, next}
    else
      {:reply, :ok, state}
    end
  end

  @impl true
  def handle_info({:ensure_done, pid, res}, %{inflight_ensure: {pid, ref, gen, ws}} = state) do
    Process.demonitor(ref, [:flush])
    state = %{state | inflight_ensure: nil}
    {reply, next_state} = finalize_ensure(state, gen, res)
    reply_all(ws, reply)
    {:noreply, next_state}
  end

  def handle_info({:ensure_done, pid, result}, state) do
    case Map.pop(state.stale_inflight, pid) do
      {{ref, waiters}, rest} ->
        Process.demonitor(ref, [:flush])
        reply = stale_worker_reply(state, result)
        reply_all(waiters, reply)
        {:noreply, %{state | stale_inflight: rest}}

      {nil, _} ->
        {:noreply, state}
    end
  end

  def handle_info({:DOWN, ref, :process, pid, reason}, state) do
    case state.inflight_ensure do
      {^pid, ^ref, _gen, waiters} ->
        err = Error.new(503, "network_error", "Session acquisition crashed: #{inspect(reason)}")
        reply_all(waiters, {:error, err})
        {:noreply, %{state | inflight_ensure: nil}}

      _ ->
        case Map.pop(state.stale_inflight, pid) do
          {{^ref, waiters}, rest} ->
            msg = "Session acquisition crashed: #{inspect(reason)}"
            reply_all(waiters, {:error, Error.new(503, "network_error", msg)})
            {:noreply, %{state | stale_inflight: rest}}

          _ ->
            {:noreply, state}
        end
    end
  end

  def handle_info(_msg, state), do: {:noreply, state}

  # Internal acquisition & state transition helpers

  defp finalize_ensure(state, start_gen, {:ok, session, cookie_update}) do
    case apply_commit(state, start_gen, session, cookie_update) do
      {:ok, next} -> {{:ok, session}, next}
      {:error, err} -> {{:error, err}, state}
    end
  end

  defp finalize_ensure(state, _start_gen, {:error, err}) do
    {{:error, err}, state}
  end

  defp stale_worker_reply(%{claimed: true}, _result), do: {:error, claimed_error()}
  defp stale_worker_reply(_state, {:ok, session, _cookie_update}), do: {:ok, session}
  defp stale_worker_reply(_state, {:error, err}), do: {:error, err}

  defp reply_all(waiters, reply) do
    waiters
    |> Enum.reverse()
    |> Enum.each(fn from -> GenServer.reply(from, reply) end)
  end

  defp detach_inflight_as_stale(%{inflight_ensure: nil} = state), do: state

  defp detach_inflight_as_stale(%{inflight_ensure: {pid, ref, _gen, waiters}} = state) do
    %{
      state
      | inflight_ensure: nil,
        stale_inflight: Map.put(state.stale_inflight, pid, {ref, waiters})
    }
  end

  defp apply_commit(%{claimed: true}, _start_gen, _session, _cookie_update) do
    {:error, claimed_error()}
  end

  defp apply_commit(%{generation: gen} = state, start_gen, _session, _cookie_update)
       when gen != start_gen do
    {:ok, state}
  end

  defp apply_commit(state, _start_gen, %SessionResult{} = session, cookie_update) do
    principal_changed =
      is_binary(state.principal_id) and state.principal_id != "" and
        state.principal_id != session.principal_id

    next_generation = if principal_changed, do: state.generation + 1, else: state.generation
    next_handoffs = if principal_changed, do: %{}, else: state.handoff_generations

    next_refresh =
      case state.transport do
        :bearer ->
          cond do
            is_binary(session.refresh_token) and session.refresh_token != "" ->
              write_storage_token(:bearer, state.storage, session.refresh_token)
              session.refresh_token

            principal_changed ->
              delete_storage_token(:bearer, state.storage)
              nil

            true ->
              state.refresh_token
          end

        :cookie ->
          nil
      end

    next_cookie =
      case {state.transport, cookie_update} do
        {:cookie, {:set, val}} -> val
        {:cookie, :delete} -> nil
        {:cookie, :unchanged} -> if(principal_changed, do: nil, else: state.cookie_refresh_token)
        {:bearer, _} -> nil
      end

    next = %{
      state
      | generation: next_generation,
        handoff_generations: next_handoffs,
        principal_id: session.principal_id,
        access_token: session.access_token,
        expires_at: session.expires_at || 0,
        refresh_token: next_refresh,
        cookie_refresh_token: next_cookie
    }

    {:ok, next}
  end

  defp acquire_session(parent, start_gen) do
    with {:ok, snap} <- snapshot_credentials_for_generation(parent, start_gen) do
      should_try_refresh =
        snap.transport == :cookie or (is_binary(snap.refresh_token) and snap.refresh_token != "")

      if should_try_refresh do
        case refresh_for_generation(parent, start_gen) do
          {:ok, session, cookie_update} ->
            {:ok, session, cookie_update}

          {:error, %Error{status: status, code: code} = err} ->
            if Policy.definitive_refresh_auth_error?(status, code) do
              case check_before_mint(parent, start_gen) do
                {:ok, mint_snap} -> do_mint_fresh_session(mint_snap)
                {:error, guard_err} -> {:error, guard_err}
              end
            else
              {:error, err}
            end
        end
      else
        with {:ok, mint_snap} <- snapshot_for_generation(parent, start_gen) do
          do_mint_fresh_session(mint_snap)
        end
      end
    end
  end

  defp refresh_for_generation(parent, start_gen) do
    with {:ok, snap} <- snapshot_credentials_for_generation(parent, start_gen) do
      do_refresh_request(snap)
    end
  end

  defp snapshot_credentials_for_generation(parent, start_gen) do
    with {:ok, snap} <- snapshot_for_generation(parent, start_gen) do
      if snap.transport == :bearer and has_storage_get?(snap.storage) do
        stored_rt = read_storage_token(:bearer, snap.storage)

        with {:ok, confirmed_snap} <- snapshot_for_generation(parent, start_gen) do
          {:ok, %{confirmed_snap | refresh_token: stored_rt}}
        end
      else
        {:ok, snap}
      end
    end
  end

  defp snapshot_for_generation(parent, start_gen) do
    try do
      GenServer.call(parent, {:snapshot_for_generation, start_gen})
    catch
      :exit, _ -> {:error, stale_operation_error()}
    end
  end

  defp check_before_mint(parent, start_gen) do
    try do
      GenServer.call(parent, {:check_before_mint, start_gen})
    catch
      :exit, _ -> {:error, stale_operation_error()}
    end
  end

  defp has_storage_get?(%{get: get_fn}) when is_function(get_fn, 0), do: true
  defp has_storage_get?(_), do: false

  defp do_refresh_request(snap) do
    base_body = %{transport: Atom.to_string(snap.transport)}
    has_rt = is_binary(snap.refresh_token) and snap.refresh_token != ""

    body =
      if snap.transport == :bearer and has_rt do
        Map.put(base_body, :refresh_token, snap.refresh_token)
      else
        base_body
      end

    headers = cookie_headers_for_snapshot(snap)

    case api_post(snap, "/v1/sessions/refresh", body, headers) do
      {:ok, %{data: data, headers: resp_headers}} when is_map(data) ->
        cookie_update =
          if snap.transport == :cookie do
            Http.extract_set_cookie(resp_headers, "as_refresh")
          else
            :unchanged
          end

        set_cookie = Http.get_header(resp_headers, "set-cookie")
        {:ok, SessionResult.from_map(data, set_cookie), cookie_update}

      {:ok, _} ->
        {:error, Error.new(502, "invalid_response", "Invalid refresh response")}

      {:error, err} ->
        {:error, err}
    end
  end

  defp do_mint_fresh_session(%{mint_endpoint: endpoint} = snap)
       when is_binary(endpoint) and endpoint != "" do
    req_headers = [{"content-type", "application/json"}] ++ cookie_headers_for_snapshot(snap)

    endpoint_body =
      %{transport: Atom.to_string(snap.transport)}
      |> maybe_put(:session_type, snap.session_type)

    req = %{
      method: :post,
      url: endpoint,
      headers: req_headers,
      body: Jason.encode!(endpoint_body)
    }

    case snap.http_client.(req) do
      {:ok, %{status: status} = resp} when status in 200..299 ->
        norm_headers = Http.normalize_headers(Map.get(resp, :headers, []))
        raw_body = Map.get(resp, :body) || ""

        case Jason.decode(raw_body) do
          {:ok, data} when is_map(data) ->
            cookie_update =
              if snap.transport == :cookie do
                Http.extract_set_cookie(norm_headers, "as_refresh")
              else
                :unchanged
              end

            {:ok, SessionResult.from_map(data, Http.get_header(norm_headers, "set-cookie")),
             cookie_update}

          {:error, reason} ->
            msg = "Invalid mint_endpoint JSON: #{inspect(reason)}"
            {:error, Error.new(502, "invalid_response", msg)}
        end

      {:ok, %{status: status, body: raw_body}} ->
        msg =
          if is_binary(raw_body) and raw_body != "" do
            raw_body
          else
            "mint_endpoint failed (#{status})"
          end

        {:error, Error.new(status, "mint_endpoint_#{status}", msg)}

      {:error, %Error{} = err} ->
        {:error, err}

      {:error, reason} ->
        {:error, Error.new(503, "network_error", "mint_endpoint failed: #{inspect(reason)}")}
    end
  end

  defp do_mint_fresh_session(snap) do
    with {:ok, turnstile_token} <- resolve_turnstile_token(snap.get_turnstile_token) do
      base_body =
        %{transport: Atom.to_string(snap.transport)}
        |> maybe_put(:session_type, snap.session_type)

      body =
        if is_binary(turnstile_token) and turnstile_token != "" do
          Map.put(base_body, :turnstile_token, turnstile_token)
        else
          base_body
        end

      headers = cookie_headers_for_snapshot(snap)

      case api_post(snap, "/v1/sessions", body, headers) do
        {:ok, %{data: data, headers: resp_headers}} when is_map(data) ->
          finish_mint_response(snap.transport, data, resp_headers)

        {:ok, _} ->
          {:error, Error.new(502, "invalid_response", "Invalid mint session response")}

        {:error, %Error{status: status, code: code} = err} ->
          retry_ctx = %{
            auto_pow: snap.auto_pow,
            has_turnstile_token: is_binary(turnstile_token) and turnstile_token != "",
            status: status,
            error_code: code
          }

          if Policy.should_retry_with_pow?(retry_ctx) do
            retry_mint_with_pow(snap, headers)
          else
            {:error, err}
          end
      end
    end
  end

  defp retry_mint_with_pow(snap, headers) do
    with {:ok, pow} <- do_request_pow_challenge(snap),
         challenge when is_binary(challenge) <- Map.get(pow, "challenge"),
         difficulty when is_integer(difficulty) <- Map.get(pow, "difficulty"),
         {:ok, nonce} <- Pow.solve_challenge(challenge, difficulty) do
      retry_body =
        %{
          transport: Atom.to_string(snap.transport),
          pow_challenge: challenge,
          pow_nonce: nonce
        }
        |> maybe_put(:session_type, snap.session_type)

      case api_post(snap, "/v1/sessions", retry_body, headers) do
        {:ok, %{data: data, headers: resp_headers}} when is_map(data) ->
          finish_mint_response(snap.transport, data, resp_headers)

        {:ok, _} ->
          {:error, Error.new(502, "invalid_response", "Invalid PoW mint response")}

        {:error, err} ->
          {:error, err}
      end
    else
      {:error, %Error{} = err} ->
        {:error, err}

      _ ->
        {:error, Error.new(502, "invalid_response", "Malformed PoW challenge response")}
    end
  end

  defp finish_mint_response(transport, data, resp_headers) do
    cookie_update =
      if transport == :cookie do
        Http.extract_set_cookie(resp_headers, "as_refresh")
      else
        :unchanged
      end

    set_cookie = Http.get_header(resp_headers, "set-cookie")
    {:ok, SessionResult.from_map(data, set_cookie), cookie_update}
  end

  defp do_request_pow_challenge(snap) do
    case api_post(snap, "/v1/challenges/pow", nil, []) do
      {:ok, %{data: data}} when is_map(data) ->
        {:ok, data}

      {:ok, _} ->
        {:error, Error.new(502, "invalid_response", "Invalid PoW challenge response")}

      {:error, err} ->
        {:error, err}
    end
  end

  defp api_post(snap, path, body, headers) do
    req_opts = [body: body, headers: headers, http_client: snap.http_client]
    Http.request(snap.base_url, snap.publishable_key, :post, path, req_opts)
  end

  defp do_wait_for_handoff(_client, _handoff, _interval, max, attempt)
       when is_integer(max) and attempt > max do
    {:ok, nil}
  end

  defp do_wait_for_handoff(client, handoff, interval, max, attempt) do
    case poll_handoff(client, handoff) do
      {:ok, %{status: "redeemed", claim: claim}} ->
        {:ok, claim}

      {:ok, %{status: "expired"}} ->
        {:ok, nil}

      {:ok, _pending} ->
        if is_integer(max) and attempt >= max do
          {:ok, nil}
        else
          Process.sleep(interval)
          do_wait_for_handoff(client, handoff, interval, max, attempt + 1)
        end

      {:error, err} ->
        {:error, err}
    end
  end

  defp resolve_turnstile_token(nil), do: {:ok, nil}

  defp resolve_turnstile_token(fun) when is_function(fun, 0) do
    case fun.() do
      {:ok, tok} -> {:ok, tok}
      {:error, %Error{} = err} -> {:error, err}
      {:error, reason} -> {:error, Error.new(403, "turnstile_error", inspect(reason))}
      tok when is_binary(tok) or is_nil(tok) -> {:ok, tok}
    end
  end

  defp build_snapshot(state) do
    %{
      base_url: state.base_url,
      publishable_key: state.publishable_key,
      transport: state.transport,
      session_type: state.session_type,
      auto_pow: state.auto_pow,
      mint_endpoint: state.mint_endpoint,
      get_turnstile_token: state.get_turnstile_token,
      http_client: state.http_client,
      storage: state.storage,
      refresh_token: state.refresh_token,
      cookie_refresh_token: state.cookie_refresh_token,
      generation: state.generation
    }
  end

  defp cookie_headers_for_snapshot(%{transport: :cookie, cookie_refresh_token: tok})
       when is_binary(tok) and tok != "" do
    [{"cookie", "as_refresh=" <> tok}]
  end

  defp cookie_headers_for_snapshot(_snap), do: []

  defp normalize_hydrate_input(%SessionResult{} = sess) do
    %{
      principal_id: sess.principal_id,
      access_token: sess.access_token,
      refresh_token: sess.refresh_token,
      expires_at: sess.expires_at
    }
  end

  defp normalize_hydrate_input(map) when is_map(map) do
    %{
      principal_id: Map.get(map, :principal_id) || Map.get(map, "principal_id"),
      access_token: Map.get(map, :access_token) || Map.get(map, "access_token"),
      refresh_token: Map.get(map, :refresh_token) || Map.get(map, "refresh_token"),
      expires_at: Map.get(map, :expires_at) || Map.get(map, "expires_at")
    }
  end

  defp update_credentials_on_hydrate(%{transport: :bearer} = state, rt, same_principal) do
    next_refresh =
      cond do
        is_binary(rt) and rt != "" ->
          write_storage_token(:bearer, state.storage, rt)
          rt

        same_principal ->
          state.refresh_token

        true ->
          delete_storage_token(:bearer, state.storage)
          nil
      end

    {next_refresh, nil}
  end

  defp update_credentials_on_hydrate(%{transport: :cookie} = state, _rt, same_principal) do
    next_cookie = if same_principal, do: state.cookie_refresh_token, else: nil
    {nil, next_cookie}
  end

  defp generate_pkce_pair do
    secret = :crypto.strong_rand_bytes(32) |> Base.encode16(case: :lower)
    challenge_hex = :crypto.hash(:sha256, secret) |> Base.encode16(case: :lower)
    {secret, challenge_hex}
  end

  defp claimed_error do
    Error.new(
      409,
      "session_already_claimed",
      "Anonymous session has already been claimed; authenticate with your full account provider or call reset/1"
    )
  end

  defp stale_operation_error do
    Error.new(
      409,
      "stale_session_operation",
      "Session state changed before this operation could complete"
    )
  end

  defp read_storage_token(:bearer, %{get: get_fn}) when is_function(get_fn, 0) do
    case get_fn.() do
      tok when is_binary(tok) and tok != "" -> tok
      _ -> nil
    end
  end

  defp read_storage_token(_transport, _storage), do: nil

  defp write_storage_token(:bearer, %{put: put_fn}, token) when is_function(put_fn, 1) do
    put_fn.(token)
    :ok
  end

  defp write_storage_token(_transport, _storage, _token), do: :ok

  defp delete_storage_token(:bearer, %{delete: del_fn}) when is_function(del_fn, 0) do
    del_fn.()
    :ok
  end

  defp delete_storage_token(_transport, _storage), do: :ok

  defp maybe_put(map, _key, nil), do: map
  defp maybe_put(map, key, val), do: Map.put(map, key, val)

  defp normalize_session_type(nil), do: nil
  defp normalize_session_type(""), do: nil
  defp normalize_session_type(val) when is_atom(val), do: Atom.to_string(val)
  defp normalize_session_type(val) when is_binary(val), do: val
end
