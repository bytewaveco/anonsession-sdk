defmodule AnonSession.ClientTest do
  use ExUnit.Case, async: true

  alias AnonSession.Client
  alias AnonSession.Error
  alias AnonSession.HandoffSession
  alias AnonSession.Http
  alias AnonSession.Pow
  alias AnonSession.SessionResult

  @base_url "https://api.test.local"

  test "coalesces ensure_session with auto-PoW, preserves identity on 500, and guards races" do
    {:ok, storage_agent} = Agent.start_link(fn -> nil end)

    storage = %{
      get: fn -> Agent.get(storage_agent, & &1) end,
      put: fn tok -> Agent.update(storage_agent, fn _ -> tok end) end,
      delete: fn -> Agent.update(storage_agent, fn _ -> nil end) end
    }

    {:ok, server_state} =
      Agent.start_link(fn ->
        %{
          mint_count: 0,
          refresh_count: 0,
          fail_refresh_status: nil,
          mint_gate_owner: nil,
          last_handoff_challenge: nil
        }
      end)

    http_client = fn %{url: url, body: raw_body} ->
      path = URI.parse(url).path
      body = if is_binary(raw_body) and raw_body != "", do: Jason.decode!(raw_body), else: %{}
      now = System.system_time(:second)

      case path do
        "/v1/challenges/pow" ->
          {:ok,
           %{
             status: 200,
             headers: [],
             body:
               Jason.encode!(%{
                 "challenge" => "elixir-client-pow",
                 "difficulty" => 8,
                 "algorithm" => "sha256-leading-zero-bits",
                 "expires_at" => now + 120
               })
           }}

        "/v1/sessions" ->
          gate_owner = Agent.get(server_state, & &1.mint_gate_owner)

          if gate_owner do
            send(gate_owner, {:mint_entered, self()})

            receive do
              :release_mint -> :ok
            after
              5_000 -> :ok
            end
          end

          pow_input = "#{body["pow_challenge"]}:#{body["pow_nonce"]}"
          pow_bits = Pow.count_leading_zero_bits(:crypto.hash(:sha256, pow_input))

          cond do
            is_nil(body["pow_nonce"]) ->
              err_body =
                Jason.encode!(%{
                  "error" => %{"code" => "pow_required", "message" => "Solve PoW"}
                })

              {:ok, %{status: 403, headers: [], body: err_body}}

            pow_bits < 8 ->
              err_body =
                Jason.encode!(%{
                  "error" => %{"code" => "invalid_pow", "message" => "Bad PoW"}
                })

              {:ok, %{status: 403, headers: [], body: err_body}}

            true ->
              n =
                Agent.get_and_update(server_state, fn st ->
                  next = st.mint_count + 1
                  {next, %{st | mint_count: next}}
                end)

              resp_body =
                Jason.encode!(%{
                  "principal_id" => "prn_#{n}",
                  "access_token" => "jwt_mint_#{n}",
                  "refresh_token" => "asr_mint_#{n}",
                  "token_type" => "Bearer",
                  "expires_in" => 600,
                  "expires_at" => now + 600,
                  "alg" => "ES256",
                  "deduped" => false
                })

              {:ok, %{status: 200, headers: [], body: resp_body}}
          end

        "/v1/sessions/refresh" ->
          case Agent.get(server_state, & &1.fail_refresh_status) do
            500 ->
              err_body =
                Jason.encode!(%{
                  "error" => %{"code" => "internal_error", "message" => "boom"}
                })

              {:ok, %{status: 500, headers: [], body: err_body}}

            401 ->
              err_body =
                Jason.encode!(%{
                  "error" => %{
                    "code" => "refresh_token_expired",
                    "message" => "Refresh token expired"
                  }
                })

              {:ok, %{status: 401, headers: [], body: err_body}}

            nil ->
              n =
                Agent.get_and_update(server_state, fn st ->
                  next = st.refresh_count + 1
                  {next, %{st | refresh_count: next}}
                end)

              resp_body =
                Jason.encode!(%{
                  "principal_id" => "prn_1",
                  "access_token" => "jwt_ref_#{n}",
                  "refresh_token" => "asr_ref_#{n}",
                  "expires_at" => now + 600
                })

              {:ok, %{status: 200, headers: [], body: resp_body}}
          end

        "/v1/claims/handoff" ->
          Agent.update(server_state, fn st ->
            %{st | last_handoff_challenge: body["code_challenge"]}
          end)

          resp_body =
            Jason.encode!(%{
              "handoff_id" => "clm_1",
              "claim_code" => "ABCD-1234",
              "expires_at" => now + 300
            })

          {:ok, %{status: 200, headers: [], body: resp_body}}

        "/v1/claims/handoff/poll" ->
          resp_body =
            Jason.encode!(%{
              "status" => "redeemed",
              "claim" => %{
                "outcome" => "promoted",
                "principal_id" => "prn_claimed_1",
                "provider" => "workos",
                "provider_user_id" => "usr_1"
              }
            })

          {:ok, %{status: 200, headers: [], body: resp_body}}
      end
    end

    client_opts = [
      base_url: @base_url,
      publishable_key: "pk_test",
      storage: storage,
      http_client: http_client
    ]

    {:ok, client} = start_supervised({Client, client_opts})

    # 4 concurrent ensure_session calls coalesce into exactly 1 PoW-solved mint
    tasks = Enum.map(1..4, fn _ -> Task.async(fn -> Client.get_access_token(client) end) end)
    results = Enum.map(tasks, &Task.await(&1, 5_000))
    assert Enum.all?(results, fn res -> res == {:ok, "jwt_mint_1"} end)
    assert Agent.get(server_state, & &1.mint_count) == 1

    # Transient 500 during refresh MUST preserve identity and NOT mint a new principal
    now = System.system_time(:second)

    :ok =
      Client.hydrate(client, %{
        principal_id: "prn_1",
        access_token: "expired_jwt",
        refresh_token: "asr_mint_1",
        expires_at: now - 10
      })

    Agent.update(server_state, fn st -> %{st | fail_refresh_status: 500} end)
    assert {:error, %Error{status: 500}} = Client.ensure_session(client)
    assert Agent.get(server_state, & &1.mint_count) == 1
    assert storage.get.() == "asr_mint_1"

    # Definitive 401 during refresh DOES clear dead refresh token and mint fresh session
    Agent.update(server_state, fn st -> %{st | fail_refresh_status: 401} end)
    assert {:ok, %SessionResult{principal_id: "prn_2"}} = Client.ensure_session(client)
    assert Agent.get(server_state, & &1.mint_count) == 2
    Agent.update(server_state, fn st -> %{st | fail_refresh_status: nil} end)

    # Hydrate switching principal without replacement refresh_token clears old token
    :ok =
      Client.hydrate(client, %{
        principal_id: "prn_other",
        access_token: "jwt_other",
        refresh_token: nil,
        expires_at: now + 600
      })

    assert storage.get.() == nil

    # Reset while mint is in-flight prevents stale mint from repopulating credentials
    :ok = Client.reset(client)
    parent = self()
    Agent.update(server_state, fn st -> %{st | mint_gate_owner: parent} end)

    stale_task = Task.async(fn -> Client.ensure_session(client) end)
    assert_receive {:mint_entered, worker_pid}, 1_000
    Agent.update(server_state, fn st -> %{st | mint_gate_owner: nil} end)
    :ok = Client.reset(client)
    send(worker_pid, :release_mint)
    _ = Task.await(stale_task, 5_000)
    assert Client.principal_id(client) == nil

    # PKCE handoff verifies SHA-256 hex challenge and transitions to terminal claimed state
    assert {:ok, %SessionResult{}} = Client.ensure_session(client)
    assert {:ok, %HandoffSession{} = handoff} = Client.start_handoff(client)
    assert byte_size(handoff.handoff_secret) == 64

    expected_challenge =
      :crypto.hash(:sha256, handoff.handoff_secret) |> Base.encode16(case: :lower)

    assert Agent.get(server_state, & &1.last_handoff_challenge) == expected_challenge

    assert {:ok, %{status: "redeemed", claim: %{"principal_id" => "prn_claimed_1"}}} =
             Client.poll_handoff(client, handoff)

    assert Client.claimed?(client)
    assert Client.principal_id(client) == "prn_claimed_1"

    assert {:error, %Error{status: 409, code: "session_already_claimed"}} =
             Client.ensure_session(client)
  end

  test "cookie transport isolates per-client jar and persists as_refresh across refresh" do
    {:ok, log} = Agent.start_link(fn -> [] end)

    http_client = fn %{url: url, headers: headers} ->
      path = URI.parse(url).path
      cookie = Http.extract_cookie(headers, "as_refresh")
      Agent.update(log, fn items -> [{path, cookie} | items] end)
      now = System.system_time(:second)

      case path do
        "/v1/sessions/refresh" ->
          if is_binary(cookie) do
            resp_body =
              Jason.encode!(%{
                "principal_id" => "prn_#{cookie}",
                "access_token" => "jwt_ref_#{cookie}",
                "expires_at" => now + 600
              })

            {:ok,
             %{
               status: 200,
               headers: [{"set-cookie", "as_refresh=#{cookie}_rot; Path=/; HttpOnly"}],
               body: resp_body
             }}
          else
            err_body =
              Jason.encode!(%{
                "error" => %{
                  "code" => "missing_refresh_token",
                  "message" => "Missing cookie"
                }
              })

            {:ok, %{status: 401, headers: [], body: err_body}}
          end

        "/v1/sessions" ->
          n = Agent.get(log, &length/1)
          val = "asr_cookie_#{n}"

          resp_body =
            Jason.encode!(%{
              "principal_id" => "prn_#{val}",
              "access_token" => "jwt_#{val}",
              "expires_at" => now + 600
            })

          {:ok,
           %{
             status: 200,
             headers: [{"set-cookie", "as_refresh=#{val}; Path=/; HttpOnly"}],
             body: resp_body
           }}
      end
    end

    cookie_opts = [
      base_url: @base_url,
      publishable_key: "pk_test",
      transport: :cookie,
      http_client: http_client
    ]

    spec1 = %{id: :cookie_client_1, start: {Client, :start_link, [cookie_opts]}}
    spec2 = %{id: :cookie_client_2, start: {Client, :start_link, [cookie_opts]}}

    {:ok, c1} = start_supervised(spec1)
    {:ok, c2} = start_supervised(spec2)

    assert {:ok, s1} = Client.ensure_session(c1)
    assert {:ok, s2} = Client.ensure_session(c2)
    assert s1.principal_id != s2.principal_id

    # Refreshing c1 uses c1's own cookie, not c2's
    assert {:ok, ref1} = Client.refresh(c1)
    assert ref1.principal_id == s1.principal_id
  end

  test "supports mint_endpoint proxy and turnstile callback" do
    {:ok, seen} = Agent.start_link(fn -> [] end)

    http_client = fn %{url: url, body: raw_body} ->
      body = Jason.decode!(raw_body)
      Agent.update(seen, fn items -> [{url, body} | items] end)
      now = System.system_time(:second)

      resp_body =
        Jason.encode!(%{
          "principal_id" => "prn_proxy",
          "access_token" => "jwt_proxy",
          "refresh_token" => "asr_proxy",
          "expires_at" => now + 600
        })

      {:ok, %{status: 200, headers: [], body: resp_body}}
    end

    proxy_opts = [
      publishable_key: "pk_test",
      mint_endpoint: "https://app.local/api/anon/mint",
      http_client: http_client
    ]

    proxy_spec = %{id: :proxy_client, start: {Client, :start_link, [proxy_opts]}}
    {:ok, proxy_client} = start_supervised(proxy_spec)

    assert {:ok, %SessionResult{principal_id: "prn_proxy"}} =
             Client.ensure_session(proxy_client)

    ts_opts = [
      base_url: @base_url,
      publishable_key: "pk_test",
      get_turnstile_token: fn -> "cf_ts_token_123" end,
      http_client: http_client
    ]

    ts_spec = %{id: :turnstile_client, start: {Client, :start_link, [ts_opts]}}
    {:ok, turnstile_client} = start_supervised(ts_spec)

    assert {:ok, %SessionResult{}} = Client.ensure_session(turnstile_client)
    recorded = Agent.get(seen, &Enum.reverse/1)
    [{proxy_url, proxy_body}, {_ts_url, ts_body}] = recorded
    assert proxy_url == "https://app.local/api/anon/mint"
    assert proxy_body == %{"transport" => "bearer"}
    assert ts_body["turnstile_token"] == "cf_ts_token_123"
  end
end
