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

  test "cold hydrate clears prior persisted token while same-principal hydrate preserves it" do
    {:ok, storage_agent} = Agent.start_link(fn -> "asr_prior_persisted" end)

    storage = %{
      get: fn -> Agent.get(storage_agent, & &1) end,
      put: fn tok -> Agent.update(storage_agent, fn _ -> tok end) end,
      delete: fn -> Agent.update(storage_agent, fn _ -> nil end) end
    }

    opts = [
      base_url: @base_url,
      publishable_key: "pk_test",
      storage: storage,
      http_client: fn _ -> {:error, :unexpected_http} end
    ]

    {:ok, client} =
      start_supervised(%{id: :cold_hydrate_client, start: {Client, :start_link, [opts]}})

    now = System.system_time(:second)

    # Cold hydrate with nil refresh_token MUST clear prior persisted refresh token
    :ok =
      Client.hydrate(client, %{
        principal_id: "prn_cold_new",
        access_token: "jwt_cold_new",
        refresh_token: nil,
        expires_at: now + 600
      })

    assert Client.principal_id(client) == "prn_cold_new"
    assert storage.get.() == nil

    # Hydrate with refresh_token, then re-hydrate SAME principal without refresh_token -> keeps it
    :ok =
      Client.hydrate(client, %{
        principal_id: "prn_same",
        access_token: "jwt_same_1",
        refresh_token: "asr_same",
        expires_at: now + 600
      })

    assert storage.get.() == "asr_same"

    :ok =
      Client.hydrate(client, %{
        principal_id: "prn_same",
        access_token: "jwt_same_2",
        refresh_token: nil,
        expires_at: now + 900
      })

    assert storage.get.() == "asr_same"
  end

  test "initial hydrate invalidates in-flight mint and post-revoke starts fresh flight" do
    {:ok, storage_agent} = Agent.start_link(fn -> nil end)

    storage = %{
      get: fn -> Agent.get(storage_agent, & &1) end,
      put: fn tok -> Agent.update(storage_agent, fn _ -> tok end) end,
      delete: fn -> Agent.update(storage_agent, fn _ -> nil end) end
    }

    parent = self()
    {:ok, state} = Agent.start_link(fn -> %{mint_n: 0, gate_owner: parent} end)

    http_client = fn %{url: url} ->
      path = URI.parse(url).path
      now = System.system_time(:second)

      case path do
        "/v1/sessions" ->
          {n, gate_owner} =
            Agent.get_and_update(state, fn st ->
              next = st.mint_n + 1
              {{next, st.gate_owner}, %{st | mint_n: next}}
            end)

          if gate_owner do
            send(gate_owner, {:mint_entered, n, self()})

            receive do
              :release -> :ok
            after
              5_000 -> :ok
            end
          end

          body =
            Jason.encode!(%{
              "principal_id" => "prn_mint_#{n}",
              "access_token" => "jwt_mint_#{n}",
              "refresh_token" => "asr_mint_#{n}",
              "expires_at" => now + 600
            })

          {:ok, %{status: 200, headers: [], body: body}}

        "/v1/sessions/revoke" ->
          {:ok, %{status: 200, headers: [], body: ""}}
      end
    end

    opts = [
      base_url: @base_url,
      publishable_key: "pk_test",
      storage: storage,
      http_client: http_client
    ]

    {:ok, client} =
      start_supervised(%{id: :lifecycle_race_client, start: {Client, :start_link, [opts]}})

    now = System.system_time(:second)

    # 1. Initial hydrate (principal_id was nil) invalidates in-flight mint
    t_stale = Task.async(fn -> Client.ensure_session(client) end)
    assert_receive {:mint_entered, 1, worker1}, 1_000

    :ok =
      Client.hydrate(client, %{
        principal_id: "prn_hydrated",
        access_token: "jwt_hydrated",
        refresh_token: "asr_hydrated",
        expires_at: now + 600
      })

    send(worker1, :release)
    _ = Task.await(t_stale, 5_000)

    assert Client.principal_id(client) == "prn_hydrated"
    assert storage.get.() == "asr_hydrated"

    # 2. Revoke while mint is in-flight detaches it so post-revoke ensure_session starts a NEW flight
    :ok = Client.reset(client)
    t_revoked = Task.async(fn -> Client.ensure_session(client) end)
    assert_receive {:mint_entered, 2, worker2}, 1_000

    assert :ok = Client.revoke(client)

    # Disable gate for next mint so post-revoke ensure_session finishes immediately
    Agent.update(state, fn st -> %{st | gate_owner: nil} end)
    assert {:ok, %SessionResult{principal_id: "prn_mint_3"}} = Client.ensure_session(client)

    send(worker2, :release)
    _ = Task.await(t_revoked, 5_000)

    assert Client.principal_id(client) == "prn_mint_3"
    assert storage.get.() == "asr_mint_3"
  end

  test "cookie-mode reset clears cookie and guards stale mint cookie race" do
    {:ok, state} = Agent.start_link(fn -> %{mint_n: 0, gate_owner: nil, seen_cookies: []} end)

    http_client = fn %{url: url, headers: headers} ->
      path = URI.parse(url).path
      cookie = Http.get_header(headers, "cookie")
      Agent.update(state, fn st -> %{st | seen_cookies: [{path, cookie} | st.seen_cookies]} end)
      now = System.system_time(:second)

      case path do
        "/v1/sessions/refresh" ->
          if is_binary(cookie) and String.contains?(cookie, "as_refresh=") do
            val = Http.extract_cookie(headers, "as_refresh")

            body =
              Jason.encode!(%{
                "principal_id" => "prn_#{val}",
                "access_token" => "jwt_ref_#{val}",
                "expires_at" => now + 600
              })

            {:ok, %{status: 200, headers: [], body: body}}
          else
            err =
              Jason.encode!(%{
                "error" => %{"code" => "missing_refresh_token", "message" => "No cookie"}
              })

            {:ok, %{status: 401, headers: [], body: err}}
          end

        "/v1/sessions" ->
          {n, gate_owner} =
            Agent.get_and_update(state, fn st ->
              next = st.mint_n + 1
              {{next, st.gate_owner}, %{st | mint_n: next}}
            end)

          if gate_owner do
            send(gate_owner, {:cookie_mint_entered, n, self()})

            receive do
              :release -> :ok
            after
              5_000 -> :ok
            end
          end

          body =
            Jason.encode!(%{
              "principal_id" => "prn_ck_#{n}",
              "access_token" => "jwt_ck_#{n}",
              "expires_at" => now + 600
            })

          {:ok,
           %{
             status: 200,
             headers: [
               {"set-cookie", "app_session=unrelated_secret; Path=/"},
               {"set-cookie", "as_refresh=asr_ck_#{n}; Path=/; HttpOnly"}
             ],
             body: body
           }}
      end
    end

    opts = [
      base_url: @base_url,
      publishable_key: "pk_test",
      transport: :cookie,
      http_client: http_client
    ]

    {:ok, client} =
      start_supervised(%{id: :cookie_race_client, start: {Client, :start_link, [opts]}})

    # Stale cookie mint completes AFTER reset -> must NOT populate cookie_refresh_token
    parent = self()
    Agent.update(state, fn st -> %{st | gate_owner: parent} end)
    t_stale = Task.async(fn -> Client.ensure_session(client) end)
    assert_receive {:cookie_mint_entered, 1, worker1}, 1_000
    Agent.update(state, fn st -> %{st | gate_owner: nil} end)

    :ok = Client.reset(client)
    send(worker1, :release)
    _ = Task.await(t_stale, 5_000)

    assert Client.principal_id(client) == nil

    # Next refresh must send NO stale cookie (fails 401)
    assert {:error, %Error{status: 401}} = Client.refresh(client)

    # Fresh mint captures ONLY as_refresh (never app_session), then reset clears it
    assert {:ok, %SessionResult{principal_id: "prn_ck_2"}} = Client.ensure_session(client)
    assert {:ok, %SessionResult{principal_id: "prn_asr_ck_2"}} = Client.refresh(client)

    seen = Agent.get(state, & &1.seen_cookies)

    refute Enum.any?(seen, fn {_p, ck} ->
             is_binary(ck) and String.contains?(ck, "app_session")
           end)

    :ok = Client.reset(client)
    assert {:error, %Error{status: 401}} = Client.refresh(client)
  end

  test "principal change during fallback mint invalidates prior principal handoff" do
    {:ok, state} = Agent.start_link(fn -> %{mint_n: 0, fail_refresh: false} end)

    http_client = fn %{url: url} ->
      path = URI.parse(url).path
      now = System.system_time(:second)

      case path do
        "/v1/sessions" ->
          n =
            Agent.get_and_update(state, fn st ->
              next = st.mint_n + 1
              {next, %{st | mint_n: next}}
            end)

          body =
            Jason.encode!(%{
              "principal_id" => "prn_#{n}",
              "access_token" => "jwt_#{n}",
              "refresh_token" => "asr_#{n}",
              "expires_at" => now + 10
            })

          {:ok, %{status: 200, headers: [], body: body}}

        "/v1/sessions/refresh" ->
          if Agent.get(state, & &1.fail_refresh) do
            err =
              Jason.encode!(%{
                "error" => %{"code" => "refresh_token_expired", "message" => "Expired"}
              })

            {:ok, %{status: 401, headers: [], body: err}}
          else
            body =
              Jason.encode!(%{
                "principal_id" => "prn_1",
                "access_token" => "jwt_ref_1",
                "refresh_token" => "asr_ref_1",
                "expires_at" => now + 600
              })

            {:ok, %{status: 200, headers: [], body: body}}
          end

        "/v1/claims/handoff" ->
          body =
            Jason.encode!(%{
              "handoff_id" => "clm_A",
              "claim_code" => "AAAA-1111",
              "expires_at" => now + 300
            })

          {:ok, %{status: 200, headers: [], body: body}}

        "/v1/claims/handoff/poll" ->
          body =
            Jason.encode!(%{
              "status" => "redeemed",
              "claim" => %{
                "outcome" => "promoted",
                "principal_id" => "prn_1",
                "provider" => "workos",
                "provider_user_id" => "usr_A"
              }
            })

          {:ok, %{status: 200, headers: [], body: body}}
      end
    end

    opts = [
      base_url: @base_url,
      publishable_key: "pk_test",
      refresh_leeway_seconds: 60,
      http_client: http_client
    ]

    {:ok, client} =
      start_supervised(%{id: :handoff_inv_client, start: {Client, :start_link, [opts]}})

    # Start handoff on prn_1 (expires_at = now + 10 < leeway 60, so next ensure_session refreshes)
    assert {:ok, %HandoffSession{handoff_id: "clm_A"} = handoff_a} = Client.start_handoff(client)
    assert Client.principal_id(client) == "prn_1"

    # Refresh returns 401 -> fallback mint switches client to prn_2
    Agent.update(state, fn st -> %{st | fail_refresh: true} end)
    assert {:ok, %SessionResult{principal_id: "prn_2"}} = Client.ensure_session(client)
    assert Client.principal_id(client) == "prn_2"

    # Polling prn_1's redeemed handoff MUST NOT claim prn_2!
    assert {:ok, %{status: "redeemed"}} = Client.poll_handoff(client, handoff_a)
    refute Client.claimed?(client)
    assert Client.principal_id(client) == "prn_2"
  end

  test "delayed revoke does not clear a newer session hydrated or minted while revoke is in flight" do
    {:ok, storage_agent} = Agent.start_link(fn -> nil end)

    storage = %{
      get: fn -> Agent.get(storage_agent, & &1) end,
      put: fn tok -> Agent.update(storage_agent, fn _ -> tok end) end,
      delete: fn -> Agent.update(storage_agent, fn _ -> nil end) end
    }

    parent = self()
    {:ok, revoked_tokens} = Agent.start_link(fn -> [] end)

    http_client = fn %{url: url, body: raw_body} ->
      path = URI.parse(url).path
      body = if is_binary(raw_body) and raw_body != "", do: Jason.decode!(raw_body), else: %{}
      now = System.system_time(:second)

      case path do
        "/v1/sessions/revoke" ->
          Agent.update(revoked_tokens, fn toks -> [body["refresh_token"] | toks] end)
          send(parent, {:revoke_entered, self()})

          receive do
            :release_revoke -> :ok
          after
            5_000 -> :ok
          end

          {:ok, %{status: 200, headers: [], body: ""}}

        "/v1/sessions" ->
          resp_body =
            Jason.encode!(%{
              "principal_id" => "prn_minted_during_revoke",
              "access_token" => "jwt_minted_during_revoke",
              "refresh_token" => "asr_minted_during_revoke",
              "expires_at" => now + 600
            })

          {:ok, %{status: 200, headers: [], body: resp_body}}
      end
    end

    opts = [
      base_url: @base_url,
      publishable_key: "pk_test",
      storage: storage,
      http_client: http_client
    ]

    {:ok, client} =
      start_supervised(%{id: :delayed_revoke_client, start: {Client, :start_link, [opts]}})

    now = System.system_time(:second)

    # 1. Newer session hydrated while revoke HTTP call is in flight survives revoke completion
    :ok =
      Client.hydrate(client, %{
        principal_id: "prn_old",
        access_token: "jwt_old",
        refresh_token: "asr_old",
        expires_at: now + 600
      })

    revoke_task = Task.async(fn -> Client.revoke(client) end)
    assert_receive {:revoke_entered, revoke_pid}, 1_000

    # Local state is already cleared before the HTTP call finishes
    assert Client.principal_id(client) == nil
    assert storage.get.() == nil

    :ok =
      Client.hydrate(client, %{
        principal_id: "prn_newer",
        access_token: "jwt_newer",
        refresh_token: "asr_newer",
        expires_at: now + 600
      })

    send(revoke_pid, :release_revoke)
    assert :ok = Task.await(revoke_task, 5_000)

    assert Client.principal_id(client) == "prn_newer"
    assert storage.get.() == "asr_newer"
    assert {:ok, %SessionResult{principal_id: "prn_newer"}} = Client.ensure_session(client)

    # 2. Newer session minted via ensure_session while revoke is in flight survives completion
    revoke_task2 = Task.async(fn -> Client.revoke(client) end)
    assert_receive {:revoke_entered, revoke_pid2}, 1_000

    assert {:ok, %SessionResult{principal_id: "prn_minted_during_revoke"}} =
             Client.ensure_session(client)

    send(revoke_pid2, :release_revoke)
    assert :ok = Task.await(revoke_task2, 5_000)

    assert Client.principal_id(client) == "prn_minted_during_revoke"
    assert storage.get.() == "asr_minted_during_revoke"
    assert Enum.reverse(Agent.get(revoked_tokens, & &1)) == ["asr_old", "asr_newer"]
  end

  test "stale ensure_session whose generation changes before refresh does not burn new refresh token" do
    parent = self()
    {:ok, storage_state} = Agent.start_link(fn -> %{token: nil, reads: 0, gate_on_read: nil} end)
    {:ok, http_calls} = Agent.start_link(fn -> [] end)

    storage = %{
      get: fn ->
        should_gate =
          Agent.get_and_update(storage_state, fn st ->
            next_reads = st.reads + 1
            gate? = st.gate_on_read == next_reads
            {gate?, %{st | reads: next_reads}}
          end)

        if should_gate do
          send(parent, {:storage_get_entered, self()})

          receive do
            :release_get -> :ok
          after
            5_000 -> :ok
          end
        end

        Agent.get(storage_state, & &1.token)
      end,
      put: fn tok -> Agent.update(storage_state, &%{&1 | token: tok}) end,
      delete: fn -> Agent.update(storage_state, &%{&1 | token: nil}) end
    }

    http_client = fn %{url: url, body: raw_body} ->
      path = URI.parse(url).path
      Agent.update(http_calls, fn calls -> [{path, raw_body} | calls] end)
      {:ok, %{status: 500, headers: [], body: "{}"}}
    end

    opts = [
      base_url: @base_url,
      publishable_key: "pk_test",
      storage: storage,
      http_client: http_client
    ]

    {:ok, client} =
      start_supervised(%{id: :stale_refresh_client, start: {Client, :start_link, [opts]}})

    now = System.system_time(:second)

    # Gate on read #2 (inside refresh_for_generation after acquire_session decided to refresh)
    :ok =
      Client.hydrate(client, %{
        principal_id: "prn_old",
        access_token: "jwt_old_expired",
        refresh_token: "asr_old",
        expires_at: now - 10
      })

    Agent.update(storage_state, fn st -> %{st | reads: 0, gate_on_read: 2} end)

    stale_task = Task.async(fn -> Client.ensure_session(client) end)
    assert_receive {:storage_get_entered, worker_pid}, 1_000

    # Hydrate a newer session while stale ensure_session is about to read credentials for refresh
    :ok =
      Client.hydrate(client, %{
        principal_id: "prn_new",
        access_token: "jwt_new",
        refresh_token: "asr_new",
        expires_at: now + 600
      })

    send(worker_pid, :release_get)

    assert {:error, %Error{status: 409, code: "stale_session_operation"}} =
             Task.await(stale_task, 5_000)

    # Neither /v1/sessions/refresh nor /v1/sessions was called with the new session's credentials
    assert Agent.get(http_calls, & &1) == []
    assert Client.principal_id(client) == "prn_new"
    assert Agent.get(storage_state, & &1.token) == "asr_new"
  end

  test "sends session_type on mint, auto-PoW retry, and mint_endpoint" do
    {:ok, seen} = Agent.start_link(fn -> %{sessions: [], proxy: [], pow_required: true} end)

    http_client = fn %{url: url, body: raw_body} ->
      path = URI.parse(url).path
      body = if is_binary(raw_body) and raw_body != "", do: Jason.decode!(raw_body), else: %{}
      now = System.system_time(:second)

      case path do
        "/v1/challenges/pow" ->
          resp =
            Jason.encode!(%{
              "challenge" => "ex_st_pow",
              "difficulty" => 4,
              "algorithm" => "sha256-leading-zero-bits",
              "expires_at" => now + 120
            })

          {:ok, %{status: 200, headers: [], body: resp}}

        "/v1/sessions" ->
          need_pow =
            Agent.get_and_update(seen, fn st ->
              flag =
                st.pow_required and body["session_type"] == "agent" and
                  not Map.has_key?(body, "pow_nonce")

              next_st = %{
                st
                | sessions: st.sessions ++ [body],
                  pow_required: if(flag, do: false, else: st.pow_required)
              }

              {flag, next_st}
            end)

          if need_pow do
            err = Jason.encode!(%{"error" => %{"code" => "pow_required", "message" => "PoW"}})
            {:ok, %{status: 403, headers: [], body: err}}
          else
            resp =
              Jason.encode!(%{
                "principal_id" => "prn_st_ex",
                "access_token" => "jwt_st_ex",
                "refresh_token" => "asr_st_ex",
                "expires_at" => now + 600,
                "session_type" => body["session_type"]
              })

            {:ok, %{status: 200, headers: [], body: resp}}
          end

        "/api/proxy-st" ->
          Agent.update(seen, fn st -> %{st | proxy: st.proxy ++ [body]} end)

          resp =
            Jason.encode!(%{
              "principal_id" => "prn_proxy_ex",
              "access_token" => "jwt_proxy_ex",
              "refresh_token" => "asr_proxy_ex",
              "expires_at" => now + 600,
              "session_type" => "human"
            })

          {:ok, %{status: 200, headers: [], body: resp}}
      end
    end

    agent_opts = [
      base_url: @base_url,
      publishable_key: "pk_test",
      session_type: :agent,
      http_client: http_client
    ]

    {:ok, agent_client} =
      start_supervised(%{id: :st_agent_client, start: {Client, :start_link, [agent_opts]}})

    assert {:ok, %SessionResult{session_type: "agent"}} = Client.ensure_session(agent_client)

    proxy_opts = [
      base_url: @base_url,
      publishable_key: "pk_test",
      mint_endpoint: "https://app.example.test/api/proxy-st",
      session_type: "human",
      http_client: http_client
    ]

    {:ok, proxy_client} =
      start_supervised(%{id: :st_proxy_client, start: {Client, :start_link, [proxy_opts]}})

    assert {:ok, %SessionResult{session_type: "human"}} = Client.ensure_session(proxy_client)

    %{sessions: session_bodies, proxy: proxy_bodies} = Agent.get(seen, & &1)
    assert length(session_bodies) == 2
    assert Enum.at(session_bodies, 0)["session_type"] == "agent"
    assert Enum.at(session_bodies, 1)["session_type"] == "agent"
    assert is_binary(Enum.at(session_bodies, 1)["pow_nonce"])
    assert proxy_bodies == [%{"transport" => "bearer", "session_type" => "human"}]
  end
end
