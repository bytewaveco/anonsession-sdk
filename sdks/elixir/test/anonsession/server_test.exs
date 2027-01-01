defmodule AnonSession.ServerTest do
  use ExUnit.Case, async: true

  alias AnonSession.ClaimResult
  alias AnonSession.Error
  alias AnonSession.Http
  alias AnonSession.Principal
  alias AnonSession.ResolveResult
  alias AnonSession.Server
  alias AnonSession.SessionResult
  alias AnonSession.TestCryptoHelper
  alias AnonSession.VerifiedSession
  alias AnonSession.WebhookEvent

  @base_url "https://api.test.local"
  @project_id "prj_1"
  @webhook_secret "whsec_server_test"

  test "resolves sessions, caches provider links with stale fallback, and isolates cookies" do
    {es_jwk, es_sign} = TestCryptoHelper.new_es256_key("kid-srv")

    {:ok, mock} =
      Agent.start_link(fn ->
        %{
          resolve_calls: 0,
          fail_resolve: false,
          seen_cookies: [],
          last_bodies: []
        }
      end)

    http_client = fn %{url: url, headers: headers, body: raw_body} ->
      path = URI.parse(url).path
      cookie = Http.get_header(headers, "cookie")
      body = if is_binary(raw_body) and raw_body != "", do: Jason.decode!(raw_body), else: nil

      Agent.update(mock, fn st ->
        %{
          st
          | seen_cookies: [cookie | st.seen_cookies],
            last_bodies: [{path, body} | st.last_bodies]
        }
      end)

      case path do
        "/v1/projects/prj_1/.well-known/jwks.json" ->
          {:ok, %{status: 200, headers: [], body: Jason.encode!(%{"keys" => [es_jwk]})}}

        "/v1/principals/resolve" ->
          fail? =
            Agent.get_and_update(mock, fn st ->
              {st.fail_resolve, %{st | resolve_calls: st.resolve_calls + 1}}
            end)

          if fail? do
            {:ok, %{status: 503, headers: [], body: "unavailable"}}
          else
            resp_body =
              Jason.encode!(%{
                "found" => true,
                "principal_id" => "prn_linked_99",
                "external_id_synced" => false
              })

            {:ok, %{status: 200, headers: [], body: resp_body}}
          end

        "/v1/sessions" ->
          resp_body =
            Jason.encode!(%{
              "principal_id" => "prn_minted",
              "access_token" => "jwt_minted",
              "expires_at" => System.system_time(:second) + 600
            })

          {:ok,
           %{
             status: 200,
             headers: [{"set-cookie", "as_refresh=asr_visitor_a; Path=/; HttpOnly"}],
             body: resp_body
           }}

        "/v1/principals/prn_minted/context" ->
          resp_body =
            Jason.encode!(%{
              "id" => "prn_minted",
              "project_id" => @project_id,
              "status" => "active",
              "context_json" => body["context_json"]
            })

          {:ok, %{status: 200, headers: [], body: resp_body}}

        "/v1/principals/prn_minted" ->
          resp_body =
            Jason.encode!(%{
              "id" => "prn_minted",
              "project_id" => @project_id,
              "status" => "active",
              "context_json" => ~s({"role":"guest"})
            })

          {:ok, %{status: 200, headers: [], body: resp_body}}

        "/v1/principals/prn_minted/revoke" ->
          {:ok, %{status: 200, headers: [], body: ""}}

        "/v1/claims/redirect" ->
          resp_body =
            Jason.encode!(%{
              "ticket_id" => "clm_redir",
              "state" => "st_abc",
              "expires_at" => System.system_time(:second) + 300
            })

          {:ok, %{status: 200, headers: [], body: resp_body}}

        "/v1/claims/deferred" ->
          resp_body =
            Jason.encode!(%{
              "ticket_id" => "clm_def",
              "deferred_token" => "dct_123",
              "expires_at" => System.system_time(:second) + 86_400
            })

          {:ok, %{status: 200, headers: [], body: resp_body}}
      end
    end

    server_opts = [
      base_url: @base_url,
      project_id: @project_id,
      secret_key: "sk_test",
      webhook_secret: @webhook_secret,
      link_cache_ttl_ms: 40,
      http_client: http_client
    ]

    {:ok, server} = start_supervised({Server, server_opts})
    now = System.system_time(:second)

    guest_payload = %{
      "sub" => "prn_guest",
      "iss" => "#{@base_url}/v1/projects/#{@project_id}",
      "aud" => @project_id,
      "exp" => now + 300,
      "anon" => true,
      "ctx" => %{"utm" => "ads"}
    }

    guest_tok =
      TestCryptoHelper.make_jwt(%{"alg" => "ES256", "kid" => "kid-srv"}, guest_payload, es_sign)

    conn_like = %{req_headers: [{"authorization", "Bearer " <> guest_tok}]}

    assert %VerifiedSession{principal_id: "prn_guest", context: %{"utm" => "ads"}} =
             Server.verify_headers(server, conn_like)

    # Server.verify_token must ignore require_anon: false and require_exp: false
    non_anon_tok =
      TestCryptoHelper.make_jwt(
        %{"alg" => "ES256", "kid" => "kid-srv"},
        Map.put(guest_payload, "anon", false),
        es_sign
      )

    no_exp_tok =
      TestCryptoHelper.make_jwt(
        %{"alg" => "ES256", "kid" => "kid-srv"},
        Map.delete(guest_payload, "exp"),
        es_sign
      )

    assert {:error, %Error{status: 401, code: "not_anonymous"}} =
             Server.verify_token(server, non_anon_tok, require_anon: false)

    assert {:error, %Error{status: 401, code: "missing_exp"}} =
             Server.verify_token(server, no_exp_tok, require_exp: false)

    assert {:ok, %ResolveResult{kind: :anonymous, is_anonymous: true} = anon_res} =
             Server.resolve(server, conn_like)

    assert anon_res.principal_id == "prn_guest"

    # Authenticated user with canonical prn_ external_id skips /v1/principals/resolve
    direct_user = %{provider: "clerk", user_id: "usr_1", external_id: "prn_direct"}

    assert {:ok, %ResolveResult{kind: :authenticated, is_anonymous: false} = direct_res} =
             Server.resolve(server, conn_like, direct_user)

    assert direct_res.principal_id == "prn_direct"
    assert direct_res.principal_linked == true
    assert Agent.get(mock, & &1.resolve_calls) == 0

    # Non-prn external_id resolves via /v1/principals/resolve, caches, and uses stale on 503
    legacy_user = %{provider: "clerk", user_id: "usr_2", external_id: "legacy_id"}

    assert {:ok, %ResolveResult{principal_id: "prn_linked_99", principal_linked: true}} =
             Server.resolve(server, conn_like, legacy_user)

    assert {:ok, %ResolveResult{principal_id: "prn_linked_99"}} =
             Server.resolve(server, conn_like, %{provider: "clerk", user_id: "usr_2"})

    assert Agent.get(mock, & &1.resolve_calls) == 1

    # Wait past 40ms cache TTL and simulate upstream 503 -> stale cache entry is served
    Process.sleep(55)
    Agent.update(mock, fn st -> %{st | fail_resolve: true} end)

    assert {:ok, %ResolveResult{principal_id: "prn_linked_99"}} =
             Server.resolve(server, conn_like, %{provider: "clerk", user_id: "usr_2"})

    assert Agent.get(mock, & &1.resolve_calls) == 2

    # Server mint_session, update_context, get_principal, revoke, create_deferred_claim
    assert {:ok, %SessionResult{principal_id: "prn_minted", set_cookie: set_cookie}} =
             Server.mint_session(server, transport: :cookie, context: %{plan: "guest"})

    assert is_binary(set_cookie)
    assert {:ok, %SessionResult{}} = Server.mint_session(server, transport: :cookie)

    assert {:ok, %Principal{id: "prn_minted"}} =
             Server.update_context(server, "prn_minted", %{step: 2})

    assert {:ok, %Principal{id: "prn_minted", status: "active"}} =
             Server.get_principal(server, "prn_minted")

    assert :ok = Server.revoke_principal(server, "prn_minted")

    deferred_opts = [ttl_seconds: 3600, expected_email: "u@example.com"]

    assert {:ok, %{"deferred_token" => "dct_123"}} =
             Server.create_deferred_claim(server, "prn_minted", deferred_opts)

    # start_redirect_claim extracts ONLY as_refresh and NEVER forwards raw Cookie header
    incoming_headers = [
      {"cookie", "app_session=secret_app_cookie; as_refresh=asr_vis_1; theme=dark"}
    ]

    assert {:ok, %{"state" => "st_abc"}} =
             Server.start_redirect_claim(server, headers: incoming_headers)

    # Verify ZERO Cookie headers were ever sent outbound by Server
    seen_cookies = Agent.get(mock, & &1.seen_cookies)
    assert Enum.all?(seen_cookies, &is_nil/1)

    [{"/v1/claims/redirect", redirect_body} | _] = Agent.get(mock, & &1.last_bodies)
    assert redirect_body == %{"refresh_token" => "asr_vis_1"}
  end

  test "claim/2 supports all 4 modes, verified email guard, cookie isolation, and hooks" do
    {:ok, mock} = Agent.start_link(fn -> %{requests: []} end)
    parent = self()

    http_client = fn %{url: url, headers: headers, body: raw_body} ->
      path = URI.parse(url).path
      body = Jason.decode!(raw_body)
      cookie = Http.get_header(headers, "cookie")
      Agent.update(mock, fn st -> %{st | requests: [{path, cookie, body} | st.requests]} end)

      outcome =
        case body["mode"] do
          "deferred" ->
            %{
              "outcome" => "merged",
              "principal_id" => "prn_existing",
              "merged_from_principal_id" => "prn_guest",
              "provider" => body["provider"],
              "provider_user_id" => body["provider_user_id"],
              "context_json" => ~s({"cart":3}),
              "should_write_external_id" => false,
              "idempotent_replay" => true
            }

          _ ->
            %{
              "outcome" => "promoted",
              "principal_id" => "prn_guest",
              "merged_from_principal_id" => nil,
              "provider" => body["provider"],
              "provider_user_id" => body["provider_user_id"],
              "context_json" => ~s({"tier":"starter"}),
              "should_write_external_id" => true,
              "idempotent_replay" => false
            }
        end

      {:ok,
       %{
         status: 200,
         headers: [{"set-cookie", "as_refresh=; Max-Age=0; Path=/"}],
         body: Jason.encode!(outcome)
       }}
    end

    server_opts = [
      base_url: @base_url,
      project_id: @project_id,
      secret_key: "sk_test",
      webhook_secret: @webhook_secret,
      on_promote: fn ev -> send(parent, {:promoted, ev}) end,
      on_merge: fn ev -> send(parent, {:merged, ev}) end,
      http_client: http_client
    ]

    {:ok, server} = start_supervised({Server, server_opts})
    cookie_headers = [{"cookie", "session=private; as_refresh=asr_tok_1"}]

    # Mode 1: redirect
    redir_opts = [headers: cookie_headers, provider: "workos", user_id: "u1", state: "st_1"]

    assert {:ok, %ClaimResult{outcome: "promoted", principal_id: "prn_guest"}} =
             Server.claim(server, redir_opts)

    assert_received {:promoted, %{principal_id: "prn_guest", context: %{"tier" => "starter"}}}

    # Mode 2: embedded
    emb_opts = [headers: cookie_headers, provider: "clerk", user_id: "u2"]

    assert {:ok, %ClaimResult{outcome: "promoted", clear_cookie_header: clear_hdr}} =
             Server.claim(server, emb_opts)

    assert clear_hdr =~ "Max-Age=0"
    assert_received {:promoted, %{user_id: "u2"}}

    # Mode 3: handoff
    handoff_opts = [provider: "clerk", user_id: "u3", claim_code: "ABCD-1234"]
    assert {:ok, %ClaimResult{outcome: "promoted"}} = Server.claim(server, handoff_opts)
    assert_received {:promoted, %{user_id: "u3"}}

    # Mode 4a: deferred with unverified email omits verified_email and runs on_merge on replay
    def_unverified_opts = [
      provider: "clerk",
      user_id: "u4",
      deferred_token: "dct_1",
      email: "unverified@example.com",
      email_verified: false
    ]

    assert {:ok, %ClaimResult{outcome: "merged", idempotent_replay: true} = merge_res} =
             Server.claim(server, def_unverified_opts)

    assert merge_res.principal_id == "prn_existing"
    assert merge_res.merged_from_principal_id == "prn_guest"
    assert_received {:merged, %{from_principal_id: "prn_guest", to_principal_id: "prn_existing"}}

    # Mode 4b: deferred with verified email includes verified_email
    def_verified_opts = [
      provider: "clerk",
      user_id: "u5",
      deferred_token: "dct_2",
      email: "verified@example.com",
      email_verified: true
    ]

    assert {:ok, %ClaimResult{outcome: "merged"}} = Server.claim(server, def_verified_opts)
    assert_received {:merged, %{user_id: "u5"}}

    reqs = Agent.get(mock, fn st -> Enum.reverse(st.requests) end)

    # None of the outbound claim requests forwarded any raw Cookie header
    assert Enum.all?(reqs, fn {_path, cookie, _body} -> is_nil(cookie) end)

    [
      {_, _, redir_body},
      {_, _, emb_body},
      {_, _, handoff_body},
      {_, _, def_unverified},
      {_, _, def_verified}
    ] = reqs

    assert redir_body["mode"] == "redirect"
    assert redir_body["state"] == "st_1"
    assert redir_body["refresh_token"] == "asr_tok_1"

    assert emb_body["mode"] == "embedded"
    assert emb_body["refresh_token"] == "asr_tok_1"

    assert handoff_body["mode"] == "handoff"
    assert handoff_body["claim_code"] == "ABCD-1234"
    refute Map.has_key?(handoff_body, "refresh_token")

    assert def_unverified["mode"] == "deferred"
    refute Map.has_key?(def_unverified, "verified_email")

    assert def_verified["mode"] == "deferred"
    assert def_verified["verified_email"] == "verified@example.com"
  end

  test "verify_webhook/4 and handle_webhook/5 use configured secret or return 500 if missing" do
    server_opts = [
      base_url: @base_url,
      project_id: @project_id,
      secret_key: "sk_test",
      webhook_secret: @webhook_secret
    ]

    {:ok, server} = start_supervised({Server, server_opts})

    now = 1_700_000_000
    body = Jason.encode!(%{"principal_ids" => ["prn_old"]})

    headers = [
      {"x-anonsession-signature", TestCryptoHelper.sign_webhook(@webhook_secret, now, body)},
      {"x-anonsession-event", "principal.expired"}
    ]

    assert {:ok, %WebhookEvent{type: "principal.expired", principal_ids: ["prn_old"]}} =
             Server.verify_webhook(server, headers, body, now_sec: now)

    parent = self()
    handlers = [on_expired: fn ev -> send(parent, {:handled, ev.principal_ids}) end]

    assert {:ok, %WebhookEvent{type: "principal.expired"}} =
             Server.handle_webhook(server, headers, body, handlers, now_sec: now)

    assert_received {:handled, ["prn_old"]}

    no_wh_opts = [base_url: @base_url, project_id: @project_id, secret_key: "sk_test"]
    no_wh_spec = %{id: :server_no_wh, start: {Server, :start_link, [no_wh_opts]}}
    {:ok, server_no_wh} = start_supervised(no_wh_spec)

    assert {:error, %Error{status: 500, code: "missing_webhook_secret"}} =
             Server.verify_webhook(server_no_wh, headers, body, now_sec: now)
  end

  test "mint_session/2 and get_principal/2 preserve session_type" do
    {:ok, seen} = Agent.start_link(fn -> [] end)

    http_client = fn %{url: url, body: raw_body} ->
      path = URI.parse(url).path

      case path do
        "/v1/sessions" ->
          body = Jason.decode!(raw_body)
          Agent.update(seen, fn list -> list ++ [body] end)

          resp =
            Jason.encode!(%{
              "principal_id" => "prn_st_srv",
              "access_token" => "jwt_st_srv",
              "refresh_token" => "asr_st_srv",
              "expires_at" => 1_900_000_000,
              "session_type" => body["session_type"]
            })

          {:ok, %{status: 200, headers: [], body: resp}}

        "/v1/principals/prn_st_srv" ->
          resp =
            Jason.encode!(%{
              "id" => "prn_st_srv",
              "project_id" => @project_id,
              "status" => "active",
              "context_json" => "{}",
              "created_at" => 1000,
              "last_seen_at" => 1000,
              "expires_at" => 2000,
              "session_type" => "agent"
            })

          {:ok, %{status: 200, headers: [], body: resp}}
      end
    end

    server_opts = [
      base_url: @base_url,
      project_id: @project_id,
      secret_key: "sk_test",
      http_client: http_client
    ]

    {:ok, server} =
      start_supervised(%{id: :st_server, start: {Server, :start_link, [server_opts]}})

    assert {:ok, %SessionResult{session_type: "human"}} =
             Server.mint_session(server, session_type: :human)

    assert {:ok, %SessionResult{session_type: nil}} = Server.mint_session(server)
    assert {:ok, %Principal{session_type: "agent"}} = Server.get_principal(server, "prn_st_srv")

    [first, second] = Agent.get(seen, & &1)
    assert first["session_type"] == "human"
    refute Map.has_key?(second, "session_type")
  end
end
