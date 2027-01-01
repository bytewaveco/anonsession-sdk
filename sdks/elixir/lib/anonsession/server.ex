defmodule AnonSession.Server do
  @moduledoc """
  Provider-agnostic server GenServer for AnonSession.

  Verifies anonymous JWTs locally with zero network hops via an owned
  `AnonSession.JwksVerifier`, resolves unified anonymous + authenticated sessions with
  a 60-second `provider_links` cache (and stale fallback), executes all four atomic
  claim flows (`redirect`, `embedded`, `handoff`, `deferred`), and verifies signed
  webhooks.

  All outbound HTTP requests are stateless and never persist or leak visitor cookies
  across requests. `start_redirect_claim/2` and `claim/2` extract only `as_refresh`
  into the JSON body and never forward arbitrary `Cookie` headers upstream.
  """

  use GenServer

  alias AnonSession.ClaimResult
  alias AnonSession.Error
  alias AnonSession.Http
  alias AnonSession.JwksVerifier
  alias AnonSession.Policy
  alias AnonSession.Principal
  alias AnonSession.ResolveResult
  alias AnonSession.SessionResult
  alias AnonSession.VerifiedSession
  alias AnonSession.Webhook
  alias AnonSession.WebhookEvent

  @default_link_cache_ttl_ms 60_000

  @type server :: GenServer.server()

  @doc """
  Starts an `AnonSession.Server` GenServer and its linked `AnonSession.JwksVerifier`.

  ## Options

  - `:project_id` (required) — Project identifier (`prj_...`).
  - `:secret_key` (required) — Project secret key (`sk_...`).
  - `:base_url` — API base URL (default: `"https://api.anonsession.com"`).
  - `:expected_issuer` — Optional expected JWT `iss` claim override.
  - `:webhook_secret` — Optional default webhook signing secret (`whsec_...`).
  - `:on_promote` — Optional 1-arity callback invoked on promoted claims.
  - `:on_merge` — Optional 1-arity callback invoked on merged claims.
  - `:run_hooks_on_replay` — Run hooks on idempotent claim replays (default: `true`).
  - `:http_client` — Custom stateless HTTP transport function.
  - `:verify_algorithm` — Custom signature verifier callback forwarded to JWKS verifier.
  - `:link_cache_ttl_ms` — `provider_links` cache TTL in ms (default: `60_000`).
  - `:jwks_opts` — Additional options forwarded to `AnonSession.JwksVerifier`.
  - `:name` — Optional GenServer registration name.
  """
  @spec start_link(keyword()) :: GenServer.on_start()
  def start_link(opts) when is_list(opts) do
    {gen_opts, server_opts} = Keyword.split(opts, [:name])
    GenServer.start_link(__MODULE__, server_opts, gen_opts)
  end

  @doc """
  Verifies an anonymous Bearer JWT locally against the cached project JWKS,
  enforcing `anon == true`, `exp`, `iss`, and `aud`.
  """
  @spec verify_token(server(), String.t(), keyword()) :: {:ok, map()} | {:error, Error.t()}
  def verify_token(server, token, opts \\ []) when is_binary(token) do
    cfg = get_config(server)
    JwksVerifier.verify_anon_token(cfg.jwks_pid, token, opts)
  end

  @doc """
  Extracts and locally verifies an anonymous `Authorization: Bearer` JWT from
  incoming HTTP headers (or a map with `:req_headers`, such as `Plug.Conn`).

  Returns `%AnonSession.VerifiedSession{}` when valid, or `nil` when absent or invalid.
  """
  @spec verify_headers(server(), Http.headers_input() | map(), keyword()) ::
          VerifiedSession.t() | nil
  def verify_headers(server, headers_or_conn, opts \\ []) do
    headers = unwrap_headers(headers_or_conn)

    case Http.extract_bearer(headers) do
      nil ->
        nil

      bearer ->
        case verify_token(server, bearer, opts) do
          {:ok, claims} ->
            ctx = if is_map(claims["ctx"]), do: claims["ctx"], else: %{}

            %VerifiedSession{
              kind: :anonymous,
              principal_id: claims["sub"],
              is_anonymous: true,
              context: ctx,
              expires_at: claims["exp"],
              claims: claims
            }

          {:error, _} ->
            nil
        end
    end
  end

  @doc """
  Resolves a unified `%AnonSession.ResolveResult{}` from incoming HTTP headers or a
  `Plug.Conn`-compatible map and an optional authenticated user map.

  Authenticated users always take precedence over anonymous Bearer tokens.
  When `authenticated_user` has a canonical `prn_` `:external_id`, `/v1/principals/resolve`
  is skipped completely.
  """
  @spec resolve(server(), Http.headers_input() | map(), map() | nil) ::
          {:ok, ResolveResult.t() | nil} | {:error, Error.t()}
  def resolve(server, headers_or_conn, authenticated_user \\ nil) do
    resolve_headers(server, unwrap_headers(headers_or_conn), authenticated_user)
  end

  @doc """
  Resolves a unified `%AnonSession.ResolveResult{}` from HTTP headers and an
  optional authenticated user map (`%{provider: ..., user_id: ..., external_id: ..., ...}`).
  """
  @spec resolve_headers(server(), Http.headers_input(), map() | nil) ::
          {:ok, ResolveResult.t() | nil} | {:error, Error.t()}
  def resolve_headers(server, headers, authenticated_user \\ nil)

  def resolve_headers(server, _headers, auth_user) when is_map(auth_user) do
    provider = fetch_field(auth_user, :provider)
    user_id = fetch_field(auth_user, :user_id)
    external_id = fetch_field(auth_user, :external_id)
    org_id = fetch_field(auth_user, :org_id)
    email = fetch_field(auth_user, :email)

    canonical_ext =
      if Policy.canonical_principal_id?(external_id), do: external_id, else: nil

    link_result =
      if canonical_ext != nil do
        {:ok, nil}
      else
        resolve_canonical_principal_id(server, provider, user_id)
      end

    with {:ok, resolved_link} <- link_result do
      principal_id =
        Policy.resolve_authenticated_principal_id(canonical_ext, resolved_link, user_id)

      {:ok,
       %ResolveResult{
         kind: :authenticated,
         principal_id: principal_id,
         principal_linked: canonical_ext != nil or resolved_link != nil,
         is_anonymous: false,
         provider: provider,
         user_id: user_id,
         org_id: org_id,
         email: email
       }}
    end
  end

  def resolve_headers(server, headers, nil) do
    case verify_headers(server, headers) do
      nil ->
        {:ok, nil}

      %VerifiedSession{} = guest ->
        {:ok,
         %ResolveResult{
           kind: :anonymous,
           principal_id: guest.principal_id,
           principal_linked: false,
           is_anonymous: true,
           context: guest.context,
           expires_at: guest.expires_at,
           claims: guest.claims
         }}
    end
  end

  @doc """
  Mints an anonymous session from a trusted backend using `sk_...` (`POST /v1/sessions`).

  ## Options

  - `:transport` — `:bearer` (default) or `:cookie`.
  - `:context` — Optional server-controlled context map stamped into JWT `ctx`.
  - `:dedupe_key` — Optional deterministic deduplication key.
  - `:session_type` — Optional self-reported session type label (`:human` / `"human"` or
    `:agent` / `"agent"`). Display metadata only; not an authorization check.
  """
  @spec mint_session(server(), keyword() | map()) ::
          {:ok, SessionResult.t()} | {:error, Error.t()}
  def mint_session(server, opts \\ []) do
    cfg = get_config(server)
    transport = fetch_opt(opts, :transport, :bearer)
    context = fetch_opt(opts, :context, nil)
    dedupe_key = fetch_opt(opts, :dedupe_key, nil)
    session_type = normalize_session_type(fetch_opt(opts, :session_type, nil))

    body =
      %{transport: to_string(transport)}
      |> maybe_put(:context_json, if(is_map(context), do: Jason.encode!(context), else: nil))
      |> maybe_put(:dedupe_key, dedupe_key)
      |> maybe_put(:session_type, session_type)

    case api_request(cfg, :post, "/v1/sessions", body: body) do
      {:ok, %{data: data, headers: resp_headers}} when is_map(data) ->
        set_cookie = Http.get_header(resp_headers, "set-cookie")
        {:ok, SessionResult.from_map(data, set_cookie)}

      {:ok, _} ->
        {:error, Error.new(502, "invalid_response", "Invalid mint session response")}

      {:error, err} ->
        {:error, err}
    end
  end

  @doc """
  Shallow-merges server-controlled `context_json` on an active anonymous principal
  (`PATCH /v1/principals/:id/context`).
  """
  @spec update_context(server(), String.t(), map()) :: {:ok, Principal.t()} | {:error, Error.t()}
  def update_context(server, principal_id, context)
      when is_binary(principal_id) and is_map(context) do
    cfg = get_config(server)
    path = "/v1/principals/#{principal_id}/context"
    body = %{context_json: Jason.encode!(context)}

    case api_request(cfg, :patch, path, body: body) do
      {:ok, %{data: data}} when is_map(data) -> {:ok, Principal.from_map(data)}
      {:ok, _} -> {:error, Error.new(502, "invalid_response", "Invalid principal response")}
      {:error, err} -> {:error, err}
    end
  end

  @doc """
  Fetches status, merge pointer, and metadata for a principal (`GET /v1/principals/:id`).
  """
  @spec get_principal(server(), String.t()) :: {:ok, Principal.t()} | {:error, Error.t()}
  def get_principal(server, principal_id) when is_binary(principal_id) do
    cfg = get_config(server)

    case api_request(cfg, :get, "/v1/principals/#{principal_id}") do
      {:ok, %{data: data}} when is_map(data) -> {:ok, Principal.from_map(data)}
      {:ok, _} -> {:error, Error.new(502, "invalid_response", "Invalid principal response")}
      {:error, err} -> {:error, err}
    end
  end

  @doc """
  Revokes a principal and all of its active refresh-token families
  (`POST /v1/principals/:id/revoke`).
  """
  @spec revoke_principal(server(), String.t()) :: :ok | {:error, Error.t()}
  def revoke_principal(server, principal_id) when is_binary(principal_id) do
    cfg = get_config(server)

    case api_request(cfg, :post, "/v1/principals/#{principal_id}/revoke") do
      {:ok, _} -> :ok
      {:error, err} -> {:error, err}
    end
  end

  @doc """
  Resolves a `(provider, user_id)` pair to its canonical AnonSession `principal_id`
  (`POST /v1/principals/resolve`).
  """
  @spec resolve_provider_user(server(), String.t(), String.t()) ::
          {:ok, map()} | {:error, Error.t()}
  def resolve_provider_user(server, provider, user_id)
      when is_binary(provider) and is_binary(user_id) do
    cfg = get_config(server)
    body = %{provider: provider, provider_user_id: user_id}

    case api_request(cfg, :post, "/v1/principals/resolve", body: body) do
      {:ok, %{data: data}} when is_map(data) ->
        {:ok,
         %{
           found: Map.get(data, "found") == true,
           principal_id: Map.get(data, "principal_id"),
           external_id_synced: Map.get(data, "external_id_synced") == true
         }}

      {:ok, _} ->
        {:error, Error.new(502, "invalid_response", "Invalid resolve response")}

      {:error, err} ->
        {:error, err}
    end
  end

  @doc """
  Starts a Flow A redirect claim intent (`POST /v1/claims/redirect`).

  Extracts only `as_refresh` from incoming `:headers` (or `:conn`) into JSON body
  `refresh_token` and never forwards arbitrary `Cookie` headers upstream.

  ## Options

  - `:headers` — Incoming HTTP request headers or `Plug.Conn`-compatible map.
  - `:refresh_token` — Explicit opaque refresh token override.
  """
  @spec start_redirect_claim(server(), keyword() | map()) :: {:ok, map()} | {:error, Error.t()}
  def start_redirect_claim(server, opts \\ []) do
    cfg = get_config(server)
    explicit_rt = fetch_opt(opts, :refresh_token, nil)
    headers = extract_opts_headers(opts)

    refresh_token =
      if is_binary(explicit_rt) and explicit_rt != "" do
        explicit_rt
      else
        Http.extract_cookie(headers, "as_refresh")
      end

    body = maybe_put(%{}, :refresh_token, refresh_token)

    case api_request(cfg, :post, "/v1/claims/redirect", body: body) do
      {:ok, %{data: data}} when is_map(data) ->
        {:ok, data}

      {:ok, _} ->
        {:error, Error.new(502, "invalid_response", "Invalid redirect claim response")}

      {:error, err} ->
        {:error, err}
    end
  end

  @doc """
  Creates a Flow D long-lived deferred claim token (`POST /v1/claims/deferred`).

  ## Options

  - `:ttl_seconds` — Optional custom token lifetime in seconds.
  - `:expected_email` — Optional expected email enforced on redemption.
  """
  @spec create_deferred_claim(server(), String.t(), keyword() | map()) ::
          {:ok, map()} | {:error, Error.t()}
  def create_deferred_claim(server, principal_id, opts \\ []) when is_binary(principal_id) do
    cfg = get_config(server)
    ttl_seconds = fetch_opt(opts, :ttl_seconds, nil)
    expected_email = fetch_opt(opts, :expected_email, nil)
    ttl = if is_integer(ttl_seconds) and ttl_seconds > 0, do: ttl_seconds, else: nil

    body =
      %{principal_id: principal_id}
      |> maybe_put(:ttl_seconds, ttl)
      |> maybe_put(:expected_email, non_empty_or_nil(expected_email))

    case api_request(cfg, :post, "/v1/claims/deferred", body: body) do
      {:ok, %{data: data}} when is_map(data) ->
        {:ok, data}

      {:ok, _} ->
        {:error, Error.new(502, "invalid_response", "Invalid deferred claim response")}

      {:error, err} ->
        {:error, err}
    end
  end

  @doc """
  Atomically claims an anonymous principal across all four claim modes
  (`POST /v1/claims/complete`):

  - Pass `:state` for Flow A (`"redirect"`).
  - Pass `:claim_code` for Flow C (`"handoff"`).
  - Pass `:deferred_token` for Flow D (`"deferred"`).
  - Omit all three for Flow B (`"embedded"`).

  Extracts only `as_refresh` from `:headers` into JSON `refresh_token` and never
  forwards arbitrary `Cookie` headers upstream. Only forwards `:email` as
  `verified_email` when `AnonSession.Policy.can_send_verified_email?/2` is true.
  """
  @spec claim(server(), keyword() | map()) :: {:ok, ClaimResult.t()} | {:error, term()}
  def claim(server, opts) do
    cfg = get_config(server)
    provider = fetch_opt(opts, :provider, nil)
    user_id = fetch_opt(opts, :user_id, nil)
    external_id = fetch_opt(opts, :external_id, nil)
    email = fetch_opt(opts, :email, nil)
    email_verified = fetch_opt(opts, :email_verified, false)
    state = non_empty_or_nil(fetch_opt(opts, :state, nil))
    claim_code = non_empty_or_nil(fetch_opt(opts, :claim_code, nil))
    deferred_token = non_empty_or_nil(fetch_opt(opts, :deferred_token, nil))
    skip_email_check = fetch_opt(opts, :skip_email_check, false) == true
    explicit_rt = non_empty_or_nil(fetch_opt(opts, :refresh_token, nil))
    headers = extract_opts_headers(opts)

    refresh_token = explicit_rt || Http.extract_cookie(headers, "as_refresh")
    provider_had_external_id = Policy.canonical_principal_id?(external_id)

    base = %{
      provider: provider,
      provider_user_id: user_id,
      provider_had_external_id: provider_had_external_id
    }

    body =
      cond do
        state != nil ->
          base
          |> Map.put(:mode, "redirect")
          |> Map.put(:state, state)
          |> maybe_put(:refresh_token, refresh_token)

        claim_code != nil ->
          base
          |> Map.put(:mode, "handoff")
          |> Map.put(:claim_code, claim_code)

        deferred_token != nil ->
          verified_email =
            if Policy.can_send_verified_email?(email, email_verified), do: email, else: nil

          base
          |> Map.put(:mode, "deferred")
          |> Map.put(:deferred_token, deferred_token)
          |> Map.put(:skip_email_check, skip_email_check)
          |> maybe_put(:verified_email, verified_email)

        true ->
          base
          |> Map.put(:mode, "embedded")
          |> maybe_put(:refresh_token, refresh_token)
      end

    with {:ok, %{data: outcome, headers: resp_headers}} when is_map(outcome) <-
           api_request(cfg, :post, "/v1/claims/complete", body: body),
         result = build_claim_result(outcome, resp_headers),
         :ok <- cache_resolved_link(server, provider, user_id, result.principal_id),
         :ok <- maybe_run_claim_hooks(cfg, result) do
      {:ok, result}
    else
      {:ok, _} -> {:error, Error.new(502, "invalid_response", "Invalid claim response")}
      {:error, reason} -> {:error, reason}
    end
  end

  @doc """
  Verifies an incoming webhook request using the server's configured `:webhook_secret`
  (or an explicit `:secret` override in `opts`).
  """
  @spec verify_webhook(server(), Http.headers_input() | map(), binary(), keyword()) ::
          {:ok, WebhookEvent.t()} | {:error, Error.t()}
  def verify_webhook(server, headers_or_conn, raw_body, opts \\ []) do
    cfg = get_config(server)
    secret = Keyword.get(opts, :secret) || cfg.webhook_secret

    if is_binary(secret) and secret != "" do
      Webhook.verify_request(unwrap_headers(headers_or_conn), raw_body, secret, opts)
    else
      {:error,
       Error.new(
         500,
         "missing_webhook_secret",
         "Set :webhook_secret in AnonSession.Server or pass :secret"
       )}
    end
  end

  @doc """
  Verifies an incoming webhook request and dispatches it to typed callbacks
  (`:on_promoted`, `:on_merged`, `:on_expired`, `:on_event`).
  """
  @spec handle_webhook(
          server(),
          Http.headers_input() | map(),
          binary(),
          Webhook.handlers(),
          keyword()
        ) :: {:ok, WebhookEvent.t()} | {:error, term()}
  def handle_webhook(server, headers_or_conn, raw_body, handlers, opts \\ []) do
    cfg = get_config(server)
    secret = Keyword.get(opts, :secret) || cfg.webhook_secret

    if is_binary(secret) and secret != "" do
      Webhook.handle_webhook(unwrap_headers(headers_or_conn), raw_body, secret, handlers, opts)
    else
      {:error,
       Error.new(
         500,
         "missing_webhook_secret",
         "Set :webhook_secret in AnonSession.Server or pass :secret"
       )}
    end
  end

  # GenServer callbacks

  @impl true
  def init(opts) do
    project_id = Keyword.fetch!(opts, :project_id)
    secret_key = Keyword.fetch!(opts, :secret_key)
    base_url = Http.normalize_base_url(Keyword.get(opts, :base_url))
    default_issuer = "#{base_url}/v1/projects/#{project_id}"
    expected_issuer = Keyword.get(opts, :expected_issuer) || default_issuer
    http_client = Keyword.get(opts, :http_client, &Http.default_http_client/1)
    extra_jwks_opts = Keyword.get(opts, :jwks_opts, [])

    base_jwks_opts = [
      jwks_url: "#{base_url}/v1/projects/#{project_id}/.well-known/jwks.json",
      expected_issuer: expected_issuer,
      expected_audience: project_id,
      http_client: http_client,
      verify_algorithm: Keyword.get(opts, :verify_algorithm)
    ]

    jwks_opts = Keyword.merge(extra_jwks_opts, base_jwks_opts)

    with {:ok, jwks_pid} <- JwksVerifier.start_link(jwks_opts) do
      state = %{
        config: %{
          base_url: base_url,
          project_id: project_id,
          secret_key: secret_key,
          webhook_secret: Keyword.get(opts, :webhook_secret),
          on_promote: Keyword.get(opts, :on_promote),
          on_merge: Keyword.get(opts, :on_merge),
          run_hooks_on_replay: Keyword.get(opts, :run_hooks_on_replay, true),
          http_client: http_client,
          jwks_pid: jwks_pid
        },
        link_cache_ttl_ms: Keyword.get(opts, :link_cache_ttl_ms, @default_link_cache_ttl_ms),
        link_cache: %{}
      }

      {:ok, state}
    end
  end

  @impl true
  def handle_call(:get_config, _from, state) do
    {:reply, state.config, state}
  end

  def handle_call({:lookup_link, key}, _from, state) do
    now = System.monotonic_time(:millisecond)

    reply =
      case Map.get(state.link_cache, key) do
        %{principal_id: prn, cached_at_ms: at} when now - at < state.link_cache_ttl_ms ->
          {:fresh, prn}

        %{principal_id: prn} ->
          {:stale, prn}

        nil ->
          :miss
      end

    {:reply, reply, state}
  end

  def handle_call({:put_link, key, principal_id}, _from, state) do
    entry = %{principal_id: principal_id, cached_at_ms: System.monotonic_time(:millisecond)}
    {:reply, :ok, %{state | link_cache: Map.put(state.link_cache, key, entry)}}
  end

  # Internal helpers

  defp get_config(server), do: GenServer.call(server, :get_config)

  defp api_request(cfg, method, path, opts \\ []) do
    req_opts = Keyword.put(opts, :http_client, cfg.http_client)
    Http.request(cfg.base_url, cfg.secret_key, method, path, req_opts)
  end

  defp cache_resolved_link(server, provider, user_id, principal_id)
       when is_binary(provider) and is_binary(user_id) and is_binary(principal_id) do
    GenServer.call(server, {:put_link, "#{provider}:#{user_id}", principal_id})
  end

  defp cache_resolved_link(_server, _provider, _user_id, _principal_id), do: :ok

  defp resolve_canonical_principal_id(server, provider, user_id) do
    key = "#{provider}:#{user_id}"

    case GenServer.call(server, {:lookup_link, key}) do
      {:fresh, prn} ->
        {:ok, prn}

      cache_state ->
        case resolve_provider_user(server, provider, user_id) do
          {:ok, %{found: true, principal_id: prn}} when is_binary(prn) and prn != "" ->
            :ok = GenServer.call(server, {:put_link, key, prn})
            {:ok, prn}

          {:ok, _} ->
            {:ok, nil}

          {:error, err} ->
            case cache_state do
              {:stale, stale_prn} -> {:ok, stale_prn}
              :miss -> {:error, err}
            end
        end
    end
  end

  defp build_claim_result(outcome, resp_headers) do
    context_json = Map.get(outcome, "context_json")
    merged_from = non_empty_or_nil(Map.get(outcome, "merged_from_principal_id"))

    %ClaimResult{
      outcome: Map.get(outcome, "outcome"),
      principal_id: Map.get(outcome, "principal_id"),
      merged_from_principal_id: merged_from,
      provider: Map.get(outcome, "provider"),
      user_id: Map.get(outcome, "provider_user_id"),
      context: Http.parse_context_json(context_json),
      should_write_external_id: Map.get(outcome, "should_write_external_id") == true,
      idempotent_replay: Map.get(outcome, "idempotent_replay") == true,
      clear_cookie_header: Http.get_header(resp_headers, "set-cookie"),
      raw: outcome
    }
  end

  defp maybe_run_claim_hooks(cfg, %ClaimResult{} = result) do
    should_run = not result.idempotent_replay or cfg.run_hooks_on_replay

    if should_run do
      case {result.outcome, result.merged_from_principal_id} do
        {"promoted", _} when is_function(cfg.on_promote, 1) ->
          event = %{
            principal_id: result.principal_id,
            provider: result.provider,
            user_id: result.user_id,
            context: result.context,
            should_write_external_id: result.should_write_external_id,
            outcome: result.raw
          }

          invoke_hook(cfg.on_promote, event)

        {"merged", from_id} when is_binary(from_id) and is_function(cfg.on_merge, 1) ->
          event = %{
            from_principal_id: from_id,
            to_principal_id: result.principal_id,
            provider: result.provider,
            user_id: result.user_id,
            context: result.context,
            outcome: result.raw
          }

          invoke_hook(cfg.on_merge, event)

        _ ->
          :ok
      end
    else
      :ok
    end
  end

  defp invoke_hook(fun, event) do
    case fun.(event) do
      {:error, reason} -> {:error, reason}
      _ -> :ok
    end
  end

  defp unwrap_headers(%{req_headers: headers}), do: headers
  defp unwrap_headers(headers), do: headers

  defp extract_opts_headers(opts) do
    cond do
      is_map(opts) and Map.has_key?(opts, :req_headers) ->
        Map.get(opts, :req_headers)

      true ->
        headers = fetch_opt(opts, :headers, nil) || fetch_opt(opts, :conn, nil)
        unwrap_headers(headers)
    end
  end

  defp fetch_opt(opts, key, default) when is_list(opts), do: Keyword.get(opts, key, default)

  defp fetch_opt(opts, key, default) when is_map(opts) do
    case Map.fetch(opts, key) do
      {:ok, val} -> val
      :error -> Map.get(opts, Atom.to_string(key), default)
    end
  end

  defp fetch_field(map, key) do
    case Map.fetch(map, key) do
      {:ok, val} -> val
      :error -> Map.get(map, Atom.to_string(key))
    end
  end

  defp maybe_put(map, _key, nil), do: map
  defp maybe_put(map, key, val), do: Map.put(map, key, val)

  defp non_empty_or_nil(val) when is_binary(val) and val != "", do: val
  defp non_empty_or_nil(_), do: nil

  defp normalize_session_type(nil), do: nil
  defp normalize_session_type(""), do: nil
  defp normalize_session_type(val) when is_atom(val), do: Atom.to_string(val)
  defp normalize_session_type(val) when is_binary(val), do: val
end
