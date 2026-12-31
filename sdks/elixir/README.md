# AnonSession Elixir SDK

**Non-invasive anonymous sessions and progressive account upgrades for Elixir, Phoenix, Plug, workers, and autonomous agents.**
Verifies anonymous JWTs locally with zero network hops across `ES256`, `RS256`, and RFC 9964 Post-Quantum `ML-DSA-44` / `ML-DSA-65`.

## Installation

Requires Elixir 1.15+ (OTP 25+ recommended). Add `anonsession` to your dependencies in `mix.exs`:

```elixir
def deps do
  [
    {:anonsession, "~> 0.3.2"}
  ]
end
```

## Server Quickstart (Phoenix / Plug)

Supervise `AnonSession.Server` in your application supervision tree (`base_url` defaults to `"https://api.anonsession.com"`):

```elixir
children = [
  {AnonSession.Server,
   name: MyApp.AnonSession,
   project_id: System.fetch_env!("ANONSESSION_PROJECT_ID"),
   secret_key: System.fetch_env!("ANONSESSION_SECRET_KEY"),
   webhook_secret: System.get_env("ANONSESSION_WEBHOOK_SECRET")}
]
```

### Verify Anonymous Requests Locally (Zero Network Hops)

`AnonSession.Server.verify_headers/2` and `AnonSession.Server.resolve/3` accept either raw header lists (`[{name, value}]`) or `Plug.Conn` structs directly:

```elixir
def vote(conn, _params) do
  case AnonSession.Server.verify_headers(MyApp.AnonSession, conn) do
    %AnonSession.VerifiedSession{principal_id: principal_id} ->
      # Stable prn_... owner key for your database rows
      json(conn, %{principal_id: principal_id})

    nil ->
      send_resp(conn, 401, "Unauthorized")
  end
end
```

### Pair With Any Existing Auth Provider

```elixir
# 1. Resolve one canonical principal ID across anonymous and authenticated traffic
{:ok, actor} =
  AnonSession.Server.resolve(MyApp.AnonSession, conn, %{
    provider: "workos",
    user_id: user.id,
    external_id: user.external_id, # skips /v1/principals/resolve when prefixed with prn_
    email: user.email,
    email_verified: user.email_verified
  })

# 2. Inside your post-login callback or signup controller, claim the guest session
{:ok, claim} =
  AnonSession.Server.claim(MyApp.AnonSession,
    headers: conn.req_headers,
    provider: "workos",
    user_id: user.id,
    email: user.email,
    email_verified: user.email_verified,
    state: oauth_state # or claim_code / deferred_token / omit for embedded flow
  )

if claim.outcome == "merged" do
  MyApp.Repo.migrate_owner(claim.merged_from_principal_id, claim.principal_id)
end
```

## Client & Autonomous Agents

`AnonSession.Client` is a GenServer that coalesces concurrent `ensure_session/1` calls, preserves identities across transient `5xx`/`429`/network failures, automatically solves SHA-256 Proof-of-Work challenges, and supports PKCE human claim handoffs:

```elixir
{:ok, client} =
  AnonSession.Client.start_link(
    publishable_key: System.fetch_env!("ANONSESSION_PK")
  )

{:ok, session} = AnonSession.Client.ensure_session(client)

# Hand off claiming to a human in a browser tab
{:ok, handoff} = AnonSession.Client.start_handoff(client)
IO.puts("Claim at https://yourapp.com/claim?code=#{handoff.claim_code}")
{:ok, outcome} = AnonSession.Client.wait_for_handoff(client, handoff)
```

## Webhooks

Verify signed `X-AnonSession-Signature` webhooks with constant-time HMAC-SHA256:

```elixir
{:ok, event} =
  AnonSession.Server.handle_webhook(
    MyApp.AnonSession,
    conn,
    raw_body,
    on_promoted: fn ev -> IO.inspect(ev.principal_id) end,
    on_merged: fn ev -> MyApp.Repo.migrate_owner(ev.merged_from_principal_id, ev.principal_id) end,
    on_expired: fn ev -> MyApp.Repo.delete_expired(ev.principal_ids) end
  )
```

## Post-Quantum Verification (`ML-DSA-44` / `ML-DSA-65`)

`AnonSession.JwksVerifier` validates RFC 9964 `kty: "AKP"` keys (1312-byte `ML-DSA-44` and 1952-byte `ML-DSA-65` public keys). On OTP runtimes without native ML-DSA in `:crypto`, pass a `:verify_algorithm` callback to `AnonSession.JwksVerifier` or `AnonSession.Server` (returning `:default` for standard `ES256`/`RS256` keys).

## Development

```sh
mix deps.get
mix format --check-formatted
mix compile --warnings-as-errors
mix docs
mix test
```

## License

MIT — see [LICENSE](LICENSE).
