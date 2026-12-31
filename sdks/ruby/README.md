# AnonSession Ruby SDK

**Non-invasive anonymous sessions and progressive account upgrades for Ruby backends, Rails/Sinatra/Rack apps, CLIs, and AI agents.**

Keep Devise, Rodauth, OmniAuth, Clerk, WorkOS, Auth0, custom auth, or zero auth at all.
Verifies anonymous JWTs locally with zero network hops across `ES256`, `RS256`, and Post-Quantum FIPS 204 `ML-DSA-44` / `ML-DSA-65` (native on OpenSSL 3.5+ or via a pluggable `verify_algorithm` callback), with **zero runtime gem dependencies**.

## Installation

Requires Ruby 3.1+.

Add to your `Gemfile`:

```ruby
gem "anonsession", "~> 0.3.2"
```

Or install directly:

```sh
gem install anonsession
```

## Server Quickstart (Rails / Sinatra / Rack)

`base_url` defaults to `https://api.anonsession.com`. Keep secret keys (`sk_...`) and webhook secrets (`whsec_...`) strictly on the server.

```ruby
require "anonsession"

anon = AnonSession::Server.new(
  project_id: ENV.fetch("ANONSESSION_PROJECT_ID"),
  secret_key: ENV.fetch("ANONSESSION_SECRET_KEY"),
  webhook_secret: ENV["ANONSESSION_WEBHOOK_SECRET"]
)

# Standalone guest verification (zero network hops after JWKS cache fill)
guest = anon.verify_request(request)
if guest.nil?
  halt 401, "Unauthorized"
end

# Stable prn_... owner key for your database rows
owner_id = guest.principal_id
```

### Plug into WorkOS, Clerk, Devise, OmniAuth, or custom auth

```ruby
# 1. Resolve one canonical principal ID across anonymous and authenticated traffic
actor = anon.resolve(
  request,
  AnonSession::AuthenticatedUserInput.new(
    provider: "workos",
    user_id: current_user.id,
    external_id: current_user.external_id, # skips /v1/principals/resolve when prefixed with prn_
    email: current_user.email,
    email_verified: current_user.email_verified?
  )
)

# 2. Inside your post-login callback or signup route, claim the guest session
claim = anon.claim(
  request,
  provider: "workos",
  user_id: current_user.id,
  email: current_user.email,
  email_verified: current_user.email_verified?,
  state: params[:state] # or claim_code: / deferred_token: / omit for embedded flow
)

if claim.outcome == "merged"
  Draft.where(owner_id: claim.merged_from_principal_id).update_all(owner_id: claim.principal_id)
end
```

## Client and Autonomous Agents

```ruby
require "anonsession"

client = AnonSession::Client.new(
  publishable_key: ENV.fetch("ANONSESSION_PK")
)

session = client.ensure_session
puts "Anonymous principal: #{session.principal_id}"

# Hand off claiming to a human in a browser tab (PKCE SHA-256)
handoff = client.start_handoff
puts "Claim at https://yourapp.com/claim?code=#{handoff.claim_code}"
outcome = client.wait_for_handoff(handoff, interval_sec: 1.5, timeout_sec: 300)
```

## Webhooks

Verify signed `X-AnonSession-Signature` webhooks with constant-time HMAC-SHA256 and `±300s` replay protection:

```ruby
anon.handle_webhook(
  headers: request.headers,
  raw_body: request.raw_post,
  on_promoted: ->(ev) { puts "Promoted #{ev.principal_id} -> #{ev.user_id}" },
  on_merged: ->(ev) { Draft.where(owner_id: ev.merged_from_principal_id).update_all(owner_id: ev.principal_id) },
  on_expired: ->(ev) { Draft.where(owner_id: ev.principal_ids).delete_all }
)
```

## Post-Quantum Verification (`ML-DSA-44` / `ML-DSA-65`)

On Ruby builds linked against OpenSSL 3.5+, `ML-DSA-44` and `ML-DSA-65` RFC 9964 `kty: "AKP"` keys are verified natively. On older OpenSSL runtimes, pass a custom `verify_algorithm` callable to `AnonSession::Server.new` or `AnonSession::JwksVerifier.new`:

```ruby
verifier = AnonSession::JwksVerifier.new(
  jwks_url: "https://api.anonsession.com/v1/projects/prj_123/.well-known/jwks.json",
  expected_audience: "prj_123",
  verify_algorithm: ->(alg, jwk, signing_input, signature) {
    return MyPqcBackend.verify(alg, jwk.pub, signing_input, signature) if alg.start_with?("ML-DSA-")

    AnonSession::Jwks.verify_signature_with_key(alg, jwk, signing_input, signature)
  }
)
```

## Development

```sh
bundle install
bundle exec rake test
bundle exec rubocop
bundle exec yard doc
gem build anonsession.gemspec
```

## License

MIT — see [LICENSE](LICENSE).
