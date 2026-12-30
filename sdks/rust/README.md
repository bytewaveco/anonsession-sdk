# AnonSession Rust SDK

**Non-invasive anonymous sessions and progressive account upgrades for Rust backends, CLIs, and AI agents.**
Works standalone or alongside WorkOS, Clerk, Auth0, Keycloak, OIDC, Axum, Actix, or custom auth.
Verifies anonymous JWTs locally with zero network hops across `ES256`, `RS256`, and pure-Rust Post-Quantum FIPS 204 `ML-DSA-44` / `ML-DSA-65` (no OpenSSL system library required).

## Install

Requires Rust 1.85+.

```toml
[dependencies]
anonsession = "0.3.2"
```

## Server quickstart (Axum / `http::HeaderMap`)

`base_url` defaults to `https://api.anonsession.com`.

```rust
use anonsession::{
    AnonSessionServer, AnonSessionServerOptions, AuthenticatedUserInput, ClaimOptions,
};
use http::HeaderMap;

let mut opts = AnonSessionServerOptions::new(
    std::env::var("ANONSESSION_PROJECT_ID")?,
    std::env::var("ANONSESSION_SECRET_KEY")?,
);
opts.webhook_secret = std::env::var("ANONSESSION_WEBHOOK_SECRET").ok();

let anon = AnonSessionServer::new(opts);

// 1. Standalone guest verification (zero network hops after JWKS cache fill)
if let Some(guest) = anon.verify_request(&headers).await {
    println!("Guest principal: {}", guest.principal_id);
}

// 2. Pair with your existing auth user to get one canonical principal_id
let actor = anon
    .resolve(
        &headers,
        Some(&AuthenticatedUserInput {
            provider: "workos".into(),
            user_id: user.id.clone(),
            external_id: user.external_id.clone(),
            email: Some(user.email.clone()),
            email_verified: user.email_verified,
            org_id: None,
        }),
    )
    .await?;

// 3. Inside your post-login callback, atomically promote or merge the guest session
let claim = anon
    .claim(
        Some(&headers),
        ClaimOptions {
            provider: "workos".into(),
            user_id: user.id,
            email: Some(user.email),
            email_verified: user.email_verified,
            state: Some(oauth_state),
            ..Default::default()
        },
    )
    .await?;
```

## Client and autonomous agents

```rust
use anonsession::{
    AnonSessionClient, AnonSessionClientOptions, WaitForHandoffOptions,
};

let client = AnonSessionClient::new(AnonSessionClientOptions::new(
    std::env::var("ANONSESSION_PK")?,
));

let session = client.ensure_session().await?;
println!("Acting as {}", session.principal_id);

// Hand off claiming to a human in a browser tab
let handoff = client.start_handoff().await?;
println!("Claim at https://yourapp.com/claim?code={}", handoff.claim_code);
let outcome = client
    .wait_for_handoff(&handoff, WaitForHandoffOptions::default())
    .await?;
```

## Webhooks

Verify signed `X-AnonSession-Signature` webhooks and pattern-match directly on `AnonSessionWebhookEvent`:

```rust
use anonsession::AnonSessionWebhookEvent;

match anon.verify_webhook(&headers, &raw_body, None)? {
    AnonSessionWebhookEvent::Promoted(ev) => {
        println!("Promoted {}", ev.principal_id);
    }
    AnonSessionWebhookEvent::Merged(ev) => {
        // Re-parent DB rows from ev.merged_from_principal_id -> ev.principal_id
    }
    AnonSessionWebhookEvent::Expired(ev) => {
        // Clean up drafts for ev.principal_ids
    }
}
```

## Development

```sh
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
```

## License

MIT — see [LICENSE](LICENSE).
