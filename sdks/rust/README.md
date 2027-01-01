# AnonSession Rust SDK

**Non-invasive anonymous sessions and progressive account upgrades for Rust backends, CLIs, and AI agents.**
Works standalone or alongside WorkOS, Clerk, Auth0, Keycloak, OIDC, Axum, Actix, or custom auth.
Verifies anonymous JWTs locally with zero network hops across `ES256`, `RS256`, and pure-Rust Post-Quantum FIPS 204 `ML-DSA-44` / `ML-DSA-65` (no OpenSSL system library required).

## Install

Requires Rust 1.88+.

```toml
[dependencies]
anonsession = "0.3.2"
```

## Server quickstart (Axum / `http::HeaderMap`)

Your backend verifies the sign-in with WorkOS, Clerk, Auth0 or any OIDC provider, as it does today. AnonSession only needs the provider name and user ID. `base_url` defaults to `https://api.anonsession.com`.

```rust
use anonsession::{
    AnonSessionServer, AnonSessionServerOptions, AuthenticatedUserInput,
};

let mut opts = AnonSessionServerOptions::new(
    std::env::var("ANONSESSION_PROJECT_ID")?,
    std::env::var("ANONSESSION_SECRET_KEY")?,
);
opts.webhook_secret = std::env::var("ANONSESSION_WEBHOOK_SECRET").ok();

let anon = AnonSessionServer::new(opts);

// Guests only: verified locally with cached keys
if let Some(guest) = anon.verify_request(&headers).await {
    println!("Guest principal: {}", guest.principal_id);
}

// Guests and signed-in users: one principal ID for both
let signed_in = user.as_ref().map(|user| AuthenticatedUserInput {
    provider: "workos".into(), // or "clerk", "auth0", or any stable name
    user_id: user.id.clone(),
    external_id: user.external_id.clone(), // optional, skips a lookup. Read the warning below.
    email: Some(user.email.clone()),
    email_verified: user.email_verified,
    org_id: None,
});
let actor = anon.resolve(&headers, signed_in.as_ref()).await?;
```

> [!WARNING]
> **`external_id` must come from an immutable, server-controlled store or claim.** `resolve` trusts a `prn_...` value as the user's identity without checking it. Use your own database or a provider field that only your backend can write. Never use a user-editable attribute, such as Clerk `unsafeMetadata` or Auth0 `user_metadata`, or anything from the request. A user who can edit it can take over another user's data. If unsure, pass `None` and `resolve` looks the user up.

## Claim a guest after sign-in

Move the guest's rows in `on_merge` and return any error, so `claim` reports it:

```rust
use std::sync::Arc;
use anonsession::{AnonSessionError, ClaimOptions};

// Before AnonSessionServer::new(opts). on_promote is also available.
opts.on_merge = Some(Arc::new(move |ev| {
    let db = db.clone();
    Box::pin(async move {
        db.migrate_owner(&ev.from_principal_id, &ev.to_principal_id)
            .await
            .map_err(|err| AnonSessionError::new(500, "migrate_failed", err.to_string()))
    })
}));

// In your post-login callback
let claim = anon
    .claim(
        Some(&headers),
        ClaimOptions {
            provider: "workos".into(),
            user_id: user.id,
            email: Some(user.email),
            email_verified: user.email_verified,
            state: Some(oauth_state), // or claim_code / deferred_token / omit for embedded flow
            ..Default::default()
        },
    )
    .await?;
// Forward claim.clear_cookie_header as Set-Cookie when it is present.
```

A **promoted** guest keeps its ID, so no rows move. A **merged** guest joined an account that already had one.

If the hook or your process fails after the claim, you can recover in two ways:

- **Handle the [webhooks](#webhooks).** This works for every flow. AnonSession sends `principal.promoted` and `principal.merged`, and tries up to 10 times over about 4 hours until you return 2xx.
- **Repeat the claim.** For `claim_code` and `deferred_token`, the same call for the same user replays the outcome (`idempotent_replay`) and runs the hook again. Do not rely on this for the other flows. A claim revokes the guest's refresh token, so repeating an embedded claim returns 401 `invalid_anon_session`, and a redirect claim can be repeated only for a short time.

The hook and the webhook can both run for one claim, so make `migrate_owner` idempotent, for example `UPDATE drafts SET owner_id = $2 WHERE owner_id = $1`.

### Confirm claim codes first

Someone could send a person a code for the wrong guest session. Look the code up and ask before you claim. `preview_handoff` does not use the code:

```rust
match anon.preview_handoff(&code).await {
    Ok(preview) => {
        // Show the work saved under preview.principal_id and the account it will join.
        // Call claim with claim_code only after the person confirms.
        println!("Claim the work saved by {}?", preview.principal_id);
    }
    // 404 claim_code_not_found, 409 expired or already used, 429 too many attempts
    Err(err) => println!("{} {}", err.status, err.code),
}
```

Each code allows 20 attempts per minute (burst of 10), counting previews and claims together. All codes share a higher limit per project and server IP. Limit attempts per signed-in user in your app too.

### Bind a code to one person

If you know who should claim the work, start the handoff with their email:

```rust
let handoff = client
    .start_handoff_with_options(StartHandoffOptions {
        expected_email: Some("ada@example.com".into()),
    })
    .await?;
```

The match ignores case. For claims started this way, pass the signed-in user's `email` and `email_verified` to `claim`. A missing, unverified or different email returns 403 `email_mismatch` and leaves the code unused.

### Guest tokens outlive the claim

A guest token issued before the claim stays valid until it expires (10 minutes by default). After a promotion, its principal ID is also the account's ID. Check the kind of session, never a matching `principal_id`:

```rust
use anonsession::AppSession;

let Some(AppSession::Authenticated(account)) = actor else {
    return Err(StatusCode::UNAUTHORIZED); // no session, or only a guest token
};
```

To block a claimed guest's old token at once, check that `get_principal` still returns `PrincipalStatus::Active` before guest writes.

## Export your data

`export_principals` pages through every principal and the provider users linked to it. Use it for backups or to leave AnonSession:

```rust
use anonsession::ExportPrincipalsOptions;

let mut opts = ExportPrincipalsOptions {
    limit: Some(500),
    ..Default::default() // state: Some(PrincipalExportFilter::Claimed) to filter
};
loop {
    let page = anon.export_principals(opts.clone()).await?;
    for principal in &page.principals {
        // principal.identities links provider users to principal.id.
        // principal.context is the JSON context your server attached.
        // principal.merged_into_id is the surviving principal of a merged guest.
        save(principal)?;
    }
    if !page.has_more {
        break;
    }
    opts.cursor = page.next_cursor;
}
```

## Delete a person's data

`delete_principal` permanently deletes a principal with its sessions, claim codes and provider links, plus any guests merged into it. Use it for erasure requests such as GDPR, and delete your own rows too:

```rust
anon.delete_principal(&principal_id).await?; // 404 principal_not_found if it is already gone
```

Access tokens already issued stay valid until they expire. Cached provider lookups on other servers can resolve the user to the deleted principal for up to one minute. That one-minute bound applies only to provider-link cache entries: you must also stop supplying the deleted principal through `AuthenticatedUserInput::external_id`, provider metadata, application mappings, or existing authentication claims, because a trusted canonical `external_id` bypasses provider lookup.

## Caching options

Set these fields on `AnonSessionServerOptions`:

| Field | Default | Controls |
| :--- | :--- | :--- |
| `jwks_cache_ttl` | 5 minutes | How long signing keys are used before a new fetch |
| `jwks_stale_if_error` | 1 hour | Maximum age of cached keys during an outage, counted from the last successful fetch. Keep it above `jwks_cache_ttl` |
| `clock_skew` | 30 seconds | Leeway for token expiry |
| `resolve_not_found_cache_ttl` | 5 seconds | How long `resolve` remembers that a user has no linked guest. `Duration::ZERO` turns it off |

Call `anon.refresh_jwks().await?` to load the keys at startup or after a key rotation.

Linked users are remembered for one minute. After that, `resolve` returns an error if the lookup fails, so it never keeps using an old link.

`claim` clears the not-found entry on the server that ran it. With several instances, the others can treat the user as unlinked until the TTL passes. Shorten or disable it if you write rows under `actor.principal_id()` right after a claim.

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

Verify signed `X-AnonSession-Signature` webhooks and match on `AnonSessionWebhookEvent`. Return a non-2xx status when your own work fails, so AnonSession delivers the event again:

```rust
use anonsession::AnonSessionWebhookEvent;

match anon.verify_webhook(&headers, &raw_body, None)? {
    AnonSessionWebhookEvent::Promoted(ev) => {
        db.mark_claimed(&ev.principal_id, &ev.user_id).await?;
    }
    AnonSessionWebhookEvent::Merged(ev) => {
        db.migrate_owner(&ev.merged_from_principal_id, &ev.principal_id).await?;
    }
    AnonSessionWebhookEvent::Expired(ev) => {
        db.delete_expired_drafts(&ev.principal_ids).await?;
    }
}
```

## Development

```sh
cargo fmt --check
cargo clippy --all-targets -- -D warnings
RUSTDOCFLAGS="-D warnings" cargo doc --no-deps
cargo test
```

## License

MIT — see [LICENSE](LICENSE).
