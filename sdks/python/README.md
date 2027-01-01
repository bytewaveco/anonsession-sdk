# AnonSession Python SDK

**Non-invasive anonymous sessions and progressive account upgrades for Python backends, CLIs, and AI agents.**
Keep `workos`, `clerk-backend-api`, Auth0, Supabase, Firebase Admin, FastAPI, Django, Flask, or zero auth at all.
AnonSession gives human visitors and autonomous AI agents a stable `prn_...` identity in one request,
verifies it locally with zero network hops (`ES256`, `RS256`, and Post-Quantum `ML-DSA-44` / `ML-DSA-65`),
and atomically promotes or merges it when they sign in.

## Install

Requires Python 3.10+. Native Post-Quantum `ML-DSA-44` / `ML-DSA-65` verification works out of the box with `cryptography` built against OpenSSL 3.5+.

```sh
pip install anonsession
```

## Server quickstart (FastAPI / async)

`base_url` defaults to `https://api.anonsession.com`. Use `create_anon_session` for synchronous apps (Django, Flask) or `create_async_anon_session` for async frameworks (FastAPI, Starlette, Litestar).

```python
import os
from fastapi import FastAPI, HTTPException, Request
from anonsession import AuthenticatedUserInput, create_async_anon_session

anon = create_async_anon_session(
    project_id=os.environ["ANONSESSION_PROJECT_ID"],
    secret_key=os.environ["ANONSESSION_SECRET_KEY"],
    webhook_secret=os.environ.get("ANONSESSION_WEBHOOK_SECRET"),
)

app = FastAPI()


@app.post("/api/votes")
async def cast_vote(request: Request):
    # Works standalone with no auth provider at all
    guest = await anon.verify_request(request.headers)
    if guest is None:
        raise HTTPException(status_code=401, detail="Unauthorized")
    return {"owner_id": guest.principal_id}
```

### Plug into WorkOS, Clerk, Auth0, or custom auth

Your backend verifies the sign-in with your provider. `resolve` then gives you one principal ID for guests and signed-in users:

```python
actor = await anon.resolve(
    request.headers,
    AuthenticatedUserInput(
        provider="workos",
        user_id=user.id,
        external_id=user.external_id,  # optional, skips a lookup. Read the warning below.
        email=user.email,
        email_verified=user.email_verified,
    )
    if user
    else None,
)
```

> [!WARNING]
> **`external_id` must come from an immutable, server-controlled store or claim.** `resolve` trusts a `prn_...` value as the user's identity without checking it. Use your own database or a provider field that only your backend can write. Never use a user-editable attribute, such as Clerk `unsafeMetadata` or Auth0 `user_metadata`, or anything from the request. A user who can edit it can take over another user's data. If unsure, leave it out and `resolve` looks the user up.

## Claim a guest after sign-in

Move the guest's rows in `on_merge` and let any error propagate, so `claim` reports it:

```python
from anonsession import MergeHookEvent


async def move_rows(ev: MergeHookEvent) -> None:
    await db.migrate_owner(ev.from_principal_id, ev.to_principal_id)


anon = create_async_anon_session(
    project_id=os.environ["ANONSESSION_PROJECT_ID"],
    secret_key=os.environ["ANONSESSION_SECRET_KEY"],
    webhook_secret=os.environ.get("ANONSESSION_WEBHOOK_SECRET"),
    on_merge=move_rows,  # on_promote is also available
)

# In your post-login callback. Do not swallow exceptions here.
claim = await anon.claim(
    request.headers,
    provider="workos",
    user_id=user.id,
    email=user.email,
    email_verified=user.email_verified,
    state=state,  # or claim_code / deferred_token / omit for embedded flow
)
if claim.clear_cookie_header:
    response.headers.append("set-cookie", claim.clear_cookie_header)
```

A **promoted** guest keeps its ID, so no rows move. A **merged** guest joined an account that already had one.

If the hook or your process fails after the claim, you can recover in two ways:

- **Handle the [webhooks](#webhooks).** This works for every flow. AnonSession sends `principal.promoted` and `principal.merged`, and tries up to 10 times over about 4 hours until you return 2xx.
- **Repeat the claim.** For `claim_code` and `deferred_token`, the same call for the same user replays the outcome (`idempotent_replay`) and runs the hook again. Do not rely on this for the other flows. A claim revokes the guest's refresh token, so repeating an embedded claim returns 401 `invalid_anon_session`, and a redirect claim can be repeated only for a short time.

The hook and the webhook can both run for one claim, so make `migrate_owner` idempotent, for example `UPDATE drafts SET owner_id = :to WHERE owner_id = :from`.

### Confirm claim codes first

Someone could send a person a code for the wrong guest session. Look the code up and ask before you claim. `preview_handoff` does not use the code:

```python
from anonsession import AnonSessionError

try:
    preview = await anon.preview_handoff(code)
except AnonSessionError as err:
    # 404 claim_code_not_found, 409 expired or already used, 429 too many attempts
    raise HTTPException(err.status, err.code) from err

# Show the work saved under preview.principal_id and the account it will join.
# Call claim(claim_code=code, ...) only after the person confirms.
```

Each code allows 20 attempts per minute (burst of 10), counting previews and claims together. All codes share a higher limit per project and server IP. Limit attempts per signed-in user in your app too.

### Bind a code to one person

If you know who should claim the work, start the handoff with their email:

```python
handoff = await client.start_handoff(expected_email="ada@example.com")
```

The match ignores case. For claims started this way, pass the signed-in user's `email` and `email_verified` to `claim`. A missing, unverified or different email returns 403 `email_mismatch` and leaves the code unused.

### Guest tokens outlive the claim

A guest token issued before the claim stays valid until it expires (10 minutes by default). After a promotion, its principal ID is also the account's ID. Check the kind of session, never a matching `principal_id`:

```python
if actor is None or actor.is_anonymous:  # same as actor.kind != "authenticated"
    raise HTTPException(401, "Sign in first")
```

To block a claimed guest's old token at once, check that `(await anon.get_principal(guest.principal_id)).status` is still `"active"` before guest writes.

## Export your data

`export_principals` pages through every principal and the provider users linked to it. Use it for backups or to leave AnonSession:

```python
cursor = None
while True:
    page = await anon.export_principals(limit=500, cursor=cursor)  # state="claimed" to filter
    for principal in page.principals:
        # principal.identities links provider users to principal.id.
        # principal.context is the JSON context your server attached.
        # principal.merged_into_id is the surviving principal of a merged guest.
        save(principal)
    if not page.has_more:
        break
    cursor = page.next_cursor
```

## Delete a person's data

`delete_principal` permanently deletes a principal with its sessions, claim codes and provider links, plus any guests merged into it. Use it for erasure requests such as GDPR, and delete your own rows too:

```python
await anon.delete_principal(principal_id)  # 404 principal_not_found if it is already gone
```

Access tokens already issued stay valid until they expire. Cached provider lookups on other servers can resolve the user to the deleted principal for up to one minute. That one-minute bound applies only to provider-link cache entries: you must also stop supplying the deleted principal through `external_id`, provider metadata, application mappings, or existing authentication claims, because a trusted canonical `external_id` bypasses provider lookup.

## Caching options

Pass these to `create_anon_session` or `create_async_anon_session`:

| Option | Default | Controls |
| :--- | :--- | :--- |
| `jwks_cache_ttl_ms` | `300_000` | How long signing keys are used before a new fetch |
| `jwks_stale_if_error_ms` | `3_600_000` | Maximum age of cached keys during an outage, counted from the last successful fetch. Keep it above `jwks_cache_ttl_ms` |
| `clock_skew_sec` | `30` | Leeway for token expiry |
| `resolve_not_found_cache_ttl_ms` | `5_000` | How long `resolve` remembers that a user has no linked guest. `0` turns it off |

Call `await anon.refresh_jwks()` to load the keys at startup or after a key rotation.

Linked users are remembered for one minute. After that, `resolve` returns an error if the lookup fails, so it never keeps using an old link.

`claim` clears the not-found entry in the process that ran it. With several workers, the others can treat the user as unlinked until the TTL passes. Shorten or disable it if you write rows under `actor.principal_id` right after a claim.

## Client and autonomous agents

Use `create_anon_session_client` (sync) or `create_async_anon_session_client` (async) in CLIs, workers, and AI agents. It coalesces concurrent refreshes, preserves visitor identities across transient `5xx` errors, and automatically solves SHA-256 Proof-of-Work challenges when `abuse_mode` is `pow` or `challenge`.

```python
from anonsession import create_async_anon_session_client

async with create_async_anon_session_client(
    publishable_key=os.environ["ANONSESSION_PK"],
) as client:
    session = await client.ensure_session()
    print("Acting as", session.principal_id)

    # Hand off claiming to a human in a browser tab
    handoff = await client.start_handoff()
    print(f"Claim at https://yourapp.com/claim?code={handoff.claim_code}")
    outcome = await client.wait_for_handoff(handoff)
```

## Webhooks

Every webhook delivery is signed with `X-AnonSession-Signature: t=<unix>,v1=<hmac_sha256_hex>`.

```python
@app.post("/webhooks/anonsession")
async def anonsession_webhook(request: Request):
    raw_body = await request.body()
    try:
        await anon.handle_webhook(
            request.headers,
            raw_body,
            on_promoted=lambda ev: db.mark_claimed(ev.principal_id, ev.user_id),
            on_merged=lambda ev: db.migrate_owner(ev.merged_from_principal_id, ev.principal_id),
            on_expired=lambda ev: db.delete_expired_drafts(ev.principal_ids),
        )
    except AnonSessionError as err:
        raise HTTPException(err.status, err.code) from err
    # Let handler errors become a 500. Any non-2xx status makes AnonSession deliver the event again.
    return {"ok": True}
```

## Development

```sh
python3 -m venv .venv
.venv/bin/pip install -e ".[dev]"
.venv/bin/ruff check src tests
.venv/bin/ruff format --check src tests
.venv/bin/mypy src
.venv/bin/pytest
```

## License

MIT — see [LICENSE](LICENSE).
