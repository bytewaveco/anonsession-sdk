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

```python
# 1. Resolve one canonical principal_id across anonymous and authenticated traffic
actor = await anon.resolve(
    request.headers,
    AuthenticatedUserInput(
        provider="workos",
        user_id=user.id,
        external_id=user.external_id,
        email=user.email,
        email_verified=user.email_verified,
    )
    if user
    else None,
)

# 2. Inside your existing post-login callback or signup route, claim the guest session
claim = await anon.claim(
    request.headers,
    provider="workos",
    user_id=user.id,
    email=user.email,
    email_verified=user.email_verified,
    state=state,  # or claim_code / deferred_token / omit for embedded flow
)
if claim.outcome == "merged":
    await db.migrate_owner(claim.merged_from_principal_id, claim.principal_id)
```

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
    await anon.handle_webhook(
        request.headers,
        raw_body,
        on_promoted=lambda ev: print("Promoted", ev.principal_id),
        on_merged=lambda ev: db.migrate_owner(ev.merged_from_principal_id, ev.principal_id),
        on_expired=lambda ev: db.delete_expired_drafts(ev.principal_ids),
    )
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
