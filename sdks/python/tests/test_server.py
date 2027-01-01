"""Contract tests for sync and async AnonSessionServer verification, resolution, and claims."""

from __future__ import annotations

import json
import time
from typing import Any

import httpx
import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

from anonsession import (
    AnonSessionError,
    AuthenticatedSession,
    AuthenticatedUserInput,
    MergeHookEvent,
    PromoteHookEvent,
    base64url_encode,
    create_anon_session,
    create_async_anon_session,
)


def _int_to_b64u(n: int, length: int) -> str:
    return base64url_encode(n.to_bytes(length, "big"))


def _make_es256_signer() -> tuple[dict[str, Any], Any]:
    priv = ec.generate_private_key(ec.SECP256R1())
    nums = priv.public_key().public_numbers()
    jwk = {
        "kty": "EC",
        "crv": "P-256",
        "kid": "kid_srv",
        "alg": "ES256",
        "use": "sig",
        "x": _int_to_b64u(nums.x, 32),
        "y": _int_to_b64u(nums.y, 32),
    }

    def sign_jwt(claims: dict[str, Any]) -> str:
        h = base64url_encode(
            json.dumps({"alg": "ES256", "kid": "kid_srv"}, separators=(",", ":")).encode("utf-8")
        )
        p = base64url_encode(json.dumps(claims, separators=(",", ":")).encode("utf-8"))
        der = priv.sign(f"{h}.{p}".encode("ascii"), ec.ECDSA(hashes.SHA256()))
        r, s = decode_dss_signature(der)
        sig = base64url_encode(r.to_bytes(32, "big") + s.to_bytes(32, "big"))
        return f"{h}.{p}.{sig}"

    return jwk, sign_jwt


async def test_async_server_verify_resolve_claims_hooks_and_cookie_isolation() -> None:
    jwk, sign_jwt = _make_es256_signer()
    now = int(time.time())
    guest_jwt = sign_jwt(
        {
            "iss": "https://anon.mock/v1/projects/prj_1",
            "sub": "prn_guest_1",
            "aud": "prj_1",
            "iat": now,
            "exp": now + 600,
            "jti": "tok_1",
            "anon": True,
            "sid": "rfs_1",
            "ctx": {"orgId": "org_grace"},
        }
    )

    recorded_requests: list[tuple[str, dict[str, Any], str | None]] = []
    resolve_calls = 0
    merge_attempts = 0
    fail_first_merge = True
    promoted_events: list[PromoteHookEvent] = []

    async def handler(request: httpx.Request) -> httpx.Response:
        nonlocal resolve_calls
        path = request.url.path
        body = json.loads(request.content.decode("utf-8")) if request.content else {}
        recorded_requests.append((path, body, request.headers.get("cookie")))

        if path == "/v1/projects/prj_1/.well-known/jwks.json":
            return httpx.Response(200, json={"keys": [jwk]})

        if path == "/v1/claims/redirect":
            return httpx.Response(
                201,
                json={"ticket_id": "clm_r1", "state": "st_123", "expires_at": now + 600},
            )

        if path == "/v1/claims/complete":
            mode = body.get("mode")
            if mode == "redirect":
                return httpx.Response(
                    200,
                    headers={"Set-Cookie": "as_refresh=; Max-Age=0; Path=/; HttpOnly"},
                    json={
                        "outcome": "promoted",
                        "principal_id": "prn_guest_1",
                        "merged_from_principal_id": None,
                        "provider": body["provider"],
                        "provider_user_id": body["provider_user_id"],
                        "context_json": '{"orgId":"org_grace"}',
                        "should_write_external_id": True,
                        "idempotent_replay": False,
                    },
                )
            if mode == "deferred":
                if not body.get("verified_email"):
                    return httpx.Response(
                        403,
                        json={
                            "code": "email_verification_required",
                            "message": "verified email required",
                        },
                    )
                replay = merge_attempts > 0
                return httpx.Response(
                    200,
                    json={
                        "outcome": "merged",
                        "principal_id": "prn_guest_1",
                        "merged_from_principal_id": "prn_guest_2",
                        "provider": body["provider"],
                        "provider_user_id": body["provider_user_id"],
                        "context_json": "{}",
                        "should_write_external_id": False,
                        "idempotent_replay": replay,
                    },
                )

        if path == "/v1/principals/resolve":
            resolve_calls += 1
            return httpx.Response(
                200,
                json={
                    "found": True,
                    "principal_id": "prn_guest_1",
                    "external_id_synced": False,
                },
            )

        return httpx.Response(404)

    async def on_promote(ev: PromoteHookEvent) -> None:
        promoted_events.append(ev)

    async def on_merge(_ev: MergeHookEvent) -> None:
        nonlocal merge_attempts, fail_first_merge
        merge_attempts += 1
        if fail_first_merge:
            fail_first_merge = False
            raise RuntimeError("transient DB error")

    anon = create_async_anon_session(
        base_url="https://anon.mock",
        project_id="prj_1",
        secret_key="sk_test",
        on_promote=on_promote,
        on_merge=on_merge,
        http_client=httpx.AsyncClient(transport=httpx.MockTransport(handler)),
    )

    # Local zero-hop verification works standalone
    guest = await anon.verify_request({"Authorization": f"Bearer {guest_jwt}"})
    assert guest is not None
    assert guest.kind == "anonymous"
    assert guest.principal_id == "prn_guest_1"
    assert guest.context == {"orgId": "org_grace"}

    # Redirect claim extracts ONLY as_refresh into body and never forwards Cookie header
    headers_with_secrets = {
        "Cookie": "as_refresh=asr_tok_1; app_session=do_not_leak",
    }
    ticket = await anon.start_redirect_claim(headers_with_secrets)
    assert ticket.state == "st_123"
    redirect_req = next(r for r in recorded_requests if r[0] == "/v1/claims/redirect")
    assert redirect_req[1] == {"refresh_token": "asr_tok_1"}
    assert redirect_req[2] is None

    promoted = await anon.claim(
        headers_with_secrets,
        state=ticket.state,
        provider="workos",
        user_id="user_1",
    )
    assert promoted.outcome == "promoted"
    assert promoted.clear_cookie_header is not None
    assert "Max-Age=0" in promoted.clear_cookie_header
    assert len(promoted_events) == 1

    # Unverified email must NOT be forwarded on deferred claim
    with pytest.raises(AnonSessionError) as exc_info:
        await anon.claim(
            None,
            deferred_token="dct_1",
            provider="workos",
            user_id="user_1",
            email="donor@grace.org",
            email_verified=False,
        )
    assert exc_info.value.code == "email_verification_required"

    # Merge hook failure recovers cleanly on idempotent replay
    with pytest.raises(RuntimeError, match="transient DB error"):
        await anon.claim(
            None,
            deferred_token="dct_1",
            provider="workos",
            user_id="user_1",
            email="donor@grace.org",
            email_verified=True,
        )
    assert merge_attempts == 1

    retried = await anon.claim(
        None,
        deferred_token="dct_1",
        provider="workos",
        user_id="user_1",
        email="donor@grace.org",
        email_verified=True,
    )
    assert retried.idempotent_replay is True
    assert retried.merged_from_principal_id == "prn_guest_2"
    assert merge_attempts == 2

    # Authenticated user takes precedence over guest Bearer JWT; prn_ external_id skips /resolve
    shortcut = await anon.resolve(
        {"Authorization": f"Bearer {guest_jwt}"},
        AuthenticatedUserInput(
            provider="clerk",
            user_id="user_clerk_99",
            external_id="prn_direct_ext",
        ),
    )
    assert isinstance(shortcut, AuthenticatedSession)
    assert shortcut.principal_id == "prn_direct_ext"
    assert shortcut.principal_linked is True
    assert resolve_calls == 0

    # Non-prn_ external_id must NOT shadow provider_links lookup
    looked_up = await anon.resolve(
        {"Authorization": f"Bearer {guest_jwt}"},
        AuthenticatedUserInput(
            provider="clerk",
            user_id="user_clerk_99",
            external_id="legacy_crm_42",
        ),
    )
    assert isinstance(looked_up, AuthenticatedSession)
    assert looked_up.principal_id == "prn_guest_1"
    assert resolve_calls == 1


def test_sync_server_mint_and_missing_webhook_secret() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/v1/sessions":
            body = json.loads(request.content.decode("utf-8"))
            assert body["dedupe_key"] == "twitch:viewer_1"
            return httpx.Response(
                201,
                headers={"Set-Cookie": "as_refresh=asr_cookie_1; HttpOnly"},
                json={
                    "principal_id": "prn_tw_1",
                    "access_token": "jwt_tw_1",
                    "refresh_token": None,
                    "token_type": "Bearer",
                    "expires_in": 600,
                    "expires_at": int(time.time()) + 600,
                    "alg": "ES256",
                    "deduped": False,
                },
            )
        return httpx.Response(404)

    anon = create_anon_session(
        base_url="https://anon.mock",
        project_id="prj_1",
        secret_key="sk_test",
        http_client=httpx.Client(transport=httpx.MockTransport(handler)),
    )

    minted = anon.mint_session(
        transport="cookie",
        context={"channel": "esl"},
        dedupe_key="twitch:viewer_1",
    )
    assert minted.session.principal_id == "prn_tw_1"
    assert minted.set_cookie == "as_refresh=asr_cookie_1; HttpOnly"

    with pytest.raises(AnonSessionError) as exc_info:
        anon.handle_webhook({}, "{}")
    assert exc_info.value.code == "missing_webhook_secret"


async def test_server_does_not_leak_visitor_cookies_across_requests() -> None:
    seen_cookies: list[tuple[str, str | None]] = []

    async def handler(request: httpx.Request) -> httpx.Response:
        seen_cookies.append((request.url.path, request.headers.get("cookie")))
        if request.url.path == "/v1/sessions":
            return httpx.Response(
                201,
                headers={"Set-Cookie": "as_refresh=asr_visitor_a; HttpOnly; Path=/"},
                json={
                    "principal_id": "prn_visitor_a",
                    "access_token": "jwt_visitor_a",
                    "refresh_token": None,
                    "token_type": "Bearer",
                    "expires_in": 600,
                    "expires_at": int(time.time()) + 600,
                    "alg": "ES256",
                    "deduped": False,
                },
            )
        if request.url.path == "/v1/claims/complete":
            return httpx.Response(
                200,
                json={
                    "outcome": "promoted",
                    "principal_id": "prn_visitor_b",
                    "merged_from_principal_id": None,
                    "provider": "workos",
                    "provider_user_id": "user_b",
                    "context_json": "{}",
                    "should_write_external_id": True,
                    "idempotent_replay": False,
                },
            )
        return httpx.Response(404)

    # Even with an externally created httpx.AsyncClient, visitor A's cookie must never leak to B
    shared_http = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    anon = create_async_anon_session(
        base_url="https://anon.mock",
        project_id="prj_1",
        secret_key="sk_test",
        http_client=shared_http,
    )

    await anon.mint_session(transport="cookie")
    await anon.claim(None, provider="workos", user_id="user_b")

    assert seen_cookies == [("/v1/sessions", None), ("/v1/claims/complete", None)]
    assert "as_refresh" not in shared_http.cookies


def test_sync_server_session_type_mint_principal_and_export() -> None:
    seen_bodies: list[dict[str, Any]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path == "/v1/sessions":
            body = json.loads(request.content.decode("utf-8"))
            seen_bodies.append(body)
            return httpx.Response(
                201,
                json={
                    "principal_id": "prn_st_srv",
                    "access_token": "jwt_st_srv",
                    "refresh_token": "asr_st_srv",
                    "token_type": "Bearer",
                    "expires_in": 600,
                    "expires_at": int(time.time()) + 600,
                    "alg": "ES256",
                    "deduped": False,
                    "session_type": body.get("session_type"),
                },
            )
        if path == "/v1/principals/prn_st_srv":
            return httpx.Response(
                200,
                json={
                    "id": "prn_st_srv",
                    "project_id": "prj_1",
                    "status": "active",
                    "merged_into_id": None,
                    "context_json": "{}",
                    "created_at": 1000,
                    "last_seen_at": 1000,
                    "expires_at": 2000,
                    "claimed_at": None,
                    "session_type": "human",
                },
            )
        if path == "/v1/principals/export":
            return httpx.Response(
                200,
                json={
                    "project_id": "prj_1",
                    "exported_at": 1000,
                    "principals": [
                        {
                            "id": "prn_st_srv",
                            "state": "anonymous",
                            "merged_into_id": None,
                            "created_at": 1000,
                            "expires_at": 2000,
                            "claimed_at": None,
                            "session_type": "agent",
                            "identities": [],
                            "context": {},
                        }
                    ],
                    "next_cursor": None,
                    "has_more": False,
                },
            )
        return httpx.Response(404)

    anon = create_anon_session(
        base_url="https://anon.mock",
        project_id="prj_1",
        secret_key="sk_test",
        http_client=httpx.Client(transport=httpx.MockTransport(handler)),
    )

    minted = anon.mint_session(session_type="agent")
    assert minted.session.session_type == "agent"
    assert seen_bodies[0]["session_type"] == "agent"

    minted_unset = anon.mint_session()
    assert minted_unset.session.session_type is None
    assert "session_type" not in seen_bodies[1]

    principal = anon.get_principal("prn_st_srv")
    assert principal.session_type == "human"

    exported = anon.export_principals()
    assert exported.principals[0].session_type == "agent"


async def test_async_server_session_type_mint_and_unknown_future_label() -> None:
    seen_bodies: list[dict[str, Any]] = []

    async def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/v1/sessions":
            body = json.loads(request.content.decode("utf-8"))
            seen_bodies.append(body)
            return httpx.Response(
                201,
                json={
                    "principal_id": "prn_async_srv",
                    "access_token": "jwt_async_srv",
                    "refresh_token": "asr_async_srv",
                    "token_type": "Bearer",
                    "expires_in": 600,
                    "expires_at": int(time.time()) + 600,
                    "alg": "ES256",
                    "deduped": False,
                    "session_type": body.get("session_type", "future_label"),
                },
            )
        return httpx.Response(404)

    anon = create_async_anon_session(
        base_url="https://anon.mock",
        project_id="prj_1",
        secret_key="sk_test",
        http_client=httpx.AsyncClient(transport=httpx.MockTransport(handler)),
    )

    minted = await anon.mint_session(session_type="human")
    assert minted.session.session_type == "human"
    assert seen_bodies[0]["session_type"] == "human"

    minted_future = await anon.mint_session()
    assert minted_future.session.session_type is None
    assert "session_type" not in seen_bodies[1]
