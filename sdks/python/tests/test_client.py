"""Contract tests for sync and async AnonSessionClient lifecycle invariants."""

from __future__ import annotations

import asyncio
import hashlib
import json
import time
from typing import Any

import httpx
import pytest

from anonsession import (
    AnonSessionError,
    MemoryStorage,
    MintSessionResponse,
    create_anon_session_client,
    create_async_anon_session_client,
)


async def test_async_client_coalescing_transient_5xx_preservation_and_handoff() -> None:
    state: dict[str, Any] = {
        "mint_calls": 0,
        "refresh_mode": "ok",
        "handoff_outcome": "pending",
        "recorded_challenge": None,
    }

    async def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        body = json.loads(request.content.decode("utf-8")) if request.content else {}

        if path == "/v1/sessions":
            state["mint_calls"] += 1
            await asyncio.sleep(0.01)
            n = state["mint_calls"]
            return httpx.Response(
                201,
                json={
                    "principal_id": f"prn_guest_{n}",
                    "access_token": f"jwt_guest_{n}",
                    "refresh_token": f"asr_guest_{n}",
                    "token_type": "Bearer",
                    "expires_in": 600,
                    "expires_at": int(time.time()) + 600,
                    "alg": "ES256",
                    "deduped": False,
                },
            )

        if path == "/v1/sessions/refresh":
            if state["refresh_mode"] == "503":
                return httpx.Response(
                    503,
                    json={"code": "service_unavailable", "message": "temporarily unavailable"},
                )
            if state["refresh_mode"] == "401_expired":
                return httpx.Response(
                    401,
                    json={"code": "refresh_token_expired", "message": "expired"},
                )
            return httpx.Response(
                200,
                json={
                    "principal_id": "prn_guest_1",
                    "access_token": "jwt_refreshed_1",
                    "refresh_token": "asr_refreshed_1",
                    "token_type": "Bearer",
                    "expires_in": 600,
                    "expires_at": int(time.time()) + 600,
                    "alg": "ES256",
                },
            )

        if path == "/v1/claims/handoff":
            state["recorded_challenge"] = body.get("code_challenge")
            return httpx.Response(
                201,
                json={
                    "handoff_id": "clm_1",
                    "claim_code": "ABCD-EFGH",
                    "expires_at": int(time.time()) + 600,
                },
            )

        if path == "/v1/claims/handoff/poll":
            secret = body.get("handoff_secret", "")
            assert hashlib.sha256(secret.encode("utf-8")).hexdigest() == state["recorded_challenge"]
            if state["handoff_outcome"] == "pending":
                return httpx.Response(200, json={"status": "pending", "claim": None})
            return httpx.Response(
                200,
                json={
                    "status": "redeemed",
                    "claim": {
                        "outcome": "merged",
                        "principal_id": "prn_existing",
                        "merged_from_principal_id": "prn_guest_1",
                        "provider": "workos",
                        "provider_user_id": "user_1",
                        "context_json": "{}",
                        "should_write_external_id": False,
                        "idempotent_replay": False,
                    },
                },
            )

        return httpx.Response(404)

    storage = MemoryStorage()
    client = create_async_anon_session_client(
        base_url="https://anon.mock",
        publishable_key="pk_test",
        storage=storage,
        http_client=httpx.AsyncClient(transport=httpx.MockTransport(handler)),
    )

    # Concurrent ensure_session calls coalesce into one mint
    a, b = await asyncio.gather(client.ensure_session(), client.ensure_session())
    assert state["mint_calls"] == 1
    assert a.principal_id == "prn_guest_1"
    assert b.principal_id == "prn_guest_1"

    # Transient 503 during refresh preserves existing identity and refresh token
    await client.hydrate(
        MintSessionResponse(
            principal_id="prn_guest_1",
            access_token="jwt_stale",
            refresh_token="asr_guest_1",
            token_type="Bearer",
            expires_in=1,
            expires_at=1,
            alg="ES256",
            deduped=False,
        )
    )
    state["refresh_mode"] = "503"
    with pytest.raises(AnonSessionError) as exc_info:
        await client.ensure_session()
    assert exc_info.value.status == 503
    assert state["mint_calls"] == 1
    assert client.get_principal_id() == "prn_guest_1"
    assert storage.get_item("anonsession.refresh_token") == "asr_guest_1"

    # PKCE handoff enters terminal claimed state and clears refresh token
    state["refresh_mode"] = "ok"
    await client.ensure_session()
    handoff = await client.start_handoff()
    pending = await client.poll_handoff(handoff)
    assert pending.status == "pending"

    state["handoff_outcome"] = "merged"
    redeemed = await client.poll_handoff(handoff)
    assert redeemed.status == "redeemed"
    assert client.is_claimed() is True
    assert client.get_principal_id() == "prn_existing"
    assert storage.get_item("anonsession.refresh_token") is None

    with pytest.raises(AnonSessionError) as claimed_err:
        await client.ensure_session()
    assert claimed_err.value.code == "session_already_claimed"
    assert state["mint_calls"] == 1

    # Explicit reset allows starting a brand-new anonymous session
    await client.reset()
    assert client.is_claimed() is False
    fresh = await client.ensure_session()
    assert fresh.principal_id == "prn_guest_2"


def test_sync_client_auto_pow_and_definitive_401_fallback_and_mint_endpoint() -> None:
    pow_challenge_str = "pow_sync_42"

    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        body = json.loads(request.content.decode("utf-8")) if request.content else {}

        if path == "/api/anon/session":
            return httpx.Response(
                201,
                json={
                    "principal_id": "prn_proxied",
                    "access_token": "jwt_proxied",
                    "refresh_token": "asr_proxied",
                    "token_type": "Bearer",
                    "expires_in": 600,
                    "expires_at": int(time.time()) + 600,
                    "alg": "ES256",
                    "deduped": False,
                },
            )

        if path == "/v1/challenges/pow":
            return httpx.Response(
                200,
                json={
                    "challenge": pow_challenge_str,
                    "difficulty": 8,
                    "algorithm": "sha256-leading-zero-bits",
                    "expires_at": int(time.time()) + 120,
                },
            )

        if path == "/v1/sessions":
            if "pow_nonce" not in body:
                return httpx.Response(
                    403,
                    json={"code": "challenge_required", "message": "PoW required"},
                )
            digest = hashlib.sha256(
                f"{body['pow_challenge']}:{body['pow_nonce']}".encode()
            ).digest()
            assert digest[0] == 0
            return httpx.Response(
                201,
                json={
                    "principal_id": "prn_pow_ok",
                    "access_token": "jwt_pow_ok",
                    "refresh_token": "asr_pow_ok",
                    "token_type": "Bearer",
                    "expires_in": 600,
                    "expires_at": int(time.time()) + 600,
                    "alg": "ES256",
                    "deduped": False,
                },
            )

        if path == "/v1/sessions/refresh":
            return httpx.Response(
                401,
                json={"code": "refresh_token_expired", "message": "expired"},
            )

        if path == "/v1/sessions/revoke":
            return httpx.Response(200, json={"revoked": True})

        return httpx.Response(404)

    # auto_pow=False surfaces 403 challenge_required
    strict = create_anon_session_client(
        base_url="https://anon.mock",
        publishable_key="pk_test",
        auto_pow=False,
        http_client=httpx.Client(transport=httpx.MockTransport(handler)),
    )
    with pytest.raises(AnonSessionError) as exc_info:
        strict.ensure_session()
    assert exc_info.value.code == "challenge_required"

    # auto_pow=True solves PoW and mints; definitive 401 refresh falls through to fresh mint
    storage = MemoryStorage()
    storage.set_item("anonsession.refresh_token", "asr_expired")
    client = create_anon_session_client(
        base_url="https://anon.mock",
        publishable_key="pk_test",
        storage=storage,
        http_client=httpx.Client(transport=httpx.MockTransport(handler)),
    )
    session = client.ensure_session()
    assert session.principal_id == "prn_pow_ok"
    client.revoke()
    assert client.get_principal_id() is None
    assert storage.get_item("anonsession.refresh_token") is None

    # mint_endpoint proxies session creation to host backend
    proxied = create_anon_session_client(
        base_url="https://anon.mock",
        publishable_key="pk_test",
        mint_endpoint="https://app.local/api/anon/session",
        http_client=httpx.Client(transport=httpx.MockTransport(handler)),
    )
    assert proxied.ensure_session().principal_id == "prn_proxied"


async def test_async_client_reset_during_inflight_and_stale_handoff_isolation() -> None:
    mint_started = asyncio.Event()
    allow_first_mint = asyncio.Event()
    mint_count = 0

    async def handler(request: httpx.Request) -> httpx.Response:
        nonlocal mint_count
        if request.url.path == "/v1/sessions":
            mint_count += 1
            n = mint_count
            if n == 1:
                mint_started.set()
                await allow_first_mint.wait()
            return httpx.Response(
                201,
                json={
                    "principal_id": f"prn_{n}",
                    "access_token": f"jwt_{n}",
                    "refresh_token": f"asr_{n}",
                    "token_type": "Bearer",
                    "expires_in": 600,
                    "expires_at": int(time.time()) + 600,
                    "alg": "ES256",
                    "deduped": False,
                },
            )
        if request.url.path == "/v1/claims/handoff":
            return httpx.Response(
                201,
                json={
                    "handoff_id": "clm_old",
                    "claim_code": "AAAA-BBBB",
                    "expires_at": int(time.time()) + 600,
                },
            )
        if request.url.path == "/v1/claims/handoff/poll":
            return httpx.Response(
                200,
                json={
                    "status": "redeemed",
                    "claim": {
                        "outcome": "promoted",
                        "principal_id": "prn_2",
                        "merged_from_principal_id": None,
                        "provider": "workos",
                        "provider_user_id": "u_old",
                        "context_json": "{}",
                        "should_write_external_id": True,
                        "idempotent_replay": False,
                    },
                },
            )
        return httpx.Response(404)

    storage = MemoryStorage()
    client = create_async_anon_session_client(
        base_url="https://anon.mock",
        publishable_key="pk_test",
        storage=storage,
        http_client=httpx.AsyncClient(transport=httpx.MockTransport(handler)),
    )

    # Start mint 1, reset while in flight, then release mint 1: must NOT restore credentials
    inflight_task = asyncio.create_task(client.ensure_session())
    await mint_started.wait()
    await client.reset()
    allow_first_mint.set()
    await inflight_task
    assert client.get_principal_id() is None
    assert storage.get_item("anonsession.refresh_token") is None

    # Acquire session 2, start handoff, reset + acquire session 3, then poll old handoff
    s2 = await client.ensure_session()
    assert s2.principal_id == "prn_2"
    old_handoff = await client.start_handoff()
    await client.reset()
    s3 = await client.ensure_session()
    assert s3.principal_id == "prn_3"

    # Polling old_handoff must NOT mark session 3 claimed or delete session 3's refresh token
    await client.poll_handoff(old_handoff)
    assert client.is_claimed() is False
    assert client.get_principal_id() == "prn_3"
    assert storage.get_item("anonsession.refresh_token") == "asr_3"

    # Hydrating a different principal with refresh_token=None clears the previous refresh token
    await client.hydrate(
        MintSessionResponse(
            principal_id="prn_other",
            access_token="jwt_other",
            refresh_token=None,
            token_type="Bearer",
            expires_in=600,
            expires_at=int(time.time()) + 600,
            alg="ES256",
            deduped=False,
        )
    )
    assert storage.get_item("anonsession.refresh_token") is None


def test_sync_client_sends_session_type_on_mint_pow_retry_and_endpoint() -> None:
    seen_session_bodies: list[dict[str, Any]] = []
    seen_endpoint_bodies: list[dict[str, Any]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        body = json.loads(request.content.decode("utf-8")) if request.content else {}

        if path == "/api/anon/session":
            seen_endpoint_bodies.append(body)
            return httpx.Response(
                201,
                json={
                    "principal_id": "prn_ep_human",
                    "access_token": "jwt_ep_human",
                    "refresh_token": "asr_ep_human",
                    "token_type": "Bearer",
                    "expires_in": 600,
                    "expires_at": int(time.time()) + 600,
                    "alg": "ES256",
                    "deduped": False,
                    "session_type": "human",
                },
            )

        if path == "/v1/challenges/pow":
            return httpx.Response(
                200,
                json={
                    "challenge": "pow_st_py",
                    "difficulty": 4,
                    "algorithm": "sha256-leading-zero-bits",
                    "expires_at": int(time.time()) + 120,
                },
            )

        if path == "/v1/sessions":
            seen_session_bodies.append(body)
            if "pow_nonce" not in body and body.get("session_type") == "agent":
                return httpx.Response(
                    403,
                    json={"code": "pow_required", "message": "PoW required"},
                )
            return httpx.Response(
                201,
                json={
                    "principal_id": "prn_st_1",
                    "access_token": "jwt_st_1",
                    "refresh_token": "asr_st_1",
                    "token_type": "Bearer",
                    "expires_in": 600,
                    "expires_at": int(time.time()) + 600,
                    "alg": "ES256",
                    "deduped": False,
                    "session_type": body.get("session_type"),
                },
            )

        return httpx.Response(404)

    agent_client = create_anon_session_client(
        base_url="https://anon.mock",
        publishable_key="pk_test",
        session_type="agent",
        http_client=httpx.Client(transport=httpx.MockTransport(handler)),
    )
    agent_client.ensure_session()
    assert len(seen_session_bodies) == 2
    assert seen_session_bodies[0]["session_type"] == "agent"
    assert seen_session_bodies[1]["session_type"] == "agent"
    assert "pow_nonce" in seen_session_bodies[1]

    unset_client = create_anon_session_client(
        base_url="https://anon.mock",
        publishable_key="pk_test",
        http_client=httpx.Client(transport=httpx.MockTransport(handler)),
    )
    unset_client.ensure_session()
    assert "session_type" not in seen_session_bodies[2]

    proxied = create_anon_session_client(
        base_url="https://anon.mock",
        publishable_key="pk_test",
        mint_endpoint="https://app.local/api/anon/session",
        session_type="human",
        http_client=httpx.Client(transport=httpx.MockTransport(handler)),
    )
    proxied.ensure_session()
    assert seen_endpoint_bodies == [{"transport": "bearer", "session_type": "human"}]


async def test_async_client_sends_session_type_on_mint_pow_retry_and_endpoint() -> None:
    seen_session_bodies: list[dict[str, Any]] = []
    seen_endpoint_bodies: list[dict[str, Any]] = []

    async def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        body = json.loads(request.content.decode("utf-8")) if request.content else {}

        if path == "/api/anon/session":
            seen_endpoint_bodies.append(body)
            return httpx.Response(
                201,
                json={
                    "principal_id": "prn_async_ep",
                    "access_token": "jwt_async_ep",
                    "refresh_token": "asr_async_ep",
                    "token_type": "Bearer",
                    "expires_in": 600,
                    "expires_at": int(time.time()) + 600,
                    "alg": "ES256",
                    "deduped": False,
                    "session_type": "human",
                },
            )

        if path == "/v1/challenges/pow":
            return httpx.Response(
                200,
                json={
                    "challenge": "pow_st_async_py",
                    "difficulty": 4,
                    "algorithm": "sha256-leading-zero-bits",
                    "expires_at": int(time.time()) + 120,
                },
            )

        if path == "/v1/sessions":
            seen_session_bodies.append(body)
            if "pow_nonce" not in body and body.get("session_type") == "agent":
                return httpx.Response(
                    403,
                    json={"code": "pow_required", "message": "PoW required"},
                )
            return httpx.Response(
                201,
                json={
                    "principal_id": "prn_async_st",
                    "access_token": "jwt_async_st",
                    "refresh_token": "asr_async_st",
                    "token_type": "Bearer",
                    "expires_in": 600,
                    "expires_at": int(time.time()) + 600,
                    "alg": "ES256",
                    "deduped": False,
                    "session_type": body.get("session_type"),
                },
            )

        return httpx.Response(404)

    agent_client = create_async_anon_session_client(
        base_url="https://anon.mock",
        publishable_key="pk_test",
        session_type="agent",
        http_client=httpx.AsyncClient(transport=httpx.MockTransport(handler)),
    )
    await agent_client.ensure_session()
    assert len(seen_session_bodies) == 2
    assert seen_session_bodies[0]["session_type"] == "agent"
    assert seen_session_bodies[1]["session_type"] == "agent"
    assert "pow_nonce" in seen_session_bodies[1]

    proxied = create_async_anon_session_client(
        base_url="https://anon.mock",
        publishable_key="pk_test",
        mint_endpoint="https://app.local/api/anon/session",
        session_type="human",
        http_client=httpx.AsyncClient(transport=httpx.MockTransport(handler)),
    )
    await proxied.ensure_session()
    assert seen_endpoint_bodies == [{"transport": "bearer", "session_type": "human"}]
