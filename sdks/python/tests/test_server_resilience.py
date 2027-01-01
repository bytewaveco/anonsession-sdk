"""Handoff preview, export, JWKS options and lookup caching, run against both server classes."""

from __future__ import annotations

import inspect
import json
import time
from collections.abc import Callable
from typing import Any

import httpx
import pytest
from test_server import _make_es256_signer

from anonsession import (
    AnonSessionError,
    AuthenticatedSession,
    AuthenticatedUserInput,
    ExportedIdentity,
    ExportedPrincipal,
    HandoffPreviewResult,
    PrincipalExportResult,
    create_anon_session,
    create_anon_session_client,
    create_async_anon_session,
    create_async_anon_session_client,
)
from anonsession import server as server_module

Handler = Callable[[httpx.Request], httpx.Response]
Connect = Callable[..., Any]
USER = AuthenticatedUserInput(provider="workos", user_id="user_1")


async def done(value: Any) -> Any:
    """Await async server results and pass sync ones through."""
    return await value if inspect.isawaitable(value) else value


@pytest.fixture(params=["sync", "async"])
def connect(request: pytest.FixtureRequest) -> Connect:
    def _connect(handler: Handler, **options: Any) -> Any:
        transport = httpx.MockTransport(handler)
        common = {
            "base_url": "https://anon.mock",
            "project_id": "prj_1",
            "secret_key": "sk_test",
            **options,
        }
        if request.param == "sync":
            return create_anon_session(http_client=httpx.Client(transport=transport), **common)
        return create_async_anon_session(
            http_client=httpx.AsyncClient(transport=transport), **common
        )

    return _connect


class FakeApi:
    """API where the user has no link until they claim ``prn_guest``."""

    def __init__(self) -> None:
        self.jwk, self._sign = _make_es256_signer()
        self.jwks_status = 200
        self.claim_status = 200
        self.calls: list[str] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        path = request.url.path
        self.calls.append(path.rsplit("/", 1)[-1])
        if path.endswith("jwks.json"):
            return httpx.Response(self.jwks_status, json={"keys": [self.jwk]})
        if path == "/v1/principals/resolve":
            return httpx.Response(200, json={"found": False, "principal_id": None})
        assert path == "/v1/claims/complete"
        outcome = {
            "outcome": "promoted",
            "principal_id": "prn_guest",
            "merged_from_principal_id": None,
            "provider": "workos",
            "provider_user_id": "user_1",
            "context_json": "{}",
        }
        return httpx.Response(self.claim_status, json=outcome)

    def token(self, expires_in: int) -> str:
        return str(
            self._sign(
                {
                    "iss": "https://anon.mock/v1/projects/prj_1",
                    "aud": "prj_1",
                    "sub": "prn_guest",
                    "iat": int(time.time()),
                    "exp": int(time.time()) + expires_in,
                    "jti": "tok_1",
                    "anon": True,
                    "sid": "rfs_1",
                    "ctx": {},
                }
            )
        )


async def resolve(anon: Any) -> AuthenticatedSession:
    actor = await done(anon.resolve({}, USER))
    assert isinstance(actor, AuthenticatedSession)
    return actor


async def claim(anon: Any) -> None:
    await done(anon.claim(None, provider="workos", user_id="user_1", claim_code="K7M2-9P4Q"))


async def test_preview_handoff(connect: Connect) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        assert (request.method, request.url.path) == ("POST", "/v1/claims/handoff/preview")
        assert request.headers["authorization"] == "Bearer sk_test"
        if json.loads(request.content) != {"claim_code": "K7M2-9P4Q"}:
            return httpx.Response(404, json={"error": {"code": "claim_code_not_found"}})
        return httpx.Response(
            200,
            json={
                "handoff_id": "clm_1",
                "principal_id": "prn_1",
                "context": {"orgId": "org_1"},
                "expires_at": 1767070900,
                "status": "pending",
            },
        )

    anon = connect(handler)
    assert await done(anon.preview_handoff("K7M2-9P4Q")) == HandoffPreviewResult(
        handoff_id="clm_1",
        principal_id="prn_1",
        context={"orgId": "org_1"},
        expires_at=1767070900,
        status="pending",
    )
    with pytest.raises(AnonSessionError) as exc_info:
        await done(anon.preview_handoff("NOPE-NOPE"))
    assert (exc_info.value.status, exc_info.value.code) == (404, "claim_code_not_found")


async def test_export_principals(connect: Connect) -> None:
    urls: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        assert request.method == "GET"
        assert request.headers["authorization"] == "Bearer sk_test"
        urls.append(request.url.raw_path.decode())
        return httpx.Response(
            200,
            json={
                "project_id": "prj_1",
                "exported_at": 5,
                "principals": [
                    {
                        "id": "prn_1",
                        "state": "claimed",
                        "merged_into_id": None,
                        "created_at": 1,
                        "expires_at": 9,
                        "claimed_at": 2,
                        "identities": [
                            {"provider": "workos", "external_id": "user_1", "linked_at": 2}
                        ],
                        "context": {"plan": "pro"},
                    },
                    {
                        "id": "prn_2",
                        "state": "merged",
                        "merged_into_id": "prn_1",
                        "created_at": 1,
                        "expires_at": 9,
                        "claimed_at": None,
                        "identities": [],
                    },
                ],
                "next_cursor": "prn_2",
                "has_more": True,
            },
        )

    anon = connect(handler)
    assert await done(anon.export_principals()) == PrincipalExportResult(
        project_id="prj_1",
        exported_at=5,
        principals=[
            ExportedPrincipal(
                "prn_1",
                "claimed",
                None,
                1,
                9,
                2,
                [ExportedIdentity("workos", "user_1", 2)],
                {"plan": "pro"},
            ),
            ExportedPrincipal("prn_2", "merged", "prn_1", 1, 9, None, []),
        ],
        next_cursor="prn_2",
        has_more=True,
    )
    await done(anon.export_principals(limit=500, cursor="a&b", state="claimed"))
    assert urls == [
        "/v1/principals/export",
        "/v1/principals/export?limit=500&cursor=a%26b&state=claimed",
    ]


async def test_resolve_caches_not_found_until_claim(connect: Connect) -> None:
    api = FakeApi()
    anon = connect(api)
    for _ in range(3):
        actor = await resolve(anon)
        assert (actor.principal_id, actor.principal_linked) == ("user_1", False)
    assert api.calls == ["resolve"]

    await claim(anon)
    actor = await resolve(anon)
    assert (actor.principal_id, actor.principal_linked) == ("prn_guest", True)


@pytest.mark.parametrize("ttl_ms", [0, 1])
async def test_resolve_not_found_cache_can_be_shortened_or_disabled(
    connect: Connect, ttl_ms: int
) -> None:
    api = FakeApi()
    anon = connect(api, resolve_not_found_cache_ttl_ms=ttl_ms)
    await resolve(anon)
    time.sleep(0.005)
    await resolve(anon)
    assert api.calls == ["resolve", "resolve"]


async def test_failed_claim_clears_not_found(connect: Connect) -> None:
    api = FakeApi()
    anon = connect(api)
    await resolve(anon)
    api.claim_status = 502
    with pytest.raises(AnonSessionError):
        await claim(anon)
    await resolve(anon)
    assert api.calls == ["resolve", "complete", "resolve"]


def test_claim_during_lookup_wins_over_not_found() -> None:
    api = FakeApi()

    def handler(request: httpx.Request) -> httpx.Response:
        response = api(request)
        if request.url.path == "/v1/principals/resolve":
            # The claim completes after the API answered but before the answer arrives.
            anon.claim(None, provider="workos", user_id="user_1", claim_code="K7M2-9P4Q")
        return response

    anon = create_anon_session(
        base_url="https://anon.mock",
        project_id="prj_1",
        secret_key="sk_test",
        http_client=httpx.Client(transport=httpx.MockTransport(handler)),
    )
    actor = anon.resolve({}, USER)
    assert actor is not None
    assert actor.principal_id == "prn_guest"


def test_not_found_cache_is_bounded(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(server_module, "_MAX_NOT_FOUND_ENTRIES", 3)
    cache = server_module._LinkCache(60_000)
    for i in range(10):
        cache.store_not_found(("workos", str(i)), time.monotonic())
        assert len(cache._not_found) <= 3
    assert cache.get(("workos", "9")) == (True, None)


def test_link_cache_drops_the_oldest_link_when_full(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(server_module, "_MAX_LINK_ENTRIES", 3)
    cache = server_module._LinkCache(60_000)
    for user in ["1", "2", "3", "1", "4"]:
        cache.store_link(("workos", user), f"prn_{user}")
    assert list(cache._links) == [("workos", "3"), ("workos", "1"), ("workos", "4")]


async def test_expired_link_is_not_reused_when_the_lookup_fails(
    connect: Connect, monkeypatch: pytest.MonkeyPatch
) -> None:
    status = 200

    def handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(status, json={"found": True, "principal_id": "prn_1"})

    anon = connect(handler)
    assert (await resolve(anon)).principal_id == "prn_1"
    status = 503
    assert (await resolve(anon)).principal_id == "prn_1"

    monkeypatch.setattr(server_module, "_LINK_TTL_SEC", 0)
    with pytest.raises(AnonSessionError) as exc_info:
        await resolve(anon)
    assert exc_info.value.status == 503


async def test_delete_principal_forgets_its_links(connect: Connect) -> None:
    requests: list[tuple[str, str, str]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/v1/principals/resolve":
            return httpx.Response(200, json={"found": False, "principal_id": None})
        requests.append(
            (request.method, request.url.raw_path.decode(), request.headers["authorization"])
        )
        if len(requests) > 1:
            return httpx.Response(404, json={"code": "principal_not_found", "message": "gone"})
        return httpx.Response(200, json={"deleted": True, "principal_id": "prn_1"})

    anon = connect(handler)
    anon._links.store_link(("workos", "user_1"), "prn_1")
    anon._links.store_link(("workos", "user_2"), "prn_2")
    await done(anon.delete_principal("prn_1"))
    assert (await resolve(anon)).principal_linked is False
    assert list(anon._links._links) == [("workos", "user_2")]

    with pytest.raises(AnonSessionError) as exc_info:
        await done(anon.delete_principal("a/b"))
    assert (exc_info.value.status, exc_info.value.code) == (404, "principal_not_found")
    assert requests == [
        ("DELETE", "/v1/principals/prn_1", "Bearer sk_test"),
        ("DELETE", "/v1/principals/a%2Fb", "Bearer sk_test"),
    ]


def test_delete_principal_blocks_stale_lookup_restore() -> None:
    lookups = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal lookups
        if request.method == "DELETE":
            return httpx.Response(200, json={"deleted": True, "principal_id": "prn_1"})
        lookups += 1
        if lookups == 1:
            # Deletion completes before this earlier lookup response is processed.
            anon.delete_principal("prn_1")
            return httpx.Response(200, json={"found": True, "principal_id": "prn_1"})
        return httpx.Response(200, json={"found": False, "principal_id": None})

    anon = create_anon_session(
        base_url="https://anon.mock",
        project_id="prj_1",
        secret_key="sk_test",
        http_client=httpx.Client(transport=httpx.MockTransport(handler)),
    )
    actor = anon.resolve({}, USER)
    assert actor is not None
    assert actor.principal_linked is False
    assert actor.principal_id == "user_1"
    assert ("workos", "user_1") not in anon._links._links


def test_evicted_claim_still_blocks_stale_not_found(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(server_module, "_MAX_LINK_ENTRIES", 1)
    lookups = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal lookups
        if request.url.path == "/v1/claims/complete":
            return httpx.Response(
                200,
                json={
                    "outcome": "promoted",
                    "principal_id": "prn_claimed",
                    "provider": "workos",
                    "provider_user_id": "user_1",
                    "context_json": "{}",
                },
            )
        lookups += 1
        if lookups == 1:
            anon.claim(None, provider="workos", user_id="user_1", claim_code="K7M2-9P4Q")
            # Evict the newly claimed link from the bounded positive cache before the miss lands.
            anon._links.store_link(("workos", "other"), "prn_other")
            return httpx.Response(200, json={"found": False, "principal_id": None})
        return httpx.Response(200, json={"found": True, "principal_id": "prn_claimed"})

    anon = create_anon_session(
        base_url="https://anon.mock",
        project_id="prj_1",
        secret_key="sk_test",
        http_client=httpx.Client(transport=httpx.MockTransport(handler)),
    )
    actor = anon.resolve({}, USER)
    assert actor is not None
    assert actor.principal_linked is True
    assert actor.principal_id == "prn_claimed"
    assert ("workos", "user_1") not in anon._links._not_found


@pytest.mark.parametrize("verified", [True, False])
async def test_handoff_claim_sends_only_a_verified_email(connect: Connect, verified: bool) -> None:
    bodies: list[dict[str, Any]] = []
    api = FakeApi()

    def handler(request: httpx.Request) -> httpx.Response:
        bodies.append(json.loads(request.content))
        return api(request)

    await done(
        connect(handler).claim(
            None,
            provider="workos",
            user_id="user_1",
            claim_code="K7M2-9P4Q",
            email="ada@example.com",
            email_verified=verified,
        )
    )
    assert bodies[0]["mode"] == "handoff"
    assert bodies[0].get("verified_email") == ("ada@example.com" if verified else None)


async def test_start_handoff_sends_expected_email_only_when_set() -> None:
    bodies: list[dict[str, Any]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/v1/claims/handoff":
            bodies.append(json.loads(request.content))
            started = {"handoff_id": "clm_1", "claim_code": "K7M2-9P4Q", "expires_at": 9}
            return httpx.Response(201, json=started)
        session = {
            "principal_id": "prn_1",
            "access_token": "jwt",
            "refresh_token": "asr_1",
            "token_type": "Bearer",
            "expires_in": 600,
            "expires_at": int(time.time()) + 600,
            "alg": "ES256",
            "deduped": False,
        }
        return httpx.Response(201, json=session)

    transport = httpx.MockTransport(handler)
    for client in (
        create_anon_session_client(
            publishable_key="pk_test", http_client=httpx.Client(transport=transport)
        ),
        create_async_anon_session_client(
            publishable_key="pk_test", http_client=httpx.AsyncClient(transport=transport)
        ),
    ):
        bodies.clear()
        await done(client.start_handoff())
        await done(client.start_handoff(expected_email="ada@example.com"))
        assert [b.get("expected_email") for b in bodies] == [None, "ada@example.com"]


async def test_jwks_cache_ttl_and_manual_refresh(connect: Connect) -> None:
    api = FakeApi()
    token = api.token(600)

    anon = connect(api)
    await done(anon.verify_token(token))
    await done(anon.verify_token(token))
    assert len(api.calls) == 1
    await done(anon.refresh_jwks())
    assert len(api.calls) == 2

    api.jwks_status = 503
    with pytest.raises(AnonSessionError, match="JWKS fetch failed"):
        await done(anon.refresh_jwks())
    await done(anon.verify_token(token))  # the cached keys survive a failed refresh

    api.jwks_status = 200
    api.calls.clear()
    uncached = connect(api, jwks_cache_ttl_ms=-1)
    await done(uncached.verify_token(token))
    await done(uncached.verify_token(token))
    assert len(api.calls) == 2


@pytest.mark.parametrize(("stale_ms", "verifies"), [(3_600_000, True), (-1, False)])
async def test_jwks_stale_if_error(connect: Connect, stale_ms: int, verifies: bool) -> None:
    api = FakeApi()
    anon = connect(api, jwks_cache_ttl_ms=-1, jwks_stale_if_error_ms=stale_ms)
    await done(anon.refresh_jwks())
    api.jwks_status = 503
    guest = await done(anon.verify_request({"Authorization": f"Bearer {api.token(600)}"}))
    assert (guest is not None) is verifies


@pytest.mark.parametrize(("options", "verifies"), [({}, True), ({"clock_skew_sec": 5}, False)])
async def test_clock_skew(connect: Connect, options: dict[str, int], verifies: bool) -> None:
    api = FakeApi()
    anon = connect(api, **options)
    guest = await done(anon.verify_request({"Authorization": f"Bearer {api.token(-10)}"}))
    assert (guest is not None) is verifies
