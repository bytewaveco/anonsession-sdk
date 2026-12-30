"""Contract tests for webhook HMAC-SHA256 verification and typed event dispatch."""

from __future__ import annotations

import hashlib
import hmac
import json

import pytest

from anonsession import (
    AnonSessionError,
    PrincipalExpiredWebhookEvent,
    PrincipalMergedWebhookEvent,
    PrincipalPromotedWebhookEvent,
    handle_webhook,
    handle_webhook_async,
    verify_webhook_signature,
)


def _sign_webhook(secret: str, ts: int, raw_body: str) -> str:
    mac = hmac.new(
        secret.encode("utf-8"),
        f"{ts}.{raw_body}".encode(),
        hashlib.sha256,
    ).hexdigest()
    return f"t={ts},v1={mac}"


def test_webhook_signature_verification_and_sync_dispatch() -> None:
    secret = "whsec_e2e_secret"
    ts = 1_767_000_000
    merged_body = json.dumps(
        {
            "outcome": "merged",
            "principal_id": "prn_canon",
            "merged_from_principal_id": "prn_guest",
            "provider": "workos",
            "provider_user_id": "user_1",
            "context_json": '{"orgId":"org_1"}',
            "should_write_external_id": False,
            "idempotent_replay": False,
        }
    )
    header = _sign_webhook(secret, ts, merged_body)

    assert verify_webhook_signature(
        secret=secret, header=header, raw_body=merged_body, now_sec=ts + 30
    )
    assert not verify_webhook_signature(
        secret=secret, header=header, raw_body=f"{merged_body} ", now_sec=ts + 30
    )
    assert not verify_webhook_signature(
        secret="wrong", header=header, raw_body=merged_body, now_sec=ts + 30
    )
    assert not verify_webhook_signature(
        secret=secret, header=header, raw_body=merged_body, now_sec=ts + 500
    )

    seen_merged: list[str] = []
    seen_all: list[str] = []
    event = handle_webhook(
        {
            "X-AnonSession-Signature": header,
            "X-AnonSession-Event": "principal.merged",
            "X-AnonSession-Delivery": "evt_123",
        },
        merged_body,
        secret=secret,
        now_sec=ts + 30,
        on_merged=lambda ev: seen_merged.append(ev.merged_from_principal_id),
        on_event=lambda ev: seen_all.append(ev.type),
    )
    assert isinstance(event, PrincipalMergedWebhookEvent)
    assert event.delivery_id == "evt_123"
    assert event.context == {"orgId": "org_1"}
    assert seen_merged == ["prn_guest"]
    assert seen_all == ["principal.merged"]

    expired_body = json.dumps({"principal_ids": ["prn_old_1", "prn_old_2"]})
    expired_sig = _sign_webhook(secret, ts, expired_body)
    expired_ids: list[str] = []
    expired_event = handle_webhook(
        {
            "x-anonsession-signature": expired_sig,
            "x-anonsession-event": "principal.expired",
        },
        expired_body.encode("utf-8"),
        secret=secret,
        now_sec=ts + 10,
        on_expired=lambda ev: expired_ids.extend(ev.principal_ids),
    )
    assert isinstance(expired_event, PrincipalExpiredWebhookEvent)
    assert expired_ids == ["prn_old_1", "prn_old_2"]

    with pytest.raises(AnonSessionError) as exc_info:
        handle_webhook(
            {
                "X-AnonSession-Signature": header,
                "X-AnonSession-Event": "principal.merged",
            },
            merged_body,
            secret="whsec_wrong",
            now_sec=ts + 10,
        )
    assert exc_info.value.status == 401
    assert exc_info.value.code == "invalid_webhook_signature"


async def test_webhook_async_dispatch_promoted_and_rejects_malformed() -> None:
    secret = "whsec_async"
    ts = 1_767_000_000
    promoted_body = json.dumps(
        {
            "outcome": "promoted",
            "principal_id": "prn_new",
            "merged_from_principal_id": None,
            "provider": "clerk",
            "provider_user_id": "user_clerk_1",
            "context_json": '{"plan":"guest"}',
            "should_write_external_id": True,
            "idempotent_replay": False,
        }
    )
    sig = _sign_webhook(secret, ts, promoted_body)
    promoted_ids: list[str] = []

    async def on_promoted(ev: PrincipalPromotedWebhookEvent) -> None:
        promoted_ids.append(ev.principal_id)

    event = await handle_webhook_async(
        {
            "X-AnonSession-Signature": sig,
            "X-AnonSession-Event": "principal.promoted",
        },
        promoted_body,
        secret=secret,
        now_sec=ts + 5,
        on_promoted=on_promoted,
    )
    assert isinstance(event, PrincipalPromotedWebhookEvent)
    assert event.should_write_external_id is True
    assert promoted_ids == ["prn_new"]

    bad_event_sig = _sign_webhook(secret, ts, "{}")
    with pytest.raises(AnonSessionError) as exc_info:
        await handle_webhook_async(
            {
                "X-AnonSession-Signature": bad_event_sig,
                "X-AnonSession-Event": "unknown.event",
            },
            "{}",
            secret=secret,
            now_sec=ts + 5,
        )
    assert exc_info.value.status == 400
    assert exc_info.value.code == "unknown_webhook_event"
