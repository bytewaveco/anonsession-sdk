"""Webhook HMAC-SHA256 signature verification and typed event dispatch."""

from __future__ import annotations

import contextlib
import hashlib
import hmac
import inspect
import json
import time
from collections.abc import Awaitable, Callable

from .http import HeadersLike, _get_header_ci
from .policy import is_webhook_timestamp_valid
from .types import (
    AnonSessionError,
    AnonSessionWebhookEvent,
    ClaimOutcome,
    JsonObject,
    PrincipalExpiredWebhookEvent,
    PrincipalMergedWebhookEvent,
    PrincipalPromotedWebhookEvent,
)

SyncPromotedHandler = Callable[[PrincipalPromotedWebhookEvent], None]
SyncMergedHandler = Callable[[PrincipalMergedWebhookEvent], None]
SyncExpiredHandler = Callable[[PrincipalExpiredWebhookEvent], None]
SyncEventHandler = Callable[[AnonSessionWebhookEvent], None]

AsyncPromotedHandler = Callable[[PrincipalPromotedWebhookEvent], Awaitable[None] | None]
AsyncMergedHandler = Callable[[PrincipalMergedWebhookEvent], Awaitable[None] | None]
AsyncExpiredHandler = Callable[[PrincipalExpiredWebhookEvent], Awaitable[None] | None]
AsyncEventHandler = Callable[[AnonSessionWebhookEvent], Awaitable[None] | None]


def _parse_context_json(raw: str) -> JsonObject:
    try:
        parsed = json.loads(raw)
        return parsed if isinstance(parsed, dict) else {}
    except json.JSONDecodeError:
        return {}


def verify_webhook_signature(
    *,
    secret: str,
    header: str,
    raw_body: str | bytes,
    tolerance_sec: int = 300,
    now_sec: int | None = None,
) -> bool:
    """Verify an ``X-AnonSession-Signature: t=<unix>,v1=<hex>`` header using HMAC-SHA256.

    Applies constant-time digest comparison via :func:`hmac.compare_digest` and replay-window
    validation (default ``300`` seconds).

    Args:
        secret: Project webhook signing secret (``whsec_...``).
        header: Raw value of the incoming ``X-AnonSession-Signature`` HTTP header.
        raw_body: Exact raw request body received over the wire before JSON parsing.
        tolerance_sec: Maximum allowed timestamp drift in seconds (default: ``300``).
        now_sec: Optional current Unix timestamp in seconds (primarily for deterministic tests).

    Returns:
        ``True`` if the timestamp is within tolerance and the HMAC-SHA256 signature matches.
    """
    now = int(time.time()) if now_sec is None else now_sec
    timestamp: int | None = None
    sig_hex: str | None = None

    for part in header.split(","):
        trimmed = part.strip()
        if trimmed.startswith("t="):
            with contextlib.suppress(ValueError):
                timestamp = int(trimmed[2:])
        elif trimmed.startswith("v1="):
            sig_hex = trimmed[3:]

    if timestamp is None or not sig_hex:
        return False
    if not is_webhook_timestamp_valid(timestamp, now, tolerance_sec):
        return False

    body_bytes = raw_body.encode("utf-8") if isinstance(raw_body, str) else raw_body
    payload = f"{timestamp}.".encode("ascii") + body_bytes
    expected_hex = hmac.new(secret.encode("utf-8"), payload, hashlib.sha256).hexdigest()

    return hmac.compare_digest(expected_hex, sig_hex.lower())


def verify_webhook_request(
    headers: HeadersLike,
    raw_body: str | bytes,
    *,
    secret: str,
    tolerance_sec: int = 300,
    now_sec: int | None = None,
) -> AnonSessionWebhookEvent:
    """Verify an incoming webhook request and return the strongly typed event.

    Validates ``X-AnonSession-Signature``, ``X-AnonSession-Event``, and optional
    ``X-AnonSession-Delivery`` headers against the exact raw body.

    Args:
        headers: Incoming HTTP request headers (case-insensitive lookup).
        raw_body: Exact raw request body received over the wire before JSON parsing.
        secret: Project webhook signing secret (``whsec_...``).
        tolerance_sec: Maximum allowed timestamp drift in seconds (default: ``300``).
        now_sec: Optional current Unix timestamp in seconds (for deterministic tests).

    Returns:
        Verified and parsed :data:`AnonSessionWebhookEvent`.

    Raises:
        AnonSessionError: With status ``401`` on invalid/missing signature or ``400`` on
            unknown/malformed event payload.
    """
    signature = _get_header_ci(headers, "x-anonsession-signature") or ""
    event_type = _get_header_ci(headers, "x-anonsession-event") or ""
    delivery_id = _get_header_ci(headers, "x-anonsession-delivery")
    body_str = raw_body.decode("utf-8") if isinstance(raw_body, bytes) else raw_body

    valid = verify_webhook_signature(
        secret=secret,
        header=signature,
        raw_body=body_str,
        tolerance_sec=tolerance_sec,
        now_sec=now_sec,
    )
    if not valid:
        raise AnonSessionError(
            401,
            "invalid_webhook_signature",
            "X-AnonSession-Signature verification failed",
        )

    try:
        parsed = json.loads(body_str)
    except json.JSONDecodeError as exc:
        raise AnonSessionError(
            400,
            "invalid_webhook_payload",
            "Webhook body is not valid JSON",
        ) from exc

    if not isinstance(parsed, dict):
        raise AnonSessionError(
            400,
            "invalid_webhook_payload",
            "Webhook body must be a JSON object",
        )

    if event_type == "principal.expired":
        raw_ids = parsed.get("principal_ids")
        principal_ids = (
            [item for item in raw_ids if isinstance(item, str)] if isinstance(raw_ids, list) else []
        )
        return PrincipalExpiredWebhookEvent(
            delivery_id=delivery_id,
            principal_ids=principal_ids,
        )

    if event_type in ("principal.promoted", "principal.merged"):
        principal_id = parsed.get("principal_id")
        provider = parsed.get("provider")
        provider_user_id = parsed.get("provider_user_id")
        if (
            not isinstance(principal_id, str)
            or not isinstance(provider, str)
            or not isinstance(provider_user_id, str)
        ):
            raise AnonSessionError(
                400,
                "invalid_webhook_payload",
                f"Malformed {event_type} webhook payload",
            )

        raw_ctx = parsed.get("context_json")
        context_json = raw_ctx if isinstance(raw_ctx, str) else "{}"
        raw_merged_from = parsed.get("merged_from_principal_id")
        merged_from = raw_merged_from if isinstance(raw_merged_from, str) else None

        raw_outcome = ClaimOutcome(
            outcome="merged" if event_type == "principal.merged" else "promoted",
            principal_id=principal_id,
            merged_from_principal_id=merged_from,
            provider=provider,
            provider_user_id=provider_user_id,
            context_json=context_json,
            should_write_external_id=parsed.get("should_write_external_id") is True,
            idempotent_replay=parsed.get("idempotent_replay") is True,
        )

        if event_type == "principal.merged":
            if not merged_from:
                raise AnonSessionError(
                    400,
                    "invalid_webhook_payload",
                    "principal.merged payload missing merged_from_principal_id",
                )
            return PrincipalMergedWebhookEvent(
                delivery_id=delivery_id,
                principal_id=principal_id,
                merged_from_principal_id=merged_from,
                provider=provider,
                user_id=provider_user_id,
                context=_parse_context_json(context_json),
                raw=raw_outcome,
            )

        return PrincipalPromotedWebhookEvent(
            delivery_id=delivery_id,
            principal_id=principal_id,
            provider=provider,
            user_id=provider_user_id,
            context=_parse_context_json(context_json),
            should_write_external_id=parsed.get("should_write_external_id") is True,
            raw=raw_outcome,
        )

    raise AnonSessionError(
        400,
        "unknown_webhook_event",
        f"Unsupported X-AnonSession-Event header: {event_type or '(missing)'}",
    )


def handle_webhook(
    headers: HeadersLike,
    raw_body: str | bytes,
    *,
    secret: str,
    on_promoted: SyncPromotedHandler | None = None,
    on_merged: SyncMergedHandler | None = None,
    on_expired: SyncExpiredHandler | None = None,
    on_event: SyncEventHandler | None = None,
    tolerance_sec: int = 300,
    now_sec: int | None = None,
) -> AnonSessionWebhookEvent:
    """Verify an incoming webhook request and dispatch it to matching synchronous handlers.

    Args:
        headers: Incoming HTTP request headers.
        raw_body: Exact raw request body received over the wire.
        secret: Project webhook signing secret (``whsec_...``).
        on_promoted: Optional handler invoked for ``principal.promoted`` events.
        on_merged: Optional handler invoked for ``principal.merged`` events.
        on_expired: Optional handler invoked for ``principal.expired`` events.
        on_event: Optional catch-all handler invoked after any event-specific handler.
        tolerance_sec: Maximum allowed timestamp drift in seconds (default: ``300``).
        now_sec: Optional current Unix timestamp in seconds (for deterministic tests).

    Returns:
        The verified :data:`AnonSessionWebhookEvent` after handlers complete.

    Raises:
        AnonSessionError: When signature verification fails or the payload is malformed.
    """
    event = verify_webhook_request(
        headers,
        raw_body,
        secret=secret,
        tolerance_sec=tolerance_sec,
        now_sec=now_sec,
    )

    if isinstance(event, PrincipalPromotedWebhookEvent) and on_promoted is not None:
        on_promoted(event)
    elif isinstance(event, PrincipalMergedWebhookEvent) and on_merged is not None:
        on_merged(event)
    elif isinstance(event, PrincipalExpiredWebhookEvent) and on_expired is not None:
        on_expired(event)

    if on_event is not None:
        on_event(event)

    return event


async def handle_webhook_async(
    headers: HeadersLike,
    raw_body: str | bytes,
    *,
    secret: str,
    on_promoted: AsyncPromotedHandler | None = None,
    on_merged: AsyncMergedHandler | None = None,
    on_expired: AsyncExpiredHandler | None = None,
    on_event: AsyncEventHandler | None = None,
    tolerance_sec: int = 300,
    now_sec: int | None = None,
) -> AnonSessionWebhookEvent:
    """Verify an incoming webhook request and dispatch it to sync or async handlers.

    Args:
        headers: Incoming HTTP request headers.
        raw_body: Exact raw request body received over the wire.
        secret: Project webhook signing secret (``whsec_...``).
        on_promoted: Optional sync/async handler invoked for ``principal.promoted`` events.
        on_merged: Optional sync/async handler invoked for ``principal.merged`` events.
        on_expired: Optional sync/async handler invoked for ``principal.expired`` events.
        on_event: Optional sync/async catch-all handler invoked after any specific handler.
        tolerance_sec: Maximum allowed timestamp drift in seconds (default: ``300``).
        now_sec: Optional current Unix timestamp in seconds (for deterministic tests).

    Returns:
        The verified :data:`AnonSessionWebhookEvent` after handlers complete.

    Raises:
        AnonSessionError: When signature verification fails or the payload is malformed.
    """
    event = verify_webhook_request(
        headers,
        raw_body,
        secret=secret,
        tolerance_sec=tolerance_sec,
        now_sec=now_sec,
    )

    if isinstance(event, PrincipalPromotedWebhookEvent) and on_promoted is not None:
        res = on_promoted(event)
        if inspect.isawaitable(res):
            await res
    elif isinstance(event, PrincipalMergedWebhookEvent) and on_merged is not None:
        res = on_merged(event)
        if inspect.isawaitable(res):
            await res
    elif isinstance(event, PrincipalExpiredWebhookEvent) and on_expired is not None:
        res = on_expired(event)
        if inspect.isawaitable(res):
            await res

    if on_event is not None:
        res = on_event(event)
        if inspect.isawaitable(res):
            await res

    return event
