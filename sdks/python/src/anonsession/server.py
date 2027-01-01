"""Provider-agnostic synchronous and asynchronous server SDKs for AnonSession."""

from __future__ import annotations

import inspect
import json
import threading
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import Literal
from urllib.parse import quote, urlencode

import httpx

from .http import (
    DEFAULT_ANONSESSION_BASE_URL,
    AnonHttpClient,
    AsyncAnonHttpClient,
    HeadersLike,
    _create_isolated_async_client,
    _create_isolated_sync_client,
    extract_bearer_from_headers,
    extract_cookie_from_headers,
)
from .jwks import AsyncJwksVerifier, AsyncVerifyFn, JwksVerifier, SyncVerifyFn
from .policy import (
    extract_verified_email,
    is_canonical_principal_id,
    resolve_authenticated_principal_id,
    select_session_kind,
)
from .types import (
    AnonJwtClaims,
    AnonSessionError,
    AnonSessionWebhookEvent,
    AnonymousSession,
    AppSession,
    AuthenticatedSession,
    AuthenticatedUserInput,
    ClaimOutcome,
    DeferredClaimCreated,
    HandoffPreviewResult,
    JsonObject,
    MintSessionResponse,
    PrincipalExportFilter,
    PrincipalExportResult,
    PrincipalInfo,
    RedirectClaimStarted,
    ResolveProviderResponse,
    SessionTransport,
    SessionType,
)
from .webhook import (
    AsyncEventHandler,
    AsyncExpiredHandler,
    AsyncMergedHandler,
    AsyncPromotedHandler,
    SyncEventHandler,
    SyncExpiredHandler,
    SyncMergedHandler,
    SyncPromotedHandler,
)
from .webhook import handle_webhook as dispatch_webhook
from .webhook import handle_webhook_async as dispatch_webhook_async


@dataclass(frozen=True)
class PromoteHookEvent:
    """Event payload passed to ``on_promote`` hooks.

    Attributes:
        principal_id: Canonical principal identifier promoted onto the new account (``prn_...``).
        provider: Provider slug supplied during the claim.
        user_id: User identifier in your auth system.
        context: Server-controlled JSON context originally attached to the anonymous principal.
        should_write_external_id: ``True`` when the host app may persist ``principal_id`` to the
            provider's ``external_id``.
        outcome: Full :class:`ClaimOutcome` returned by AnonSession.
    """

    principal_id: str
    provider: str
    user_id: str
    context: JsonObject
    should_write_external_id: bool
    outcome: ClaimOutcome


@dataclass(frozen=True)
class MergeHookEvent:
    """Event payload passed to ``on_merge`` hooks.

    Attributes:
        from_principal_id: Anonymous principal identifier whose rows should be re-parented
            (``prn_...``).
        to_principal_id: Existing account's canonical surviving principal identifier (``prn_...``).
        provider: Provider slug supplied during the claim.
        user_id: User identifier in your auth system.
        context: Server-controlled JSON context originally attached to the merged guest principal.
        outcome: Full :class:`ClaimOutcome` returned by AnonSession.
    """

    from_principal_id: str
    to_principal_id: str
    provider: str
    user_id: str
    context: JsonObject
    outcome: ClaimOutcome


@dataclass(frozen=True)
class MintedSession:
    """Server-minted session credentials paired with any ``Set-Cookie`` header.

    Attributes:
        session: Minted :class:`MintSessionResponse` payload.
        set_cookie: ``Set-Cookie`` header value to forward to the browser when present, or
            ``None``.
    """

    session: MintSessionResponse
    set_cookie: str | None


@dataclass(frozen=True)
class ClaimResult:
    """Normalized result returned by ``claim()``.

    Attributes:
        outcome: ``"promoted"`` when a new account adopts the guest principal; ``"merged"`` when
            linking into an existing account.
        principal_id: Canonical surviving principal identifier (``prn_...``).
        merged_from_principal_id: Guest principal identifier whose rows should be re-parented when
            ``outcome == "merged"``, otherwise ``None``.
        provider: Auth provider slug.
        user_id: User identifier in your auth system.
        context: Parsed server-controlled JSON context originally attached to the principal.
        should_write_external_id: ``True`` when the host app may persist ``principal_id`` to the
            provider's ``external_id``.
        idempotent_replay: ``True`` when this response is an idempotent replay of an
            already-completed claim.
        clear_cookie_header: ``Set-Cookie`` header clearing ``as_refresh`` on browser
            redirect/embedded claims, or ``None``.
        raw: Raw API :class:`ClaimOutcome` payload.
    """

    outcome: Literal["promoted", "merged"]
    principal_id: str
    merged_from_principal_id: str | None
    provider: str
    user_id: str
    context: JsonObject
    should_write_external_id: bool
    idempotent_replay: bool
    clear_cookie_header: str | None
    raw: ClaimOutcome


SyncPromoteHook = Callable[[PromoteHookEvent], None]
SyncMergeHook = Callable[[MergeHookEvent], None]
AsyncPromoteHook = Callable[[PromoteHookEvent], Awaitable[None] | None]
AsyncMergeHook = Callable[[MergeHookEvent], Awaitable[None] | None]


def _parse_context_json(raw: str) -> JsonObject:
    try:
        parsed = json.loads(raw)
        return parsed if isinstance(parsed, dict) else {}
    except json.JSONDecodeError:
        return {}


def _build_claim_body(
    headers: HeadersLike | None,
    *,
    provider: str,
    user_id: str,
    external_id: str | None,
    email: str | None,
    email_verified: bool,
    state: str | None,
    claim_code: str | None,
    deferred_token: str | None,
    skip_email_check: bool,
    refresh_token: str | None,
) -> JsonObject:
    resolved_refresh = (
        refresh_token
        if refresh_token is not None
        else (extract_cookie_from_headers(headers) if headers is not None else None)
    )
    provider_had_external_id = is_canonical_principal_id(external_id)

    if state:
        body: JsonObject = {
            "mode": "redirect",
            "state": state,
            "provider": provider,
            "provider_user_id": user_id,
            "provider_had_external_id": provider_had_external_id,
        }
        if resolved_refresh is not None:
            body["refresh_token"] = resolved_refresh
        return body

    if claim_code or deferred_token:
        body = {
            "skip_email_check": skip_email_check,
            "provider": provider,
            "provider_user_id": user_id,
            "provider_had_external_id": provider_had_external_id,
        }
        if claim_code:
            body.update(mode="handoff", claim_code=claim_code)
        else:
            body.update(mode="deferred", deferred_token=deferred_token)
        verified = extract_verified_email(email, email_verified)
        if verified is not None:
            body["verified_email"] = verified
        return body

    body = {
        "mode": "embedded",
        "provider": provider,
        "provider_user_id": user_id,
        "provider_had_external_id": provider_had_external_id,
    }
    if resolved_refresh is not None:
        body["refresh_token"] = resolved_refresh
    return body


def _export_path(
    limit: int | None,
    cursor: str | None,
    state: PrincipalExportFilter | None,
) -> str:
    params = {"limit": limit, "cursor": cursor, "state": state}
    query = urlencode({k: v for k, v in params.items() if v is not None})
    return f"/v1/principals/export?{query}" if query else "/v1/principals/export"


_LINK_TTL_SEC = 60.0
_MAX_LINK_ENTRIES = 10_000
_MAX_NOT_FOUND_ENTRIES = 10_000

_LinkKey = tuple[str, str]


class _LinkCache:
    """Remembers which principal a provider user is linked to, or that there is none."""

    def __init__(self, not_found_ttl_ms: int) -> None:
        self._not_found_ttl_sec = not_found_ttl_ms / 1000.0
        self._lock = threading.Lock()
        self._links: dict[_LinkKey, tuple[str, float]] = {}
        self._not_found: dict[_LinkKey, float] = {}
        self._deletion_gen = 0
        self._claim_gen = 0

    def generations(self) -> tuple[int, int]:
        """Return ``(deletion_gen, claim_gen)`` snapshot for ordering concurrent requests."""
        with self._lock:
            return self._deletion_gen, self._claim_gen

    def get(self, key: _LinkKey) -> tuple[bool, str | None]:
        """Return ``(known, principal_id)`` from entries that have not expired."""
        now = time.monotonic()
        with self._lock:
            link = self._links.get(key)
            if link is not None and now - link[1] < _LINK_TTL_SEC:
                return True, link[0]
            missed_at = self._not_found.get(key)
            return missed_at is not None and self._is_live(missed_at, now), None

    def store_link(
        self,
        key: _LinkKey,
        principal_id: str,
        *,
        expected_deletion_gen: int | None = None,
    ) -> bool:
        with self._lock:
            if expected_deletion_gen is not None and self._deletion_gen != expected_deletion_gen:
                return False
            self._store_link_locked(key, principal_id)
            return True

    def record_claim(
        self,
        key: _LinkKey,
        principal_id: str | None,
        *,
        expected_deletion_gen: int,
    ) -> None:
        with self._lock:
            self._claim_gen += 1
            self._not_found.pop(key, None)
            if principal_id is not None and self._deletion_gen == expected_deletion_gen:
                self._store_link_locked(key, principal_id)

    def store_not_found(
        self,
        key: _LinkKey,
        lookup_started: float,
        *,
        expected_claim_gen: int | None = None,
    ) -> tuple[bool, str | None]:
        """Record a miss unless a claim raced the lookup. Returns ``(needs_revalidate, link)``."""
        with self._lock:
            link = self._links.get(key)
            if link is not None and link[1] >= lookup_started:
                return False, link[0]
            if expected_claim_gen is not None and self._claim_gen != expected_claim_gen:
                return True, None
            if self._not_found_ttl_sec > 0:
                now = time.monotonic()
                if len(self._not_found) >= _MAX_NOT_FOUND_ENTRIES:
                    # Starting over when every entry is still live only costs extra lookups.
                    live = {k: t for k, t in self._not_found.items() if self._is_live(t, now)}
                    self._not_found = live if len(live) < _MAX_NOT_FOUND_ENTRIES else {}
                self._not_found[key] = now
            return False, None

    def forget_not_found(self, key: _LinkKey) -> None:
        with self._lock:
            self._claim_gen += 1
            self._not_found.pop(key, None)

    def forget_principal(self, principal_id: str) -> None:
        with self._lock:
            self._deletion_gen += 1
            self._links = {k: v for k, v in self._links.items() if v[0] != principal_id}

    def _store_link_locked(self, key: _LinkKey, principal_id: str) -> None:
        # Re-inserting keeps the dict ordered by age, so the first entry is always the oldest.
        self._links.pop(key, None)
        if len(self._links) >= _MAX_LINK_ENTRIES:
            del self._links[next(iter(self._links))]
        self._links[key] = (principal_id, time.monotonic())
        self._not_found.pop(key, None)

    def _is_live(self, missed_at: float, now: float) -> bool:
        return now - missed_at < self._not_found_ttl_sec


class AnonSessionServer:
    """Non-invasive, provider-agnostic synchronous server SDK for AnonSession.

    Verifies anonymous JWTs locally with zero network hops, pairs with any existing auth library
    (or no auth at all) via :meth:`resolve`, runs all four atomic claim flows via :meth:`claim`,
    and verifies signed webhook events via :meth:`handle_webhook`.
    """

    def __init__(
        self,
        *,
        project_id: str,
        secret_key: str,
        base_url: str = DEFAULT_ANONSESSION_BASE_URL,
        expected_issuer: str | None = None,
        webhook_secret: str | None = None,
        on_promote: SyncPromoteHook | None = None,
        on_merge: SyncMergeHook | None = None,
        run_hooks_on_replay: bool = True,
        http_client: httpx.Client | None = None,
        verify_algorithm: SyncVerifyFn | None = None,
        jwks_cache_ttl_ms: int = 300_000,
        jwks_stale_if_error_ms: int = 3_600_000,
        clock_skew_sec: int = 30,
        resolve_not_found_cache_ttl_ms: int = 5_000,
    ) -> None:
        """Create a provider-agnostic synchronous AnonSession server helper.

        Args:
            project_id: Project identifier (``prj_...``) used for JWKS discovery and ``aud``
                validation.
            secret_key: Project secret key (``sk_...``) for privileged server-side calls.
            base_url: Base URL of the AnonSession API (default: ``https://api.anonsession.com``).
            expected_issuer: Optional JWT ``iss`` override (default:
                ``{base_url}/v1/projects/{project_id}``).
            webhook_secret: Optional default webhook signing secret (``whsec_...``).
            on_promote: Optional hook invoked when a new account promotes an anonymous principal.
            on_merge: Optional hook invoked when a guest merges into an existing account.
            run_hooks_on_replay: Whether to invoke hooks on idempotent claim replays so failed
                hooks recover on retry (default: ``True``).
            http_client: Optional custom :class:`httpx.Client`.
            verify_algorithm: Optional custom signature verifier callback.
            jwks_cache_ttl_ms: How long signing keys are used before they are fetched again
                (default: ``300_000``).
            jwks_stale_if_error_ms: Maximum age of cached signing keys that may still be used while
                they cannot be refreshed (default: ``3_600_000``). Age counts from the last
                successful fetch, so a value at or below ``jwks_cache_ttl_ms`` has no effect.
            clock_skew_sec: Leeway in seconds for token ``exp`` and ``nbf`` checks (default:
                ``30``).
            resolve_not_found_cache_ttl_ms: How long :meth:`resolve` remembers that a user has no
                linked guest (default: ``60_000``). ``0`` looks the user up on every request.
                :meth:`claim` clears the entry in this process only, so other processes can keep
                reporting ``principal_linked=False`` for a newly linked user until it expires.
        """
        normalized_base = base_url.rstrip("/")
        self._owns_client = http_client is None
        self._raw_client = (
            http_client
            if http_client is not None
            else _create_isolated_sync_client(30.0, persist_cookies=False)
        )
        self._http = AnonHttpClient(
            base_url=normalized_base,
            api_key=secret_key,
            http_client=self._raw_client,
            persist_cookies=False,
        )
        self._jwks = JwksVerifier(
            jwks_url=f"{normalized_base}/v1/projects/{project_id}/.well-known/jwks.json",
            expected_issuer=expected_issuer or f"{normalized_base}/v1/projects/{project_id}",
            expected_audience=project_id,
            cache_ttl_ms=jwks_cache_ttl_ms,
            max_stale_ms=jwks_stale_if_error_ms,
            clock_tolerance_sec=clock_skew_sec,
            http_client=self._raw_client,
            verify_algorithm=verify_algorithm,
        )
        self._webhook_secret = webhook_secret
        self._on_promote = on_promote
        self._on_merge = on_merge
        self._run_hooks_on_replay = run_hooks_on_replay
        self._links = _LinkCache(resolve_not_found_cache_ttl_ms)

    def close(self) -> None:
        """Close the underlying HTTP client if owned by this instance."""
        if self._owns_client:
            self._raw_client.close()

    def __enter__(self) -> AnonSessionServer:
        """Enter the synchronous context manager."""
        return self

    def __exit__(self, *_args: object) -> None:
        """Exit the context manager and close any owned HTTP connection pool."""
        self.close()

    def refresh_jwks(self) -> None:
        """Fetch the project signing keys now, for example at startup or after a key rotation.

        Cached keys are kept when the fetch fails.

        Raises:
            AnonSessionError: When the JWKS endpoint returns a non-2xx response.
            httpx.HTTPError: When the JWKS endpoint cannot be reached.
        """
        self._jwks.refresh_keys()

    def verify_token(self, token: str) -> AnonJwtClaims:
        """Verify an anonymous Bearer JWT locally against the cached project JWKS.

        Enforces ``anon is True``, ``exp``, ``iss``, and ``aud``.

        Args:
            token: Compact anonymous JWT string.

        Returns:
            Verified :class:`AnonJwtClaims`.

        Raises:
            AnonSessionError: When the token is malformed, expired, not anonymous, or fails
                signature/claim checks.
        """
        claims = self._jwks.verify(token, require_anon=True, require_exp=True)
        return AnonJwtClaims.from_dict(claims)

    def verify_request(self, headers: HeadersLike) -> AnonymousSession | None:
        """Extract and locally verify an anonymous Bearer JWT with zero upstream hops.

        Works standalone with no auth provider configured.

        Args:
            headers: Incoming HTTP request headers.

        Returns:
            Verified :class:`AnonymousSession`, or ``None`` when absent or invalid.
        """
        bearer = extract_bearer_from_headers(headers)
        if not bearer:
            return None
        try:
            claims = self.verify_token(bearer)
            return AnonymousSession(
                principal_id=claims.sub,
                context=claims.ctx,
                expires_at=claims.exp,
                claims=claims,
            )
        except Exception:
            return None

    def resolve(
        self,
        headers: HeadersLike,
        authenticated_user: AuthenticatedUserInput | None = None,
    ) -> AppSession | None:
        """Resolve a single canonical session across authenticated and anonymous traffic.

        Authenticated users always take precedence over anonymous Bearer tokens. Omit
        ``authenticated_user`` (or pass ``None``) for guest-only routes.

        Warning:
            A ``prn_...`` ``authenticated_user.external_id`` is trusted as the user's identity
            without any check. Read it only from an immutable, server-controlled store or claim. A
            user who can edit it can take over another user's principal. Leave it ``None`` if
            unsure, and the user is looked up instead.

        A guest token issued before a claim stays valid until it expires. Check ``kind`` or
        ``is_anonymous``, not ``principal_id``, to decide whether someone is signed in.

        Args:
            headers: Incoming HTTP request headers.
            authenticated_user: Optional authenticated user resolved by your auth library.

        Returns:
            Unified :class:`AuthenticatedSession` or :class:`AnonymousSession`, or ``None`` when
            neither is present.

        Raises:
            AnonSessionError: When the user has no unexpired cache entry and the lookup fails.
        """
        if (
            select_session_kind(
                has_provider_user=authenticated_user is not None,
                has_valid_anon_claims=False,
            )
            == "authenticated"
            and authenticated_user is not None
        ):
            canonical_external_id = (
                authenticated_user.external_id
                if is_canonical_principal_id(authenticated_user.external_id)
                else None
            )
            resolved_link_id = (
                None
                if canonical_external_id is not None
                else self._resolve_canonical_principal_id(
                    authenticated_user.provider,
                    authenticated_user.user_id,
                )
            )
            principal_id = resolve_authenticated_principal_id(
                canonical_external_id,
                resolved_link_id,
                authenticated_user.user_id,
            )
            return AuthenticatedSession(
                principal_id=principal_id,
                principal_linked=bool(canonical_external_id or resolved_link_id),
                provider=authenticated_user.provider,
                user_id=authenticated_user.user_id,
                org_id=authenticated_user.org_id,
                email=authenticated_user.email,
            )

        return self.verify_request(headers)

    def mint_session(
        self,
        *,
        transport: SessionTransport = "bearer",
        session_type: SessionType | None = None,
        context: JsonObject | None = None,
        dedupe_key: str | None = None,
    ) -> MintedSession:
        """Mint an anonymous session from a trusted backend using ``sk_...``.

        Bypasses Turnstile, PoW, and public IP rate limits.

        Args:
            transport: Refresh token transport mode (default: ``"bearer"``).
            session_type: Optional session type (``"human"`` or ``"agent"``) recorded on the
                minted principal.
            context: Trusted server-controlled context stamped into the JWT ``ctx`` claim (max 512
                bytes serialized).
            dedupe_key: Deterministic deduplication key returning the same active principal across
                reconnects.

        Returns:
            :class:`MintedSession` containing the minted credentials and optional ``Set-Cookie``.

        Raises:
            AnonSessionError: When the API rejects the secret key or context payload.
        """
        body: JsonObject = {"transport": transport}
        if session_type is not None:
            body["session_type"] = session_type
        if context is not None:
            body["context_json"] = json.dumps(context)
        if dedupe_key is not None:
            body["dedupe_key"] = dedupe_key

        resp = self._http.request("POST", "/v1/sessions", body=body)
        return MintedSession(
            session=MintSessionResponse.from_dict(resp.data),
            set_cookie=resp.headers.get("set-cookie"),
        )

    def update_context(self, principal_id: str, context: JsonObject) -> PrincipalInfo:
        """Shallow-merge server-controlled ``context_json`` on an active anonymous principal.

        Args:
            principal_id: Target anonymous principal identifier (``prn_...``).
            context: JSON context patch to merge (max 512 bytes serialized result).

        Returns:
            Updated :class:`PrincipalInfo` record.

        Raises:
            AnonSessionError: When the principal is not found or context exceeds size limits.
        """
        resp = self._http.request(
            "PATCH",
            f"/v1/principals/{principal_id}/context",
            body={"context_json": json.dumps(context)},
        )
        return PrincipalInfo.from_dict(resp.data)

    def get_principal(self, principal_id: str) -> PrincipalInfo:
        """Fetch status, merge pointer, and metadata for a principal.

        Args:
            principal_id: Target principal identifier (``prn_...``).

        Returns:
            :class:`PrincipalInfo` record from AnonSession.

        Raises:
            AnonSessionError: When the principal does not exist.
        """
        resp = self._http.request("GET", f"/v1/principals/{principal_id}")
        return PrincipalInfo.from_dict(resp.data)

    def export_principals(
        self,
        *,
        limit: int | None = None,
        cursor: str | None = None,
        state: PrincipalExportFilter | None = None,
    ) -> PrincipalExportResult:
        """Read one page of the project's principals and the provider users linked to them.

        Use it for backups or to move off AnonSession. To read everything, pass ``next_cursor``
        back as ``cursor`` until ``has_more`` is ``False``. Pages read live data in ascending ID
        order, so a principal claimed after its page was read keeps its earlier state.

        Args:
            limit: Principals per page, from 1 to 500 (API default: 100).
            cursor: ``next_cursor`` from the previous page. Omit it for the first page.
            state: ``"all"`` (default), ``"anonymous"`` or ``"claimed"``.

        Returns:
            One :class:`PrincipalExportResult` page.

        Raises:
            AnonSessionError: When the secret key or a parameter is rejected.
        """
        resp = self._http.request("GET", _export_path(limit, cursor, state))
        return PrincipalExportResult.from_dict(resp.data)

    def revoke_principal(self, principal_id: str) -> None:
        """Revoke a principal and all of its active refresh-token families.

        Args:
            principal_id: Target principal identifier (``prn_...``).
        """
        self._http.request("POST", f"/v1/principals/{principal_id}/revoke")

    def delete_principal(self, principal_id: str) -> None:
        """Permanently delete a principal and everything stored about it.

        This removes its refresh tokens, claim tickets, provider links, and any guests merged into
        it. Use it for erasure requests such as GDPR. It cannot be undone. Access tokens already
        issued stay valid until they expire. Cached provider lookups on other servers can keep
        resolving the user to the deleted principal for up to one minute. Callers must also stop
        supplying the deleted principal through ``external_id``, provider metadata, application
        mappings, or existing authentication claims, because a trusted canonical ``external_id``
        bypasses provider lookup.

        Args:
            principal_id: Target principal identifier (``prn_...``).

        Raises:
            AnonSessionError: ``404 principal_not_found`` when it does not exist or was already
                deleted.
        """
        try:
            self._http.request("DELETE", f"/v1/principals/{quote(principal_id, safe='')}")
        finally:
            # Also on failure: the delete may have committed before the response was lost.
            self._links.forget_principal(principal_id)

    def resolve_provider_user(self, provider: str, user_id: str) -> ResolveProviderResponse:
        """Resolve ``(provider, user_id)`` to its canonical AnonSession ``principal_id``.

        Args:
            provider: Auth provider slug (for example ``"workos"``, ``"clerk"``, ``"twitch"``).
            user_id: User identifier in your auth system.

        Returns:
            :class:`ResolveProviderResponse` indicating whether a link exists and its principal ID.
        """
        resp = self._http.request(
            "POST",
            "/v1/principals/resolve",
            body={"provider": provider, "provider_user_id": user_id},
        )
        return ResolveProviderResponse.from_dict(resp.data)

    def start_redirect_claim(
        self,
        headers: HeadersLike | None = None,
        *,
        refresh_token: str | None = None,
    ) -> RedirectClaimStarted:
        """Start a Flow A redirect claim intent bound to the visitor's anonymous session.

        Extracts only the ``as_refresh`` cookie from ``headers`` and never forwards unrelated
        application cookies to AnonSession.

        Args:
            headers: Incoming HTTP request headers carrying the ``as_refresh`` cookie, or ``None``
                when passing ``refresh_token`` explicitly.
            refresh_token: Explicit opaque refresh token override.

        Returns:
            :class:`RedirectClaimStarted` containing ``ticket_id``, ``state``, and ``expires_at``.
        """
        resolved_refresh = (
            refresh_token
            if refresh_token is not None
            else (extract_cookie_from_headers(headers) if headers is not None else None)
        )
        body: JsonObject = {"refresh_token": resolved_refresh} if resolved_refresh else {}
        resp = self._http.request("POST", "/v1/claims/redirect", body=body)
        return RedirectClaimStarted.from_dict(resp.data)

    def create_deferred_claim(
        self,
        principal_id: str,
        *,
        ttl_seconds: int | None = None,
        expected_email: str | None = None,
    ) -> DeferredClaimCreated:
        """Create a Flow D long-lived deferred claim token (``dct_...``) for receipt links.

        Args:
            principal_id: Active anonymous principal identifier (``prn_...``).
            ttl_seconds: Optional custom token lifetime in seconds.
            expected_email: Optional expected email address enforced when the token is redeemed.

        Returns:
            :class:`DeferredClaimCreated` containing ``ticket_id``, ``deferred_token``, and
            ``expires_at``.
        """
        body: JsonObject = {"principal_id": principal_id}
        if ttl_seconds is not None:
            body["ttl_seconds"] = ttl_seconds
        if expected_email is not None:
            body["expected_email"] = expected_email

        resp = self._http.request("POST", "/v1/claims/deferred", body=body)
        return DeferredClaimCreated.from_dict(resp.data)

    def preview_handoff(self, claim_code: str) -> HandoffPreviewResult:
        """Look up a pending Flow C claim code without using or changing it.

        Show the signed-in person what they are about to claim, and call :meth:`claim` with the same
        code only after they confirm. Previews and handoff claims of one code share a rate limit,
        and all codes share a higher limit per project and server IP, so also limit attempts per
        user in your app.

        Args:
            claim_code: Human-entered claim code (``XXXX-YYYY``).

        Returns:
            :class:`HandoffPreviewResult` describing the guest.

        Raises:
            AnonSessionError: ``404 claim_code_not_found`` for an unknown code, ``409`` for an
                expired or used code, or ``429`` after too many attempts.
        """
        resp = self._http.request(
            "POST",
            "/v1/claims/handoff/preview",
            body={"claim_code": claim_code},
        )
        return HandoffPreviewResult.from_dict(resp.data)

    def claim(
        self,
        headers: HeadersLike | None,
        *,
        provider: str,
        user_id: str,
        external_id: str | None = None,
        email: str | None = None,
        email_verified: bool = False,
        state: str | None = None,
        claim_code: str | None = None,
        deferred_token: str | None = None,
        skip_email_check: bool = False,
        refresh_token: str | None = None,
    ) -> ClaimResult:
        """Atomically claim an anonymous principal across any of the four claim flows.

        - Pass ``state`` for Flow A (``redirect``).
        - Pass ``claim_code`` for Flow C (``handoff``).
        - Pass ``deferred_token`` for Flow D (``deferred``).
        - Omit all three for Flow B (``embedded``) using ``as_refresh`` or ``refresh_token``.

        If a hook raises, the error propagates although the claim itself is complete. Repeating a
        handoff or deferred claim for the same user replays the outcome and runs the hook again. A
        claim revokes the guest's refresh token, so an embedded claim cannot be repeated, and a
        redirect claim only for a short time. Handle the ``principal.promoted`` and
        ``principal.merged`` webhooks to recover in every flow.

        Guest tokens issued before the claim stay valid until they expire, and a promoted account
        keeps the guest's ``principal_id``. Never treat a matching ``principal_id`` as proof of
        sign-in.

        Args:
            headers: Incoming HTTP request headers (for reading ``as_refresh`` on
                redirect/embedded flows), or ``None`` for handoff/deferred flows.
            provider: Auth provider slug (for example ``"workos"``, ``"clerk"``).
            user_id: User identifier assigned by your auth system.
            external_id: Optional canonical ``prn_...`` ID already stored on your provider.
            email: Optional user email address. Claims started with an ``expected_email`` need it,
                together with ``email_verified``.
            email_verified: Whether your auth provider verified ownership of ``email``.
            state: Flow A OAuth ``state`` parameter.
            claim_code: Flow C human-entered claim code (``XXXX-YYYY``).
            deferred_token: Flow D deferred claim token (``dct_...``).
            skip_email_check: Set ``True`` to bypass the ``expected_email`` guard of a
                handoff or deferred claim.
            refresh_token: Explicit opaque refresh token override for redirect/embedded flows.

        Returns:
            Normalized :class:`ClaimResult`.

        Raises:
            AnonSessionError: When proof validation, email verification, or claim completion fails.
        """
        body = _build_claim_body(
            headers,
            provider=provider,
            user_id=user_id,
            external_id=external_id,
            email=email,
            email_verified=email_verified,
            state=state,
            claim_code=claim_code,
            deferred_token=deferred_token,
            skip_email_check=skip_email_check,
            refresh_token=refresh_token,
        )
        cache_key = (provider, user_id)
        deletion_gen, _ = self._links.generations()
        try:
            resp = self._http.request("POST", "/v1/claims/complete", body=body)
        except Exception:
            # Also on failure: the claim may have committed before the response was lost.
            self._links.record_claim(cache_key, None, expected_deletion_gen=deletion_gen)
            raise
        outcome = ClaimOutcome.from_dict(resp.data)
        context = _parse_context_json(outcome.context_json)

        self._links.record_claim(
            cache_key, outcome.principal_id, expected_deletion_gen=deletion_gen
        )

        if not outcome.idempotent_replay or self._run_hooks_on_replay:
            if outcome.outcome == "promoted" and self._on_promote is not None:
                self._on_promote(
                    PromoteHookEvent(
                        principal_id=outcome.principal_id,
                        provider=provider,
                        user_id=user_id,
                        context=context,
                        should_write_external_id=outcome.should_write_external_id,
                        outcome=outcome,
                    )
                )
            elif (
                outcome.outcome == "merged"
                and outcome.merged_from_principal_id is not None
                and self._on_merge is not None
            ):
                self._on_merge(
                    MergeHookEvent(
                        from_principal_id=outcome.merged_from_principal_id,
                        to_principal_id=outcome.principal_id,
                        provider=provider,
                        user_id=user_id,
                        context=context,
                        outcome=outcome,
                    )
                )

        return ClaimResult(
            outcome=outcome.outcome,
            principal_id=outcome.principal_id,
            merged_from_principal_id=outcome.merged_from_principal_id,
            provider=outcome.provider,
            user_id=outcome.provider_user_id,
            context=context,
            should_write_external_id=outcome.should_write_external_id,
            idempotent_replay=outcome.idempotent_replay,
            clear_cookie_header=resp.headers.get("set-cookie"),
            raw=outcome,
        )

    def handle_webhook(
        self,
        headers: HeadersLike,
        raw_body: str | bytes,
        *,
        on_promoted: SyncPromotedHandler | None = None,
        on_merged: SyncMergedHandler | None = None,
        on_expired: SyncExpiredHandler | None = None,
        on_event: SyncEventHandler | None = None,
        secret: str | None = None,
        tolerance_sec: int = 300,
        now_sec: int | None = None,
    ) -> AnonSessionWebhookEvent:
        """Verify an incoming signed webhook request and dispatch to synchronous handlers.

        Args:
            headers: Incoming HTTP webhook request headers.
            raw_body: Exact raw request body received over the wire.
            on_promoted: Optional handler for ``principal.promoted`` events.
            on_merged: Optional handler for ``principal.merged`` events.
            on_expired: Optional handler for ``principal.expired`` events.
            on_event: Optional catch-all handler invoked after any specific handler.
            secret: Optional webhook secret override (defaults to server ``webhook_secret``).
            tolerance_sec: Maximum allowed timestamp drift in seconds (default: ``300``).
            now_sec: Optional wall-clock Unix timestamp override.

        Returns:
            Verified :data:`AnonSessionWebhookEvent` after handlers finish.

        Raises:
            AnonSessionError: When no webhook secret is configured (``500``), signature
                verification fails (``401``), or the payload is malformed (``400``).
        """
        resolved_secret = secret if secret is not None else self._webhook_secret
        if not resolved_secret:
            raise AnonSessionError(
                500,
                "missing_webhook_secret",
                "Pass webhook_secret to create_anon_session() or secret to handle_webhook()",
            )
        return dispatch_webhook(
            headers,
            raw_body,
            secret=resolved_secret,
            on_promoted=on_promoted,
            on_merged=on_merged,
            on_expired=on_expired,
            on_event=on_event,
            tolerance_sec=tolerance_sec,
            now_sec=now_sec,
        )

    def _resolve_canonical_principal_id(self, provider: str, user_id: str) -> str | None:
        cache_key = (provider, user_id)
        known, principal_id = self._links.get(cache_key)
        if known:
            return principal_id

        deletion_gen, claim_gen = self._links.generations()
        lookup_started = time.monotonic()
        res = self.resolve_provider_user(provider, user_id)
        if res.found and res.principal_id:
            if not self._links.store_link(
                cache_key,
                res.principal_id,
                expected_deletion_gen=deletion_gen,
            ):
                fresh = self.resolve_provider_user(provider, user_id)
                return fresh.principal_id if fresh.found else None
            return res.principal_id
        needs_revalidate, raced_pid = self._links.store_not_found(
            cache_key,
            lookup_started,
            expected_claim_gen=claim_gen,
        )
        if raced_pid is not None:
            return raced_pid
        if needs_revalidate:
            fresh = self.resolve_provider_user(provider, user_id)
            return fresh.principal_id if fresh.found else None
        return None


class AsyncAnonSessionServer:
    """Non-invasive, provider-agnostic asynchronous server SDK for AnonSession.

    Verifies anonymous JWTs locally with zero network hops, pairs with any existing auth library
    (or no auth at all) via :meth:`resolve`, runs all four atomic claim flows via :meth:`claim`,
    and verifies signed webhook events via :meth:`handle_webhook`.
    """

    def __init__(
        self,
        *,
        project_id: str,
        secret_key: str,
        base_url: str = DEFAULT_ANONSESSION_BASE_URL,
        expected_issuer: str | None = None,
        webhook_secret: str | None = None,
        on_promote: AsyncPromoteHook | None = None,
        on_merge: AsyncMergeHook | None = None,
        run_hooks_on_replay: bool = True,
        http_client: httpx.AsyncClient | None = None,
        verify_algorithm: AsyncVerifyFn | None = None,
        jwks_cache_ttl_ms: int = 300_000,
        jwks_stale_if_error_ms: int = 3_600_000,
        clock_skew_sec: int = 30,
        resolve_not_found_cache_ttl_ms: int = 5_000,
    ) -> None:
        """Create a provider-agnostic asynchronous AnonSession server helper.

        Args:
            project_id: Project identifier (``prj_...``) used for JWKS discovery and ``aud``
                validation.
            secret_key: Project secret key (``sk_...``) for privileged server-side calls.
            base_url: Base URL of the AnonSession API (default: ``https://api.anonsession.com``).
            expected_issuer: Optional JWT ``iss`` override (default:
                ``{base_url}/v1/projects/{project_id}``).
            webhook_secret: Optional default webhook signing secret (``whsec_...``).
            on_promote: Optional sync/async hook invoked when a new account promotes a guest.
            on_merge: Optional sync/async hook invoked when a guest merges into an account.
            run_hooks_on_replay: Whether to invoke hooks on idempotent claim replays so failed
                hooks recover on retry (default: ``True``).
            http_client: Optional custom :class:`httpx.AsyncClient`.
            verify_algorithm: Optional custom sync/async signature verifier callback.
            jwks_cache_ttl_ms: How long signing keys are used before they are fetched again
                (default: ``300_000``).
            jwks_stale_if_error_ms: Maximum age of cached signing keys that may still be used while
                they cannot be refreshed (default: ``3_600_000``). Age counts from the last
                successful fetch, so a value at or below ``jwks_cache_ttl_ms`` has no effect.
            clock_skew_sec: Leeway in seconds for token ``exp`` and ``nbf`` checks (default:
                ``30``).
            resolve_not_found_cache_ttl_ms: How long :meth:`resolve` remembers that a user has no
                linked guest (default: ``60_000``). ``0`` looks the user up on every request.
                :meth:`claim` clears the entry in this process only, so other processes can keep
                reporting ``principal_linked=False`` for a newly linked user until it expires.
        """
        normalized_base = base_url.rstrip("/")
        self._owns_client = http_client is None
        self._raw_client = (
            http_client
            if http_client is not None
            else _create_isolated_async_client(30.0, persist_cookies=False)
        )
        self._http = AsyncAnonHttpClient(
            base_url=normalized_base,
            api_key=secret_key,
            http_client=self._raw_client,
            persist_cookies=False,
        )
        self._jwks = AsyncJwksVerifier(
            jwks_url=f"{normalized_base}/v1/projects/{project_id}/.well-known/jwks.json",
            expected_issuer=expected_issuer or f"{normalized_base}/v1/projects/{project_id}",
            expected_audience=project_id,
            cache_ttl_ms=jwks_cache_ttl_ms,
            max_stale_ms=jwks_stale_if_error_ms,
            clock_tolerance_sec=clock_skew_sec,
            http_client=self._raw_client,
            verify_algorithm=verify_algorithm,
        )
        self._webhook_secret = webhook_secret
        self._on_promote = on_promote
        self._on_merge = on_merge
        self._run_hooks_on_replay = run_hooks_on_replay
        self._links = _LinkCache(resolve_not_found_cache_ttl_ms)

    async def aclose(self) -> None:
        """Close the underlying async HTTP client if owned by this instance."""
        if self._owns_client:
            await self._raw_client.aclose()

    async def __aenter__(self) -> AsyncAnonSessionServer:
        """Enter the asynchronous context manager."""
        return self

    async def __aexit__(self, *_args: object) -> None:
        """Exit the async context manager and close any owned HTTP connection pool."""
        await self.aclose()

    async def refresh_jwks(self) -> None:
        """Fetch the project signing keys now, for example at startup or after a key rotation.

        Cached keys are kept when the fetch fails.

        Raises:
            AnonSessionError: When the JWKS endpoint returns a non-2xx response.
            httpx.HTTPError: When the JWKS endpoint cannot be reached.
        """
        await self._jwks.refresh_keys()

    async def verify_token(self, token: str) -> AnonJwtClaims:
        """Verify an anonymous Bearer JWT locally against the cached project JWKS.

        Enforces ``anon is True``, ``exp``, ``iss``, and ``aud``.

        Args:
            token: Compact anonymous JWT string.

        Returns:
            Verified :class:`AnonJwtClaims`.

        Raises:
            AnonSessionError: When the token is malformed, expired, not anonymous, or fails
                signature/claim checks.
        """
        claims = await self._jwks.verify(token, require_anon=True, require_exp=True)
        return AnonJwtClaims.from_dict(claims)

    async def verify_request(self, headers: HeadersLike) -> AnonymousSession | None:
        """Extract and locally verify an anonymous Bearer JWT with zero upstream hops.

        Works standalone with no auth provider configured.

        Args:
            headers: Incoming HTTP request headers.

        Returns:
            Verified :class:`AnonymousSession`, or ``None`` when absent or invalid.
        """
        bearer = extract_bearer_from_headers(headers)
        if not bearer:
            return None
        try:
            claims = await self.verify_token(bearer)
            return AnonymousSession(
                principal_id=claims.sub,
                context=claims.ctx,
                expires_at=claims.exp,
                claims=claims,
            )
        except Exception:
            return None

    async def resolve(
        self,
        headers: HeadersLike,
        authenticated_user: AuthenticatedUserInput | None = None,
    ) -> AppSession | None:
        """Resolve a single canonical session across authenticated and anonymous traffic.

        Authenticated users always take precedence over anonymous Bearer tokens. Omit
        ``authenticated_user`` (or pass ``None``) for guest-only routes.

        Warning:
            A ``prn_...`` ``authenticated_user.external_id`` is trusted as the user's identity
            without any check. Read it only from an immutable, server-controlled store or claim. A
            user who can edit it can take over another user's principal. Leave it ``None`` if
            unsure, and the user is looked up instead.

        A guest token issued before a claim stays valid until it expires. Check ``kind`` or
        ``is_anonymous``, not ``principal_id``, to decide whether someone is signed in.

        Args:
            headers: Incoming HTTP request headers.
            authenticated_user: Optional authenticated user resolved by your auth library.

        Returns:
            Unified :class:`AuthenticatedSession` or :class:`AnonymousSession`, or ``None`` when
            neither is present.

        Raises:
            AnonSessionError: When the user has no unexpired cache entry and the lookup fails.
        """
        if (
            select_session_kind(
                has_provider_user=authenticated_user is not None,
                has_valid_anon_claims=False,
            )
            == "authenticated"
            and authenticated_user is not None
        ):
            canonical_external_id = (
                authenticated_user.external_id
                if is_canonical_principal_id(authenticated_user.external_id)
                else None
            )
            resolved_link_id = (
                None
                if canonical_external_id is not None
                else await self._resolve_canonical_principal_id(
                    authenticated_user.provider,
                    authenticated_user.user_id,
                )
            )
            principal_id = resolve_authenticated_principal_id(
                canonical_external_id,
                resolved_link_id,
                authenticated_user.user_id,
            )
            return AuthenticatedSession(
                principal_id=principal_id,
                principal_linked=bool(canonical_external_id or resolved_link_id),
                provider=authenticated_user.provider,
                user_id=authenticated_user.user_id,
                org_id=authenticated_user.org_id,
                email=authenticated_user.email,
            )

        return await self.verify_request(headers)

    async def mint_session(
        self,
        *,
        transport: SessionTransport = "bearer",
        session_type: SessionType | None = None,
        context: JsonObject | None = None,
        dedupe_key: str | None = None,
    ) -> MintedSession:
        """Mint an anonymous session from a trusted backend using ``sk_...``.

        Bypasses Turnstile, PoW, and public IP rate limits.

        Args:
            transport: Refresh token transport mode (default: ``"bearer"``).
            session_type: Optional session type (``"human"`` or ``"agent"``) recorded on the
                minted principal.
            context: Trusted server-controlled context stamped into the JWT ``ctx`` claim (max 512
                bytes serialized).
            dedupe_key: Deterministic deduplication key returning the same active principal across
                reconnects.

        Returns:
            :class:`MintedSession` containing the minted credentials and optional ``Set-Cookie``.

        Raises:
            AnonSessionError: When the API rejects the secret key or context payload.
        """
        body: JsonObject = {"transport": transport}
        if session_type is not None:
            body["session_type"] = session_type
        if context is not None:
            body["context_json"] = json.dumps(context)
        if dedupe_key is not None:
            body["dedupe_key"] = dedupe_key

        resp = await self._http.request("POST", "/v1/sessions", body=body)
        return MintedSession(
            session=MintSessionResponse.from_dict(resp.data),
            set_cookie=resp.headers.get("set-cookie"),
        )

    async def update_context(self, principal_id: str, context: JsonObject) -> PrincipalInfo:
        """Shallow-merge server-controlled ``context_json`` on an active anonymous principal.

        Args:
            principal_id: Target anonymous principal identifier (``prn_...``).
            context: JSON context patch to merge (max 512 bytes serialized result).

        Returns:
            Updated :class:`PrincipalInfo` record.

        Raises:
            AnonSessionError: When the principal is not found or context exceeds size limits.
        """
        resp = await self._http.request(
            "PATCH",
            f"/v1/principals/{principal_id}/context",
            body={"context_json": json.dumps(context)},
        )
        return PrincipalInfo.from_dict(resp.data)

    async def get_principal(self, principal_id: str) -> PrincipalInfo:
        """Fetch status, merge pointer, and metadata for a principal.

        Args:
            principal_id: Target principal identifier (``prn_...``).

        Returns:
            :class:`PrincipalInfo` record from AnonSession.

        Raises:
            AnonSessionError: When the principal does not exist.
        """
        resp = await self._http.request("GET", f"/v1/principals/{principal_id}")
        return PrincipalInfo.from_dict(resp.data)

    async def export_principals(
        self,
        *,
        limit: int | None = None,
        cursor: str | None = None,
        state: PrincipalExportFilter | None = None,
    ) -> PrincipalExportResult:
        """Read one page of the project's principals and the provider users linked to them.

        Use it for backups or to move off AnonSession. To read everything, pass ``next_cursor``
        back as ``cursor`` until ``has_more`` is ``False``. Pages read live data in ascending ID
        order, so a principal claimed after its page was read keeps its earlier state.

        Args:
            limit: Principals per page, from 1 to 500 (API default: 100).
            cursor: ``next_cursor`` from the previous page. Omit it for the first page.
            state: ``"all"`` (default), ``"anonymous"`` or ``"claimed"``.

        Returns:
            One :class:`PrincipalExportResult` page.

        Raises:
            AnonSessionError: When the secret key or a parameter is rejected.
        """
        resp = await self._http.request("GET", _export_path(limit, cursor, state))
        return PrincipalExportResult.from_dict(resp.data)

    async def revoke_principal(self, principal_id: str) -> None:
        """Revoke a principal and all of its active refresh-token families.

        Args:
            principal_id: Target principal identifier (``prn_...``).
        """
        await self._http.request("POST", f"/v1/principals/{principal_id}/revoke")

    async def delete_principal(self, principal_id: str) -> None:
        """Permanently delete a principal and everything stored about it.

        This removes its refresh tokens, claim tickets, provider links, and any guests merged into
        it. Use it for erasure requests such as GDPR. It cannot be undone. Access tokens already
        issued stay valid until they expire. Cached provider lookups on other servers can keep
        resolving the user to the deleted principal for up to one minute. Callers must also stop
        supplying the deleted principal through ``external_id``, provider metadata, application
        mappings, or existing authentication claims, because a trusted canonical ``external_id``
        bypasses provider lookup.

        Args:
            principal_id: Target principal identifier (``prn_...``).

        Raises:
            AnonSessionError: ``404 principal_not_found`` when it does not exist or was already
                deleted.
        """
        try:
            await self._http.request("DELETE", f"/v1/principals/{quote(principal_id, safe='')}")
        finally:
            # Also on failure: the delete may have committed before the response was lost.
            self._links.forget_principal(principal_id)

    async def resolve_provider_user(
        self,
        provider: str,
        user_id: str,
    ) -> ResolveProviderResponse:
        """Resolve ``(provider, user_id)`` to its canonical AnonSession ``principal_id``.

        Args:
            provider: Auth provider slug (for example ``"workos"``, ``"clerk"``, ``"twitch"``).
            user_id: User identifier in your auth system.

        Returns:
            :class:`ResolveProviderResponse` indicating whether a link exists and its principal ID.
        """
        resp = await self._http.request(
            "POST",
            "/v1/principals/resolve",
            body={"provider": provider, "provider_user_id": user_id},
        )
        return ResolveProviderResponse.from_dict(resp.data)

    async def start_redirect_claim(
        self,
        headers: HeadersLike | None = None,
        *,
        refresh_token: str | None = None,
    ) -> RedirectClaimStarted:
        """Start a Flow A redirect claim intent bound to the visitor's anonymous session.

        Extracts only the ``as_refresh`` cookie from ``headers`` and never forwards unrelated
        application cookies to AnonSession.

        Args:
            headers: Incoming HTTP request headers carrying the ``as_refresh`` cookie, or ``None``
                when passing ``refresh_token`` explicitly.
            refresh_token: Explicit opaque refresh token override.

        Returns:
            :class:`RedirectClaimStarted` containing ``ticket_id``, ``state``, and ``expires_at``.
        """
        resolved_refresh = (
            refresh_token
            if refresh_token is not None
            else (extract_cookie_from_headers(headers) if headers is not None else None)
        )
        body: JsonObject = {"refresh_token": resolved_refresh} if resolved_refresh else {}
        resp = await self._http.request("POST", "/v1/claims/redirect", body=body)
        return RedirectClaimStarted.from_dict(resp.data)

    async def create_deferred_claim(
        self,
        principal_id: str,
        *,
        ttl_seconds: int | None = None,
        expected_email: str | None = None,
    ) -> DeferredClaimCreated:
        """Create a Flow D long-lived deferred claim token (``dct_...``) for receipt links.

        Args:
            principal_id: Active anonymous principal identifier (``prn_...``).
            ttl_seconds: Optional custom token lifetime in seconds.
            expected_email: Optional expected email address enforced when the token is redeemed.

        Returns:
            :class:`DeferredClaimCreated` containing ``ticket_id``, ``deferred_token``, and
            ``expires_at``.
        """
        body: JsonObject = {"principal_id": principal_id}
        if ttl_seconds is not None:
            body["ttl_seconds"] = ttl_seconds
        if expected_email is not None:
            body["expected_email"] = expected_email

        resp = await self._http.request("POST", "/v1/claims/deferred", body=body)
        return DeferredClaimCreated.from_dict(resp.data)

    async def preview_handoff(self, claim_code: str) -> HandoffPreviewResult:
        """Look up a pending Flow C claim code without using or changing it.

        Show the signed-in person what they are about to claim, and call :meth:`claim` with the same
        code only after they confirm. Previews and handoff claims of one code share a rate limit,
        and all codes share a higher limit per project and server IP, so also limit attempts per
        user in your app.

        Args:
            claim_code: Human-entered claim code (``XXXX-YYYY``).

        Returns:
            :class:`HandoffPreviewResult` describing the guest.

        Raises:
            AnonSessionError: ``404 claim_code_not_found`` for an unknown code, ``409`` for an
                expired or used code, or ``429`` after too many attempts.
        """
        resp = await self._http.request(
            "POST",
            "/v1/claims/handoff/preview",
            body={"claim_code": claim_code},
        )
        return HandoffPreviewResult.from_dict(resp.data)

    async def claim(
        self,
        headers: HeadersLike | None,
        *,
        provider: str,
        user_id: str,
        external_id: str | None = None,
        email: str | None = None,
        email_verified: bool = False,
        state: str | None = None,
        claim_code: str | None = None,
        deferred_token: str | None = None,
        skip_email_check: bool = False,
        refresh_token: str | None = None,
    ) -> ClaimResult:
        """Atomically claim an anonymous principal across any of the four claim flows.

        - Pass ``state`` for Flow A (``redirect``).
        - Pass ``claim_code`` for Flow C (``handoff``).
        - Pass ``deferred_token`` for Flow D (``deferred``).
        - Omit all three for Flow B (``embedded``) using ``as_refresh`` or ``refresh_token``.

        If a hook raises, the error propagates although the claim itself is complete. Repeating a
        handoff or deferred claim for the same user replays the outcome and runs the hook again. A
        claim revokes the guest's refresh token, so an embedded claim cannot be repeated, and a
        redirect claim only for a short time. Handle the ``principal.promoted`` and
        ``principal.merged`` webhooks to recover in every flow.

        Guest tokens issued before the claim stay valid until they expire, and a promoted account
        keeps the guest's ``principal_id``. Never treat a matching ``principal_id`` as proof of
        sign-in.

        Args:
            headers: Incoming HTTP request headers (for reading ``as_refresh`` on
                redirect/embedded flows), or ``None`` for handoff/deferred flows.
            provider: Auth provider slug (for example ``"workos"``, ``"clerk"``).
            user_id: User identifier assigned by your auth system.
            external_id: Optional canonical ``prn_...`` ID already stored on your provider.
            email: Optional user email address. Claims started with an ``expected_email`` need it,
                together with ``email_verified``.
            email_verified: Whether your auth provider verified ownership of ``email``.
            state: Flow A OAuth ``state`` parameter.
            claim_code: Flow C human-entered claim code (``XXXX-YYYY``).
            deferred_token: Flow D deferred claim token (``dct_...``).
            skip_email_check: Set ``True`` to bypass the ``expected_email`` guard of a
                handoff or deferred claim.
            refresh_token: Explicit opaque refresh token override for redirect/embedded flows.

        Returns:
            Normalized :class:`ClaimResult`.

        Raises:
            AnonSessionError: When proof validation, email verification, or claim completion fails.
        """
        body = _build_claim_body(
            headers,
            provider=provider,
            user_id=user_id,
            external_id=external_id,
            email=email,
            email_verified=email_verified,
            state=state,
            claim_code=claim_code,
            deferred_token=deferred_token,
            skip_email_check=skip_email_check,
            refresh_token=refresh_token,
        )
        cache_key = (provider, user_id)
        deletion_gen, _ = self._links.generations()
        try:
            resp = await self._http.request("POST", "/v1/claims/complete", body=body)
        except Exception:
            # Also on failure: the claim may have committed before the response was lost.
            self._links.record_claim(cache_key, None, expected_deletion_gen=deletion_gen)
            raise
        outcome = ClaimOutcome.from_dict(resp.data)
        context = _parse_context_json(outcome.context_json)

        self._links.record_claim(
            cache_key, outcome.principal_id, expected_deletion_gen=deletion_gen
        )

        if not outcome.idempotent_replay or self._run_hooks_on_replay:
            if outcome.outcome == "promoted" and self._on_promote is not None:
                res = self._on_promote(
                    PromoteHookEvent(
                        principal_id=outcome.principal_id,
                        provider=provider,
                        user_id=user_id,
                        context=context,
                        should_write_external_id=outcome.should_write_external_id,
                        outcome=outcome,
                    )
                )
                if inspect.isawaitable(res):
                    await res
            elif (
                outcome.outcome == "merged"
                and outcome.merged_from_principal_id is not None
                and self._on_merge is not None
            ):
                res = self._on_merge(
                    MergeHookEvent(
                        from_principal_id=outcome.merged_from_principal_id,
                        to_principal_id=outcome.principal_id,
                        provider=provider,
                        user_id=user_id,
                        context=context,
                        outcome=outcome,
                    )
                )
                if inspect.isawaitable(res):
                    await res

        return ClaimResult(
            outcome=outcome.outcome,
            principal_id=outcome.principal_id,
            merged_from_principal_id=outcome.merged_from_principal_id,
            provider=outcome.provider,
            user_id=outcome.provider_user_id,
            context=context,
            should_write_external_id=outcome.should_write_external_id,
            idempotent_replay=outcome.idempotent_replay,
            clear_cookie_header=resp.headers.get("set-cookie"),
            raw=outcome,
        )

    async def handle_webhook(
        self,
        headers: HeadersLike,
        raw_body: str | bytes,
        *,
        on_promoted: AsyncPromotedHandler | None = None,
        on_merged: AsyncMergedHandler | None = None,
        on_expired: AsyncExpiredHandler | None = None,
        on_event: AsyncEventHandler | None = None,
        secret: str | None = None,
        tolerance_sec: int = 300,
        now_sec: int | None = None,
    ) -> AnonSessionWebhookEvent:
        """Verify an incoming signed webhook request and dispatch to sync or async handlers.

        Args:
            headers: Incoming HTTP webhook request headers.
            raw_body: Exact raw request body received over the wire.
            on_promoted: Optional sync/async handler for ``principal.promoted`` events.
            on_merged: Optional sync/async handler for ``principal.merged`` events.
            on_expired: Optional sync/async handler for ``principal.expired`` events.
            on_event: Optional sync/async catch-all handler invoked after any specific handler.
            secret: Optional webhook secret override (defaults to server ``webhook_secret``).
            tolerance_sec: Maximum allowed timestamp drift in seconds (default: ``300``).
            now_sec: Optional wall-clock Unix timestamp override.

        Returns:
            Verified :data:`AnonSessionWebhookEvent` after handlers finish.

        Raises:
            AnonSessionError: When no webhook secret is configured (``500``), signature
                verification fails (``401``), or the payload is malformed (``400``).
        """
        resolved_secret = secret if secret is not None else self._webhook_secret
        if not resolved_secret:
            raise AnonSessionError(
                500,
                "missing_webhook_secret",
                "Pass webhook_secret to create_async_anon_session() or secret to handle_webhook()",
            )
        return await dispatch_webhook_async(
            headers,
            raw_body,
            secret=resolved_secret,
            on_promoted=on_promoted,
            on_merged=on_merged,
            on_expired=on_expired,
            on_event=on_event,
            tolerance_sec=tolerance_sec,
            now_sec=now_sec,
        )

    async def _resolve_canonical_principal_id(self, provider: str, user_id: str) -> str | None:
        cache_key = (provider, user_id)
        known, principal_id = self._links.get(cache_key)
        if known:
            return principal_id

        deletion_gen, claim_gen = self._links.generations()
        lookup_started = time.monotonic()
        res = await self.resolve_provider_user(provider, user_id)
        if res.found and res.principal_id:
            if not self._links.store_link(
                cache_key,
                res.principal_id,
                expected_deletion_gen=deletion_gen,
            ):
                fresh = await self.resolve_provider_user(provider, user_id)
                return fresh.principal_id if fresh.found else None
            return res.principal_id
        needs_revalidate, raced_pid = self._links.store_not_found(
            cache_key,
            lookup_started,
            expected_claim_gen=claim_gen,
        )
        if raced_pid is not None:
            return raced_pid
        if needs_revalidate:
            fresh = await self.resolve_provider_user(provider, user_id)
            return fresh.principal_id if fresh.found else None
        return None


def create_anon_session(
    *,
    project_id: str,
    secret_key: str,
    base_url: str = DEFAULT_ANONSESSION_BASE_URL,
    expected_issuer: str | None = None,
    webhook_secret: str | None = None,
    on_promote: SyncPromoteHook | None = None,
    on_merge: SyncMergeHook | None = None,
    run_hooks_on_replay: bool = True,
    http_client: httpx.Client | None = None,
    verify_algorithm: SyncVerifyFn | None = None,
    jwks_cache_ttl_ms: int = 300_000,
    jwks_stale_if_error_ms: int = 3_600_000,
    clock_skew_sec: int = 30,
    resolve_not_found_cache_ttl_ms: int = 5_000,
) -> AnonSessionServer:
    """Create a configured synchronous :class:`AnonSessionServer`.

    Args:
        project_id: Project identifier (``prj_...``).
        secret_key: Project secret key (``sk_...``).
        base_url: Base URL of the AnonSession API (default: ``https://api.anonsession.com``).
        expected_issuer: Optional expected JWT ``iss`` claim override.
        webhook_secret: Optional default webhook signing secret (``whsec_...``).
        on_promote: Optional hook invoked when a new account promotes a guest principal.
        on_merge: Optional hook invoked when a guest merges into an existing account.
        run_hooks_on_replay: Whether to invoke hooks on idempotent claim replays.
        http_client: Optional custom :class:`httpx.Client`.
        verify_algorithm: Optional custom signature verifier callback.
        jwks_cache_ttl_ms: How long signing keys are used before they are fetched again (default:
            ``300_000``).
        jwks_stale_if_error_ms: Maximum age of cached signing keys that may still be used while
            they cannot be refreshed (default: ``3_600_000``). Age counts from the last
            successful fetch, so a value at or below ``jwks_cache_ttl_ms`` has no effect.
        clock_skew_sec: Leeway in seconds for token ``exp`` and ``nbf`` checks (default: ``30``).
        resolve_not_found_cache_ttl_ms: How long ``resolve()`` remembers that a user has no
            linked guest (default: ``60_000``). ``0`` looks the user up on every request.
            ``claim()`` clears the entry in this process only, so other processes can keep
            reporting ``principal_linked=False`` for a newly linked user until it expires.

    Returns:
        Configured :class:`AnonSessionServer` instance.
    """
    return AnonSessionServer(
        project_id=project_id,
        secret_key=secret_key,
        base_url=base_url,
        expected_issuer=expected_issuer,
        webhook_secret=webhook_secret,
        on_promote=on_promote,
        on_merge=on_merge,
        run_hooks_on_replay=run_hooks_on_replay,
        http_client=http_client,
        verify_algorithm=verify_algorithm,
        jwks_cache_ttl_ms=jwks_cache_ttl_ms,
        jwks_stale_if_error_ms=jwks_stale_if_error_ms,
        clock_skew_sec=clock_skew_sec,
        resolve_not_found_cache_ttl_ms=resolve_not_found_cache_ttl_ms,
    )


def create_async_anon_session(
    *,
    project_id: str,
    secret_key: str,
    base_url: str = DEFAULT_ANONSESSION_BASE_URL,
    expected_issuer: str | None = None,
    webhook_secret: str | None = None,
    on_promote: AsyncPromoteHook | None = None,
    on_merge: AsyncMergeHook | None = None,
    run_hooks_on_replay: bool = True,
    http_client: httpx.AsyncClient | None = None,
    verify_algorithm: AsyncVerifyFn | None = None,
    jwks_cache_ttl_ms: int = 300_000,
    jwks_stale_if_error_ms: int = 3_600_000,
    clock_skew_sec: int = 30,
    resolve_not_found_cache_ttl_ms: int = 5_000,
) -> AsyncAnonSessionServer:
    """Create a configured asynchronous :class:`AsyncAnonSessionServer`.

    Args:
        project_id: Project identifier (``prj_...``).
        secret_key: Project secret key (``sk_...``).
        base_url: Base URL of the AnonSession API (default: ``https://api.anonsession.com``).
        expected_issuer: Optional expected JWT ``iss`` claim override.
        webhook_secret: Optional default webhook signing secret (``whsec_...``).
        on_promote: Optional sync/async hook invoked when a new account promotes a guest principal.
        on_merge: Optional sync/async hook invoked when a guest merges into an existing account.
        run_hooks_on_replay: Whether to invoke hooks on idempotent claim replays.
        http_client: Optional custom :class:`httpx.AsyncClient`.
        verify_algorithm: Optional custom sync/async signature verifier callback.
        jwks_cache_ttl_ms: How long signing keys are used before they are fetched again (default:
            ``300_000``).
        jwks_stale_if_error_ms: Maximum age of cached signing keys that may still be used while
            they cannot be refreshed (default: ``3_600_000``). Age counts from the last
            successful fetch, so a value at or below ``jwks_cache_ttl_ms`` has no effect.
        clock_skew_sec: Leeway in seconds for token ``exp`` and ``nbf`` checks (default: ``30``).
        resolve_not_found_cache_ttl_ms: How long ``resolve()`` remembers that a user has no
            linked guest (default: ``60_000``). ``0`` looks the user up on every request.
            ``claim()`` clears the entry in this process only, so other processes can keep
            reporting ``principal_linked=False`` for a newly linked user until it expires.

    Returns:
        Configured :class:`AsyncAnonSessionServer` instance.
    """
    return AsyncAnonSessionServer(
        project_id=project_id,
        secret_key=secret_key,
        base_url=base_url,
        expected_issuer=expected_issuer,
        webhook_secret=webhook_secret,
        on_promote=on_promote,
        on_merge=on_merge,
        run_hooks_on_replay=run_hooks_on_replay,
        http_client=http_client,
        verify_algorithm=verify_algorithm,
        jwks_cache_ttl_ms=jwks_cache_ttl_ms,
        jwks_stale_if_error_ms=jwks_stale_if_error_ms,
        clock_skew_sec=clock_skew_sec,
        resolve_not_found_cache_ttl_ms=resolve_not_found_cache_ttl_ms,
    )
