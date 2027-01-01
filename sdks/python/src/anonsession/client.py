"""CLI, backend-agent, and autonomous-agent clients for AnonSession (sync and async)."""

from __future__ import annotations

import asyncio
import hashlib
import inspect
import secrets
import threading
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import Any, Protocol

import httpx

from .http import (
    DEFAULT_ANONSESSION_BASE_URL,
    AnonHttpClient,
    AsyncAnonHttpClient,
    _create_isolated_async_client,
    _create_isolated_sync_client,
)
from .policy import (
    AutoPowRetryContext,
    is_definitive_refresh_auth_error,
    should_refresh_access_token,
    should_retry_with_pow,
)
from .pow import solve_pow_challenge
from .types import (
    AnonSessionError,
    ClaimOutcome,
    HandoffClaimStarted,
    HandoffPollResponse,
    JsonObject,
    MintSessionResponse,
    PowChallengeResponse,
    RedirectClaimStarted,
    RefreshSessionResponse,
    SessionTransport,
    SessionType,
)


class TokenStorage(Protocol):
    """Synchronous persistence adapter for opaque refresh tokens in ``bearer`` mode."""

    def get_item(self, key: str) -> str | None:
        """Read a stored value by key.

        Args:
            key: Storage key name.

        Returns:
            Stored value, or ``None`` when absent.
        """
        ...

    def set_item(self, key: str, value: str) -> None:
        """Persist a string value under ``key``.

        Args:
            key: Storage key name.
            value: Value to store.
        """
        ...

    def remove_item(self, key: str) -> None:
        """Remove a stored value by key.

        Args:
            key: Storage key name.
        """
        ...


class AsyncTokenStorage(Protocol):
    """Asynchronous persistence adapter for opaque refresh tokens in ``bearer`` mode."""

    def get_item(self, key: str) -> str | Awaitable[str | None] | None:
        """Read a stored value by key (synchronously or asynchronously).

        Args:
            key: Storage key name.

        Returns:
            Stored value, ``None``, or an awaitable resolving to either.
        """
        ...

    def set_item(self, key: str, value: str) -> Awaitable[None] | None:
        """Persist a string value under ``key`` (synchronously or asynchronously).

        Args:
            key: Storage key name.
            value: Value to store.
        """
        ...

    def remove_item(self, key: str) -> Awaitable[None] | None:
        """Remove a stored value by key (synchronously or asynchronously).

        Args:
            key: Storage key name.
        """
        ...


class MemoryStorage:
    """In-memory :class:`TokenStorage` implementation."""

    def __init__(self) -> None:
        """Initialize an empty in-memory token store."""
        self._map: dict[str, str] = {}

    def get_item(self, key: str) -> str | None:
        """Read a stored value by key.

        Args:
            key: Storage key name.

        Returns:
            Stored value, or ``None`` when absent.
        """
        return self._map.get(key)

    def set_item(self, key: str, value: str) -> None:
        """Persist a string value under ``key``.

        Args:
            key: Storage key name.
            value: Value to store.
        """
        self._map[key] = value

    def remove_item(self, key: str) -> None:
        """Remove a stored value by key if present.

        Args:
            key: Storage key name.
        """
        self._map.pop(key, None)


@dataclass(frozen=True)
class ActiveHandoff:
    """Active PKCE cross-context handoff returned by ``start_handoff()``.

    Attributes:
        handoff_id: Handoff ticket identifier (``clm_...``).
        claim_code: Human-enterable claim code (``XXXX-YYYY``) displayed or passed to the browser
            claim URL.
        handoff_secret: High-entropy client-side PKCE secret kept locally for polling
            ``/v1/claims/handoff/poll``.
        expires_at: Handoff expiry Unix timestamp in seconds.
    """

    handoff_id: str
    claim_code: str
    handoff_secret: str
    expires_at: int


@dataclass(frozen=True)
class ActiveAnonSession:
    """Active anonymous session credentials returned by ``ensure_session()``.

    Attributes:
        principal_id: Stable canonical principal identifier (``prn_...``).
        access_token: Short-lived signed Bearer JWT.
        expires_at: Access token expiry Unix timestamp in seconds.
    """

    principal_id: str
    access_token: str
    expires_at: int


def _generate_pkce_pair() -> tuple[str, str]:
    secret = secrets.token_bytes(32).hex()
    challenge_hex = hashlib.sha256(secret.encode("utf-8")).hexdigest()
    return secret, challenge_hex


async def _maybe_await(value: Any) -> Any:
    if inspect.isawaitable(value):
        return await value
    return value


class AnonSessionClient:
    """Synchronous CLI and autonomous-agent client for AnonSession.

    Manages anonymous session minting, thread-safe refresh-token rotation, automatic SHA-256
    Proof-of-Work challenge solving, and PKCE human claim handoffs.
    """

    def __init__(
        self,
        *,
        publishable_key: str,
        base_url: str = DEFAULT_ANONSESSION_BASE_URL,
        transport: SessionTransport = "bearer",
        session_type: SessionType | None = None,
        storage: TokenStorage | None = None,
        storage_key: str = "anonsession.refresh_token",
        refresh_leeway_sec: int = 45,
        get_turnstile_token: Callable[[], str | None] | None = None,
        auto_pow: bool = True,
        mint_endpoint: str | None = None,
        http_client: httpx.Client | None = None,
    ) -> None:
        """Create a synchronous AnonSession client instance.

        Args:
            publishable_key: Project publishable key (``pk_...``).
            base_url: Base URL of the AnonSession API (default: ``https://api.anonsession.com``).
            transport: Refresh token transport (``"bearer"`` default, or ``"cookie"``).
            session_type: Optional self-reported session type label (``"human"`` or ``"agent"``)
                sent on ``POST /v1/sessions``. Display metadata only; not an authorization check.
            storage: Persistence backend used when ``transport == "bearer"`` (defaults to
                :class:`MemoryStorage`).
            storage_key: Storage key name for the opaque refresh token (default:
                ``"anonsession.refresh_token"``).
            refresh_leeway_sec: Refresh access tokens this many seconds before expiry (default:
                ``45``).
            get_turnstile_token: Optional Cloudflare Turnstile token provider callback.
            auto_pow: Automatically request and solve ``POST /v1/challenges/pow`` when minting
                returns ``403 pow_required`` or ``403 challenge_required`` (default: ``True``).
            mint_endpoint: Optional app-backend proxy URL that mints sessions server-side with
                ``sk_...`` and returns a :class:`MintSessionResponse` JSON body.
            http_client: Optional custom :class:`httpx.Client` instance.
        """
        self._owns_client = http_client is None
        self._raw_client = (
            http_client
            if http_client is not None
            else _create_isolated_sync_client(30.0, persist_cookies=(transport == "cookie"))
        )
        self._http = AnonHttpClient(
            base_url=base_url,
            api_key=publishable_key,
            http_client=self._raw_client,
            persist_cookies=(transport == "cookie"),
        )
        self._transport: SessionTransport = transport
        self._session_type: SessionType | None = session_type
        self._storage: TokenStorage = storage if storage is not None else MemoryStorage()
        self._storage_key = storage_key
        self._refresh_leeway_sec = refresh_leeway_sec
        self._get_turnstile_token = get_turnstile_token
        self._auto_pow = auto_pow
        self._mint_endpoint = mint_endpoint

        self._lock = threading.Lock()
        self._principal_id: str | None = None
        self._access_token: str | None = None
        self._expires_at: int = 0
        self._claimed: bool = False
        self._claim_outcome: ClaimOutcome | None = None
        self._session_generation: int = 0
        self._handoff_generations: dict[str, int] = {}

    def close(self) -> None:
        """Close the underlying HTTP client if owned by this instance."""
        if self._owns_client:
            self._raw_client.close()

    def __enter__(self) -> AnonSessionClient:
        """Enter the synchronous context manager."""
        return self

    def __exit__(self, *_args: object) -> None:
        """Exit the context manager and close any owned HTTP connection pool."""
        self.close()

    def get_principal_id(self) -> str | None:
        """Return the currently active or claimed canonical ``prn_...`` ID, or ``None``.

        Returns:
            Active or claimed principal ID, or ``None`` if no session is loaded.
        """
        return self._principal_id

    def is_claimed(self) -> bool:
        """Return whether this client's session has been redeemed via a claim handoff.

        Returns:
            ``True`` once transitioned to a terminal claimed state; otherwise ``False``.
        """
        return self._claimed

    def get_claim_outcome(self) -> ClaimOutcome | None:
        """Return the completed :class:`ClaimOutcome` if redeemed via handoff.

        Returns:
            Completed :class:`ClaimOutcome`, or ``None`` if unclaimed.
        """
        return self._claim_outcome

    def reset(self) -> None:
        """Clear all local and persisted credentials (including terminal claimed state)."""
        with self._lock:
            self._session_generation += 1
            self._handoff_generations.clear()
            self._principal_id = None
            self._access_token = None
            self._expires_at = 0
            self._claimed = False
            self._claim_outcome = None
            if self._transport == "bearer":
                self._storage.remove_item(self._storage_key)

    def request_pow_challenge(self) -> PowChallengeResponse:
        """Request a stateless SHA-256 Proof-of-Work challenge (``POST /v1/challenges/pow``).

        Returns:
            Signed challenge string, required leading-zero-bit difficulty, algorithm, and expiry.

        Raises:
            AnonSessionError: When the API rejects the publishable key or origin.
        """
        res = self._http.request("POST", "/v1/challenges/pow")
        return PowChallengeResponse.from_dict(res.data)

    def hydrate(
        self,
        session: MintSessionResponse | RefreshSessionResponse,
    ) -> None:
        """Hydrate the client with an externally minted or refreshed session.

        Args:
            session: Session payload containing ``principal_id``, ``access_token``,
                ``refresh_token``, and ``expires_at``.
        """
        with self._lock:
            self._hydrate_locked(
                principal_id=session.principal_id,
                access_token=session.access_token,
                refresh_token=session.refresh_token,
                expires_at=session.expires_at,
            )

    def _hydrate_locked(
        self,
        *,
        principal_id: str,
        access_token: str,
        refresh_token: str | None,
        expires_at: int,
    ) -> None:
        principal_changed = self._principal_id is not None and self._principal_id != principal_id
        if principal_changed or self._claimed:
            self._session_generation += 1
            self._handoff_generations.clear()
        self._principal_id = principal_id
        self._access_token = access_token
        self._expires_at = expires_at
        self._claimed = False
        self._claim_outcome = None
        if self._transport == "bearer":
            if refresh_token:
                self._storage.set_item(self._storage_key, refresh_token)
            elif principal_changed:
                self._storage.remove_item(self._storage_key)

    def _mint_fresh_session(self) -> MintSessionResponse:
        if self._mint_endpoint:
            ep_body: JsonObject = {"transport": self._transport}
            if self._session_type is not None:
                ep_body["session_type"] = self._session_type
            res = self._raw_client.post(
                self._mint_endpoint,
                json=ep_body,
            )
            if not res.is_success:
                raise AnonSessionError(
                    res.status_code,
                    f"mint_endpoint_{res.status_code}",
                    res.text or f"mint_endpoint failed ({res.status_code})",
                )
            return MintSessionResponse.from_dict(res.json())

        turnstile_token = self._get_turnstile_token() if self._get_turnstile_token else None
        base_body: JsonObject = {"transport": self._transport}
        if self._session_type is not None:
            base_body["session_type"] = self._session_type
        if turnstile_token:
            base_body["turnstile_token"] = turnstile_token

        try:
            resp = self._http.request("POST", "/v1/sessions", body=base_body)
            return MintSessionResponse.from_dict(resp.data)
        except AnonSessionError as err:
            if should_retry_with_pow(
                AutoPowRetryContext(
                    auto_pow=self._auto_pow,
                    has_turnstile_token=bool(turnstile_token),
                    status=err.status,
                    error_code=err.code,
                )
            ):
                pow_challenge = self.request_pow_challenge()
                nonce = solve_pow_challenge(pow_challenge.challenge, pow_challenge.difficulty)
                retry_body: JsonObject = {
                    "transport": self._transport,
                    "pow_challenge": pow_challenge.challenge,
                    "pow_nonce": nonce,
                }
                if self._session_type is not None:
                    retry_body["session_type"] = self._session_type
                retry_resp = self._http.request(
                    "POST",
                    "/v1/sessions",
                    body=retry_body,
                )
                return MintSessionResponse.from_dict(retry_resp.data)
            raise

    def ensure_session(self) -> ActiveAnonSession:
        """Ensure an active anonymous session exists, refreshing or minting as needed.

        Only falls through from refresh to mint on definitive ``401`` refresh-token authentication
        errors; transient ``5xx``, ``429``, and network failures are re-raised so existing visitor
        identities are never silently replaced.

        Returns:
            :class:`ActiveAnonSession` containing ``principal_id``, ``access_token``, and
            ``expires_at``.

        Raises:
            AnonSessionError: When the session is already claimed (``409``), refresh encounters a
                transient error, or minting fails.
        """
        with self._lock:
            if self._claimed:
                raise AnonSessionError(
                    409,
                    "session_already_claimed",
                    "Anonymous session has already been claimed; authenticate with your full "
                    "account provider or call reset()",
                )

            now_sec = int(time.time())
            if not should_refresh_access_token(
                bool(self._access_token and self._principal_id),
                self._expires_at,
                now_sec,
                self._refresh_leeway_sec,
            ):
                assert self._principal_id is not None and self._access_token is not None
                return ActiveAnonSession(
                    principal_id=self._principal_id,
                    access_token=self._access_token,
                    expires_at=self._expires_at,
                )

            stored_refresh = (
                self._storage.get_item(self._storage_key) if self._transport == "bearer" else None
            )
            if self._transport == "cookie" or stored_refresh:
                try:
                    refreshed = self._refresh_locked()
                    return ActiveAnonSession(
                        principal_id=refreshed.principal_id,
                        access_token=refreshed.access_token,
                        expires_at=refreshed.expires_at,
                    )
                except AnonSessionError as err:
                    if not is_definitive_refresh_auth_error(err.status, err.code):
                        raise
                    if self._transport == "bearer":
                        self._storage.remove_item(self._storage_key)

            minted = self._mint_fresh_session()
            self._hydrate_locked(
                principal_id=minted.principal_id,
                access_token=minted.access_token,
                refresh_token=minted.refresh_token,
                expires_at=minted.expires_at,
            )
            return ActiveAnonSession(
                principal_id=minted.principal_id,
                access_token=minted.access_token,
                expires_at=minted.expires_at,
            )

    def get_access_token(self) -> str:
        """Return a valid short-lived Bearer JWT.

        Returns:
            Signed Bearer access JWT string.

        Raises:
            AnonSessionError: When the session is already claimed or refreshing/minting fails.
        """
        return self.ensure_session().access_token

    def refresh(self) -> RefreshSessionResponse:
        """Rotate the opaque refresh token and update the cached Bearer JWT.

        Returns:
            Freshly rotated :class:`RefreshSessionResponse` from ``POST /v1/sessions/refresh``.

        Raises:
            AnonSessionError: When the refresh token is missing, expired, revoked, or reused
                outside the grace window.
        """
        with self._lock:
            return self._refresh_locked()

    def _refresh_locked(self) -> RefreshSessionResponse:
        refresh_token = (
            self._storage.get_item(self._storage_key) if self._transport == "bearer" else None
        )
        body: JsonObject = (
            {"refresh_token": refresh_token, "transport": self._transport}
            if refresh_token
            else {"transport": self._transport}
        )
        resp = self._http.request("POST", "/v1/sessions/refresh", body=body)
        data = RefreshSessionResponse.from_dict(resp.data)
        self._hydrate_locked(
            principal_id=data.principal_id,
            access_token=data.access_token,
            refresh_token=data.refresh_token,
            expires_at=data.expires_at,
        )
        return data

    def revoke(self) -> None:
        """Revoke the active anonymous refresh-token family and clear local credentials."""
        with self._lock:
            refresh_token = (
                self._storage.get_item(self._storage_key) if self._transport == "bearer" else None
            )
            body: JsonObject = {"refresh_token": refresh_token} if refresh_token else {}
            try:
                self._http.request("POST", "/v1/sessions/revoke", body=body)
            finally:
                self._session_generation += 1
                self._handoff_generations.clear()
                self._principal_id = None
                self._access_token = None
                self._expires_at = 0
                if self._transport == "bearer":
                    self._storage.remove_item(self._storage_key)

    def start_redirect_upgrade(self) -> RedirectClaimStarted:
        """Start a same-browser OAuth redirect upgrade intent bound to the current session.

        Returns:
            :class:`RedirectClaimStarted` containing the ticket ID and opaque OAuth ``state``.

        Raises:
            AnonSessionError: When the anonymous session cannot be established or the API rejects
                the request.
        """
        self.ensure_session()
        refresh_token = (
            self._storage.get_item(self._storage_key) if self._transport == "bearer" else None
        )
        body: JsonObject = {"refresh_token": refresh_token} if refresh_token else {}
        resp = self._http.request("POST", "/v1/claims/redirect", body=body)
        return RedirectClaimStarted.from_dict(resp.data)

    def start_handoff(self, *, expected_email: str | None = None) -> ActiveHandoff:
        """Start a PKCE cross-context handoff for CLIs, extensions, mobile apps, and agents.

        Args:
            expected_email: Optional email address that binds the claim code to one person. The app
                can then complete the claim only for a user whose verified email matches, ignoring
                case. Anyone else gets ``403 email_mismatch``.

        Returns:
            :class:`ActiveHandoff` containing ``handoff_id``, human ``claim_code``, locally kept
            ``handoff_secret``, and ``expires_at``.

        Raises:
            AnonSessionError: When the anonymous session cannot be established or handoff creation
                fails.
        """
        self.ensure_session()
        with self._lock:
            gen = self._session_generation
        secret, challenge_hex = _generate_pkce_pair()
        refresh_token = (
            self._storage.get_item(self._storage_key) if self._transport == "bearer" else None
        )
        body: JsonObject = (
            {"code_challenge": challenge_hex, "refresh_token": refresh_token}
            if refresh_token
            else {"code_challenge": challenge_hex}
        )
        if expected_email is not None:
            body["expected_email"] = expected_email
        resp = self._http.request("POST", "/v1/claims/handoff", body=body)
        started = HandoffClaimStarted.from_dict(resp.data)
        with self._lock:
            if self._session_generation == gen:
                self._handoff_generations[started.handoff_id] = gen
        return ActiveHandoff(
            handoff_id=started.handoff_id,
            claim_code=started.claim_code,
            handoff_secret=secret,
            expires_at=started.expires_at,
        )

    def poll_handoff(self, handoff: ActiveHandoff) -> HandoffPollResponse:
        """Poll a PKCE cross-context handoff using the locally retained ``handoff_secret``.

        When ``status == "redeemed"`` and the handoff still belongs to the active session
        generation, transitions this client into its terminal claimed state and clears anonymous
        credentials.

        Args:
            handoff: :class:`ActiveHandoff` returned by :meth:`start_handoff`.

        Returns:
            :class:`HandoffPollResponse` with ``status`` and optional :class:`ClaimOutcome`.

        Raises:
            AnonSessionError: When PKCE verification fails or the handoff does not exist.
        """
        with self._lock:
            expected_gen = self._handoff_generations.get(handoff.handoff_id)
        resp = self._http.request(
            "POST",
            "/v1/claims/handoff/poll",
            body={
                "handoff_id": handoff.handoff_id,
                "handoff_secret": handoff.handoff_secret,
            },
        )
        data = HandoffPollResponse.from_dict(resp.data)
        if data.status == "redeemed" and data.claim is not None:
            with self._lock:
                if expected_gen is not None and self._session_generation == expected_gen:
                    self._session_generation += 1
                    self._handoff_generations.clear()
                    self._principal_id = data.claim.principal_id
                    self._access_token = None
                    self._expires_at = 0
                    self._claimed = True
                    self._claim_outcome = data.claim
                    if self._transport == "bearer":
                        self._storage.remove_item(self._storage_key)
        return data

    def wait_for_handoff(
        self,
        handoff: ActiveHandoff,
        *,
        interval_sec: float = 1.5,
        cancel_check: Callable[[], bool] | None = None,
    ) -> ClaimOutcome | None:
        """Poll a PKCE handoff on a timer until redeemed, expired, or cancelled.

        Args:
            handoff: :class:`ActiveHandoff` returned by :meth:`start_handoff`.
            interval_sec: Polling interval in seconds (default: ``1.5``).
            cancel_check: Optional predicate returning ``True`` to cancel polling.

        Returns:
            Completed :class:`ClaimOutcome` once redeemed, or ``None`` if expired or cancelled.
        """
        while cancel_check is None or not cancel_check():
            res = self.poll_handoff(handoff)
            if res.status == "redeemed":
                return res.claim
            if res.status == "expired":
                return None
            time.sleep(interval_sec)
        return None


class AsyncAnonSessionClient:
    """Asynchronous client for AnonSession with coalesced concurrent refreshes.

    Manages anonymous session minting, single-flight refresh-token rotation, automatic SHA-256
    Proof-of-Work challenge solving, and PKCE human claim handoffs.
    """

    def __init__(
        self,
        *,
        publishable_key: str,
        base_url: str = DEFAULT_ANONSESSION_BASE_URL,
        transport: SessionTransport = "bearer",
        session_type: SessionType | None = None,
        storage: AsyncTokenStorage | TokenStorage | None = None,
        storage_key: str = "anonsession.refresh_token",
        refresh_leeway_sec: int = 45,
        get_turnstile_token: Callable[[], str | Awaitable[str | None] | None] | None = None,
        auto_pow: bool = True,
        mint_endpoint: str | None = None,
        http_client: httpx.AsyncClient | None = None,
    ) -> None:
        """Create an asynchronous AnonSession client instance.

        Args:
            publishable_key: Project publishable key (``pk_...``).
            base_url: Base URL of the AnonSession API (default: ``https://api.anonsession.com``).
            transport: Refresh token transport (``"bearer"`` default, or ``"cookie"``).
            session_type: Optional self-reported session type label (``"human"`` or ``"agent"``)
                sent on ``POST /v1/sessions``. Display metadata only; not an authorization check.
            storage: Sync or async persistence backend used in ``bearer`` mode (defaults to
                :class:`MemoryStorage`).
            storage_key: Storage key name for the opaque refresh token (default:
                ``"anonsession.refresh_token"``).
            refresh_leeway_sec: Refresh access tokens this many seconds before expiry (default:
                ``45``).
            get_turnstile_token: Optional sync or async Cloudflare Turnstile token provider.
            auto_pow: Automatically request and solve ``POST /v1/challenges/pow`` when minting
                returns ``403 pow_required`` or ``403 challenge_required`` (default: ``True``).
            mint_endpoint: Optional app-backend proxy URL that mints sessions server-side with
                ``sk_...`` and returns a :class:`MintSessionResponse` JSON body.
            http_client: Optional custom :class:`httpx.AsyncClient` instance.
        """
        self._owns_client = http_client is None
        self._raw_client = (
            http_client
            if http_client is not None
            else _create_isolated_async_client(30.0, persist_cookies=(transport == "cookie"))
        )
        self._http = AsyncAnonHttpClient(
            base_url=base_url,
            api_key=publishable_key,
            http_client=self._raw_client,
            persist_cookies=(transport == "cookie"),
        )
        self._transport: SessionTransport = transport
        self._session_type: SessionType | None = session_type
        self._storage: AsyncTokenStorage | TokenStorage = (
            storage if storage is not None else MemoryStorage()
        )
        self._storage_key = storage_key
        self._refresh_leeway_sec = refresh_leeway_sec
        self._get_turnstile_token = get_turnstile_token
        self._auto_pow = auto_pow
        self._mint_endpoint = mint_endpoint

        self._principal_id: str | None = None
        self._access_token: str | None = None
        self._expires_at: int = 0
        self._claimed: bool = False
        self._claim_outcome: ClaimOutcome | None = None
        self._inflight_session: asyncio.Task[ActiveAnonSession] | None = None
        self._session_generation: int = 0
        self._handoff_generations: dict[str, int] = {}

    async def aclose(self) -> None:
        """Close the underlying async HTTP client if owned by this instance."""
        if self._owns_client:
            await self._raw_client.aclose()

    async def __aenter__(self) -> AsyncAnonSessionClient:
        """Enter the asynchronous context manager."""
        return self

    async def __aexit__(self, *_args: object) -> None:
        """Exit the async context manager and close any owned HTTP connection pool."""
        await self.aclose()

    def get_principal_id(self) -> str | None:
        """Return the currently active or claimed canonical ``prn_...`` ID, or ``None``.

        Returns:
            Active or claimed principal ID, or ``None`` if no session is loaded.
        """
        return self._principal_id

    def is_claimed(self) -> bool:
        """Return whether this client's session has been redeemed via a claim handoff.

        Returns:
            ``True`` once transitioned to a terminal claimed state; otherwise ``False``.
        """
        return self._claimed

    def get_claim_outcome(self) -> ClaimOutcome | None:
        """Return the completed :class:`ClaimOutcome` if redeemed via handoff.

        Returns:
            Completed :class:`ClaimOutcome`, or ``None`` if unclaimed.
        """
        return self._claim_outcome

    async def reset(self) -> None:
        """Clear all local and persisted credentials (including terminal claimed state)."""
        self._session_generation += 1
        self._handoff_generations.clear()
        self._principal_id = None
        self._access_token = None
        self._expires_at = 0
        self._claimed = False
        self._claim_outcome = None
        self._inflight_session = None
        if self._transport == "bearer":
            await _maybe_await(self._storage.remove_item(self._storage_key))

    async def request_pow_challenge(self) -> PowChallengeResponse:
        """Request a stateless SHA-256 Proof-of-Work challenge (``POST /v1/challenges/pow``).

        Returns:
            Signed challenge string, required leading-zero-bit difficulty, algorithm, and expiry.

        Raises:
            AnonSessionError: When the API rejects the publishable key or origin.
        """
        res = await self._http.request("POST", "/v1/challenges/pow")
        return PowChallengeResponse.from_dict(res.data)

    async def hydrate(
        self,
        session: MintSessionResponse | RefreshSessionResponse,
    ) -> None:
        """Hydrate the client with an externally minted or refreshed session.

        Args:
            session: Session payload containing ``principal_id``, ``access_token``,
                ``refresh_token``, and ``expires_at``.
        """
        principal_changed = (
            self._principal_id is not None and self._principal_id != session.principal_id
        )
        if principal_changed or self._claimed:
            self._session_generation += 1
            self._handoff_generations.clear()
        self._principal_id = session.principal_id
        self._access_token = session.access_token
        self._expires_at = session.expires_at
        self._claimed = False
        self._claim_outcome = None
        if self._transport == "bearer":
            if session.refresh_token:
                await _maybe_await(self._storage.set_item(self._storage_key, session.refresh_token))
            elif principal_changed:
                await _maybe_await(self._storage.remove_item(self._storage_key))

    async def _mint_fresh_session(self) -> MintSessionResponse:
        if self._mint_endpoint:
            ep_body: JsonObject = {"transport": self._transport}
            if self._session_type is not None:
                ep_body["session_type"] = self._session_type
            res = await self._raw_client.post(
                self._mint_endpoint,
                json=ep_body,
            )
            if not res.is_success:
                raise AnonSessionError(
                    res.status_code,
                    f"mint_endpoint_{res.status_code}",
                    res.text or f"mint_endpoint failed ({res.status_code})",
                )
            return MintSessionResponse.from_dict(res.json())

        turnstile_token = (
            await _maybe_await(self._get_turnstile_token())
            if self._get_turnstile_token is not None
            else None
        )
        base_body: JsonObject = {"transport": self._transport}
        if self._session_type is not None:
            base_body["session_type"] = self._session_type
        if turnstile_token:
            base_body["turnstile_token"] = turnstile_token

        try:
            resp = await self._http.request("POST", "/v1/sessions", body=base_body)
            return MintSessionResponse.from_dict(resp.data)
        except AnonSessionError as err:
            if should_retry_with_pow(
                AutoPowRetryContext(
                    auto_pow=self._auto_pow,
                    has_turnstile_token=bool(turnstile_token),
                    status=err.status,
                    error_code=err.code,
                )
            ):
                pow_challenge = await self.request_pow_challenge()
                nonce = await asyncio.to_thread(
                    solve_pow_challenge,
                    pow_challenge.challenge,
                    pow_challenge.difficulty,
                )
                retry_body: JsonObject = {
                    "transport": self._transport,
                    "pow_challenge": pow_challenge.challenge,
                    "pow_nonce": nonce,
                }
                if self._session_type is not None:
                    retry_body["session_type"] = self._session_type
                retry_resp = await self._http.request(
                    "POST",
                    "/v1/sessions",
                    body=retry_body,
                )
                return MintSessionResponse.from_dict(retry_resp.data)
            raise

    async def ensure_session(self) -> ActiveAnonSession:
        """Ensure an active anonymous session exists, coalescing concurrent callers.

        Only falls through from refresh to mint on definitive ``401`` refresh-token authentication
        errors; transient ``5xx``, ``429``, and network failures are re-raised so existing visitor
        identities are never silently replaced.

        Returns:
            :class:`ActiveAnonSession` containing ``principal_id``, ``access_token``, and
            ``expires_at``.

        Raises:
            AnonSessionError: When the session is already claimed (``409``), refresh encounters a
                transient error, or minting fails.
        """
        if self._claimed:
            raise AnonSessionError(
                409,
                "session_already_claimed",
                "Anonymous session has already been claimed; authenticate with your full "
                "account provider or call reset()",
            )

        now_sec = int(time.time())
        if not should_refresh_access_token(
            bool(self._access_token and self._principal_id),
            self._expires_at,
            now_sec,
            self._refresh_leeway_sec,
        ):
            assert self._principal_id is not None and self._access_token is not None
            return ActiveAnonSession(
                principal_id=self._principal_id,
                access_token=self._access_token,
                expires_at=self._expires_at,
            )

        if self._inflight_session is None:
            start_gen = self._session_generation
            task = asyncio.create_task(self._acquire_session(start_gen))
            self._inflight_session = task
            try:
                return await task
            finally:
                if self._inflight_session is task:
                    self._inflight_session = None

        return await self._inflight_session

    async def _acquire_session(self, start_gen: int) -> ActiveAnonSession:
        stored_refresh = (
            await _maybe_await(self._storage.get_item(self._storage_key))
            if self._transport == "bearer"
            else None
        )
        if self._transport == "cookie" or stored_refresh:
            try:
                refreshed = await self._refresh_for_generation(start_gen)
                return ActiveAnonSession(
                    principal_id=refreshed.principal_id,
                    access_token=refreshed.access_token,
                    expires_at=refreshed.expires_at,
                )
            except AnonSessionError as err:
                if not is_definitive_refresh_auth_error(err.status, err.code):
                    raise
                if self._session_generation != start_gen or self._claimed:
                    raise
                if self._transport == "bearer":
                    await _maybe_await(self._storage.remove_item(self._storage_key))

        minted = await self._mint_fresh_session()
        if self._session_generation == start_gen and not self._claimed:
            await self.hydrate(minted)
        return ActiveAnonSession(
            principal_id=minted.principal_id,
            access_token=minted.access_token,
            expires_at=minted.expires_at,
        )

    async def get_access_token(self) -> str:
        """Return a valid short-lived Bearer JWT, coalescing concurrent refreshes.

        Returns:
            Signed Bearer access JWT string.

        Raises:
            AnonSessionError: When the session is already claimed or refreshing/minting fails.
        """
        return (await self.ensure_session()).access_token

    async def refresh(self) -> RefreshSessionResponse:
        """Rotate the opaque refresh token and update the cached Bearer JWT.

        Returns:
            Freshly rotated :class:`RefreshSessionResponse` from ``POST /v1/sessions/refresh``.

        Raises:
            AnonSessionError: When the refresh token is missing, expired, revoked, or reused
                outside the grace window.
        """
        return await self._refresh_for_generation(self._session_generation)

    async def _refresh_for_generation(self, start_gen: int) -> RefreshSessionResponse:
        refresh_token = (
            await _maybe_await(self._storage.get_item(self._storage_key))
            if self._transport == "bearer"
            else None
        )
        body: JsonObject = (
            {"refresh_token": refresh_token, "transport": self._transport}
            if refresh_token
            else {"transport": self._transport}
        )
        resp = await self._http.request("POST", "/v1/sessions/refresh", body=body)
        data = RefreshSessionResponse.from_dict(resp.data)
        if self._session_generation == start_gen and not self._claimed:
            await self.hydrate(data)
        return data

    async def revoke(self) -> None:
        """Revoke the active anonymous refresh-token family and clear local credentials."""
        refresh_token = (
            await _maybe_await(self._storage.get_item(self._storage_key))
            if self._transport == "bearer"
            else None
        )
        body: JsonObject = {"refresh_token": refresh_token} if refresh_token else {}
        try:
            await self._http.request("POST", "/v1/sessions/revoke", body=body)
        finally:
            self._session_generation += 1
            self._handoff_generations.clear()
            self._principal_id = None
            self._access_token = None
            self._expires_at = 0
            if self._transport == "bearer":
                await _maybe_await(self._storage.remove_item(self._storage_key))

    async def start_redirect_upgrade(self) -> RedirectClaimStarted:
        """Start a same-browser OAuth redirect upgrade intent bound to the current session.

        Returns:
            :class:`RedirectClaimStarted` containing the ticket ID and opaque OAuth ``state``.

        Raises:
            AnonSessionError: When the anonymous session cannot be established or the API rejects
                the request.
        """
        await self.ensure_session()
        refresh_token = (
            await _maybe_await(self._storage.get_item(self._storage_key))
            if self._transport == "bearer"
            else None
        )
        body: JsonObject = {"refresh_token": refresh_token} if refresh_token else {}
        resp = await self._http.request("POST", "/v1/claims/redirect", body=body)
        return RedirectClaimStarted.from_dict(resp.data)

    async def start_handoff(self, *, expected_email: str | None = None) -> ActiveHandoff:
        """Start a PKCE cross-context handoff for CLIs, extensions, mobile apps, and agents.

        Args:
            expected_email: Optional email address that binds the claim code to one person. The app
                can then complete the claim only for a user whose verified email matches, ignoring
                case. Anyone else gets ``403 email_mismatch``.

        Returns:
            :class:`ActiveHandoff` containing ``handoff_id``, human ``claim_code``, locally kept
            ``handoff_secret``, and ``expires_at``.

        Raises:
            AnonSessionError: When the anonymous session cannot be established or handoff creation
                fails.
        """
        await self.ensure_session()
        gen = self._session_generation
        secret, challenge_hex = _generate_pkce_pair()
        refresh_token = (
            await _maybe_await(self._storage.get_item(self._storage_key))
            if self._transport == "bearer"
            else None
        )
        body: JsonObject = (
            {"code_challenge": challenge_hex, "refresh_token": refresh_token}
            if refresh_token
            else {"code_challenge": challenge_hex}
        )
        if expected_email is not None:
            body["expected_email"] = expected_email
        resp = await self._http.request("POST", "/v1/claims/handoff", body=body)
        started = HandoffClaimStarted.from_dict(resp.data)
        if self._session_generation == gen:
            self._handoff_generations[started.handoff_id] = gen
        return ActiveHandoff(
            handoff_id=started.handoff_id,
            claim_code=started.claim_code,
            handoff_secret=secret,
            expires_at=started.expires_at,
        )

    async def poll_handoff(self, handoff: ActiveHandoff) -> HandoffPollResponse:
        """Poll a PKCE cross-context handoff using the locally retained ``handoff_secret``.

        When ``status == "redeemed"`` and the handoff still belongs to the active session
        generation, transitions this client into its terminal claimed state and clears anonymous
        credentials.

        Args:
            handoff: :class:`ActiveHandoff` returned by :meth:`start_handoff`.

        Returns:
            :class:`HandoffPollResponse` with ``status`` and optional :class:`ClaimOutcome`.

        Raises:
            AnonSessionError: When PKCE verification fails or the handoff does not exist.
        """
        expected_gen = self._handoff_generations.get(handoff.handoff_id)
        resp = await self._http.request(
            "POST",
            "/v1/claims/handoff/poll",
            body={
                "handoff_id": handoff.handoff_id,
                "handoff_secret": handoff.handoff_secret,
            },
        )
        data = HandoffPollResponse.from_dict(resp.data)
        if (
            data.status == "redeemed"
            and data.claim is not None
            and expected_gen is not None
            and self._session_generation == expected_gen
        ):
            self._session_generation += 1
            self._handoff_generations.clear()
            self._principal_id = data.claim.principal_id
            self._access_token = None
            self._expires_at = 0
            self._claimed = True
            self._claim_outcome = data.claim
            if self._transport == "bearer":
                await _maybe_await(self._storage.remove_item(self._storage_key))
        return data

    async def wait_for_handoff(
        self,
        handoff: ActiveHandoff,
        *,
        interval_sec: float = 1.5,
        cancel_event: asyncio.Event | None = None,
    ) -> ClaimOutcome | None:
        """Poll a PKCE handoff on a timer until redeemed, expired, or cancelled.

        Args:
            handoff: :class:`ActiveHandoff` returned by :meth:`start_handoff`.
            interval_sec: Polling interval in seconds (default: ``1.5``).
            cancel_event: Optional :class:`asyncio.Event` whose setting cancels polling.

        Returns:
            Completed :class:`ClaimOutcome` once redeemed, or ``None`` if expired or cancelled.
        """
        while cancel_event is None or not cancel_event.is_set():
            res = await self.poll_handoff(handoff)
            if res.status == "redeemed":
                return res.claim
            if res.status == "expired":
                return None
            await asyncio.sleep(interval_sec)
        return None


def create_anon_session_client(
    *,
    publishable_key: str,
    base_url: str = DEFAULT_ANONSESSION_BASE_URL,
    transport: SessionTransport = "bearer",
    session_type: SessionType | None = None,
    storage: TokenStorage | None = None,
    storage_key: str = "anonsession.refresh_token",
    refresh_leeway_sec: int = 45,
    get_turnstile_token: Callable[[], str | None] | None = None,
    auto_pow: bool = True,
    mint_endpoint: str | None = None,
    http_client: httpx.Client | None = None,
) -> AnonSessionClient:
    """Create a configured synchronous :class:`AnonSessionClient`.

    Args:
        publishable_key: Project publishable key (``pk_...``).
        base_url: Base URL of the AnonSession API (default: ``https://api.anonsession.com``).
        transport: Refresh token transport (``"bearer"`` default, or ``"cookie"``).
        session_type: Optional session type (``"human"`` or ``"agent"``) sent on
            ``POST /v1/sessions``.
        storage: Persistence backend used in ``bearer`` mode.
        storage_key: Storage key name for the opaque refresh token.
        refresh_leeway_sec: Refresh access tokens this many seconds before expiry.
        get_turnstile_token: Optional Cloudflare Turnstile token callback.
        auto_pow: Automatically solve Proof-of-Work challenges when required.
        mint_endpoint: Optional app-backend proxy URL for server-side minting.
        http_client: Optional custom :class:`httpx.Client`.

    Returns:
        Configured :class:`AnonSessionClient` instance.
    """
    return AnonSessionClient(
        publishable_key=publishable_key,
        base_url=base_url,
        transport=transport,
        session_type=session_type,
        storage=storage,
        storage_key=storage_key,
        refresh_leeway_sec=refresh_leeway_sec,
        get_turnstile_token=get_turnstile_token,
        auto_pow=auto_pow,
        mint_endpoint=mint_endpoint,
        http_client=http_client,
    )


def create_async_anon_session_client(
    *,
    publishable_key: str,
    base_url: str = DEFAULT_ANONSESSION_BASE_URL,
    transport: SessionTransport = "bearer",
    session_type: SessionType | None = None,
    storage: AsyncTokenStorage | TokenStorage | None = None,
    storage_key: str = "anonsession.refresh_token",
    refresh_leeway_sec: int = 45,
    get_turnstile_token: Callable[[], str | Awaitable[str | None] | None] | None = None,
    auto_pow: bool = True,
    mint_endpoint: str | None = None,
    http_client: httpx.AsyncClient | None = None,
) -> AsyncAnonSessionClient:
    """Create a configured asynchronous :class:`AsyncAnonSessionClient`.

    Args:
        publishable_key: Project publishable key (``pk_...``).
        base_url: Base URL of the AnonSession API (default: ``https://api.anonsession.com``).
        transport: Refresh token transport (``"bearer"`` default, or ``"cookie"``).
        session_type: Optional session type (``"human"`` or ``"agent"``) sent on
            ``POST /v1/sessions``.
        storage: Sync or async persistence backend used in ``bearer`` mode.
        storage_key: Storage key name for the opaque refresh token.
        refresh_leeway_sec: Refresh access tokens this many seconds before expiry.
        get_turnstile_token: Optional sync or async Cloudflare Turnstile token callback.
        auto_pow: Automatically solve Proof-of-Work challenges when required.
        mint_endpoint: Optional app-backend proxy URL for server-side minting.
        http_client: Optional custom :class:`httpx.AsyncClient`.

    Returns:
        Configured :class:`AsyncAnonSessionClient` instance.
    """
    return AsyncAnonSessionClient(
        publishable_key=publishable_key,
        base_url=base_url,
        transport=transport,
        session_type=session_type,
        storage=storage,
        storage_key=storage_key,
        refresh_leeway_sec=refresh_leeway_sec,
        get_turnstile_token=get_turnstile_token,
        auto_pow=auto_pow,
        mint_endpoint=mint_endpoint,
        http_client=http_client,
    )
