"""Synchronous and asynchronous HTTP clients and request header helpers."""

from __future__ import annotations

import contextlib
import json
import re
from collections.abc import Mapping
from dataclasses import dataclass
from http.cookiejar import Cookie, DefaultCookiePolicy
from typing import Any
from urllib.request import Request as UrllibRequest

import httpx

from .types import AnonSessionError, JsonValue

#: Default hosted AnonSession API base URL (``https://api.anonsession.com``).
DEFAULT_ANONSESSION_BASE_URL = "https://api.anonsession.com"

#: Mapping type accepted for incoming HTTP request headers (dicts, Starlette, Flask, Django, httpx).
HeadersLike = Mapping[str, str]

_BEARER_RE = re.compile(r"^Bearer\s+(.+)$", re.IGNORECASE)


def _get_header_ci(headers: HeadersLike | None, name: str) -> str | None:
    if headers is None:
        return None
    target = name.lower()
    # Fast path for case-insensitive mappings (httpx.Headers, Starlette Headers, etc.)
    direct = headers.get(name) or headers.get(target)
    if direct is not None:
        return direct
    for key, value in headers.items():
        if key.lower() == target:
            return value
    return None


def extract_cookie_from_headers(
    headers: HeadersLike | None,
    name: str = "as_refresh",
) -> str | None:
    """Extract a named cookie value from incoming HTTP request headers.

    Args:
        headers: Incoming HTTP request headers (case-insensitive lookup).
        name: Cookie name to look up (default: ``"as_refresh"``).

    Returns:
        The cookie value if found, or ``None`` when absent.
    """
    cookie_header = _get_header_ci(headers, "cookie")
    if not cookie_header:
        return None

    prefix = f"{name}="
    for part in cookie_header.split(";"):
        trimmed = part.strip()
        if trimmed.startswith(prefix):
            return trimmed[len(prefix) :]
    return None


def extract_bearer_from_headers(headers: HeadersLike | None) -> str | None:
    """Extract a Bearer token from the ``Authorization`` header of an incoming request.

    Args:
        headers: Incoming HTTP request headers (case-insensitive lookup).

    Returns:
        The trimmed Bearer token string, or ``None`` when missing or not a Bearer scheme.
    """
    auth = _get_header_ci(headers, "authorization")
    if not auth:
        return None
    match = _BEARER_RE.match(auth.strip())
    if not match:
        return None
    token = match.group(1).strip()
    return token if token else None


def _parse_json_body(text: str) -> JsonValue | None:
    if not text:
        return None
    try:
        parsed: JsonValue = json.loads(text)
        return parsed
    except json.JSONDecodeError:
        return None


def _read_error_details(
    parsed: JsonValue | None,
    status: int,
    fallback_text: str,
) -> tuple[str, str]:
    if isinstance(parsed, dict):
        nested = parsed.get("error")
        nested_code = nested.get("code") if isinstance(nested, dict) else None
        nested_msg = nested.get("message") if isinstance(nested, dict) else None
        code = nested_code or parsed.get("code") or f"http_{status}"
        message = (
            nested_msg
            or parsed.get("message")
            or fallback_text
            or f"Request failed with status {status}"
        )
        return str(code), str(message)
    return f"http_{status}", fallback_text or f"Request failed with status {status}"


class _RejectAllCookiesPolicy(DefaultCookiePolicy):
    """Cookie policy that prevents httpx from storing or replaying shared jar cookies."""

    def set_ok(self, cookie: Cookie, request: UrllibRequest) -> bool:
        return False

    def return_ok(self, cookie: Cookie, request: UrllibRequest) -> bool:
        return False


def _create_isolated_sync_client(timeout: float, *, persist_cookies: bool) -> httpx.Client:
    client = httpx.Client(timeout=timeout)
    if not persist_cookies:
        client.cookies.jar.set_policy(_RejectAllCookiesPolicy())
    return client


def _create_isolated_async_client(timeout: float, *, persist_cookies: bool) -> httpx.AsyncClient:
    client = httpx.AsyncClient(timeout=timeout)
    if not persist_cookies:
        client.cookies.jar.set_policy(_RejectAllCookiesPolicy())
    return client


@dataclass(frozen=True)
class HttpResponse:
    """Parsed JSON payload paired with raw HTTP response headers.

    Attributes:
        data: Parsed JSON response value, or ``None`` when the response body is empty.
        headers: HTTP response headers returned by the AnonSession API.
    """

    data: Any
    headers: httpx.Headers


class AnonHttpClient:
    """Synchronous HTTP client used internally by client and server helpers.

    Attributes:
        base_url: Normalized AnonSession API base URL without a trailing slash.
    """

    base_url: str

    def __init__(
        self,
        *,
        api_key: str,
        base_url: str = DEFAULT_ANONSESSION_BASE_URL,
        http_client: httpx.Client | None = None,
        timeout: float = 30.0,
        persist_cookies: bool = False,
    ) -> None:
        """Create an authenticated synchronous AnonSession HTTP client.

        Args:
            api_key: Publishable (``pk_...``) or secret (``sk_...``) API key sent via
                ``Authorization: Bearer``.
            base_url: Base URL of the AnonSession API (default: ``https://api.anonsession.com``).
            http_client: Optional externally managed :class:`httpx.Client` instance.
            timeout: Request timeout in seconds for an internal client (default: ``30.0``).
            persist_cookies: Whether to retain and replay ``Set-Cookie`` headers on the underlying
                ``httpx`` client (default: ``False`` so server and bearer requests never leak
                cookies across visitors).
        """
        self.base_url = base_url.rstrip("/")
        self._api_key = api_key
        self._persist_cookies = persist_cookies
        self._owns_client = http_client is None
        self._client = (
            http_client
            if http_client is not None
            else _create_isolated_sync_client(timeout, persist_cookies=persist_cookies)
        )

    def close(self) -> None:
        """Close the underlying HTTP connection pool if owned by this client."""
        if self._owns_client:
            self._client.close()

    def __enter__(self) -> AnonHttpClient:
        """Enter the synchronous context manager."""
        return self

    def __exit__(self, *_args: object) -> None:
        """Exit the context manager and close any owned HTTP connection pool."""
        self.close()

    def request(
        self,
        method: str,
        path: str,
        *,
        body: JsonValue | None = None,
        cookie_header: str | None = None,
        extra_headers: Mapping[str, str] | None = None,
    ) -> HttpResponse:
        """Send an authenticated JSON request to the AnonSession API.

        Args:
            method: HTTP method (for example ``"GET"``, ``"POST"``, ``"PATCH"``).
            path: Request path relative to ``base_url`` (for example ``"/v1/sessions"``).
            body: Optional JSON-serializable request body.
            cookie_header: Optional raw ``Cookie`` header value to attach.
            extra_headers: Additional HTTP headers merged onto the outgoing request.

        Returns:
            :class:`HttpResponse` containing the parsed JSON payload and response headers.

        Raises:
            AnonSessionError: When the server responds with a non-2xx HTTP status.
        """
        headers: dict[str, str] = dict(extra_headers) if extra_headers else {}
        headers["Authorization"] = f"Bearer {self._api_key}"
        if body is not None:
            headers["Content-Type"] = "application/json"
        if cookie_header:
            headers["Cookie"] = cookie_header

        content = json.dumps(body).encode("utf-8") if body is not None else None
        url = f"{self.base_url}{path}"
        if self._persist_cookies:
            res = self._client.request(method, url, headers=headers, content=content)
        else:
            req = httpx.Request(method, url, headers=headers, content=content)
            res = self._client.send(req)
            if "set-cookie" in res.headers:
                with contextlib.suppress(Exception):
                    self._client.cookies.delete("as_refresh")
        text = res.text
        parsed = _parse_json_body(text)

        if not res.is_success:
            code, message = _read_error_details(parsed, res.status_code, text)
            raise AnonSessionError(res.status_code, code, message)

        return HttpResponse(data=parsed, headers=res.headers)


class AsyncAnonHttpClient:
    """Asynchronous HTTP client used internally by async client and server helpers.

    Attributes:
        base_url: Normalized AnonSession API base URL without a trailing slash.
    """

    base_url: str

    def __init__(
        self,
        *,
        api_key: str,
        base_url: str = DEFAULT_ANONSESSION_BASE_URL,
        http_client: httpx.AsyncClient | None = None,
        timeout: float = 30.0,
        persist_cookies: bool = False,
    ) -> None:
        """Create an authenticated asynchronous AnonSession HTTP client.

        Args:
            api_key: Publishable (``pk_...``) or secret (``sk_...``) API key sent via
                ``Authorization: Bearer``.
            base_url: Base URL of the AnonSession API (default: ``https://api.anonsession.com``).
            http_client: Optional externally managed :class:`httpx.AsyncClient` instance.
            timeout: Request timeout in seconds for an internal client (default: ``30.0``).
            persist_cookies: Whether to retain and replay ``Set-Cookie`` headers on the underlying
                ``httpx`` client (default: ``False`` so server and bearer requests never leak
                cookies across visitors).
        """
        self.base_url = base_url.rstrip("/")
        self._api_key = api_key
        self._persist_cookies = persist_cookies
        self._owns_client = http_client is None
        self._client = (
            http_client
            if http_client is not None
            else _create_isolated_async_client(timeout, persist_cookies=persist_cookies)
        )

    async def aclose(self) -> None:
        """Close the underlying async HTTP connection pool if owned by this client."""
        if self._owns_client:
            await self._client.aclose()

    async def __aenter__(self) -> AsyncAnonHttpClient:
        """Enter the asynchronous context manager."""
        return self

    async def __aexit__(self, *_args: object) -> None:
        """Exit the async context manager and close any owned HTTP connection pool."""
        await self.aclose()

    async def request(
        self,
        method: str,
        path: str,
        *,
        body: JsonValue | None = None,
        cookie_header: str | None = None,
        extra_headers: Mapping[str, str] | None = None,
    ) -> HttpResponse:
        """Send an authenticated async JSON request to the AnonSession API.

        Args:
            method: HTTP method (for example ``"GET"``, ``"POST"``, ``"PATCH"``).
            path: Request path relative to ``base_url`` (for example ``"/v1/sessions"``).
            body: Optional JSON-serializable request body.
            cookie_header: Optional raw ``Cookie`` header value to attach.
            extra_headers: Additional HTTP headers merged onto the outgoing request.

        Returns:
            :class:`HttpResponse` containing the parsed JSON payload and response headers.

        Raises:
            AnonSessionError: When the server responds with a non-2xx HTTP status.
        """
        headers: dict[str, str] = dict(extra_headers) if extra_headers else {}
        headers["Authorization"] = f"Bearer {self._api_key}"
        if body is not None:
            headers["Content-Type"] = "application/json"
        if cookie_header:
            headers["Cookie"] = cookie_header

        content = json.dumps(body).encode("utf-8") if body is not None else None
        url = f"{self.base_url}{path}"
        if self._persist_cookies:
            res = await self._client.request(method, url, headers=headers, content=content)
        else:
            req = httpx.Request(method, url, headers=headers, content=content)
            res = await self._client.send(req)
            if "set-cookie" in res.headers:
                with contextlib.suppress(Exception):
                    self._client.cookies.delete("as_refresh")
        text = res.text
        parsed = _parse_json_body(text)

        if not res.is_success:
            code, message = _read_error_details(parsed, res.status_code, text)
            raise AnonSessionError(res.status_code, code, message)

        return HttpResponse(data=parsed, headers=res.headers)
