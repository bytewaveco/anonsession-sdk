"""Zero-hop local JWKS verification for ES256, RS256, ML-DSA-44, and ML-DSA-65."""

from __future__ import annotations

import asyncio
import base64
import contextlib
import inspect
import json
import threading
import time
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass
from typing import Any

import httpx
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

from .policy import (
    JwtClaimsPolicyConfig,
    JwtClaimsPolicyInput,
    validate_jwt_claims_policy,
    validate_jwt_header_policy,
)
from .types import AnonSessionError

#: Synchronous custom signature verifier callback: ``(jwk, alg, signing_input, signature) -> bool``.
SyncVerifyFn = Callable[["JwkKey", str, bytes, bytes], bool]

#: Async/sync custom signature verifier callback for :class:`AsyncJwksVerifier`.
AsyncVerifyFn = Callable[["JwkKey", str, bytes, bytes], bool | Awaitable[bool]]


@dataclass(frozen=True)
class JwkKey:
    """Single public key entry inside a JWKS document (RFC 7517 EC/RSA and RFC 9964 ML-DSA AKP).

    Attributes:
        kty: Key type (``"EC"``, ``"RSA"``, or RFC 9964 ``"AKP"`` for ML-DSA).
        kid: Key identifier matched against the JWT header ``kid``.
        alg: Intended signing algorithm (``"ES256"``, ``"RS256"``, ``"ML-DSA-44"``,
            ``"ML-DSA-65"``).
        use: Intended key use (typically ``"sig"``).
        crv: Elliptic curve name for EC keys (for example ``"P-256"``).
        x: Base64url-encoded EC ``x`` coordinate.
        y: Base64url-encoded EC ``y`` coordinate.
        n: Base64url-encoded RSA modulus.
        e: Base64url-encoded RSA public exponent.
        pub: Base64url-encoded RFC 9964 AKP raw public key for ``ML-DSA-44`` or ``ML-DSA-65``.
    """

    kty: str
    kid: str | None = None
    alg: str | None = None
    use: str | None = None
    crv: str | None = None
    x: str | None = None
    y: str | None = None
    n: str | None = None
    e: str | None = None
    pub: str | None = None

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> JwkKey:
        """Deserialize a :class:`JwkKey` from a raw JSON mapping.

        Args:
            data: Decoded JWK JSON object.

        Returns:
            Parsed :class:`JwkKey`.
        """

        def _opt_str(key: str) -> str | None:
            val = data.get(key)
            return val if isinstance(val, str) else None

        return cls(
            kty=str(data.get("kty", "")),
            kid=_opt_str("kid"),
            alg=_opt_str("alg"),
            use=_opt_str("use"),
            crv=_opt_str("crv"),
            x=_opt_str("x"),
            y=_opt_str("y"),
            n=_opt_str("n"),
            e=_opt_str("e"),
            pub=_opt_str("pub"),
        )


@dataclass(frozen=True)
class JwksDocument:
    """JSON Web Key Set (JWKS) response document returned by ``/.well-known/jwks.json``.

    Attributes:
        keys: Active and retiring public keys published for the project.
    """

    keys: list[JwkKey]

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> JwksDocument:
        """Deserialize a :class:`JwksDocument` from a raw JSON mapping.

        Args:
            data: Decoded JWKS JSON object.

        Returns:
            Parsed :class:`JwksDocument`.
        """
        raw_keys = data.get("keys")
        if not isinstance(raw_keys, list):
            return cls(keys=[])
        return cls(keys=[JwkKey.from_dict(k) for k in raw_keys if isinstance(k, Mapping)])


@dataclass(frozen=True)
class UnverifiedJwtPeek:
    """Unverified JWT routing fields decoded strictly before cryptographic verification.

    Attributes:
        iss: Unverified ``iss`` claim, if present.
        aud: Unverified ``aud`` claim (string or list of strings), if present.
        anon: Unverified ``anon`` claim, if present.
    """

    iss: str | None = None
    aud: str | list[str] | None = None
    anon: bool | None = None


def base64url_decode(value: str) -> bytes:
    """Decode an RFC 4648 base64url string (with or without padding) into raw bytes.

    Args:
        value: Base64url-encoded ASCII string.

    Returns:
        Decoded raw bytes.

    Raises:
        ValueError: When ``value`` contains non-ASCII characters, invalid length, or characters
            outside the base64url alphabet.
    """
    try:
        raw = value.encode("ascii")
    except UnicodeEncodeError as exc:
        raise ValueError("Invalid non-ASCII base64url input") from exc

    rem = len(raw) % 4
    if rem == 1:
        raise ValueError("Invalid base64url length")
    if rem > 0:
        raw += b"=" * (4 - rem)

    if any(
        not (
            65 <= b <= 90 or 97 <= b <= 122 or 48 <= b <= 57 or b in (45, 95, 61)  # '-', '_', '='
        )
        for b in raw
    ):
        raise ValueError("Invalid base64url character")

    return base64.urlsafe_b64decode(raw)


def base64url_encode(data: bytes) -> str:
    """Encode raw bytes into an unpadded RFC 4648 base64url string.

    Args:
        data: Byte sequence to encode.

    Returns:
        Unpadded base64url ASCII string.
    """
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def peek_unverified_jwt_claims(token: str) -> UnverifiedJwtPeek | None:
    """Decode a compact JWT payload without verification strictly for pre-verification routing.

    Never trust returned values for authorization decisions; always verify cryptographically via
    :class:`JwksVerifier` or :class:`AsyncJwksVerifier`.

    Args:
        token: Compact three-segment JWT string.

    Returns:
        Minimal unverified routing fields, or ``None`` if ``token`` is not a well-formed JWT.
    """
    parts = token.split(".")
    if len(parts) != 3 or not parts[1]:
        return None
    try:
        raw = json.loads(base64url_decode(parts[1]).decode("utf-8"))
    except Exception:
        return None
    if not isinstance(raw, dict):
        return None

    iss = raw.get("iss") if isinstance(raw.get("iss"), str) else None
    raw_aud = raw.get("aud")
    aud: str | list[str] | None = None
    if isinstance(raw_aud, str):
        aud = raw_aud
    elif isinstance(raw_aud, list) and all(isinstance(item, str) for item in raw_aud):
        aud = list(raw_aud)
    anon = raw.get("anon") if isinstance(raw.get("anon"), bool) else None
    return UnverifiedJwtPeek(iss=iss, aud=aud, anon=anon)


def verify_signature_with_key(
    alg: str,
    jwk: JwkKey,
    signing_input: bytes,
    signature: bytes,
) -> bool:
    """Verify a JWS signature against a JWK for ES256, RS256, ML-DSA-44, or ML-DSA-65.

    Args:
        alg: Signing algorithm identifier from the JWT header.
        jwk: Matched public :class:`JwkKey` from the project's JWKS.
        signing_input: ASCII bytes of ``"<header_b64>.<payload_b64>"``.
        signature: Decoded raw signature bytes.

    Returns:
        ``True`` if the cryptographic signature is valid; ``False`` otherwise.

    Raises:
        AnonSessionError: With status ``501`` and code ``"pqc_runtime_unsupported"`` when
            verifying ``ML-DSA-44`` or ``ML-DSA-65`` on an older ``cryptography`` build without
            ML-DSA support.
    """
    if alg == "ES256":
        if not jwk.x or not jwk.y or len(signature) != 64:
            return False
        try:
            x_bytes = base64url_decode(jwk.x)
            y_bytes = base64url_decode(jwk.y)
            x_int = int.from_bytes(x_bytes, "big")
            y_int = int.from_bytes(y_bytes, "big")
            pub_key = ec.EllipticCurvePublicNumbers(x_int, y_int, ec.SECP256R1()).public_key()
            r = int.from_bytes(signature[:32], "big")
            s = int.from_bytes(signature[32:], "big")
            der_sig = encode_dss_signature(r, s)
            pub_key.verify(der_sig, signing_input, ec.ECDSA(hashes.SHA256()))
            return True
        except (InvalidSignature, ValueError):
            return False

    if alg == "RS256":
        if not jwk.n or not jwk.e:
            return False
        try:
            n_int = int.from_bytes(base64url_decode(jwk.n), "big")
            e_int = int.from_bytes(base64url_decode(jwk.e), "big")
            rsa_key = rsa.RSAPublicNumbers(e_int, n_int).public_key()
            rsa_key.verify(signature, signing_input, padding.PKCS1v15(), hashes.SHA256())
            return True
        except (InvalidSignature, ValueError):
            return False

    if alg in ("ML-DSA-44", "ML-DSA-65"):
        if not jwk.pub:
            return False
        try:
            raw_pub = base64url_decode(jwk.pub)
        except ValueError:
            return False

        try:
            from cryptography.hazmat.primitives.asymmetric import mldsa
        except ImportError as exc:
            raise AnonSessionError(
                501,
                "pqc_runtime_unsupported",
                f"Installed cryptography package does not natively support {alg}; "
                "upgrade cryptography or pass verify_algorithm",
            ) from exc

        try:
            if alg == "ML-DSA-44":
                pq_key: Any = mldsa.MLDSA44PublicKey.from_public_bytes(raw_pub)
            else:
                pq_key = mldsa.MLDSA65PublicKey.from_public_bytes(raw_pub)
            pq_key.verify(signature, signing_input)
            return True
        except (InvalidSignature, ValueError):
            return False
        except Exception as exc:
            raise AnonSessionError(
                501,
                "pqc_runtime_unsupported",
                f"Runtime does not natively support {alg}; upgrade cryptography or pass "
                "verify_algorithm",
            ) from exc

    return False


def _parse_and_check_jwt_parts(token: str) -> tuple[str, str, str, str, str]:
    parts = token.split(".")
    if len(parts) != 3 or not parts[0] or not parts[1] or not parts[2]:
        raise AnonSessionError(401, "malformed_jwt", "JWT must have 3 segments")

    try:
        header = json.loads(base64url_decode(parts[0]).decode("utf-8"))
    except Exception as exc:
        raise AnonSessionError(
            401,
            "malformed_jwt",
            "JWT header is not valid base64url JSON",
        ) from exc

    if not isinstance(header, dict):
        raise AnonSessionError(401, "malformed_jwt", "JWT header must be a JSON object")

    header_alg = header.get("alg") if isinstance(header.get("alg"), str) else None
    header_kid = header.get("kid") if isinstance(header.get("kid"), str) else None

    pre_check = validate_jwt_header_policy(header_alg, header_kid, None)
    if not pre_check.ok:
        raise AnonSessionError(
            401,
            pre_check.code or "missing_jwt_header",
            f"Invalid JWT header ({pre_check.code})",
        )

    assert header_alg is not None and header_kid is not None
    return parts[0], parts[1], parts[2], header_alg, header_kid


def _decode_and_validate_claims(
    payload_b64: str,
    *,
    expected_issuer: str | None,
    expected_audience: str | None,
    clock_tolerance_sec: int,
    require_anon: bool,
    require_exp: bool,
    now_sec: int | None = None,
) -> dict[str, Any]:
    try:
        claims = json.loads(base64url_decode(payload_b64).decode("utf-8"))
    except Exception as exc:
        raise AnonSessionError(
            401,
            "malformed_jwt",
            "JWT payload is not valid base64url JSON",
        ) from exc

    if not isinstance(claims, dict):
        raise AnonSessionError(401, "malformed_jwt", "JWT payload must be a JSON object")

    raw_aud = claims.get("aud")
    if expected_audience is not None:
        aud_match = (
            expected_audience in raw_aud
            if isinstance(raw_aud, list)
            else raw_aud == expected_audience
        )
    else:
        aud_match = True

    exp_raw = claims.get("exp")
    nbf_raw = claims.get("nbf")
    exp = exp_raw if isinstance(exp_raw, (int, float)) and not isinstance(exp_raw, bool) else None
    nbf = nbf_raw if isinstance(nbf_raw, (int, float)) and not isinstance(nbf_raw, bool) else None

    claims_check = validate_jwt_claims_policy(
        JwtClaimsPolicyInput(
            exp=exp,
            nbf=nbf,
            iss=claims.get("iss") if isinstance(claims.get("iss"), str) else None,
            aud_match=aud_match,
            sub=claims.get("sub") if isinstance(claims.get("sub"), str) else None,
            anon=claims.get("anon") if isinstance(claims.get("anon"), bool) else None,
        ),
        JwtClaimsPolicyConfig(
            now_sec=int(time.time()) if now_sec is None else now_sec,
            clock_tolerance_sec=clock_tolerance_sec,
            expected_issuer=expected_issuer,
            require_audience=expected_audience is not None,
            require_anon=require_anon,
            require_exp=require_exp,
        ),
    )

    if not claims_check.ok:
        raise AnonSessionError(
            401,
            claims_check.code or "invalid_claims",
            f"JWT claim validation failed ({claims_check.code})",
        )

    return claims


class JwksVerifier:
    """Synchronous zero-hop local JWKS verifier supporting ES256, RS256, ML-DSA-44, and ML-DSA-65.

    Caches keys in memory, rate-limits unknown-``kid`` refetches, and serves bounded stale keys
    during upstream outages to prevent thundering-herd logouts.
    """

    def __init__(
        self,
        *,
        jwks_url: str,
        expected_issuer: str | None = None,
        expected_audience: str | None = None,
        cache_ttl_ms: int = 300_000,
        max_stale_ms: int = 3_600_000,
        kid_miss_cooldown_ms: int = 30_000,
        failure_backoff_ms: int = 30_000,
        clock_tolerance_sec: int = 30,
        http_client: httpx.Client | None = None,
        verify_algorithm: SyncVerifyFn | None = None,
    ) -> None:
        """Create a synchronous local JWKS verifier bound to a project's JWKS endpoint.

        Args:
            jwks_url: Project JWKS endpoint URL
                (``https://<host>/v1/projects/<project_id>/.well-known/jwks.json``).
            expected_issuer: Optional expected ``iss`` claim enforced during verification.
            expected_audience: Optional expected ``aud`` claim (typically ``prj_...``).
            cache_ttl_ms: In-memory JWKS cache lifetime in milliseconds (default: ``300_000``).
            max_stale_ms: Maximum age in milliseconds to serve cached keys during upstream
                outages (default: ``3_600_000``).
            kid_miss_cooldown_ms: Minimum cooldown in milliseconds between forced refetches on
                unknown ``kid`` values (default: ``30_000``).
            failure_backoff_ms: Minimum delay in milliseconds before retrying a failed upstream
                JWKS refresh while serving eligible stale keys (default: ``30_000``).
            clock_tolerance_sec: Allowed clock-skew tolerance in seconds for ``exp`` / ``nbf``
                checks (default: ``30``).
            http_client: Optional custom :class:`httpx.Client` instance.
            verify_algorithm: Optional custom signature verifier callback.
        """
        self._jwks_url = jwks_url
        self._expected_issuer = expected_issuer
        self._expected_audience = expected_audience
        self._cache_ttl_ms = cache_ttl_ms
        self._max_stale_ms = max_stale_ms
        self._kid_miss_cooldown_ms = kid_miss_cooldown_ms
        self._failure_backoff_ms = failure_backoff_ms
        self._clock_tolerance_sec = clock_tolerance_sec
        self._owns_client = http_client is None
        self._client = http_client if http_client is not None else httpx.Client(timeout=15.0)
        self._custom_verify = verify_algorithm

        self._lock = threading.Lock()
        self._cached_keys: dict[str, JwkKey] = {}
        self._cached_at_ms: float = 0.0
        self._last_forced_refresh_ms: float = 0.0
        self._last_failed_refresh_ms: float = 0.0

    def close(self) -> None:
        """Close the underlying HTTP client if owned by this verifier."""
        if self._owns_client:
            self._client.close()

    def refresh_keys(self) -> None:
        """Fetch and replace the cached JWKS key map from ``jwks_url``.

        Raises:
            AnonSessionError: When the JWKS endpoint returns a non-2xx response.
        """
        with self._lock:
            self._refresh_keys_locked()

    def _refresh_keys_locked(self) -> None:
        res = self._client.get(
            self._jwks_url,
            headers={"Accept": "application/jwk-set+json, application/json"},
        )
        if not res.is_success:
            raise AnonSessionError(
                res.status_code,
                "jwks_fetch_failed",
                f"JWKS fetch failed ({res.status_code})",
            )
        doc = JwksDocument.from_dict(res.json())
        self._cached_keys = {k.kid: k for k in doc.keys if k.kid}
        self._cached_at_ms = time.monotonic() * 1000.0
        self._last_failed_refresh_ms = 0.0

    def _get_key(self, kid: str) -> JwkKey | None:
        with self._lock:
            now_ms = time.monotonic() * 1000.0
            age_ms = now_ms - self._cached_at_ms
            stale = self._cached_at_ms == 0.0 or age_ms > self._cache_ttl_ms
            in_failure_backoff = (
                self._last_failed_refresh_ms > 0.0
                and now_ms - self._last_failed_refresh_ms < self._failure_backoff_ms
                and bool(self._cached_keys)
                and age_ms <= self._max_stale_ms
            )

            if (not self._cached_keys or stale) and not in_failure_backoff:
                try:
                    self._refresh_keys_locked()
                except Exception:
                    self._last_failed_refresh_ms = time.monotonic() * 1000.0
                    if not self._cached_keys or age_ms > self._max_stale_ms:
                        raise

            key = self._cached_keys.get(kid)
            if key is None:
                now_ms = time.monotonic() * 1000.0
                if (
                    self._last_forced_refresh_ms == 0.0
                    or now_ms - self._last_forced_refresh_ms >= self._kid_miss_cooldown_ms
                ):
                    self._last_forced_refresh_ms = now_ms
                    try:
                        self._refresh_keys_locked()
                        key = self._cached_keys.get(kid)
                    except Exception:
                        self._last_failed_refresh_ms = time.monotonic() * 1000.0
                        return None
            return key

    def verify(
        self,
        token: str,
        *,
        require_anon: bool = False,
        require_exp: bool = False,
        now_sec: int | None = None,
    ) -> dict[str, Any]:
        """Verify a compact JWT signature and validate header and claim policies.

        Args:
            token: Compact three-segment JWT string (``header.payload.signature``).
            require_anon: Require the verified JWT payload to include ``anon is True``.
            require_exp: Require the verified JWT payload to include a numeric ``exp`` claim.
            now_sec: Optional wall-clock Unix timestamp override (for deterministic tests).

        Returns:
            Verified and decoded JWT claims dictionary.

        Raises:
            AnonSessionError: When the token is malformed, uses a disallowed algorithm, fails
                signature verification, or violates claim policies.
        """
        header_b64, payload_b64, sig_b64, alg, kid = _parse_and_check_jwt_parts(token)
        jwk = self._get_key(kid)
        if jwk is None:
            raise AnonSessionError(401, "unknown_kid", f"Unknown signing key: {kid}")

        jwk_check = validate_jwt_header_policy(alg, kid, jwk.alg)
        if not jwk_check.ok:
            raise AnonSessionError(
                401,
                jwk_check.code or "alg_mismatch",
                "JWT alg does not match JWK alg",
            )

        try:
            signature = base64url_decode(sig_b64)
        except ValueError as exc:
            raise AnonSessionError(
                401,
                "malformed_jwt",
                "JWT signature is not valid base64url",
            ) from exc

        signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
        valid = (
            self._custom_verify(jwk, alg, signing_input, signature)
            if self._custom_verify is not None
            else verify_signature_with_key(alg, jwk, signing_input, signature)
        )
        if not valid:
            raise AnonSessionError(401, "invalid_signature", "JWT signature verification failed")

        return _decode_and_validate_claims(
            payload_b64,
            expected_issuer=self._expected_issuer,
            expected_audience=self._expected_audience,
            clock_tolerance_sec=self._clock_tolerance_sec,
            require_anon=require_anon,
            require_exp=require_exp,
            now_sec=now_sec,
        )


class AsyncJwksVerifier:
    """Asynchronous zero-hop local JWKS verifier with coalesced concurrent refreshes.

    Supports ``ES256``, ``RS256``, ``ML-DSA-44``, and ``ML-DSA-65``, coalesces concurrent JWKS
    fetches into a single upstream request, rate-limits unknown-``kid`` refetches, and serves
    bounded stale keys during upstream outages.
    """

    def __init__(
        self,
        *,
        jwks_url: str,
        expected_issuer: str | None = None,
        expected_audience: str | None = None,
        cache_ttl_ms: int = 300_000,
        max_stale_ms: int = 3_600_000,
        kid_miss_cooldown_ms: int = 30_000,
        failure_backoff_ms: int = 30_000,
        clock_tolerance_sec: int = 30,
        http_client: httpx.AsyncClient | None = None,
        verify_algorithm: AsyncVerifyFn | None = None,
    ) -> None:
        """Create an asynchronous local JWKS verifier bound to a project's JWKS endpoint.

        Args:
            jwks_url: Project JWKS endpoint URL
                (``https://<host>/v1/projects/<project_id>/.well-known/jwks.json``).
            expected_issuer: Optional expected ``iss`` claim enforced during verification.
            expected_audience: Optional expected ``aud`` claim (typically ``prj_...``).
            cache_ttl_ms: In-memory JWKS cache lifetime in milliseconds (default: ``300_000``).
            max_stale_ms: Maximum age in milliseconds to serve cached keys during upstream
                outages (default: ``3_600_000``).
            kid_miss_cooldown_ms: Minimum cooldown in milliseconds between forced refetches on
                unknown ``kid`` values (default: ``30_000``).
            failure_backoff_ms: Minimum delay in milliseconds before retrying a failed upstream
                JWKS refresh while serving eligible stale keys (default: ``30_000``).
            clock_tolerance_sec: Allowed clock-skew tolerance in seconds for ``exp`` / ``nbf``
                checks (default: ``30``).
            http_client: Optional custom :class:`httpx.AsyncClient` instance.
            verify_algorithm: Optional custom sync or async signature verifier callback.
        """
        self._jwks_url = jwks_url
        self._expected_issuer = expected_issuer
        self._expected_audience = expected_audience
        self._cache_ttl_ms = cache_ttl_ms
        self._max_stale_ms = max_stale_ms
        self._kid_miss_cooldown_ms = kid_miss_cooldown_ms
        self._failure_backoff_ms = failure_backoff_ms
        self._clock_tolerance_sec = clock_tolerance_sec
        self._owns_client = http_client is None
        self._client = http_client if http_client is not None else httpx.AsyncClient(timeout=15.0)
        self._custom_verify = verify_algorithm

        self._cached_keys: dict[str, JwkKey] = {}
        self._cached_at_ms: float = 0.0
        self._last_forced_refresh_ms: float = 0.0
        self._last_failed_refresh_ms: float = 0.0
        self._inflight_refresh: asyncio.Task[None] | None = None

    async def aclose(self) -> None:
        """Close the underlying async HTTP client if owned by this verifier."""
        if self._owns_client:
            await self._client.aclose()

    async def refresh_keys(self) -> None:
        """Fetch and replace the cached JWKS key map, coalescing concurrent refreshes.

        Raises:
            AnonSessionError: When the JWKS endpoint returns a non-2xx response.
        """
        if self._inflight_refresh is not None:
            await self._inflight_refresh
            return

        async def _do_refresh() -> None:
            res = await self._client.get(
                self._jwks_url,
                headers={"Accept": "application/jwk-set+json, application/json"},
            )
            if not res.is_success:
                raise AnonSessionError(
                    res.status_code,
                    "jwks_fetch_failed",
                    f"JWKS fetch failed ({res.status_code})",
                )
            doc = JwksDocument.from_dict(res.json())
            self._cached_keys = {k.kid: k for k in doc.keys if k.kid}
            self._cached_at_ms = time.monotonic() * 1000.0
            self._last_failed_refresh_ms = 0.0

        task = asyncio.create_task(_do_refresh())
        self._inflight_refresh = task
        try:
            await task
        except Exception:
            self._last_failed_refresh_ms = time.monotonic() * 1000.0
            raise
        finally:
            if self._inflight_refresh is task:
                self._inflight_refresh = None

    async def _get_key(self, kid: str) -> JwkKey | None:
        now_ms = time.monotonic() * 1000.0
        age_ms = now_ms - self._cached_at_ms
        stale = self._cached_at_ms == 0.0 or age_ms > self._cache_ttl_ms
        in_failure_backoff = (
            self._last_failed_refresh_ms > 0.0
            and now_ms - self._last_failed_refresh_ms < self._failure_backoff_ms
            and bool(self._cached_keys)
            and age_ms <= self._max_stale_ms
        )

        if (not self._cached_keys or stale) and not in_failure_backoff:
            try:
                await self.refresh_keys()
            except Exception:
                if not self._cached_keys or age_ms > self._max_stale_ms:
                    raise

        key = self._cached_keys.get(kid)
        if key is None and self._inflight_refresh is not None:
            with contextlib.suppress(Exception):
                await self._inflight_refresh
            key = self._cached_keys.get(kid)

        if key is None:
            now_ms = time.monotonic() * 1000.0
            if (
                self._last_forced_refresh_ms == 0.0
                or now_ms - self._last_forced_refresh_ms >= self._kid_miss_cooldown_ms
            ):
                self._last_forced_refresh_ms = now_ms
                try:
                    await self.refresh_keys()
                    key = self._cached_keys.get(kid)
                except Exception:
                    return None
        return key

    async def verify(
        self,
        token: str,
        *,
        require_anon: bool = False,
        require_exp: bool = False,
        now_sec: int | None = None,
    ) -> dict[str, Any]:
        """Verify a compact JWT signature and validate header and claim policies.

        Args:
            token: Compact three-segment JWT string (``header.payload.signature``).
            require_anon: Require the verified JWT payload to include ``anon is True``.
            require_exp: Require the verified JWT payload to include a numeric ``exp`` claim.
            now_sec: Optional wall-clock Unix timestamp override (for deterministic tests).

        Returns:
            Verified and decoded JWT claims dictionary.

        Raises:
            AnonSessionError: When the token is malformed, uses a disallowed algorithm, fails
                signature verification, or violates claim policies.
        """
        header_b64, payload_b64, sig_b64, alg, kid = _parse_and_check_jwt_parts(token)
        jwk = await self._get_key(kid)
        if jwk is None:
            raise AnonSessionError(401, "unknown_kid", f"Unknown signing key: {kid}")

        jwk_check = validate_jwt_header_policy(alg, kid, jwk.alg)
        if not jwk_check.ok:
            raise AnonSessionError(
                401,
                jwk_check.code or "alg_mismatch",
                "JWT alg does not match JWK alg",
            )

        try:
            signature = base64url_decode(sig_b64)
        except ValueError as exc:
            raise AnonSessionError(
                401,
                "malformed_jwt",
                "JWT signature is not valid base64url",
            ) from exc

        signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
        if self._custom_verify is not None:
            res = self._custom_verify(jwk, alg, signing_input, signature)
            valid = await res if inspect.isawaitable(res) else res
        else:
            valid = verify_signature_with_key(alg, jwk, signing_input, signature)

        if not valid:
            raise AnonSessionError(401, "invalid_signature", "JWT signature verification failed")

        return _decode_and_validate_claims(
            payload_b64,
            expected_issuer=self._expected_issuer,
            expected_audience=self._expected_audience,
            clock_tolerance_sec=self._clock_tolerance_sec,
            require_anon=require_anon,
            require_exp=require_exp,
            now_sec=now_sec,
        )
