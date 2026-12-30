"""Pure policy predicates governing JWT validation, webhooks, PoW, refresh, and resolution."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Literal, TypeGuard

#: Signing algorithms accepted by AnonSession JWKS verification.
ALLOWED_SIGNING_ALGS: tuple[str, ...] = ("ES256", "ML-DSA-44", "ML-DSA-65", "RS256")

JwtHeaderRejectCode = Literal["missing_jwt_header", "disallowed_alg", "alg_mismatch"]
JwtClaimsRejectCode = Literal[
    "missing_exp",
    "token_expired",
    "token_not_yet_valid",
    "invalid_issuer",
    "invalid_audience",
    "missing_subject",
    "not_anonymous",
]


def is_allowed_signing_alg(alg: str) -> bool:
    """Check whether a JWT header ``alg`` is in AnonSession's allowlist.

    Prevents algorithm-confusion attacks such as ``alg: "none"`` or ``"HS256"``.

    Args:
        alg: Algorithm identifier from the decoded JWT header.

    Returns:
        ``True`` if ``alg`` is one of ``"ES256"``, ``"ML-DSA-44"``, ``"ML-DSA-65"``, or
        ``"RS256"``.
    """
    return alg in ALLOWED_SIGNING_ALGS


@dataclass(frozen=True)
class JwtHeaderPolicyResult:
    """Result of validating a JWT header against allowed algorithms and the matched JWK.

    Attributes:
        ok: ``True`` when the header passed all policy checks.
        code: Machine-readable rejection code when ``ok`` is ``False``, otherwise ``None``.
    """

    ok: bool
    code: JwtHeaderRejectCode | None = None


def validate_jwt_header_policy(
    header_alg: str | None,
    header_kid: str | None,
    jwk_alg: str | None,
) -> JwtHeaderPolicyResult:
    """Validate JWT header ``alg``/``kid`` presence, allowlist membership, and JWK agreement.

    Args:
        header_alg: ``alg`` field from the decoded JWT header.
        header_kid: ``kid`` field from the decoded JWT header.
        jwk_alg: Optional ``alg`` declared on the matched JWK entry.

    Returns:
        :class:`JwtHeaderPolicyResult` with ``ok=True`` when valid, or ``ok=False`` and the exact
        rejection ``code``.
    """
    if not header_alg or not header_kid:
        return JwtHeaderPolicyResult(ok=False, code="missing_jwt_header")

    if not is_allowed_signing_alg(header_alg):
        return JwtHeaderPolicyResult(ok=False, code="disallowed_alg")

    if jwk_alg and jwk_alg != header_alg:
        return JwtHeaderPolicyResult(ok=False, code="alg_mismatch")

    return JwtHeaderPolicyResult(ok=True)


@dataclass(frozen=True)
class JwtClaimsPolicyResult:
    """Result of validating decoded JWT claims against time, issuer, audience, subject, and anon.

    Attributes:
        ok: ``True`` when all claim policy checks passed.
        code: Machine-readable rejection code for the first failing check, or ``None``.
    """

    ok: bool
    code: JwtClaimsRejectCode | None = None


@dataclass(frozen=True)
class JwtClaimsPolicyInput:
    """Normalized claim fields evaluated by :func:`validate_jwt_claims_policy`.

    Attributes:
        aud_match: Pre-evaluated audience match result (``True`` when ``aud`` contains the
            expected project ID).
        exp: Token expiry Unix timestamp in seconds.
        nbf: Optional not-before Unix timestamp in seconds.
        iss: Token issuer (``iss``) claim.
        sub: Subject (``sub``) claim carrying the principal ID.
        anon: Anonymous session discriminator (``anon``) claim.
    """

    aud_match: bool
    exp: int | float | None = None
    nbf: int | float | None = None
    iss: str | None = None
    sub: str | None = None
    anon: bool | None = None


@dataclass(frozen=True)
class JwtClaimsPolicyConfig:
    """Policy parameters controlling JWT claim validation.

    Attributes:
        now_sec: Current wall-clock Unix timestamp in seconds.
        clock_tolerance_sec: Allowed clock-skew leeway in seconds (negative values clamp to ``0``).
        require_audience: Whether audience matching (``aud_match``) is required.
        require_anon: Whether ``claims.anon is True`` is required.
        expected_issuer: Optional required issuer string.
        require_exp: Whether a finite ``exp`` claim is required.
    """

    now_sec: int
    clock_tolerance_sec: int
    require_audience: bool
    require_anon: bool
    expected_issuer: str | None = None
    require_exp: bool = False


def validate_jwt_claims_policy(
    claims: JwtClaimsPolicyInput,
    cfg: JwtClaimsPolicyConfig,
) -> JwtClaimsPolicyResult:
    """Evaluate decoded JWT claims against expiry, not-before, issuer, audience, subject, anon.

    Args:
        claims: Normalized claims extracted from the verified JWT payload.
        cfg: Current clock and policy expectations.

    Returns:
        :class:`JwtClaimsPolicyResult` with ``ok=True`` when valid, or ``ok=False`` and the first
        failing policy ``code``.
    """
    tolerance = 0 if cfg.clock_tolerance_sec < 0 else cfg.clock_tolerance_sec

    if cfg.require_exp and claims.exp is None:
        return JwtClaimsPolicyResult(ok=False, code="missing_exp")

    if claims.exp is not None and claims.exp + tolerance < cfg.now_sec:
        return JwtClaimsPolicyResult(ok=False, code="token_expired")

    if claims.nbf is not None and claims.nbf - tolerance > cfg.now_sec:
        return JwtClaimsPolicyResult(ok=False, code="token_not_yet_valid")

    if cfg.expected_issuer is not None and claims.iss != cfg.expected_issuer:
        return JwtClaimsPolicyResult(ok=False, code="invalid_issuer")

    if cfg.require_audience and not claims.aud_match:
        return JwtClaimsPolicyResult(ok=False, code="invalid_audience")

    if claims.sub is None or len(claims.sub) == 0:
        return JwtClaimsPolicyResult(ok=False, code="missing_subject")

    if cfg.require_anon and claims.anon is not True:
        return JwtClaimsPolicyResult(ok=False, code="not_anonymous")

    return JwtClaimsPolicyResult(ok=True)


def is_webhook_timestamp_valid(timestamp: int, now_sec: int, tolerance_sec: int) -> bool:
    """Check whether a webhook signature timestamp falls within the allowed replay window.

    Args:
        timestamp: Unix timestamp (seconds) parsed from the ``t=`` signature parameter.
        now_sec: Current wall-clock Unix timestamp in seconds.
        tolerance_sec: Maximum permitted clock drift in seconds (must be non-negative).

    Returns:
        ``True`` if ``timestamp > 0``, ``tolerance_sec >= 0``, and
        ``abs(now_sec - timestamp) <= tolerance_sec``.
    """
    if timestamp <= 0 or tolerance_sec < 0:
        return False

    return now_sec - timestamp <= tolerance_sec and timestamp - now_sec <= tolerance_sec


def leading_zero_bits_byte(b: int) -> int:
    """Count the exact number of leading zero bits in a single unsigned byte (``0..255``).

    Args:
        b: Unsigned byte value in the range ``0..255``.

    Returns:
        Number of leading zero bits (``0..8``).
    """
    if b == 0:
        return 8
    if b < 2:
        return 7
    if b < 4:
        return 6
    if b < 8:
        return 5
    if b < 16:
        return 4
    if b < 32:
        return 3
    if b < 64:
        return 2
    if b < 128:
        return 1
    return 0


def leading_zero_bits_4(b0: int, b1: int, b2: int, b3: int) -> int:
    """Count the exact number of leading zero bits across the first four bytes of a digest.

    Args:
        b0: First digest byte (``0..255``).
        b1: Second digest byte (``0..255``).
        b2: Third digest byte (``0..255``).
        b3: Fourth digest byte (``0..255``).

    Returns:
        Total leading zero bits across the 32-bit prefix (``0..32``).
    """
    if b0 != 0:
        return leading_zero_bits_byte(b0)
    if b1 != 0:
        return 8 + leading_zero_bits_byte(b1)
    if b2 != 0:
        return 16 + leading_zero_bits_byte(b2)
    return 24 + leading_zero_bits_byte(b3)


def should_refresh_access_token(
    has_token: bool,
    expires_at: int,
    now_sec: int,
    leeway_sec: int,
) -> bool:
    """Determine whether the client must refresh or mint a new Bearer access token before use.

    Args:
        has_token: ``True`` when an in-memory access token and principal ID are currently cached.
        expires_at: Cached access token expiration Unix timestamp in seconds.
        now_sec: Current wall-clock Unix timestamp in seconds.
        leeway_sec: Early-refresh buffer in seconds (negative values are clamped to ``0``).

    Returns:
        ``True`` when the client must refresh or mint a fresh session.
    """
    if not has_token:
        return True

    safe_leeway = 0 if leeway_sec < 0 else leeway_sec
    return expires_at - safe_leeway <= now_sec


@dataclass(frozen=True)
class AutoPowRetryContext:
    """Inputs evaluated by :func:`should_retry_with_pow`.

    Attributes:
        auto_pow: Whether automatic Proof-of-Work solving is enabled on the client.
        has_turnstile_token: Whether the caller already supplied a Turnstile token.
        status: HTTP status code returned by ``POST /v1/sessions``.
        error_code: Machine-readable AnonSession error code from the rejected mint response.
    """

    auto_pow: bool
    has_turnstile_token: bool
    status: int
    error_code: str


def should_retry_with_pow(ctx: AutoPowRetryContext) -> bool:
    """Determine whether the client should automatically fetch and solve a PoW challenge.

    Args:
        ctx: Client configuration and HTTP failure details from the initial mint attempt.

    Returns:
        ``True`` only on ``403 pow_required`` or ``403 challenge_required`` when ``auto_pow`` is
        enabled and no Turnstile token was sent.
    """
    return (
        ctx.auto_pow
        and not ctx.has_turnstile_token
        and ctx.status == 403
        and ctx.error_code in ("pow_required", "challenge_required")
    )


def select_session_kind(
    *,
    has_provider_user: bool,
    has_valid_anon_claims: bool,
) -> Literal["authenticated", "anonymous", "none"]:
    """Resolve unified session precedence so authenticated users never downgrade to anonymous.

    Args:
        has_provider_user: ``True`` when the upstream auth provider verified a user session.
        has_valid_anon_claims: ``True`` when a valid anonymous Bearer JWT was verified locally.

    Returns:
        ``"authenticated"``, ``"anonymous"``, or ``"none"``.
    """
    if has_provider_user:
        return "authenticated"
    if has_valid_anon_claims:
        return "anonymous"
    return "none"


_DEFINITIVE_REFRESH_ERROR_CODES: frozenset[str] = frozenset(
    {
        "missing_refresh_token",
        "invalid_refresh_token",
        "refresh_token_expired",
        "refresh_token_revoked",
        "refresh_token_reused",
        "principal_not_active",
    }
)


def is_definitive_refresh_auth_error(status: int, code: str) -> bool:
    """Determine whether a refresh error definitively means the anonymous session is dead.

    Transient ``5xx``, ``429``, and network errors return ``False`` so existing visitor
    identities are never silently replaced.

    Args:
        status: HTTP status code returned by ``POST /v1/sessions/refresh``.
        code: Machine-readable AnonSession error code.

    Returns:
        ``True`` only on definitive ``401`` refresh-token authentication failures.
    """
    return status == 401 and code in _DEFINITIVE_REFRESH_ERROR_CODES


def extract_verified_email(email: str | None, email_verified: bool | None) -> str | None:
    """Return the provider email for deferred-claim verification only when verified.

    Args:
        email: Email address returned by the upstream auth provider.
        email_verified: Provider's ``email_verified`` flag.

    Returns:
        The email string only when ``email_verified is True`` and ``email`` is non-empty;
        otherwise ``None``.
    """
    if email_verified is not True or not email:
        return None
    return email


def is_canonical_principal_id(value: str | None) -> TypeGuard[str]:
    """Check whether an identifier is an AnonSession canonical principal ID (``prn_...``).

    Args:
        value: Candidate identifier string.

    Returns:
        ``True`` when ``value`` starts with ``"prn_"`` and has characters after the prefix.
    """
    return isinstance(value, str) and len(value) > 4 and value.startswith("prn_")


def resolve_authenticated_principal_id(
    external_id: str | None,
    resolved_link_id: str | None,
    provider_user_id: str,
) -> str:
    """Resolve the canonical principal ID for an authenticated provider user.

    Only accepts ``external_id`` when it carries an AnonSession ``prn_...`` identifier so
    unrelated pre-existing customer ``external_id`` values never shadow a linked principal.

    Args:
        external_id: Principal ID read from the provider's ``external_id`` field, if present.
        resolved_link_id: Principal ID resolved from AnonSession ``provider_links``, if found.
        provider_user_id: Fallback upstream provider user identifier.

    Returns:
        The highest-precedence canonical identifier
        (``prn_`` ``external_id`` > ``resolved_link_id`` > ``provider_user_id``).
    """
    if is_canonical_principal_id(external_id):
        return external_id
    if resolved_link_id is not None and len(resolved_link_id) > 0:
        return resolved_link_id
    return provider_user_id
