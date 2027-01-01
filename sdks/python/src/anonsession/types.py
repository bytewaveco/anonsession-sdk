"""Public types, data models, and error classes for the AnonSession Python SDK."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any, Literal, TypeAlias

#: JSON primitive value supported inside AnonSession JWT claims and principal context.
JsonPrimitive: TypeAlias = str | int | float | bool | None

#: Recursive JSON value supported inside AnonSession JWT claims and principal context.
JsonValue: TypeAlias = JsonPrimitive | dict[str, Any] | list[Any]

#: JSON object map used for JWT claims (``ctx``) and principal context payloads.
JsonObject: TypeAlias = dict[str, Any]

#: JSON array value.
JsonArray: TypeAlias = list[Any]

#: Signing algorithm supported by AnonSession JWKS verification and key rotation.
SigningAlg: TypeAlias = Literal["ES256", "ML-DSA-44", "ML-DSA-65", "RS256"]

#: Refresh token transport mode for anonymous sessions (``"cookie"`` or ``"bearer"``).
SessionTransport: TypeAlias = Literal["cookie", "bearer"]

#: Self-reported or inferred session type label (``"human"`` or ``"agent"``).
#: Treat this as a display/analytics label rather than an authorization signal.
SessionType: TypeAlias = Literal["human", "agent"]


def _parse_session_type(value: Any) -> SessionType | None:
    if value == "human":
        return "human"
    if value == "agent":
        return "agent"
    return None


#: Per-project abuse-protection policy enforced on public ``POST /v1/sessions`` requests.
AbuseMode: TypeAlias = Literal["none", "adaptive", "turnstile", "pow", "challenge"]

#: Account-upgrade claim ceremony mode supported by ``POST /v1/claims/complete``.
ClaimMode: TypeAlias = Literal["redirect", "embedded", "handoff", "deferred"]

#: Lifecycle state of an AnonSession principal (``prn_...``).
PrincipalStatus: TypeAlias = Literal["active", "claimed", "merged", "expired", "revoked"]

#: Filter accepted by ``export_principals()``. ``"all"`` also includes merged, expired and revoked
#: principals.
PrincipalExportFilter: TypeAlias = Literal["all", "anonymous", "claimed"]

#: Lifecycle state of an exported principal. ``"anonymous"`` is ``"active"`` in
#: :data:`PrincipalStatus`.
ExportedPrincipalState: TypeAlias = Literal["anonymous", "claimed", "merged", "expired", "revoked"]

#: Event types delivered with ``X-AnonSession-Event`` and ``X-AnonSession-Signature``.
WebhookEventType: TypeAlias = Literal[
    "principal.promoted",
    "principal.merged",
    "principal.expired",
]


@dataclass(frozen=True)
class PowChallengeResponse:
    """Stateless SHA-256 Proof-of-Work challenge returned by ``POST /v1/challenges/pow``.

    Attributes:
        challenge: HMAC-signed challenge string bound to project, difficulty, and expiry.
        difficulty: Required number of leading zero bits in ``SHA-256("<challenge>:<nonce>")``.
        algorithm: Proof-of-Work algorithm identifier (``"sha256-leading-zero-bits"``).
        expires_at: Unix timestamp (seconds) after which this challenge expires.
    """

    challenge: str
    difficulty: int
    algorithm: str
    expires_at: int

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> PowChallengeResponse:
        """Deserialize a :class:`PowChallengeResponse` from a raw JSON mapping.

        Args:
            data: Decoded JSON object returned by ``POST /v1/challenges/pow``.

        Returns:
            Parsed :class:`PowChallengeResponse`.
        """
        return cls(
            challenge=str(data["challenge"]),
            difficulty=int(data["difficulty"]),
            algorithm=str(data["algorithm"]),
            expires_at=int(data["expires_at"]),
        )


@dataclass(frozen=True)
class AnonJwtClaims:
    """Signed claims embedded inside an AnonSession anonymous access JWT.

    Attributes:
        iss: Project issuer URL (``https://<host>/v1/projects/<project_id>``).
        sub: Stable canonical principal identifier (``prn_...``, 36-char UUIDv7).
        aud: Target project identifier (``prj_...``).
        iat: Issued-at Unix timestamp in seconds.
        exp: Expiration Unix timestamp in seconds.
        jti: Unique JWT identifier (``tok_...``).
        anon: Discriminator marking this JWT as an anonymous session token (always ``True``).
        sid: Refresh-token family/session identifier (``rfs_...``).
        ctx: Server-controlled immutable context object stamped into the JWT (max 512 bytes).
    """

    iss: str
    sub: str
    aud: str
    iat: int
    exp: int
    jti: str
    anon: Literal[True]
    sid: str
    ctx: JsonObject

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> AnonJwtClaims:
        """Deserialize verified JWT payload claims into :class:`AnonJwtClaims`.

        Args:
            data: Verified JWT claim mapping decoded by :class:`JwksVerifier`.

        Returns:
            Typed :class:`AnonJwtClaims` instance.
        """
        raw_ctx = data.get("ctx")
        ctx = dict(raw_ctx) if isinstance(raw_ctx, Mapping) else {}
        aud_raw = data.get("aud", "")
        aud = aud_raw[0] if isinstance(aud_raw, list) and aud_raw else str(aud_raw)
        return cls(
            iss=str(data.get("iss", "")),
            sub=str(data.get("sub", "")),
            aud=aud,
            iat=int(data.get("iat", 0)),
            exp=int(data.get("exp", 0)),
            jti=str(data.get("jti", "")),
            anon=True,
            sid=str(data.get("sid", "")),
            ctx=ctx,
        )


@dataclass(frozen=True)
class MintSessionResponse:
    """Response payload returned by ``POST /v1/sessions``.

    Attributes:
        principal_id: Canonical principal identifier (``prn_...``).
        access_token: Short-lived signed Bearer JWT (``ES256``, ``ML-DSA-44``, or ``ML-DSA-65``).
        refresh_token: Rotating 32-byte opaque refresh token (``asr_...``), present in
            ``"bearer"`` mode and ``None`` in ``"cookie"`` mode (where it is set via ``HttpOnly``
            ``Set-Cookie``).
        token_type: Token scheme (always ``"Bearer"``).
        expires_in: Access token lifetime in seconds.
        expires_at: Access token expiry Unix timestamp in seconds.
        alg: Algorithm used to sign ``access_token``.
        deduped: ``True`` when an existing active principal was returned via ``dedupe_key``.
        session_type: Recorded session type (``"human"`` or ``"agent"``), or ``None`` when unknown.
    """

    principal_id: str
    access_token: str
    refresh_token: str | None
    token_type: Literal["Bearer"]
    expires_in: int
    expires_at: int
    alg: SigningAlg
    deduped: bool
    session_type: SessionType | None = None

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> MintSessionResponse:
        """Deserialize a :class:`MintSessionResponse` from a raw JSON mapping.

        Args:
            data: Decoded JSON object returned by ``POST /v1/sessions``.

        Returns:
            Parsed :class:`MintSessionResponse`.
        """
        refresh = data.get("refresh_token")
        return cls(
            principal_id=str(data["principal_id"]),
            access_token=str(data["access_token"]),
            refresh_token=str(refresh) if isinstance(refresh, str) else None,
            token_type="Bearer",
            expires_in=int(data["expires_in"]),
            expires_at=int(data["expires_at"]),
            alg=data["alg"],
            deduped=bool(data.get("deduped", False)),
            session_type=_parse_session_type(data.get("session_type")),
        )


@dataclass(frozen=True)
class RefreshSessionResponse:
    """Response payload returned by ``POST /v1/sessions/refresh``.

    Attributes:
        principal_id: Canonical principal identifier (``prn_...``).
        access_token: Newly minted short-lived Bearer JWT.
        refresh_token: Newly rotated opaque refresh token (``asr_...``), present in ``"bearer"``
            mode and ``None`` in ``"cookie"`` mode.
        token_type: Token scheme (always ``"Bearer"``).
        expires_in: Access token lifetime in seconds.
        expires_at: Access token expiry Unix timestamp in seconds.
        alg: Algorithm used to sign ``access_token``.
    """

    principal_id: str
    access_token: str
    refresh_token: str | None
    token_type: Literal["Bearer"]
    expires_in: int
    expires_at: int
    alg: SigningAlg

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> RefreshSessionResponse:
        """Deserialize a :class:`RefreshSessionResponse` from a raw JSON mapping.

        Args:
            data: Decoded JSON object returned by ``POST /v1/sessions/refresh``.

        Returns:
            Parsed :class:`RefreshSessionResponse`.
        """
        refresh = data.get("refresh_token")
        return cls(
            principal_id=str(data["principal_id"]),
            access_token=str(data["access_token"]),
            refresh_token=str(refresh) if isinstance(refresh, str) else None,
            token_type="Bearer",
            expires_in=int(data["expires_in"]),
            expires_at=int(data["expires_at"]),
            alg=data["alg"],
        )


@dataclass(frozen=True)
class RedirectClaimStarted:
    """Response payload returned by ``POST /v1/claims/redirect``.

    Attributes:
        ticket_id: Claim ticket identifier (``clm_...``).
        state: Opaque OAuth ``state`` parameter bound to the caller's anonymous refresh session.
        expires_at: Ticket expiry Unix timestamp in seconds.
    """

    ticket_id: str
    state: str
    expires_at: int

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> RedirectClaimStarted:
        """Deserialize a :class:`RedirectClaimStarted` from a raw JSON mapping.

        Args:
            data: Decoded JSON object returned by ``POST /v1/claims/redirect``.

        Returns:
            Parsed :class:`RedirectClaimStarted`.
        """
        return cls(
            ticket_id=str(data["ticket_id"]),
            state=str(data["state"]),
            expires_at=int(data["expires_at"]),
        )


@dataclass(frozen=True)
class HandoffClaimStarted:
    """Response payload returned by ``POST /v1/claims/handoff``.

    Attributes:
        handoff_id: Claim ticket identifier (``clm_...``) passed to ``/v1/claims/handoff/poll``.
        claim_code: Short human-enterable claim code (``XXXX-YYYY``) for cross-context browser
            confirmation.
        expires_at: Handoff expiry Unix timestamp in seconds.
    """

    handoff_id: str
    claim_code: str
    expires_at: int

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> HandoffClaimStarted:
        """Deserialize a :class:`HandoffClaimStarted` from a raw JSON mapping.

        Args:
            data: Decoded JSON object returned by ``POST /v1/claims/handoff``.

        Returns:
            Parsed :class:`HandoffClaimStarted`.
        """
        return cls(
            handoff_id=str(data["handoff_id"]),
            claim_code=str(data["claim_code"]),
            expires_at=int(data["expires_at"]),
        )


@dataclass(frozen=True)
class ClaimOutcome:
    """Result of atomically claiming an anonymous principal into a full auth provider account.

    Attributes:
        outcome: ``"promoted"`` when a new account adopts the guest ``principal_id``; ``"merged"``
            when linking into an existing account.
        principal_id: Canonical surviving principal identifier (``prn_...``).
        merged_from_principal_id: Previous anonymous principal identifier when
            ``outcome == "merged"``, or ``None`` when promoted.
        provider: Auth provider slug (for example ``"workos"``, ``"clerk"``, ``"twitch"``).
        provider_user_id: User identifier assigned by the upstream auth provider.
        context_json: Raw JSON string of server-controlled context attached to the principal.
        should_write_external_id: ``True`` when the host backend may persist ``principal_id`` to
            the provider's ``external_id``.
        idempotent_replay: ``True`` when this response is an idempotent replay of an
            already-completed claim.
    """

    outcome: Literal["promoted", "merged"]
    principal_id: str
    merged_from_principal_id: str | None
    provider: str
    provider_user_id: str
    context_json: str
    should_write_external_id: bool
    idempotent_replay: bool

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> ClaimOutcome:
        """Deserialize a :class:`ClaimOutcome` from a raw JSON mapping.

        Args:
            data: Decoded JSON object returned by ``POST /v1/claims/complete`` or webhook bodies.

        Returns:
            Parsed :class:`ClaimOutcome`.
        """
        merged_from = data.get("merged_from_principal_id")
        return cls(
            outcome="merged" if data["outcome"] == "merged" else "promoted",
            principal_id=str(data["principal_id"]),
            merged_from_principal_id=str(merged_from) if isinstance(merged_from, str) else None,
            provider=str(data["provider"]),
            provider_user_id=str(data["provider_user_id"]),
            context_json=str(data.get("context_json", "{}")),
            should_write_external_id=bool(data.get("should_write_external_id", False)),
            idempotent_replay=bool(data.get("idempotent_replay", False)),
        )


@dataclass(frozen=True)
class HandoffPollResponse:
    """Response payload returned by ``POST /v1/claims/handoff/poll``.

    Attributes:
        status: Current status of the PKCE handoff ticket (``"pending"``, ``"redeemed"``, or
            ``"expired"``).
        claim: Completed :class:`ClaimOutcome` once ``status == "redeemed"``, otherwise ``None``.
    """

    status: Literal["pending", "redeemed", "expired"]
    claim: ClaimOutcome | None

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> HandoffPollResponse:
        """Deserialize a :class:`HandoffPollResponse` from a raw JSON mapping.

        Args:
            data: Decoded JSON object returned by ``POST /v1/claims/handoff/poll``.

        Returns:
            Parsed :class:`HandoffPollResponse`.
        """
        raw_claim = data.get("claim")
        claim = ClaimOutcome.from_dict(raw_claim) if isinstance(raw_claim, Mapping) else None
        status_raw = str(data["status"])
        status: Literal["pending", "redeemed", "expired"]
        if status_raw == "redeemed":
            status = "redeemed"
        elif status_raw == "expired":
            status = "expired"
        else:
            status = "pending"
        return cls(status=status, claim=claim)


@dataclass(frozen=True)
class HandoffPreviewResult:
    """Response payload returned by ``POST /v1/claims/handoff/preview``.

    Attributes:
        handoff_id: Claim ticket identifier (``clm_...``).
        principal_id: Guest principal identifier (``prn_...``). Look up the guest's work by this ID.
        context: Server-controlled JSON context attached to the guest.
        expires_at: Claim code expiry Unix timestamp in seconds.
        status: Always ``"pending"``. Codes in any other state raise an error.
    """

    handoff_id: str
    principal_id: str
    context: JsonObject
    expires_at: int
    status: Literal["pending"]

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> HandoffPreviewResult:
        """Deserialize a :class:`HandoffPreviewResult` from a raw JSON mapping.

        Args:
            data: Decoded JSON object returned by ``POST /v1/claims/handoff/preview``.

        Returns:
            Parsed :class:`HandoffPreviewResult`.
        """
        return cls(
            handoff_id=str(data["handoff_id"]),
            principal_id=str(data["principal_id"]),
            context=dict(data["context"]),
            expires_at=int(data["expires_at"]),
            status=data["status"],
        )


@dataclass(frozen=True)
class DeferredClaimCreated:
    """Response payload returned by ``POST /v1/claims/deferred``.

    Attributes:
        ticket_id: Claim ticket identifier (``clm_...``).
        deferred_token: One-time deferred claim token (``dct_...``) suitable for receipt emails or
            SMS links.
        expires_at: Token expiry Unix timestamp in seconds.
    """

    ticket_id: str
    deferred_token: str
    expires_at: int

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> DeferredClaimCreated:
        """Deserialize a :class:`DeferredClaimCreated` from a raw JSON mapping.

        Args:
            data: Decoded JSON object returned by ``POST /v1/claims/deferred``.

        Returns:
            Parsed :class:`DeferredClaimCreated`.
        """
        return cls(
            ticket_id=str(data["ticket_id"]),
            deferred_token=str(data["deferred_token"]),
            expires_at=int(data["expires_at"]),
        )


@dataclass(frozen=True)
class PrincipalInfo:
    """Server-side principal record returned by ``GET /v1/principals/:id`` and context patches.

    Attributes:
        id: Principal identifier (``prn_...``).
        project_id: Owning project identifier (``prj_...``).
        status: Current principal lifecycle status.
        merged_into_id: Target canonical principal identifier if ``status == "merged"``, otherwise
            ``None``.
        context_json: Raw JSON string of server-controlled context.
        created_at: Creation Unix timestamp in seconds.
        last_seen_at: Last-seen Unix timestamp in seconds.
        expires_at: Expiry Unix timestamp in seconds for unclaimed anonymous principals.
        claimed_at: Claim Unix timestamp in seconds, or ``None`` if unclaimed.
        session_type: Recorded session type (``"human"`` or ``"agent"``), or ``None`` when unknown.
    """

    id: str
    project_id: str
    status: PrincipalStatus
    merged_into_id: str | None
    context_json: str
    created_at: int
    last_seen_at: int
    expires_at: int
    claimed_at: int | None
    session_type: SessionType | None = None

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> PrincipalInfo:
        """Deserialize a :class:`PrincipalInfo` from a raw JSON mapping.

        Args:
            data: Decoded JSON object returned by principal endpoints.

        Returns:
            Parsed :class:`PrincipalInfo`.
        """
        merged_into = data.get("merged_into_id")
        claimed_at = data.get("claimed_at")
        return cls(
            id=str(data["id"]),
            project_id=str(data["project_id"]),
            status=data["status"],
            merged_into_id=str(merged_into) if isinstance(merged_into, str) else None,
            context_json=str(data.get("context_json", "{}")),
            created_at=int(data["created_at"]),
            last_seen_at=int(data["last_seen_at"]),
            expires_at=int(data["expires_at"]),
            claimed_at=int(claimed_at) if claimed_at is not None else None,
            session_type=_parse_session_type(data.get("session_type")),
        )


@dataclass(frozen=True)
class ExportedIdentity:
    """Provider user linked to an :class:`ExportedPrincipal`.

    Attributes:
        provider: Auth provider slug (for example ``"workos"``, ``"clerk"``, ``"twitch"``).
        external_id: The provider's user ID, as passed to ``claim(user_id=...)``. It is not a
            ``prn_...`` ID.
        linked_at: Link Unix timestamp in seconds.
    """

    provider: str
    external_id: str
    linked_at: int

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> ExportedIdentity:
        """Deserialize an :class:`ExportedIdentity` from a raw JSON mapping.

        Args:
            data: Decoded JSON object from an exported principal's ``identities``.

        Returns:
            Parsed :class:`ExportedIdentity`.
        """
        return cls(
            provider=str(data["provider"]),
            external_id=str(data["external_id"]),
            linked_at=int(data["linked_at"]),
        )


@dataclass(frozen=True)
class ExportedPrincipal:
    """One principal in a :class:`PrincipalExportResult`.

    Attributes:
        id: Principal identifier (``prn_...``).
        state: Lifecycle state of the principal.
        merged_into_id: Surviving principal identifier when ``state == "merged"``, otherwise
            ``None``. The linked identities are listed on that principal.
        created_at: Creation Unix timestamp in seconds.
        expires_at: Expiry Unix timestamp in seconds of an unclaimed guest. Ignore it once claimed
            or merged.
        claimed_at: Claim Unix timestamp in seconds, or ``None`` if never claimed.
        identities: Provider users linked to this principal.
        context: Server-controlled JSON context attached to the principal.
        session_type: Recorded session type (``"human"`` or ``"agent"``), or ``None`` when unknown.
    """

    id: str
    state: ExportedPrincipalState
    merged_into_id: str | None
    created_at: int
    expires_at: int
    claimed_at: int | None
    identities: list[ExportedIdentity]
    context: JsonObject = field(default_factory=dict)
    session_type: SessionType | None = None

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> ExportedPrincipal:
        """Deserialize an :class:`ExportedPrincipal` from a raw JSON mapping.

        Args:
            data: Decoded JSON object from an export page's ``principals``.

        Returns:
            Parsed :class:`ExportedPrincipal`.
        """
        merged_into = data["merged_into_id"]
        claimed_at = data["claimed_at"]
        return cls(
            id=str(data["id"]),
            state=data["state"],
            merged_into_id=str(merged_into) if merged_into is not None else None,
            created_at=int(data["created_at"]),
            expires_at=int(data["expires_at"]),
            claimed_at=int(claimed_at) if claimed_at is not None else None,
            identities=[ExportedIdentity.from_dict(i) for i in data["identities"]],
            context=dict(data.get("context") or {}),
            session_type=_parse_session_type(data.get("session_type")),
        )


@dataclass(frozen=True)
class PrincipalExportResult:
    """One page returned by ``GET /v1/principals/export``.

    Attributes:
        project_id: Exported project identifier (``prj_...``).
        exported_at: Unix timestamp in seconds at which this page was read.
        principals: This page's principals in ascending ID order.
        next_cursor: ``cursor`` for the next page, or ``None`` on the last page.
        has_more: ``True`` when another page exists.
    """

    project_id: str
    exported_at: int
    principals: list[ExportedPrincipal]
    next_cursor: str | None
    has_more: bool

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> PrincipalExportResult:
        """Deserialize a :class:`PrincipalExportResult` from a raw JSON mapping.

        Args:
            data: Decoded JSON object returned by ``GET /v1/principals/export``.

        Returns:
            Parsed :class:`PrincipalExportResult`.
        """
        next_cursor = data["next_cursor"]
        return cls(
            project_id=str(data["project_id"]),
            exported_at=int(data["exported_at"]),
            principals=[ExportedPrincipal.from_dict(p) for p in data["principals"]],
            next_cursor=str(next_cursor) if next_cursor is not None else None,
            has_more=bool(data["has_more"]),
        )


@dataclass(frozen=True)
class ResolveProviderResponse:
    """Response payload returned by ``POST /v1/principals/resolve``.

    Attributes:
        found: ``True`` when a ``provider_links`` mapping exists for
            ``(provider, provider_user_id)``.
        principal_id: Canonical principal identifier (``prn_...``) when found, otherwise ``None``.
        external_id_synced: Whether ``external_id`` write-back has been recorded as synced.
    """

    found: bool
    principal_id: str | None
    external_id_synced: bool

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> ResolveProviderResponse:
        """Deserialize a :class:`ResolveProviderResponse` from a raw JSON mapping.

        Args:
            data: Decoded JSON object returned by ``POST /v1/principals/resolve``.

        Returns:
            Parsed :class:`ResolveProviderResponse`.
        """
        pid = data.get("principal_id")
        return cls(
            found=bool(data.get("found", False)),
            principal_id=str(pid) if isinstance(pid, str) else None,
            external_id_synced=bool(data.get("external_id_synced", False)),
        )


@dataclass(frozen=True)
class AuthenticatedUserInput:
    """Authenticated user details supplied by your existing auth library.

    Attributes:
        provider: Stable provider slug stored in ``provider_links`` (for example ``"workos"``,
            ``"clerk"``, ``"auth0"``, ``"twitch"``).
        user_id: User identifier assigned by your auth system.
        external_id: Optional canonical AnonSession principal ID (``prn_...``) already stored on
            your provider's ``external_id`` field. When prefixed with ``prn_``, ``resolve()``
            skips ``/v1/principals/resolve`` completely.

            Warning: ``resolve()`` trusts this value as the user's identity. Set it only from an
            immutable, server-controlled source: your own database, or a verified provider claim
            that only your backend can write. Never use a user-editable attribute (such as Clerk
            ``unsafeMetadata`` or Auth0 ``user_metadata``) or anything from the request, because a
            user could enter another user's ``prn_...`` ID.
        email: Optional user email address (used for deferred claim verification when
            ``email_verified`` is ``True``).
        email_verified: Whether your auth provider verified ownership of ``email``.
        org_id: Optional active organization identifier carried through on the resolved session.
    """

    provider: str
    user_id: str
    external_id: str | None = None
    email: str | None = None
    email_verified: bool = False
    org_id: str | None = None


@dataclass(frozen=True)
class AnonymousSession:
    """Verified anonymous session resolved locally from a Bearer JWT via cached JWKS.

    Attributes:
        principal_id: Stable canonical principal identifier (``prn_...``).
        context: Server-controlled immutable context object embedded in the JWT (``ctx``).
        expires_at: Token expiration Unix timestamp in seconds.
        claims: Full verified :class:`AnonJwtClaims`.
        kind: Session discriminator (always ``"anonymous"``).
        is_anonymous: Always ``True`` for anonymous sessions.
    """

    principal_id: str
    context: JsonObject
    expires_at: int
    claims: AnonJwtClaims
    kind: Literal["anonymous"] = "anonymous"
    is_anonymous: Literal[True] = True


@dataclass(frozen=True)
class AuthenticatedSession:
    """Authenticated session paired with its canonical AnonSession ``principal_id``.

    Attributes:
        principal_id: Canonical surviving principal identifier (``prn_...`` when linked, or
            ``user_id`` when the user has never claimed an anonymous session).
        principal_linked: ``True`` when ``principal_id`` resolved to a linked AnonSession
            ``prn_...`` principal; ``False`` otherwise.
        provider: Provider slug supplied by your auth system.
        user_id: User identifier supplied by your auth system.
        org_id: Active organization identifier, if supplied.
        email: User email address, if supplied.
        kind: Session discriminator (always ``"authenticated"``).
        is_anonymous: Always ``False`` for authenticated sessions.
    """

    principal_id: str
    principal_linked: bool
    provider: str
    user_id: str
    org_id: str | None
    email: str | None
    kind: Literal["authenticated"] = "authenticated"
    is_anonymous: Literal[False] = False


#: Unified session union returned by ``AnonSessionServer.resolve()`` and async counterpart.
AppSession: TypeAlias = AnonymousSession | AuthenticatedSession


@dataclass(frozen=True)
class PrincipalPromotedWebhookEvent:
    """Verified ``principal.promoted`` webhook event emitted when a new account adopts a guest.

    Attributes:
        delivery_id: Unique delivery identifier from ``X-AnonSession-Delivery`` (``evt_...``), if
            present.
        principal_id: Canonical promoted principal identifier (``prn_...``).
        provider: Auth provider slug.
        user_id: Upstream provider user identifier.
        context: Parsed server-controlled JSON context attached to the promoted principal.
        should_write_external_id: ``True`` when the host app may persist ``principal_id`` to the
            provider's ``external_id``.
        raw: Raw :class:`ClaimOutcome` payload delivered by AnonSession.
        type: Event type discriminator (always ``"principal.promoted"``).
    """

    delivery_id: str | None
    principal_id: str
    provider: str
    user_id: str
    context: JsonObject
    should_write_external_id: bool
    raw: ClaimOutcome
    type: Literal["principal.promoted"] = "principal.promoted"


@dataclass(frozen=True)
class PrincipalMergedWebhookEvent:
    """Verified ``principal.merged`` webhook event emitted when a guest merges into an account.

    Attributes:
        delivery_id: Unique delivery identifier from ``X-AnonSession-Delivery`` (``evt_...``), if
            present.
        principal_id: Surviving canonical principal identifier (``prn_...``).
        merged_from_principal_id: Guest principal identifier whose rows should be re-parented
            (``prn_...``).
        provider: Auth provider slug.
        user_id: Upstream provider user identifier.
        context: Parsed server-controlled JSON context attached to the merged guest principal.
        raw: Raw :class:`ClaimOutcome` payload delivered by AnonSession.
        type: Event type discriminator (always ``"principal.merged"``).
    """

    delivery_id: str | None
    principal_id: str
    merged_from_principal_id: str
    provider: str
    user_id: str
    context: JsonObject
    raw: ClaimOutcome
    type: Literal["principal.merged"] = "principal.merged"


@dataclass(frozen=True)
class PrincipalExpiredWebhookEvent:
    """Verified ``principal.expired`` webhook event emitted when unclaimed guests pass their TTL.

    Attributes:
        delivery_id: Unique delivery identifier from ``X-AnonSession-Delivery`` (``evt_...``), if
            present.
        principal_ids: Expired anonymous principal identifiers (``prn_...``) eligible for cleanup.
        type: Event type discriminator (always ``"principal.expired"``).
    """

    delivery_id: str | None
    principal_ids: list[str]
    type: Literal["principal.expired"] = "principal.expired"


#: Discriminated union of all verified AnonSession webhook events.
AnonSessionWebhookEvent: TypeAlias = (
    PrincipalPromotedWebhookEvent | PrincipalMergedWebhookEvent | PrincipalExpiredWebhookEvent
)


class AnonSessionError(Exception):
    """Structured error raised by AnonSession HTTP clients, JWKS verification, and webhooks.

    Attributes:
        status: HTTP status code associated with the error (for example ``401``, ``403``,
            ``409``, ``429``).
        code: Machine-readable AnonSession error code (for example ``"challenge_required"``,
            ``"token_expired"``).
        message: Human-readable error message.
    """

    status: int
    code: str
    message: str

    def __init__(self, status: int, code: str, message: str) -> None:
        """Create a typed :class:`AnonSessionError`.

        Args:
            status: HTTP status code associated with the failure.
            code: Machine-readable error code.
            message: Human-readable error message.
        """
        super().__init__(message)
        self.status = status
        self.code = code
        self.message = message

    def __repr__(self) -> str:
        """Return a developer-friendly string representation of the error."""
        return (
            f"AnonSessionError(status={self.status!r}, code={self.code!r}, "
            f"message={self.message!r})"
        )
