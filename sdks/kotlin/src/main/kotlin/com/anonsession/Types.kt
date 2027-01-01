package com.anonsession

import kotlinx.serialization.KSerializer
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.SerializationException
import kotlinx.serialization.builtins.ListSerializer
import kotlinx.serialization.builtins.nullable
import kotlinx.serialization.builtins.serializer
import kotlinx.serialization.descriptors.SerialDescriptor
import kotlinx.serialization.encoding.Decoder
import kotlinx.serialization.encoding.Encoder
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonDecoder
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive

/**
 * Signing algorithm supported by AnonSession JWKS verification and key rotation.
 *
 * @property wireName Canonical JWS algorithm identifier transmitted in JWT headers and JWKS documents.
 */
@Serializable
public enum class SigningAlg(public val wireName: String) {
    /** ECDSA over NIST P-256 with SHA-256 (`"ES256"`). */
    @SerialName("ES256")
    ES256("ES256"),

    /** Post-quantum NIST FIPS 204 ML-DSA-44 (`"ML-DSA-44"`, RFC 9964). */
    @SerialName("ML-DSA-44")
    ML_DSA_44("ML-DSA-44"),

    /** Post-quantum NIST FIPS 204 ML-DSA-65 (`"ML-DSA-65"`, RFC 9964). */
    @SerialName("ML-DSA-65")
    ML_DSA_65("ML-DSA-65"),

    /** RSASSA-PKCS1-v1_5 with SHA-256 (`"RS256"`). */
    @SerialName("RS256")
    RS256("RS256");

    public companion object {
        /**
         * Parses a wire JWS algorithm identifier into a [SigningAlg], or returns `null` if unsupported.
         *
         * @param value Raw JWS `alg` string.
         * @return Matching [SigningAlg], or `null` when disallowed or unknown.
         */
        public fun fromWireName(value: String): SigningAlg? = entries.firstOrNull { it.wireName == value }
    }
}

/**
 * Refresh token transport mode for anonymous sessions.
 *
 * @property wireName Lowercase wire identifier (`"bearer"` or `"cookie"`).
 */
@Serializable
public enum class SessionTransport(public val wireName: String) {
    /** Returns the opaque refresh token in JSON for CLIs, extensions, mobile apps, and agents. */
    @SerialName("bearer")
    BEARER("bearer"),

    /** Stores the 32-byte opaque refresh token exclusively in an `HttpOnly` `as_refresh` cookie. */
    @SerialName("cookie")
    COOKIE("cookie"),
}

/**
 * Self-reported or inferred session type label (`"human"` or `"agent"`).
 *
 * Treat this as a display/analytics label rather than an authorization signal.
 *
 * @property wireName Lowercase wire identifier (`"human"` or `"agent"`).
 */
@Serializable
public enum class SessionType(public val wireName: String) {
    /** Human visitor session (`"human"`). */
    @SerialName("human")
    HUMAN("human"),

    /** Autonomous AI agent session (`"agent"`). */
    @SerialName("agent")
    AGENT("agent"),
}

/**
 * Forward-compatible serializer for nullable [SessionType] response fields that maps
 * unrecognized wire labels and `null` to `null` instead of failing deserialization.
 */
public object TolerantSessionTypeSerializer : KSerializer<SessionType?> {
    private val delegate: KSerializer<String?> = String.serializer().nullable

    override val descriptor: SerialDescriptor = delegate.descriptor

    override fun serialize(encoder: Encoder, value: SessionType?) {
        delegate.serialize(encoder, value?.wireName)
    }

    override fun deserialize(decoder: Decoder): SessionType? {
        val raw = if (decoder is JsonDecoder) {
            val element = decoder.decodeJsonElement()
            if (element is JsonPrimitive && element.isString) element.content else null
        } else {
            delegate.deserialize(decoder)
        }
        return SessionType.entries.firstOrNull { it.wireName == raw }
    }
}

/**
 * Per-project abuse-protection policy enforced on public (`pk_...`) `POST /v1/sessions` requests.
 */
@Serializable
public enum class AbuseMode {
    /** No challenge required. */
    @SerialName("none")
    NONE,

    /** Adaptive risk-based challenge mode. */
    @SerialName("adaptive")
    ADAPTIVE,

    /** Cloudflare Turnstile required. */
    @SerialName("turnstile")
    TURNSTILE,

    /** Stateless SHA-256 Proof-of-Work required. */
    @SerialName("pow")
    POW,

    /** Hybrid Turnstile or Proof-of-Work challenge. */
    @SerialName("challenge")
    CHALLENGE,
}

/**
 * Account-upgrade claim ceremony mode supported by `POST /v1/claims/complete`.
 *
 * @property wireName Lowercase wire identifier sent in the `mode` field.
 */
@Serializable
public enum class ClaimMode(public val wireName: String) {
    /** Same-browser OAuth redirect flow (`"redirect"`). */
    @SerialName("redirect")
    REDIRECT("redirect"),

    /** In-page modal / embedded signup flow (`"embedded"`). */
    @SerialName("embedded")
    EMBEDDED("embedded"),

    /** Cross-context PKCE handoff flow for CLIs, extensions, agents, and mobile apps (`"handoff"`). */
    @SerialName("handoff")
    HANDOFF("handoff"),

    /** Long-lived deferred claim flow for receipt emails or SMS links (`"deferred"`). */
    @SerialName("deferred")
    DEFERRED("deferred"),
}

/**
 * Lifecycle state of an AnonSession principal (`prn_...`).
 */
@Serializable
public enum class PrincipalStatus {
    /** Active unclaimed anonymous principal. */
    @SerialName("active")
    ACTIVE,

    /** Promoted onto a newly registered account. */
    @SerialName("claimed")
    CLAIMED,

    /** Merged into an existing canonical account principal. */
    @SerialName("merged")
    MERGED,

    /** Passed its TTL without being claimed. */
    @SerialName("expired")
    EXPIRED,

    /** Explicitly revoked. */
    @SerialName("revoked")
    REVOKED,
}

/**
 * Outcome kind for an atomic account-upgrade claim operation.
 */
@Serializable
public enum class ClaimOutcomeKind {
    /** A brand-new account adopted the guest `principal_id` with zero row migration. */
    @SerialName("promoted")
    PROMOTED,

    /** A guest session linked into an existing account; application rows should be re-parented. */
    @SerialName("merged")
    MERGED,
}

/**
 * Current status of a PKCE cross-context handoff ticket.
 */
@Serializable
public enum class HandoffStatus {
    /** Waiting for human confirmation in a browser session. */
    @SerialName("pending")
    PENDING,

    /** Redeemed into a full user account. */
    @SerialName("redeemed")
    REDEEMED,

    /** Expired before redemption. */
    @SerialName("expired")
    EXPIRED,
}

/**
 * Event types delivered to project webhook endpoints via `X-AnonSession-Event`.
 *
 * @property wireName Wire header value (`"principal.promoted"`, `"principal.merged"`, or `"principal.expired"`).
 */
@Serializable
public enum class WebhookEventType(public val wireName: String) {
    /** Emitted when a new account adopts a guest principal. */
    @SerialName("principal.promoted")
    PRINCIPAL_PROMOTED("principal.promoted"),

    /** Emitted when a guest principal merges into an existing account. */
    @SerialName("principal.merged")
    PRINCIPAL_MERGED("principal.merged"),

    /** Emitted when unclaimed anonymous principals pass their TTL. */
    @SerialName("principal.expired")
    PRINCIPAL_EXPIRED("principal.expired");

    public companion object {
        /**
         * Parses an `X-AnonSession-Event` header string into a [WebhookEventType], or `null` if unknown.
         *
         * @param value Raw `X-AnonSession-Event` header value.
         * @return Matching [WebhookEventType], or `null`.
         */
        public fun fromWireName(value: String): WebhookEventType? = entries.firstOrNull { it.wireName == value }
    }
}

/**
 * Stateless SHA-256 Proof-of-Work challenge returned by `POST /v1/challenges/pow`.
 *
 * @property challenge HMAC-signed challenge string bound to project, difficulty, and expiry.
 * @property difficulty Required number of leading zero bits in `SHA-256("$challenge:$nonce")`.
 * @property algorithm Proof-of-Work algorithm identifier (`"sha256-leading-zero-bits"`).
 * @property expiresAt Unix timestamp (seconds) after which this challenge expires.
 */
@Serializable
public data class PowChallengeResponse(
    val challenge: String,
    val difficulty: Int,
    val algorithm: String,
    @SerialName("expires_at")
    val expiresAt: Long,
)

/**
 * Serializer for RFC 7519 JWT `aud` claims that accepts either a single JSON string or a JSON
 * array of strings and normalizes both to `List<String>`.
 */
public object JwtAudienceSerializer : KSerializer<List<String>> {
    private val delegate: KSerializer<List<String>> = ListSerializer(String.serializer())

    override val descriptor: SerialDescriptor = delegate.descriptor

    override fun serialize(encoder: Encoder, value: List<String>) {
        delegate.serialize(encoder, value)
    }

    override fun deserialize(decoder: Decoder): List<String> {
        val jsonDecoder = decoder as? JsonDecoder ?: return delegate.deserialize(decoder)
        return when (val element = jsonDecoder.decodeJsonElement()) {
            is JsonPrimitive -> {
                if (!element.isString) {
                    throw SerializationException("JWT aud claim must be a string or string array")
                }
                listOf(element.content)
            }
            is JsonArray -> element.map { item ->
                val prim = item as? JsonPrimitive
                if (prim == null || !prim.isString) {
                    throw SerializationException("JWT aud array elements must be strings")
                }
                prim.content
            }
            else -> throw SerializationException("JWT aud claim must be a string or string array")
        }
    }
}

/**
 * Signed claims embedded inside an AnonSession anonymous access JWT.
 *
 * @property iss Project issuer URL (`https://<host>/v1/projects/<project_id>`).
 * @property sub Stable canonical principal identifier (`prn_...`).
 * @property aud Target project identifier(s) (`prj_...`), normalized from either a JSON string or string array.
 * @property iat Issued-at Unix timestamp in seconds.
 * @property exp Expiration Unix timestamp in seconds.
 * @property jti Unique JWT identifier (`tok_...`).
 * @property anon Discriminator marking this JWT as an anonymous session token (always `true`).
 * @property sid Refresh-token family/session identifier (`rfs_...`).
 * @property ctx Server-controlled immutable context object stamped into the JWT (max 512 bytes).
 */
@Serializable
public data class AnonJwtClaims(
    val iss: String,
    val sub: String,
    @Serializable(with = JwtAudienceSerializer::class)
    val aud: List<String>,
    val iat: Long,
    val exp: Long,
    val jti: String,
    val anon: Boolean,
    val sid: String,
    val ctx: JsonObject = JsonObject(emptyMap()),
)

/**
 * Response payload returned by `POST /v1/sessions`.
 *
 * @property principalId Canonical principal identifier (`prn_...`).
 * @property accessToken Short-lived signed Bearer JWT (`ES256`, `RS256`, `ML-DSA-44`, or `ML-DSA-65`).
 * @property refreshToken Rotating 32-byte opaque refresh token (`asr_...`), present in bearer mode and `null` in cookie mode.
 * @property tokenType Token scheme (always `"Bearer"`).
 * @property expiresIn Access token lifetime in seconds.
 * @property expiresAt Access token expiry Unix timestamp in seconds.
 * @property alg Algorithm used to sign [accessToken].
 * @property deduped `true` when an existing active principal was returned via `dedupe_key`.
 * @property sessionType Recorded session type ([SessionType.HUMAN] or [SessionType.AGENT]), or `null` when unknown.
 */
@Serializable
public data class MintSessionResponse(
    @SerialName("principal_id")
    val principalId: String,
    @SerialName("access_token")
    val accessToken: String,
    @SerialName("refresh_token")
    val refreshToken: String? = null,
    @SerialName("token_type")
    val tokenType: String = "Bearer",
    @SerialName("expires_in")
    val expiresIn: Long,
    @SerialName("expires_at")
    val expiresAt: Long,
    val alg: SigningAlg,
    val deduped: Boolean = false,
    @SerialName("session_type")
    @Serializable(with = TolerantSessionTypeSerializer::class)
    val sessionType: SessionType? = null,
)

/**
 * Response payload returned by `POST /v1/sessions/refresh`.
 *
 * @property principalId Canonical principal identifier (`prn_...`).
 * @property accessToken Newly minted short-lived Bearer JWT.
 * @property refreshToken Newly rotated opaque refresh token (`asr_...`), present in bearer mode and `null` in cookie mode.
 * @property tokenType Token scheme (always `"Bearer"`).
 * @property expiresIn Access token lifetime in seconds.
 * @property expiresAt Access token expiry Unix timestamp in seconds.
 * @property alg Algorithm used to sign [accessToken].
 */
@Serializable
public data class RefreshSessionResponse(
    @SerialName("principal_id")
    val principalId: String,
    @SerialName("access_token")
    val accessToken: String,
    @SerialName("refresh_token")
    val refreshToken: String? = null,
    @SerialName("token_type")
    val tokenType: String = "Bearer",
    @SerialName("expires_in")
    val expiresIn: Long,
    @SerialName("expires_at")
    val expiresAt: Long,
    val alg: SigningAlg,
)

/**
 * Response payload returned by `POST /v1/claims/redirect`.
 *
 * @property ticketId Claim ticket identifier (`clm_...`).
 * @property state Opaque OAuth `state` parameter bound to the caller's anonymous refresh session.
 * @property expiresAt Ticket expiry Unix timestamp in seconds.
 */
@Serializable
public data class RedirectClaimStarted(
    @SerialName("ticket_id")
    val ticketId: String,
    val state: String,
    @SerialName("expires_at")
    val expiresAt: Long,
)

/**
 * Response payload returned by `POST /v1/claims/handoff`.
 *
 * @property handoffId Claim ticket identifier (`clm_...`) passed to `/v1/claims/handoff/poll`.
 * @property claimCode Short human-enterable claim code (`XXXX-YYYY`) for browser confirmation.
 * @property expiresAt Handoff expiry Unix timestamp in seconds.
 */
@Serializable
public data class HandoffClaimStarted(
    @SerialName("handoff_id")
    val handoffId: String,
    @SerialName("claim_code")
    val claimCode: String,
    @SerialName("expires_at")
    val expiresAt: Long,
)

/**
 * Result of atomically claiming an anonymous principal into a full auth provider account.
 *
 * @property outcome Whether a new account promoted the guest principal or an existing account merged it.
 * @property principalId Canonical surviving principal identifier (`prn_...`).
 * @property mergedFromPrincipalId Previous anonymous principal identifier when [outcome] is [ClaimOutcomeKind.MERGED], or `null`.
 * @property provider Auth provider slug (for example `"workos"`, `"clerk"`, `"twitch"`).
 * @property providerUserId User identifier assigned by the upstream auth provider.
 * @property contextJson Raw JSON string of server-controlled context attached to the claimed principal.
 * @property shouldWriteExternalId `true` when the host backend may persist [principalId] to the provider's `external_id`.
 * @property idempotentReplay `true` when this response is an idempotent replay of an already-completed claim.
 */
@Serializable
public data class ClaimOutcome(
    val outcome: ClaimOutcomeKind,
    @SerialName("principal_id")
    val principalId: String,
    @SerialName("merged_from_principal_id")
    val mergedFromPrincipalId: String? = null,
    val provider: String,
    @SerialName("provider_user_id")
    val providerUserId: String,
    @SerialName("context_json")
    val contextJson: String = "{}",
    @SerialName("should_write_external_id")
    val shouldWriteExternalId: Boolean = false,
    @SerialName("idempotent_replay")
    val idempotentReplay: Boolean = false,
)

/**
 * Response payload returned by `POST /v1/claims/handoff/poll`.
 *
 * @property status Current status of the PKCE handoff ticket.
 * @property claim Completed [ClaimOutcome] once [status] is [HandoffStatus.REDEEMED], otherwise `null`.
 */
@Serializable
public data class HandoffPollResponse(
    val status: HandoffStatus,
    val claim: ClaimOutcome? = null,
)

/**
 * Response payload returned by `POST /v1/claims/deferred`.
 *
 * @property ticketId Claim ticket identifier (`clm_...`).
 * @property deferredToken One-time deferred claim token (`dct_...`) suitable for receipt emails or SMS links.
 * @property expiresAt Token expiry Unix timestamp in seconds.
 */
@Serializable
public data class DeferredClaimCreated(
    @SerialName("ticket_id")
    val ticketId: String,
    @SerialName("deferred_token")
    val deferredToken: String,
    @SerialName("expires_at")
    val expiresAt: Long,
)

/**
 * Server-side principal record returned by `GET /v1/principals/:id` and `PATCH /v1/principals/:id/context`.
 *
 * @property id Principal identifier (`prn_...`).
 * @property projectId Owning project identifier (`prj_...`).
 * @property status Current principal lifecycle status.
 * @property mergedIntoId Target canonical principal identifier if [status] is [PrincipalStatus.MERGED], otherwise `null`.
 * @property contextJson Raw JSON string of server-controlled context.
 * @property createdAt Creation Unix timestamp in seconds.
 * @property lastSeenAt Last-seen Unix timestamp in seconds.
 * @property expiresAt Expiry Unix timestamp in seconds for unclaimed anonymous principals.
 * @property claimedAt Claim Unix timestamp in seconds, or `null` if unclaimed.
 * @property sessionType Recorded session type ([SessionType.HUMAN] or [SessionType.AGENT]), or `null` when unknown.
 */
@Serializable
public data class PrincipalInfo(
    val id: String,
    @SerialName("project_id")
    val projectId: String,
    val status: PrincipalStatus,
    @SerialName("merged_into_id")
    val mergedIntoId: String? = null,
    @SerialName("context_json")
    val contextJson: String = "{}",
    @SerialName("created_at")
    val createdAt: Long,
    @SerialName("last_seen_at")
    val lastSeenAt: Long,
    @SerialName("expires_at")
    val expiresAt: Long,
    @SerialName("claimed_at")
    val claimedAt: Long? = null,
    @SerialName("session_type")
    @Serializable(with = TolerantSessionTypeSerializer::class)
    val sessionType: SessionType? = null,
)

/**
 * Response payload returned by `POST /v1/principals/resolve`.
 *
 * @property found `true` when a `provider_links` mapping exists for `(provider, provider_user_id)`.
 * @property principalId Canonical principal identifier (`prn_...`) when found, otherwise `null`.
 * @property externalIdSynced Whether `external_id` write-back has been recorded as synced.
 */
@Serializable
public data class ResolveProviderResponse(
    val found: Boolean,
    @SerialName("principal_id")
    val principalId: String? = null,
    @SerialName("external_id_synced")
    val externalIdSynced: Boolean = false,
)

/**
 * Authenticated user details supplied by your existing auth library (WorkOS, Clerk, Auth0, Spring Security, Ktor Auth, custom auth, etc.).
 *
 * @property provider Stable provider slug stored in `provider_links` (for example `"workos"`, `"clerk"`, `"auth0"`).
 * @property userId User identifier assigned by your auth system.
 * @property externalId Optional canonical `prn_...` ID already stored on your provider's `external_id` field. When prefixed with `prn_`, [AnonSessionServer.resolve] skips `/v1/principals/resolve`.
 * @property email Optional user email address (used for deferred claim verification only when [emailVerified] is `true`).
 * @property emailVerified Whether your auth provider has verified ownership of [email].
 * @property orgId Optional active organization identifier carried through on the resolved session.
 */
public data class AuthenticatedUserInput(
    val provider: String,
    val userId: String,
    val externalId: String? = null,
    val email: String? = null,
    val emailVerified: Boolean = false,
    val orgId: String? = null,
)

/**
 * Unified session sealed hierarchy returned by [AnonSessionServer.resolve] and [AnonSessionServer.resolveHeaders].
 */
public sealed interface AppSession {
    /** Canonical surviving principal identifier (`prn_...` for anonymous/linked accounts, or `userId` for unlinked authenticated accounts). */
    public val principalId: String

    /** `true` when this session represents an unclaimed anonymous visitor. */
    public val isAnonymous: Boolean
}

/**
 * Verified anonymous session resolved locally from a Bearer JWT via cached JWKS.
 *
 * @property principalId Stable canonical principal identifier (`prn_...`).
 * @property context Server-controlled immutable context object embedded in the JWT (`ctx`).
 * @property expiresAt Token expiration Unix timestamp in seconds.
 * @property claims Full verified anonymous JWT claims.
 */
public data class AnonymousSession(
    override val principalId: String,
    val context: JsonObject,
    val expiresAt: Long,
    val claims: AnonJwtClaims,
) : AppSession {
    override val isAnonymous: Boolean get() = true
}

/**
 * Authenticated session resolved by pairing your existing auth user with its canonical AnonSession [principalId].
 *
 * @property principalId Canonical surviving principal identifier (`prn_...` when linked, or [userId] when unlinked).
 * @property principalLinked `true` when [principalId] resolved to a linked AnonSession `prn_...` principal.
 * @property provider Provider slug supplied by your auth system.
 * @property userId User identifier supplied by your auth system.
 * @property orgId Active organization identifier, if supplied.
 * @property email User email address, if supplied.
 */
public data class AuthenticatedSession(
    override val principalId: String,
    val principalLinked: Boolean,
    val provider: String,
    val userId: String,
    val orgId: String? = null,
    val email: String? = null,
) : AppSession {
    override val isAnonymous: Boolean get() = false
}

/**
 * Sealed hierarchy of all cryptographically verified AnonSession webhook events.
 */
public sealed interface AnonSessionWebhookEvent {
    /** Event type discriminator matching `X-AnonSession-Event`. */
    public val type: WebhookEventType

    /** Unique delivery identifier from `X-AnonSession-Delivery` (`evt_...`), if present. */
    public val deliveryId: String?
}

/**
 * Verified `principal.promoted` webhook event emitted when a new account adopts a guest principal.
 *
 * @property deliveryId Unique delivery identifier from `X-AnonSession-Delivery`, if present.
 * @property principalId Canonical promoted principal identifier (`prn_...`).
 * @property provider Auth provider slug.
 * @property userId Upstream provider user identifier.
 * @property context Parsed server-controlled JSON context attached to the promoted principal.
 * @property shouldWriteExternalId `true` when the host app may persist [principalId] to the provider's `external_id`.
 * @property raw Underlying [ClaimOutcome] payload delivered by AnonSession.
 */
public data class PrincipalPromotedWebhookEvent(
    override val deliveryId: String?,
    val principalId: String,
    val provider: String,
    val userId: String,
    val context: JsonObject,
    val shouldWriteExternalId: Boolean,
    val raw: ClaimOutcome,
) : AnonSessionWebhookEvent {
    override val type: WebhookEventType get() = WebhookEventType.PRINCIPAL_PROMOTED
}

/**
 * Verified `principal.merged` webhook event emitted when a guest principal merges into an existing account.
 *
 * @property deliveryId Unique delivery identifier from `X-AnonSession-Delivery`, if present.
 * @property principalId Surviving canonical principal identifier (`prn_...`).
 * @property mergedFromPrincipalId Guest principal identifier whose application rows should be re-parented (`prn_...`).
 * @property provider Auth provider slug.
 * @property userId Upstream provider user identifier.
 * @property context Parsed server-controlled JSON context attached to the merged guest principal.
 * @property raw Underlying [ClaimOutcome] payload delivered by AnonSession.
 */
public data class PrincipalMergedWebhookEvent(
    override val deliveryId: String?,
    val principalId: String,
    val mergedFromPrincipalId: String,
    val provider: String,
    val userId: String,
    val context: JsonObject,
    val raw: ClaimOutcome,
) : AnonSessionWebhookEvent {
    override val type: WebhookEventType get() = WebhookEventType.PRINCIPAL_MERGED
}

/**
 * Verified `principal.expired` webhook event emitted when unclaimed anonymous principals pass their TTL.
 *
 * @property deliveryId Unique delivery identifier from `X-AnonSession-Delivery`, if present.
 * @property principalIds Expired anonymous principal identifiers (`prn_...`) eligible for application data cleanup.
 */
public data class PrincipalExpiredWebhookEvent(
    override val deliveryId: String?,
    val principalIds: List<String>,
) : AnonSessionWebhookEvent {
    override val type: WebhookEventType get() = WebhookEventType.PRINCIPAL_EXPIRED
}
