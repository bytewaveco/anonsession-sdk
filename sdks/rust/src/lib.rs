//! # AnonSession Rust SDK
//!
//! Provider-agnostic anonymous sessions and progressive account upgrades for Rust backends,
//! CLIs, and autonomous AI agents.
//!
//! - **Zero-hop local JWT verification** via [`JwksVerifier`] supporting `ES256`, `RS256`,
//!   and pure-Rust Post-Quantum FIPS 204 `ML-DSA-44` / `ML-DSA-65` (RFC 9964).
//! - **Provider-agnostic server helper** via [`AnonSessionServer`] that works standalone or
//!   alongside WorkOS, Clerk, Auth0, Keycloak, OIDC, or custom auth.
//! - **Resilient client** via [`AnonSessionClient`] with single-flight refresh coalescing,
//!   transient-error identity preservation, automatic SHA-256 Proof-of-Work solving, and PKCE
//!   human claim handoffs.
//! - **Signed webhook verification** via [`verify_webhook_request`] and [`handle_webhook`].

#![deny(missing_docs)]
#![deny(rustdoc::broken_intra_doc_links)]

pub mod client;
pub mod error;
pub mod http;
pub mod jwks;
pub mod policy;
pub mod pow;
pub mod server;
pub mod types;
pub mod webhook;

pub use client::{
    ActiveAnonSession, ActiveHandoff, AnonSessionClient, AnonSessionClientOptions, MemoryStorage,
    TokenStorage, WaitForHandoffOptions,
};
pub use error::{AnonSessionError, Result};
pub use http::{
    extract_bearer_from_headers, extract_cookie_from_headers, extract_refresh_cookie,
    AnonHttpClient, HttpResponse, DEFAULT_ANONSESSION_BASE_URL, DEFAULT_CONNECT_TIMEOUT,
    DEFAULT_HTTP_TIMEOUT,
};
pub use jwks::{
    base64url_decode, base64url_encode, peek_unverified_jwt_claims, verify_signature_with_key,
    CustomVerifyFn, JwkKey, JwksDocument, JwksVerifier, JwksVerifierOptions, UnverifiedJwtPeek,
    VerifyJwtOptions,
};
pub use policy::{
    extract_verified_email, is_allowed_signing_alg, is_canonical_principal_id,
    is_definitive_refresh_auth_error, is_webhook_timestamp_valid, leading_zero_bits_4,
    leading_zero_bits_byte, resolve_authenticated_principal_id, select_session_kind,
    should_refresh_access_token, should_retry_with_pow, validate_jwt_claims_policy,
    validate_jwt_header_policy, AutoPowRetryContext, JwtClaimsPolicyConfig, JwtClaimsPolicyInput,
    JwtClaimsRejectCode, JwtHeaderRejectCode, SessionKind, ALLOWED_SIGNING_ALGS,
};
pub use pow::{
    count_leading_zero_bits, solve_pow_challenge, solve_pow_challenge_with_options, SolvePowOptions,
};
pub use server::{
    AnonSessionServer, AnonSessionServerOptions, ClaimOptions, ClaimResult,
    CreateDeferredClaimOptions, MergeHook, MergeHookEvent, MintedSession, PromoteHook,
    PromoteHookEvent, ServerMintSessionOptions, StartRedirectClaimOptions,
};
pub use types::{
    AbuseMode, AnonJwtClaims, AnonSessionWebhookEvent, AnonymousSession, AppSession,
    AuthenticatedSession, AuthenticatedUserInput, ClaimMode, ClaimOutcome, ClaimOutcomeKind,
    DeferredClaimCreated, HandoffClaimStarted, HandoffPollResponse, HandoffStatus, JsonObject,
    MintSessionResponse, PowChallengeResponse, PrincipalExpiredWebhookEvent, PrincipalInfo,
    PrincipalMergedWebhookEvent, PrincipalPromotedWebhookEvent, PrincipalStatus,
    RedirectClaimStarted, RefreshSessionResponse, ResolveProviderResponse, SessionTransport,
    SigningAlg,
};
pub use webhook::{
    handle_webhook, verify_webhook_request, verify_webhook_signature, AnyWebhookHandler, BoxFuture,
    ExpiredWebhookHandler, MergedWebhookHandler, PromotedWebhookHandler,
    VerifyWebhookRequestOptions, VerifyWebhookSignatureOptions, WebhookHandlers,
};
