//! # AnonSession Rust SDK
//!
//! Guest sessions for people and AI agents. They use your app before signing up, and their work moves
//! to their account when they sign in.
//!
//! AnonSession works with **WorkOS, Clerk, Auth0, Keycloak, any OIDC provider, or your own auth**. It
//! never calls or replaces them: your backend verifies the sign-in as it does today, then passes the
//! provider name and user ID to this crate.
//!
//! - [`AnonSessionServer`] verifies guest tokens, resolves one principal ID for guests and signed-in
//!   users, claims guests, and verifies webhooks. It reads [`http::HeaderMap`](::http::HeaderMap), as
//!   used by Axum, Hyper, Tonic, and other frameworks built on `http` 1.x.
//! - [`AnonSessionClient`] gives CLIs and agents a guest session, with token refresh, Proof-of-Work,
//!   and claim codes for a person to enter.
//! - [`JwksVerifier`] checks `ES256`, `RS256`, and post-quantum `ML-DSA-44` / `ML-DSA-65` tokens
//!   locally with cached keys, in pure Rust without a system OpenSSL.
//!
//! # Quickstart
//!
//! ```no_run
//! use anonsession::{
//!     AnonSessionServer, AnonSessionServerOptions, AppSession, AuthenticatedUserInput, ClaimOptions,
//! };
//! use http::HeaderMap;
//!
//! # async fn run(headers: HeaderMap, signed_in_user_id: Option<String>) -> anonsession::Result<()> {
//! let anon = AnonSessionServer::new(AnonSessionServerOptions::new("prj_...", "sk_..."));
//!
//! // Use "workos", "clerk", "auth0", or any stable name for your own provider.
//! let user = signed_in_user_id.map(|user_id| AuthenticatedUserInput {
//!     provider: "workos".into(),
//!     user_id,
//!     ..Default::default()
//! });
//!
//! match anon.resolve(&headers, user.as_ref()).await? {
//!     Some(AppSession::Authenticated(user)) => println!("signed in as {}", user.principal_id),
//!     Some(AppSession::Anonymous(guest)) => println!("guest {}", guest.principal_id),
//!     None => println!("no session"),
//! }
//!
//! // After sign-in, move the guest to the account.
//! if let Some(user) = user {
//!     let claim = anon
//!         .claim(
//!             Some(&headers),
//!             ClaimOptions {
//!                 provider: user.provider,
//!                 user_id: user.user_id,
//!                 ..Default::default()
//!             },
//!         )
//!         .await?;
//!     println!("account principal: {}", claim.principal_id);
//! }
//! # Ok(())
//! # }
//! ```
//!
//! # Confirm a claim code
//!
//! [`AnonSessionServer::preview_handoff`] looks up a code without using it. Show the person what they
//! are about to claim, and claim only after they confirm:
//!
//! ```no_run
//! # async fn run(anon: anonsession::AnonSessionServer, code: &str) -> anonsession::Result<()> {
//! let preview = anon.preview_handoff(code).await?;
//! println!("Claim the work saved by {}?", preview.principal_id);
//! # Ok(())
//! # }
//! ```
//!
//! # Export your data
//!
//! [`AnonSessionServer::export_principals`] pages through every principal and the provider users linked
//! to it, for backups or to leave AnonSession:
//!
//! ```no_run
//! use anonsession::ExportPrincipalsOptions;
//!
//! # async fn run(anon: anonsession::AnonSessionServer) -> anonsession::Result<()> {
//! let mut opts = ExportPrincipalsOptions::default();
//! loop {
//!     let page = anon.export_principals(opts.clone()).await?;
//!     for principal in &page.principals {
//!         println!("{} {:?}", principal.id, principal.identities);
//!     }
//!     if !page.has_more {
//!         break;
//!     }
//!     opts.cursor = page.next_cursor;
//! }
//! # Ok(())
//! # }
//! ```
//!
//! # Security
//!
//! - **Set [`AuthenticatedUserInput::external_id`] only from an immutable, server-controlled store or
//!   claim.** [`AnonSessionServer::resolve`] trusts it, so a user who can edit it can take over another
//!   user's data. Leave it `None` if unsure.
//! - **Guest tokens outlive the claim.** They stay valid until they expire, and a promoted account
//!   keeps the guest's principal ID. Match on [`AppSession`] or call [`AppSession::is_anonymous`].
//!   Never treat a matching `principal_id` as proof of sign-in.
//! - **Return errors from [`MergeHook`] and handle the merge webhook too** with
//!   [`AnonSessionServer::verify_webhook`], so a failed database write is not lost. See
//!   [`AnonSessionServer::claim`] for which claims can be repeated.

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
    StartHandoffOptions, TokenStorage, WaitForHandoffOptions,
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
    CreateDeferredClaimOptions, ExportPrincipalsOptions, MergeHook, MergeHookEvent, MintedSession,
    PromoteHook, PromoteHookEvent, ServerMintSessionOptions, StartRedirectClaimOptions,
};
pub use types::{
    AbuseMode, AnonJwtClaims, AnonSessionWebhookEvent, AnonymousSession, AppSession,
    AuthenticatedSession, AuthenticatedUserInput, ClaimMode, ClaimOutcome, ClaimOutcomeKind,
    DeferredClaimCreated, ExportedIdentity, ExportedPrincipal, ExportedPrincipalState,
    HandoffClaimStarted, HandoffPollResponse, HandoffPreviewResult, HandoffStatus, JsonObject,
    MintSessionResponse, PowChallengeResponse, PrincipalExpiredWebhookEvent, PrincipalExportFilter,
    PrincipalExportResult, PrincipalInfo, PrincipalMergedWebhookEvent,
    PrincipalPromotedWebhookEvent, PrincipalStatus, RedirectClaimStarted, RefreshSessionResponse,
    ResolveProviderResponse, SessionTransport, SessionType, SigningAlg,
};
pub use webhook::{
    handle_webhook, verify_webhook_request, verify_webhook_signature, AnyWebhookHandler, BoxFuture,
    ExpiredWebhookHandler, MergedWebhookHandler, PromotedWebhookHandler,
    VerifyWebhookRequestOptions, VerifyWebhookSignatureOptions, WebhookHandlers,
};
