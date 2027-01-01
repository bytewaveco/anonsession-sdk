//! Non-invasive, provider-agnostic server SDK for AnonSession.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use http::{HeaderMap, Method};
use reqwest::{Client, Url};
use serde_json::{json, Map, Value};
use tokio::sync::RwLock;

use crate::error::{AnonSessionError, Result};
use crate::http::{
    build_default_http_client, extract_bearer_from_headers, extract_refresh_cookie, AnonHttpClient,
    DEFAULT_ANONSESSION_BASE_URL,
};
use crate::jwks::{CustomVerifyFn, JwksVerifier, JwksVerifierOptions, VerifyJwtOptions};
use crate::policy::{
    extract_verified_email, is_canonical_principal_id, resolve_authenticated_principal_id,
    select_session_kind, SessionKind,
};
use crate::types::{
    AnonJwtClaims, AnonSessionWebhookEvent, AnonymousSession, AppSession, AuthenticatedSession,
    AuthenticatedUserInput, ClaimOutcome, ClaimOutcomeKind, DeferredClaimCreated,
    HandoffPreviewResult, JsonObject, MintSessionResponse, PrincipalExportFilter,
    PrincipalExportResult, PrincipalInfo, RedirectClaimStarted, ResolveProviderResponse,
    SessionTransport,
};
use crate::webhook::{
    handle_webhook as dispatch_webhook, verify_webhook_request, BoxFuture,
    VerifyWebhookRequestOptions, WebhookHandlers,
};

const LINK_CACHE_TTL: Duration = Duration::from_secs(60);
const MAX_LINK_ENTRIES: usize = 10_000;
const MAX_NOT_FOUND_ENTRIES: usize = 10_000;

/// Event payload passed to `on_promote` hooks.
#[derive(Debug, Clone, PartialEq)]
pub struct PromoteHookEvent {
    /// Canonical principal identifier promoted onto the new account (`prn_...`).
    pub principal_id: String,
    /// Provider slug supplied during the claim.
    pub provider: String,
    /// User identifier in your auth system.
    pub user_id: String,
    /// Server-controlled JSON context originally attached to the anonymous principal.
    pub context: JsonObject,
    /// `true` when the host app may persist `principal_id` to the provider's `external_id`.
    pub should_write_external_id: bool,
    /// Full claim outcome returned by AnonSession.
    pub outcome: ClaimOutcome,
}

/// Event payload passed to `on_merge` hooks.
#[derive(Debug, Clone, PartialEq)]
pub struct MergeHookEvent {
    /// Anonymous principal identifier whose rows should be re-parented (`prn_...`).
    pub from_principal_id: String,
    /// Existing account's canonical surviving principal identifier (`prn_...`).
    pub to_principal_id: String,
    /// Provider slug supplied during the claim.
    pub provider: String,
    /// User identifier in your auth system.
    pub user_id: String,
    /// Server-controlled JSON context originally attached to the merged anonymous principal.
    pub context: JsonObject,
    /// Full claim outcome returned by AnonSession.
    pub outcome: ClaimOutcome,
}

/// Async hook invoked on `promoted` claim outcomes.
pub type PromoteHook =
    Arc<dyn Fn(PromoteHookEvent) -> BoxFuture<'static, Result<()>> + Send + Sync>;

/// Async hook invoked on `merged` claim outcomes.
pub type MergeHook = Arc<dyn Fn(MergeHookEvent) -> BoxFuture<'static, Result<()>> + Send + Sync>;

/// Configuration options for [`AnonSessionServer`].
#[derive(Clone)]
pub struct AnonSessionServerOptions {
    /// Base URL of the AnonSession API (default: `"https://api.anonsession.com"`).
    pub base_url: String,
    /// Project identifier (`prj_...`).
    pub project_id: String,
    /// Project secret key (`sk_...`).
    pub secret_key: String,
    /// Optional expected JWT `iss` claim override (default: `{base_url}/v1/projects/{project_id}`).
    pub expected_issuer: Option<String>,
    /// Optional default webhook signing secret (`whsec_...`).
    pub webhook_secret: Option<String>,
    /// Optional hook invoked when a new account promotes an anonymous principal.
    pub on_promote: Option<PromoteHook>,
    /// Optional hook invoked when a guest logs into an existing account and merges.
    pub on_merge: Option<MergeHook>,
    /// Whether to invoke `on_promote` / `on_merge` hooks on idempotent claim replays (default: `true`).
    pub run_hooks_on_replay: bool,
    /// Optional custom `reqwest::Client`.
    pub http_client: Option<Client>,
    /// Optional custom signature verifier callback.
    pub verify_algorithm: Option<CustomVerifyFn>,
    /// How long signing keys are used before they are fetched again (default: 5 minutes).
    pub jwks_cache_ttl: Duration,
    /// Maximum age of cached signing keys that may still be used while they cannot be refreshed
    /// (default: 1 hour).
    ///
    /// Age counts from the last successful fetch, so a value at or below `jwks_cache_ttl` has no effect.
    pub jwks_stale_if_error: Duration,
    /// Leeway, in whole seconds, for token `exp` and `nbf` checks (default: 30 seconds).
    pub clock_skew: Duration,
    /// How long [`AnonSessionServer::resolve`] remembers that a user has no linked guest
    /// (default: 5 seconds). [`Duration::ZERO`] looks the user up on every request.
    ///
    /// [`AnonSessionServer::claim`] clears the entry on this server only. If you run several
    /// instances, the others can keep reporting `principal_linked == false` for a newly linked user
    /// until it expires.
    pub resolve_not_found_cache_ttl: Duration,
}

impl AnonSessionServerOptions {
    /// Creates server options with sensible defaults for the given `project_id` and `secret_key`.
    pub fn new(project_id: impl Into<String>, secret_key: impl Into<String>) -> Self {
        Self {
            base_url: DEFAULT_ANONSESSION_BASE_URL.to_string(),
            project_id: project_id.into(),
            secret_key: secret_key.into(),
            expected_issuer: None,
            webhook_secret: None,
            on_promote: None,
            on_merge: None,
            run_hooks_on_replay: true,
            http_client: None,
            verify_algorithm: None,
            jwks_cache_ttl: Duration::from_secs(5 * 60),
            jwks_stale_if_error: Duration::from_secs(60 * 60),
            clock_skew: Duration::from_secs(30),
            resolve_not_found_cache_ttl: Duration::from_secs(5),
        }
    }
}

/// Server-minted session credentials paired with any `Set-Cookie` header to forward to the browser.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MintedSession {
    /// Minted session payload.
    pub session: MintSessionResponse,
    /// `Set-Cookie` header value if returned by AnonSession (e.g., in `cookie` transport).
    pub set_cookie: Option<String>,
}

/// Options for server-side anonymous session minting via [`AnonSessionServer::mint_session`].
#[derive(Debug, Clone, Default)]
pub struct ServerMintSessionOptions {
    /// Refresh token transport mode (default: [`SessionTransport::Bearer`]).
    pub transport: SessionTransport,
    /// Optional session type (`"human"` or `"agent"`) recorded on the minted principal.
    pub session_type: Option<crate::types::SessionType>,
    /// Trusted server-controlled context stamped into the signed JWT `ctx` claim.
    pub context: Option<JsonObject>,
    /// Deterministic deduplication key returning the same active principal across reconnects.
    pub dedupe_key: Option<String>,
}

/// Selects one page of [`AnonSessionServer::export_principals`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ExportPrincipalsOptions {
    /// Principals per page, from 1 to 500 (API default: 100).
    pub limit: Option<u32>,
    /// `next_cursor` from the previous page, or `None` for the first page.
    pub cursor: Option<String>,
    /// Which principals to include (API default: [`PrincipalExportFilter::All`]).
    pub state: Option<PrincipalExportFilter>,
}

impl ExportPrincipalsOptions {
    fn path(&self) -> String {
        // Only the path and query are used. Url handles the escaping.
        let mut url = Url::parse("http://localhost/v1/principals/export").expect("valid URL");
        if let Some(limit) = self.limit {
            url.query_pairs_mut()
                .append_pair("limit", &limit.to_string());
        }
        if let Some(cursor) = &self.cursor {
            url.query_pairs_mut().append_pair("cursor", cursor);
        }
        if let Some(state) = self.state {
            url.query_pairs_mut().append_pair("state", state.as_str());
        }
        match url.query() {
            Some(query) => format!("{}?{query}", url.path()),
            None => url.path().to_string(),
        }
    }
}

/// Options for starting a redirect claim intent via [`AnonSessionServer::start_redirect_claim`].
#[derive(Debug, Clone, Default)]
pub struct StartRedirectClaimOptions {
    /// Explicit opaque refresh token override when not read from the `as_refresh` cookie.
    pub refresh_token: Option<String>,
}

/// Options for creating a long-lived deferred claim token via [`AnonSessionServer::create_deferred_claim`].
#[derive(Debug, Clone, Default)]
pub struct CreateDeferredClaimOptions {
    /// Token lifetime in seconds.
    pub ttl_seconds: Option<u64>,
    /// Optional expected email address enforced on redemption.
    pub expected_email: Option<String>,
}

/// Options passed to [`AnonSessionServer::claim`] across all four claim flows.
#[derive(Debug, Clone, Default)]
pub struct ClaimOptions {
    /// Auth provider slug (e.g., `"workos"`, `"clerk"`, `"twitch"`).
    pub provider: String,
    /// User identifier assigned by your auth system.
    pub user_id: String,
    /// Optional canonical `prn_...` ID already stored on your provider's `external_id`.
    pub external_id: Option<String>,
    /// Optional user email address. Claims started with an `expected_email` need it, together with
    /// `email_verified`.
    pub email: Option<String>,
    /// Whether your auth provider verified ownership of `email`.
    pub email_verified: bool,
    /// Flow A (`redirect`): opaque OAuth `state` parameter.
    pub state: Option<String>,
    /// Flow C (`handoff`): human-entered claim code (`XXXX-YYYY`).
    pub claim_code: Option<String>,
    /// Flow D (`deferred`): one-time deferred claim token (`dct_...`).
    pub deferred_token: Option<String>,
    /// Flows C & D (`handoff`, `deferred`): set `true` to bypass the `expected_email` guard.
    pub skip_email_check: bool,
    /// Flows A & B (`redirect`, `embedded`): explicit refresh token override.
    pub refresh_token: Option<String>,
}

/// Normalized result returned by [`AnonSessionServer::claim`].
#[derive(Debug, Clone, PartialEq)]
pub struct ClaimResult {
    /// Whether the principal was promoted or merged.
    pub outcome: ClaimOutcomeKind,
    /// Canonical surviving principal identifier (`prn_...`).
    pub principal_id: String,
    /// Guest principal identifier whose rows should be re-parented on merge, otherwise `None`.
    pub merged_from_principal_id: Option<String>,
    /// Auth provider identifier.
    pub provider: String,
    /// User identifier in your auth system.
    pub user_id: String,
    /// Parsed server-controlled JSON context originally attached to the claimed principal.
    pub context: JsonObject,
    /// `true` when the host app may persist `principal_id` to the provider's `external_id`.
    pub should_write_external_id: bool,
    /// `true` when this response is an idempotent replay of an already-completed claim.
    pub idempotent_replay: bool,
    /// `Set-Cookie` header value clearing `as_refresh` on browser redirect/embedded claims, if returned.
    pub clear_cookie_header: Option<String>,
    /// Raw API [`ClaimOutcome`] payload.
    pub raw: ClaimOutcome,
}

fn parse_context_json(raw: &str) -> JsonObject {
    serde_json::from_str::<Value>(raw)
        .ok()
        .and_then(|v| v.as_object().cloned())
        .unwrap_or_default()
}

/// Outcome of recording a provider lookup miss in [`LinkCache`].
#[derive(Debug, PartialEq, Eq)]
enum NotFoundOutcome {
    /// Cached miss (or TTL disabled); no claim raced the lookup.
    Recorded,
    /// A claim completed during the lookup and its cached link is still available.
    Claimed(String),
    /// A claim completed during the lookup and its link is not in cache (e.g. evicted); revalidate.
    Revalidate,
}

/// Remembers which principal a provider user is linked to, or that there is none.
struct LinkCache {
    links: HashMap<String, (String, Instant)>,
    not_found: HashMap<String, Instant>,
    not_found_ttl: Duration,
    deletion_gen: u64,
    claim_gen: u64,
}

impl LinkCache {
    fn new(not_found_ttl: Duration) -> Self {
        Self {
            links: HashMap::new(),
            not_found: HashMap::new(),
            not_found_ttl,
            deletion_gen: 0,
            claim_gen: 0,
        }
    }

    fn generations(&self) -> (u64, u64) {
        (self.deletion_gen, self.claim_gen)
    }

    /// Returns `Some(link)` if an entry has not expired, where `None` inside means "no link".
    fn get(&self, key: &str) -> Option<Option<String>> {
        if let Some((pid, cached_at)) = self.links.get(key) {
            if cached_at.elapsed() < LINK_CACHE_TTL {
                return Some(Some(pid.clone()));
            }
        }
        let missed_at = self.not_found.get(key)?;
        (missed_at.elapsed() < self.not_found_ttl).then_some(None)
    }

    fn store_link(&mut self, key: String, principal_id: String) {
        self.not_found.remove(&key);
        if self.links.len() >= MAX_LINK_ENTRIES && !self.links.contains_key(&key) {
            self.links
                .retain(|_, (_, cached_at)| cached_at.elapsed() < LINK_CACHE_TTL);
            // Still full of live entries: drop a tenth, so the next inserts need no scan.
            if self.links.len() >= MAX_LINK_ENTRIES {
                let mut seen = 0;
                self.links.retain(|_, _| {
                    seen += 1;
                    seen > MAX_LINK_ENTRIES / 10
                });
            }
        }
        self.links.insert(key, (principal_id, Instant::now()));
    }

    fn store_link_if_fresh(
        &mut self,
        key: String,
        principal_id: String,
        expected_deletion_gen: u64,
    ) -> bool {
        if self.deletion_gen != expected_deletion_gen {
            return false;
        }
        self.store_link(key, principal_id);
        true
    }

    fn record_claim_attempt(&mut self, key: &str) {
        self.claim_gen = self.claim_gen.wrapping_add(1);
        self.not_found.remove(key);
    }

    fn forget_principal(&mut self, principal_id: &str) {
        self.deletion_gen = self.deletion_gen.wrapping_add(1);
        self.links.retain(|_, (pid, _)| pid != principal_id);
    }

    /// Records a miss, unless a claim linked the user during the lookup.
    fn store_not_found(
        &mut self,
        key: String,
        lookup_started: Instant,
        expected_claim_gen: u64,
    ) -> NotFoundOutcome {
        if let Some((pid, cached_at)) = self.links.get(&key) {
            if *cached_at >= lookup_started {
                return NotFoundOutcome::Claimed(pid.clone());
            }
        }
        if self.claim_gen != expected_claim_gen {
            return NotFoundOutcome::Revalidate;
        }
        if !self.not_found_ttl.is_zero() {
            if self.not_found.len() >= MAX_NOT_FOUND_ENTRIES {
                let ttl = self.not_found_ttl;
                self.not_found
                    .retain(|_, missed_at| missed_at.elapsed() < ttl);
                // Starting over when every entry is still live only costs extra lookups.
                if self.not_found.len() >= MAX_NOT_FOUND_ENTRIES {
                    self.not_found.clear();
                }
            }
            self.not_found.insert(key, Instant::now());
        }
        NotFoundOutcome::Recorded
    }
}

/// Non-invasive, provider-agnostic server SDK for AnonSession.
pub struct AnonSessionServer {
    http: AnonHttpClient,
    jwks: JwksVerifier,
    webhook_secret: Option<String>,
    on_promote: Option<PromoteHook>,
    on_merge: Option<MergeHook>,
    run_hooks_on_replay: bool,
    links: RwLock<LinkCache>,
}

impl AnonSessionServer {
    /// Creates a provider-agnostic [`AnonSessionServer`] bound to your project.
    pub fn new(opts: AnonSessionServerOptions) -> Self {
        let base_url = opts.base_url.trim_end_matches('/').to_string();
        let client = opts
            .http_client
            .unwrap_or_else(|| build_default_http_client(false));

        let http = AnonHttpClient::new(&base_url, opts.secret_key, Some(client.clone()));
        let mut jwks_opts = JwksVerifierOptions::new(format!(
            "{base_url}/v1/projects/{}/.well-known/jwks.json",
            opts.project_id
        ));
        jwks_opts.expected_issuer = Some(
            opts.expected_issuer
                .unwrap_or_else(|| format!("{base_url}/v1/projects/{}", opts.project_id)),
        );
        jwks_opts.expected_audience = Some(opts.project_id);
        jwks_opts.http_client = Some(client);
        jwks_opts.verify_algorithm = opts.verify_algorithm;
        jwks_opts.cache_ttl = opts.jwks_cache_ttl;
        jwks_opts.max_stale = opts.jwks_stale_if_error;
        jwks_opts.clock_tolerance_sec =
            i64::try_from(opts.clock_skew.as_secs()).unwrap_or(i64::MAX);

        Self {
            http,
            jwks: JwksVerifier::new(jwks_opts),
            webhook_secret: opts.webhook_secret,
            on_promote: opts.on_promote,
            on_merge: opts.on_merge,
            run_hooks_on_replay: opts.run_hooks_on_replay,
            links: RwLock::new(LinkCache::new(opts.resolve_not_found_cache_ttl)),
        }
    }

    /// Fetches the project signing keys now, for example at startup or after a key rotation.
    ///
    /// Cached keys are kept when the fetch fails.
    ///
    /// # Errors
    /// Returns [`AnonSessionError`] with code `"jwks_fetch_failed"` if the keys cannot be fetched.
    pub async fn refresh_jwks(&self) -> Result<()> {
        self.jwks.refresh_keys().await
    }

    /// Verifies an anonymous Bearer JWT locally against the cached project JWKS, enforcing `anon == true`, `exp`, `iss`, and `aud`.
    ///
    /// # Errors
    /// Returns [`AnonSessionError`] when the token is malformed, expired, not anonymous, or fails signature/claim checks.
    pub async fn verify_token(&self, token: &str) -> Result<AnonJwtClaims> {
        self.jwks
            .verify(
                token,
                VerifyJwtOptions {
                    require_anon: true,
                    require_exp: true,
                    now_sec: None,
                },
            )
            .await
    }

    /// Extracts and locally verifies an anonymous `Authorization: Bearer` JWT with zero network hops.
    pub async fn verify_request(&self, headers: &HeaderMap) -> Option<AnonymousSession> {
        let bearer = extract_bearer_from_headers(headers)?;
        let claims = self.verify_token(&bearer).await.ok()?;
        Some(AnonymousSession {
            principal_id: claims.sub.clone(),
            context: claims.ctx.clone(),
            expires_at: claims.exp,
            claims,
        })
    }

    /// Resolves a single canonical [`AppSession`] by pairing an optional authenticated user with AnonSession.
    ///
    /// Authenticated users always take precedence over anonymous Bearer tokens. When
    /// `authenticated_user.external_id` already holds a canonical `prn_...` ID, skips
    /// `/v1/principals/resolve` completely.
    ///
    /// **Warning:** a `prn_...` `external_id` is trusted as the user's identity without any check.
    /// Read it only from an immutable, server-controlled store or claim. A user who can edit it can
    /// take over another user's principal. Leave it `None` if unsure, and the user is looked up
    /// instead.
    ///
    /// Lookups are cached: linked users for one minute, and users without a linked guest for
    /// [`AnonSessionServerOptions::resolve_not_found_cache_ttl`].
    ///
    /// A guest token issued before a claim stays valid until it expires. Match on [`AppSession`] or
    /// call [`AppSession::is_anonymous`] to decide whether someone is signed in. Never compare
    /// `principal_id` for that.
    ///
    /// # Errors
    /// Returns [`AnonSessionError`] if `/v1/principals/resolve` fails and the user has no
    /// unexpired cache entry.
    pub async fn resolve(
        &self,
        headers: &HeaderMap,
        authenticated_user: Option<&AuthenticatedUserInput>,
    ) -> Result<Option<AppSession>> {
        if let Some(user) = authenticated_user {
            if select_session_kind(true, false) == SessionKind::Authenticated {
                let canonical_external = if is_canonical_principal_id(user.external_id.as_deref()) {
                    user.external_id.as_deref()
                } else {
                    None
                };

                let resolved_link = if canonical_external.is_some() {
                    None
                } else {
                    self.resolve_canonical_principal_id(&user.provider, &user.user_id)
                        .await?
                };

                let principal_id = resolve_authenticated_principal_id(
                    canonical_external,
                    resolved_link.as_deref(),
                    &user.user_id,
                )
                .to_string();

                return Ok(Some(AppSession::Authenticated(AuthenticatedSession {
                    principal_id,
                    principal_linked: canonical_external.is_some() || resolved_link.is_some(),
                    provider: user.provider.clone(),
                    user_id: user.user_id.clone(),
                    org_id: user.org_id.clone(),
                    email: user.email.clone(),
                })));
            }
        }

        Ok(self
            .verify_request(headers)
            .await
            .map(AppSession::Anonymous))
    }

    /// Mints an anonymous session from a trusted backend using `sk_...` (bypasses Turnstile, PoW, and IP rate limits).
    ///
    /// # Errors
    /// Returns [`AnonSessionError`] if context serialization fails or the API rejects the secret key or payload.
    pub async fn mint_session(&self, opts: ServerMintSessionOptions) -> Result<MintedSession> {
        let mut body = Map::new();
        body.insert(
            "transport".to_string(),
            Value::String(opts.transport.as_str().to_string()),
        );
        if let Some(st) = opts.session_type {
            body.insert(
                "session_type".to_string(),
                Value::String(st.as_str().to_string()),
            );
        }
        if let Some(ctx) = opts.context {
            let serialized = serde_json::to_string(&ctx).map_err(|err| {
                AnonSessionError::new(
                    400,
                    "invalid_context",
                    format!("Failed to serialize context: {err}"),
                )
            })?;
            body.insert("context_json".to_string(), Value::String(serialized));
        }
        if let Some(dedupe) = opts.dedupe_key {
            body.insert("dedupe_key".to_string(), Value::String(dedupe));
        }

        let resp = self
            .http
            .request::<Value, MintSessionResponse>(
                Method::POST,
                "/v1/sessions",
                Some(&Value::Object(body)),
                None,
            )
            .await?;

        let set_cookie = resp
            .headers
            .get(http::header::SET_COOKIE)
            .and_then(|v| v.to_str().ok())
            .map(ToOwned::to_owned);

        Ok(MintedSession {
            session: resp.data,
            set_cookie,
        })
    }

    /// Shallow-merges server-controlled `context_json` stored on an active anonymous principal.
    ///
    /// # Errors
    /// Returns [`AnonSessionError`] if the principal is not found or the serialized context exceeds limits.
    pub async fn update_context(
        &self,
        principal_id: &str,
        context: &JsonObject,
    ) -> Result<PrincipalInfo> {
        let serialized = serde_json::to_string(context).map_err(|err| {
            AnonSessionError::new(
                400,
                "invalid_context",
                format!("Failed to serialize context: {err}"),
            )
        })?;
        let body = json!({ "context_json": serialized });
        let resp = self
            .http
            .request::<Value, PrincipalInfo>(
                Method::PATCH,
                &format!("/v1/principals/{principal_id}/context"),
                Some(&body),
                None,
            )
            .await?;
        Ok(resp.data)
    }

    /// Fetches status, merge pointer, and metadata for a principal.
    ///
    /// # Errors
    /// Returns [`AnonSessionError`] when the principal does not exist or the request fails.
    pub async fn get_principal(&self, principal_id: &str) -> Result<PrincipalInfo> {
        let resp = self
            .http
            .request::<Value, PrincipalInfo>(
                Method::GET,
                &format!("/v1/principals/{principal_id}"),
                None,
                None,
            )
            .await?;
        Ok(resp.data)
    }

    /// Reads one page of the project's principals and the provider users linked to them.
    ///
    /// Use it for backups or to move off AnonSession. To read everything, pass `next_cursor` back as
    /// `cursor` until `has_more` is `false`. Pages read live data in ascending ID order, so a
    /// principal claimed after its page was read keeps its earlier state.
    ///
    /// # Errors
    /// Returns [`AnonSessionError`] if the secret key or a parameter is rejected, or the request fails.
    pub async fn export_principals(
        &self,
        opts: ExportPrincipalsOptions,
    ) -> Result<PrincipalExportResult> {
        let resp = self
            .http
            .request::<Value, PrincipalExportResult>(Method::GET, &opts.path(), None, None)
            .await?;
        Ok(resp.data)
    }

    /// Revokes a principal and all of its active refresh-token families (`POST /v1/principals/:id/revoke`).
    ///
    /// # Errors
    /// Returns [`AnonSessionError`] if the revocation request fails.
    pub async fn revoke_principal(&self, principal_id: &str) -> Result<()> {
        self.http
            .request_empty::<Value>(
                Method::POST,
                &format!("/v1/principals/{principal_id}/revoke"),
                None,
            )
            .await
            .map(|_| ())
    }

    /// Permanently deletes a principal and everything stored about it (`DELETE /v1/principals/:id`).
    ///
    /// This removes its refresh tokens, claim tickets, provider links, and any guests merged into it.
    /// Use it for erasure requests such as GDPR. It cannot be undone. Access tokens already issued
    /// stay valid until they expire. Cached provider lookups on other servers can keep resolving the
    /// user to the deleted principal for up to one minute. Callers must also stop supplying the
    /// deleted principal through `AuthenticatedUserInput::external_id`, provider metadata,
    /// application mappings, or existing authentication claims, because a trusted canonical
    /// `external_id` bypasses provider lookup.
    ///
    /// # Errors
    /// Returns [`AnonSessionError`] with status `404` (`"principal_not_found"`) if the principal does
    /// not exist or was already deleted, or if the request fails.
    pub async fn delete_principal(&self, principal_id: &str) -> Result<()> {
        // Only the path is used. Url handles the escaping.
        let mut url = Url::parse("http://localhost/v1/principals").expect("valid URL");
        url.path_segments_mut()
            .expect("URL has a path")
            .push(principal_id);
        let res = self
            .http
            .request_empty::<Value>(Method::DELETE, url.path(), None)
            .await;
        // Also on failure: the delete may have committed before the response was lost.
        self.links.write().await.forget_principal(principal_id);
        res.map(|_| ())
    }

    /// Resolves a `(provider, user_id)` pair to its canonical AnonSession `principal_id` via `POST /v1/principals/resolve`.
    ///
    /// # Errors
    /// Returns [`AnonSessionError`] if the API request fails.
    pub async fn resolve_provider_user(
        &self,
        provider: &str,
        user_id: &str,
    ) -> Result<ResolveProviderResponse> {
        let body = json!({
            "provider": provider,
            "provider_user_id": user_id,
        });
        let resp = self
            .http
            .request::<Value, ResolveProviderResponse>(
                Method::POST,
                "/v1/principals/resolve",
                Some(&body),
                None,
            )
            .await?;
        Ok(resp.data)
    }

    /// Starts a Flow A redirect claim intent bound to the visitor's anonymous session family.
    ///
    /// Extracts only `as_refresh` from `headers` and never forwards unrelated application cookies.
    ///
    /// # Errors
    /// Returns [`AnonSessionError`] if the API rejects the refresh token or request.
    pub async fn start_redirect_claim(
        &self,
        headers: Option<&HeaderMap>,
        opts: StartRedirectClaimOptions,
    ) -> Result<RedirectClaimStarted> {
        let refresh_token = opts
            .refresh_token
            .or_else(|| headers.and_then(extract_refresh_cookie));
        let body = match refresh_token {
            Some(rt) => json!({ "refresh_token": rt }),
            None => json!({}),
        };
        let resp = self
            .http
            .request::<Value, RedirectClaimStarted>(
                Method::POST,
                "/v1/claims/redirect",
                Some(&body),
                None,
            )
            .await?;
        Ok(resp.data)
    }

    /// Creates a Flow D long-lived deferred claim token (`dct_...`) suitable for receipt emails/SMS.
    ///
    /// # Errors
    /// Returns [`AnonSessionError`] if the principal is not eligible or the API request fails.
    pub async fn create_deferred_claim(
        &self,
        principal_id: &str,
        opts: CreateDeferredClaimOptions,
    ) -> Result<DeferredClaimCreated> {
        let mut body = Map::new();
        body.insert(
            "principal_id".to_string(),
            Value::String(principal_id.to_string()),
        );
        if let Some(ttl) = opts.ttl_seconds {
            body.insert("ttl_seconds".to_string(), Value::Number(ttl.into()));
        }
        if let Some(email) = opts.expected_email {
            body.insert("expected_email".to_string(), Value::String(email));
        }

        let resp = self
            .http
            .request::<Value, DeferredClaimCreated>(
                Method::POST,
                "/v1/claims/deferred",
                Some(&Value::Object(body)),
                None,
            )
            .await?;
        Ok(resp.data)
    }

    /// Looks up a pending Flow C claim code without using or changing it.
    ///
    /// Show the signed-in person what they are about to claim, and call [`Self::claim`] with the same
    /// code only after they confirm. Previews and handoff claims of one code share a rate limit, and
    /// all codes share a higher limit per project and server IP, so also limit attempts per user in
    /// your app.
    ///
    /// # Errors
    /// Returns [`AnonSessionError`] with status `404` (`"claim_code_not_found"`) for an unknown code,
    /// `409` for an expired or used code, or `429` after too many attempts.
    pub async fn preview_handoff(&self, claim_code: &str) -> Result<HandoffPreviewResult> {
        let resp = self
            .http
            .request::<Value, HandoffPreviewResult>(
                Method::POST,
                "/v1/claims/handoff/preview",
                Some(&json!({ "claim_code": claim_code })),
                None,
            )
            .await?;
        Ok(resp.data)
    }

    /// Atomically claims an anonymous principal across any of the four claim flows (`redirect`, `embedded`, `handoff`, `deferred`).
    ///
    /// - Set `opts.state` for Flow A (`redirect`).
    /// - Set `opts.claim_code` for Flow C (`handoff`).
    /// - Set `opts.deferred_token` for Flow D (`deferred`).
    /// - Leave all three `None` for Flow B (`embedded`) using `as_refresh` or `opts.refresh_token`.
    ///
    /// If a hook fails, this returns its error although the claim itself is complete. Repeating a
    /// handoff or deferred claim for the same user replays the outcome and runs the hook again. A
    /// claim revokes the guest's refresh token, so an embedded claim cannot be repeated, and a
    /// redirect claim only for a short time. Handle the `principal.promoted` and `principal.merged`
    /// webhooks to recover in every flow.
    ///
    /// Guest tokens issued before the claim stay valid until they expire, and a promoted account
    /// keeps the guest's `principal_id`. Never treat a matching `principal_id` as proof of sign-in.
    ///
    /// # Errors
    /// Returns [`AnonSessionError`] if proof validation, verified-email checks, claim completion,
    /// or configured `on_promote` / `on_merge` hooks fail.
    pub async fn claim(
        &self,
        headers: Option<&HeaderMap>,
        opts: ClaimOptions,
    ) -> Result<ClaimResult> {
        let refresh_token = opts
            .refresh_token
            .or_else(|| headers.and_then(extract_refresh_cookie));
        let provider_had_external_id = is_canonical_principal_id(opts.external_id.as_deref());

        let mut body = Map::new();
        body.insert("provider".to_string(), Value::String(opts.provider.clone()));
        body.insert(
            "provider_user_id".to_string(),
            Value::String(opts.user_id.clone()),
        );
        body.insert(
            "provider_had_external_id".to_string(),
            Value::Bool(provider_had_external_id),
        );

        if let Some(state) = opts.state {
            body.insert("mode".to_string(), Value::String("redirect".to_string()));
            body.insert("state".to_string(), Value::String(state));
            if let Some(rt) = refresh_token {
                body.insert("refresh_token".to_string(), Value::String(rt));
            }
        } else if opts.claim_code.is_some() || opts.deferred_token.is_some() {
            if let Some(claim_code) = opts.claim_code {
                body.insert("mode".to_string(), Value::String("handoff".to_string()));
                body.insert("claim_code".to_string(), Value::String(claim_code));
            } else if let Some(deferred_token) = opts.deferred_token {
                body.insert("mode".to_string(), Value::String("deferred".to_string()));
                body.insert("deferred_token".to_string(), Value::String(deferred_token));
            }
            body.insert(
                "skip_email_check".to_string(),
                Value::Bool(opts.skip_email_check),
            );
            if let Some(verified) =
                extract_verified_email(opts.email.as_deref(), opts.email_verified)
            {
                body.insert(
                    "verified_email".to_string(),
                    Value::String(verified.to_string()),
                );
            }
        } else {
            body.insert("mode".to_string(), Value::String("embedded".to_string()));
            if let Some(rt) = refresh_token {
                body.insert("refresh_token".to_string(), Value::String(rt));
            }
        }

        let cache_key = format!("{}:{}", opts.provider, opts.user_id);
        let deletion_gen = {
            let mut links = self.links.write().await;
            // Clear this first: the claim can commit even if this call fails or is dropped.
            links.record_claim_attempt(&cache_key);
            links.deletion_gen
        };

        let resp = self
            .http
            .request::<Value, ClaimOutcome>(
                Method::POST,
                "/v1/claims/complete",
                Some(&Value::Object(body)),
                None,
            )
            .await?;

        let outcome = resp.data;
        let context = parse_context_json(&outcome.context_json);
        let clear_cookie_header = resp
            .headers
            .get(http::header::SET_COOKIE)
            .and_then(|v| v.to_str().ok())
            .map(ToOwned::to_owned);

        {
            let mut links = self.links.write().await;
            links.record_claim_attempt(&cache_key);
            links.store_link_if_fresh(cache_key, outcome.principal_id.clone(), deletion_gen);
        }

        if !outcome.idempotent_replay || self.run_hooks_on_replay {
            match outcome.outcome {
                ClaimOutcomeKind::Promoted => {
                    if let Some(hook) = &self.on_promote {
                        hook(PromoteHookEvent {
                            principal_id: outcome.principal_id.clone(),
                            provider: opts.provider.clone(),
                            user_id: opts.user_id.clone(),
                            context: context.clone(),
                            should_write_external_id: outcome.should_write_external_id,
                            outcome: outcome.clone(),
                        })
                        .await?;
                    }
                }
                ClaimOutcomeKind::Merged => {
                    if let (Some(from_id), Some(hook)) =
                        (&outcome.merged_from_principal_id, &self.on_merge)
                    {
                        hook(MergeHookEvent {
                            from_principal_id: from_id.clone(),
                            to_principal_id: outcome.principal_id.clone(),
                            provider: opts.provider.clone(),
                            user_id: opts.user_id.clone(),
                            context: context.clone(),
                            outcome: outcome.clone(),
                        })
                        .await?;
                    }
                }
            }
        }

        Ok(ClaimResult {
            outcome: outcome.outcome,
            principal_id: outcome.principal_id.clone(),
            merged_from_principal_id: outcome.merged_from_principal_id.clone(),
            provider: outcome.provider.clone(),
            user_id: outcome.provider_user_id.clone(),
            context,
            should_write_external_id: outcome.should_write_external_id,
            idempotent_replay: outcome.idempotent_replay,
            clear_cookie_header,
            raw: outcome,
        })
    }

    /// Verifies an incoming webhook request using the configured `webhook_secret` (or an explicit override).
    ///
    /// # Errors
    /// Returns [`AnonSessionError`] with status `500` (`"missing_webhook_secret"`), `401`
    /// (`"invalid_webhook_signature"`), or `400` (`"invalid_webhook_payload"` / `"unknown_webhook_event"`).
    pub fn verify_webhook(
        &self,
        headers: &HeaderMap,
        raw_body: &[u8],
        secret_override: Option<&str>,
    ) -> Result<AnonSessionWebhookEvent> {
        let secret = secret_override
            .or(self.webhook_secret.as_deref())
            .ok_or_else(|| {
                AnonSessionError::new(
                    500,
                    "missing_webhook_secret",
                    "Set webhook_secret in AnonSessionServerOptions or pass secret_override",
                )
            })?;
        verify_webhook_request(headers, raw_body, &VerifyWebhookRequestOptions::new(secret))
    }

    /// Verifies an incoming webhook request and dispatches it to typed async [`WebhookHandlers`].
    ///
    /// # Errors
    /// Returns [`AnonSessionError`] if no secret is configured, verification fails, payload parsing
    /// fails, or any handler returns an error.
    pub async fn handle_webhook(
        &self,
        headers: &HeaderMap,
        raw_body: &[u8],
        handlers: &WebhookHandlers,
        secret_override: Option<&str>,
    ) -> Result<AnonSessionWebhookEvent> {
        let secret = secret_override
            .or(self.webhook_secret.as_deref())
            .ok_or_else(|| {
                AnonSessionError::new(
                    500,
                    "missing_webhook_secret",
                    "Set webhook_secret in AnonSessionServerOptions or pass secret_override",
                )
            })?;
        dispatch_webhook(
            headers,
            raw_body,
            &VerifyWebhookRequestOptions::new(secret),
            handlers,
        )
        .await
    }

    async fn resolve_canonical_principal_id(
        &self,
        provider: &str,
        user_id: &str,
    ) -> Result<Option<String>> {
        let cache_key = format!("{provider}:{user_id}");
        let (deletion_gen, claim_gen) = {
            let links = self.links.read().await;
            if let Some(known) = links.get(&cache_key) {
                return Ok(known);
            }
            links.generations()
        };

        let lookup_started = Instant::now();
        let res = self.resolve_provider_user(provider, user_id).await?;
        let needs_revalidate = {
            let mut links = self.links.write().await;
            match res.principal_id.filter(|_| res.found) {
                Some(pid) => {
                    if links.store_link_if_fresh(cache_key, pid.clone(), deletion_gen) {
                        return Ok(Some(pid));
                    }
                    true
                }
                None => match links.store_not_found(cache_key, lookup_started, claim_gen) {
                    NotFoundOutcome::Recorded => return Ok(None),
                    NotFoundOutcome::Claimed(pid) => return Ok(Some(pid)),
                    NotFoundOutcome::Revalidate => true,
                },
            }
        };

        if needs_revalidate {
            let fresh = self.resolve_provider_user(provider, user_id).await?;
            return Ok(fresh.principal_id.filter(|_| fresh.found));
        }
        Ok(None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn not_found_cache_is_bounded() {
        let mut cache = LinkCache::new(Duration::from_secs(60));
        for i in 0..MAX_NOT_FOUND_ENTRIES + 10 {
            let (_, claim_gen) = cache.generations();
            assert_eq!(
                cache.store_not_found(i.to_string(), Instant::now(), claim_gen),
                NotFoundOutcome::Recorded
            );
            assert!(cache.not_found.len() <= MAX_NOT_FOUND_ENTRIES);
        }
        let newest = (MAX_NOT_FOUND_ENTRIES + 9).to_string();
        assert_eq!(cache.get(&newest), Some(None));
    }

    #[test]
    fn link_cache_is_bounded_and_drops_expired_links_first() {
        let expired = Instant::now() - LINK_CACHE_TTL;
        let mut cache = LinkCache::new(Duration::from_secs(60));
        cache
            .links
            .insert("expired".into(), ("prn_old".into(), expired));
        for i in 1..MAX_LINK_ENTRIES {
            cache.store_link(i.to_string(), "prn_1".into());
        }
        cache.store_link("newest".into(), "prn_1".into());
        assert_eq!(cache.links.len(), MAX_LINK_ENTRIES);
        assert!(!cache.links.contains_key("expired"));

        for i in MAX_LINK_ENTRIES..2 * MAX_LINK_ENTRIES {
            cache.store_link(i.to_string(), "prn_1".into());
            assert!(cache.links.len() <= MAX_LINK_ENTRIES);
            assert_eq!(cache.get(&i.to_string()), Some(Some("prn_1".into())));
        }
    }

    #[tokio::test]
    async fn expired_link_is_not_reused_when_the_lookup_fails() {
        let mut opts = AnonSessionServerOptions::new("prj_1", "sk_test");
        opts.base_url = "http://127.0.0.1:1".into(); // nothing listens here
        let anon = AnonSessionServer::new(opts);
        let store = |cached_at| {
            (
                "workos:user_1".to_string(),
                ("prn_1".to_string(), cached_at),
            )
        };

        anon.links
            .write()
            .await
            .links
            .extend([store(Instant::now())]);
        let live = anon.resolve_canonical_principal_id("workos", "user_1");
        assert_eq!(live.await.unwrap().as_deref(), Some("prn_1"));

        let expired = Instant::now() - LINK_CACHE_TTL;
        anon.links.write().await.links.extend([store(expired)]);
        let lookup = anon.resolve_canonical_principal_id("workos", "user_1");
        lookup.await.unwrap_err();
    }

    #[test]
    fn link_stored_during_a_lookup_wins_over_not_found() {
        let mut cache = LinkCache::new(Duration::from_secs(60));
        let (_, claim_gen) = cache.generations();
        let lookup_started = Instant::now();
        cache.record_claim_attempt("workos:user_1");
        cache.store_link("workos:user_1".into(), "prn_guest".into());
        let outcome = cache.store_not_found("workos:user_1".into(), lookup_started, claim_gen);
        assert_eq!(outcome, NotFoundOutcome::Claimed("prn_guest".into()));
        assert!(cache.not_found.is_empty());
    }

    #[test]
    fn evicted_claim_forces_revalidation_instead_of_caching_not_found() {
        let mut cache = LinkCache::new(Duration::from_secs(60));
        let (_, claim_gen) = cache.generations();
        let lookup_started = Instant::now();
        cache.record_claim_attempt("workos:user_1");
        // Claim link evicted before stale miss arrives:
        let outcome = cache.store_not_found("workos:user_1".into(), lookup_started, claim_gen);
        assert_eq!(outcome, NotFoundOutcome::Revalidate);
        assert!(cache.not_found.is_empty());
    }

    #[test]
    fn deletion_generation_rejects_stale_link_restore() {
        let mut cache = LinkCache::new(Duration::from_secs(60));
        let (deletion_gen, _) = cache.generations();
        cache.forget_principal("prn_1");
        assert!(!cache.store_link_if_fresh("workos:user_1".into(), "prn_1".into(), deletion_gen));
        assert_eq!(cache.get("workos:user_1"), None);
    }
}
