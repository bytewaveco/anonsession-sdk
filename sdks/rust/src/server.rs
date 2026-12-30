//! Non-invasive, provider-agnostic server SDK for AnonSession.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use http::{HeaderMap, Method};
use reqwest::Client;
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
    AuthenticatedUserInput, ClaimOutcome, ClaimOutcomeKind, DeferredClaimCreated, JsonObject,
    MintSessionResponse, PrincipalInfo, RedirectClaimStarted, ResolveProviderResponse,
    SessionTransport,
};
use crate::webhook::{
    handle_webhook as dispatch_webhook, verify_webhook_request, BoxFuture,
    VerifyWebhookRequestOptions, WebhookHandlers,
};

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
    /// Trusted server-controlled context stamped into the signed JWT `ctx` claim.
    pub context: Option<JsonObject>,
    /// Deterministic deduplication key returning the same active principal across reconnects.
    pub dedupe_key: Option<String>,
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
    /// Optional user email address.
    pub email: Option<String>,
    /// Whether your auth provider verified ownership of `email`.
    pub email_verified: bool,
    /// Flow A (`redirect`): opaque OAuth `state` parameter.
    pub state: Option<String>,
    /// Flow C (`handoff`): human-entered claim code (`XXXX-YYYY`).
    pub claim_code: Option<String>,
    /// Flow D (`deferred`): one-time deferred claim token (`dct_...`).
    pub deferred_token: Option<String>,
    /// Flow D (`deferred`): set `true` to bypass the `expected_email` guard.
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

/// Non-invasive, provider-agnostic server SDK for AnonSession.
pub struct AnonSessionServer {
    http: AnonHttpClient,
    jwks: JwksVerifier,
    webhook_secret: Option<String>,
    on_promote: Option<PromoteHook>,
    on_merge: Option<MergeHook>,
    run_hooks_on_replay: bool,
    resolved_link_cache: RwLock<HashMap<String, (String, Instant)>>,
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

        Self {
            http,
            jwks: JwksVerifier::new(jwks_opts),
            webhook_secret: opts.webhook_secret,
            on_promote: opts.on_promote,
            on_merge: opts.on_merge,
            run_hooks_on_replay: opts.run_hooks_on_replay,
            resolved_link_cache: RwLock::new(HashMap::new()),
        }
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
    /// # Errors
    /// Returns [`AnonSessionError`] if `/v1/principals/resolve` fails and no cached link exists.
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

    /// Atomically claims an anonymous principal across any of the four claim flows (`redirect`, `embedded`, `handoff`, `deferred`).
    ///
    /// - Set `opts.state` for Flow A (`redirect`).
    /// - Set `opts.claim_code` for Flow C (`handoff`).
    /// - Set `opts.deferred_token` for Flow D (`deferred`).
    /// - Leave all three `None` for Flow B (`embedded`) using `as_refresh` or `opts.refresh_token`.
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
        } else if let Some(claim_code) = opts.claim_code {
            body.insert("mode".to_string(), Value::String("handoff".to_string()));
            body.insert("claim_code".to_string(), Value::String(claim_code));
        } else if let Some(deferred_token) = opts.deferred_token {
            body.insert("mode".to_string(), Value::String("deferred".to_string()));
            body.insert("deferred_token".to_string(), Value::String(deferred_token));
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
            let mut cache = self.resolved_link_cache.write().await;
            cache.insert(
                format!("{}:{}", opts.provider, opts.user_id),
                (outcome.principal_id.clone(), Instant::now()),
            );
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
        let cached = {
            let guard = self.resolved_link_cache.read().await;
            guard.get(&cache_key).cloned()
        };

        if let Some((pid, cached_at)) = &cached {
            if cached_at.elapsed() < Duration::from_secs(60) {
                return Ok(Some(pid.clone()));
            }
        }

        match self.resolve_provider_user(provider, user_id).await {
            Ok(res) => {
                if res.found {
                    if let Some(pid) = res.principal_id {
                        let mut guard = self.resolved_link_cache.write().await;
                        guard.insert(cache_key, (pid.clone(), Instant::now()));
                        return Ok(Some(pid));
                    }
                }
                Ok(None)
            }
            Err(err) => {
                if let Some((pid, _)) = cached {
                    return Ok(Some(pid));
                }
                Err(err)
            }
        }
    }
}
