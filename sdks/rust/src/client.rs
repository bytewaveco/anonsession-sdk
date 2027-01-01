//! CLI, native app, and autonomous-agent client for AnonSession.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock as StdRwLock};
use std::time::Duration;

use http::Method;
use reqwest::Client;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tokio::sync::{Mutex, RwLock};

use crate::error::{AnonSessionError, Result};
use crate::http::{build_default_http_client, AnonHttpClient, DEFAULT_ANONSESSION_BASE_URL};
use crate::jwks::current_unix_sec;
use crate::policy::{
    is_definitive_refresh_auth_error, should_refresh_access_token, should_retry_with_pow,
    AutoPowRetryContext,
};
use crate::pow::solve_pow_challenge;
use crate::types::{
    ClaimOutcome, HandoffClaimStarted, HandoffPollResponse, HandoffStatus, MintSessionResponse,
    PowChallengeResponse, RedirectClaimStarted, RefreshSessionResponse, SessionTransport,
    SessionType,
};
use crate::webhook::BoxFuture;

/// Persistence adapter for storing opaque refresh tokens when `transport == SessionTransport::Bearer`.
pub trait TokenStorage: Send + Sync {
    /// Reads a stored value by key.
    fn get_item(&self, key: &str) -> Option<String>;
    /// Persists a string value under `key`.
    fn set_item(&self, key: &str, value: &str);
    /// Removes a stored value by key.
    fn remove_item(&self, key: &str);
}

/// Thread-safe in-memory [`TokenStorage`] implementation.
#[derive(Debug, Default)]
pub struct MemoryStorage {
    map: StdRwLock<HashMap<String, String>>,
}

impl MemoryStorage {
    /// Creates an empty in-memory token store.
    pub fn new() -> Self {
        Self::default()
    }
}

impl TokenStorage for MemoryStorage {
    fn get_item(&self, key: &str) -> Option<String> {
        self.map.read().ok()?.get(key).cloned()
    }

    fn set_item(&self, key: &str, value: &str) {
        if let Ok(mut guard) = self.map.write() {
            guard.insert(key.to_string(), value.to_string());
        }
    }

    fn remove_item(&self, key: &str) {
        if let Ok(mut guard) = self.map.write() {
            guard.remove(key);
        }
    }
}

/// Optional Turnstile token callback for clients operating under Turnstile/hybrid challenge modes.
pub type TurnstileTokenProvider = Arc<dyn Fn() -> BoxFuture<'static, Option<String>> + Send + Sync>;

/// Configuration options for [`AnonSessionClient`].
#[derive(Clone)]
pub struct AnonSessionClientOptions {
    /// Base URL of the AnonSession API (default: `"https://api.anonsession.com"`).
    pub base_url: String,
    /// Project publishable key (`pk_...`).
    pub publishable_key: String,
    /// Refresh token transport (default: [`SessionTransport::Bearer`]).
    pub transport: SessionTransport,
    /// Optional session type (`"human"` or `"agent"`) sent on `POST /v1/sessions`.
    pub session_type: Option<SessionType>,
    /// Persistence backend used in `bearer` mode (default: [`MemoryStorage`]).
    pub storage: Option<Arc<dyn TokenStorage>>,
    /// Storage key name for the opaque refresh token (default: `"anonsession.refresh_token"`).
    pub storage_key: String,
    /// Refresh access tokens this many seconds before expiry (default: `45`).
    pub refresh_leeway_sec: i64,
    /// Optional Cloudflare Turnstile token provider.
    pub get_turnstile_token: Option<TurnstileTokenProvider>,
    /// Automatically request and solve `POST /v1/challenges/pow` on `403 pow_required` / `challenge_required` (default: `true`).
    pub auto_pow: bool,
    /// Optional host-backend proxy URL that mints sessions server-side with `sk_...`.
    pub mint_endpoint: Option<String>,
    /// Optional custom `reqwest::Client`.
    pub http_client: Option<Client>,
}

impl AnonSessionClientOptions {
    /// Creates client options with sensible defaults for the given `publishable_key`.
    pub fn new(publishable_key: impl Into<String>) -> Self {
        Self {
            base_url: DEFAULT_ANONSESSION_BASE_URL.to_string(),
            publishable_key: publishable_key.into(),
            transport: SessionTransport::Bearer,
            session_type: None,
            storage: None,
            storage_key: "anonsession.refresh_token".to_string(),
            refresh_leeway_sec: 45,
            get_turnstile_token: None,
            auto_pow: true,
            mint_endpoint: None,
            http_client: None,
        }
    }
}

/// Active PKCE cross-context handoff returned by [`AnonSessionClient::start_handoff`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActiveHandoff {
    /// Handoff ticket identifier (`clm_...`).
    pub handoff_id: String,
    /// Short human-enterable claim code (`XXXX-YYYY`).
    pub claim_code: String,
    /// High-entropy client-side PKCE secret retained locally for `/v1/claims/handoff/poll`.
    pub handoff_secret: String,
    /// Handoff expiry Unix timestamp in seconds.
    pub expires_at: i64,
}

/// Active anonymous session credentials returned by [`AnonSessionClient::ensure_session`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActiveAnonSession {
    /// Stable canonical principal identifier (`prn_...`).
    pub principal_id: String,
    /// Short-lived signed Bearer JWT.
    pub access_token: String,
    /// Access token expiry Unix timestamp in seconds.
    pub expires_at: i64,
}

/// Options for [`AnonSessionClient::start_handoff_with_options`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StartHandoffOptions {
    /// Binds the claim code to one person. The app can then complete the claim only for a user whose
    /// verified email matches, ignoring case. Anyone else gets `403` (`"email_mismatch"`).
    pub expected_email: Option<String>,
}

/// Options for [`AnonSessionClient::wait_for_handoff`].
#[derive(Debug, Clone, Copy)]
pub struct WaitForHandoffOptions<'a> {
    /// Polling interval (default: `1500ms`).
    pub interval: Duration,
    /// Optional cancellation flag to abort polling.
    pub cancel: Option<&'a AtomicBool>,
}

impl Default for WaitForHandoffOptions<'_> {
    fn default() -> Self {
        Self {
            interval: Duration::from_millis(1500),
            cancel: None,
        }
    }
}

#[derive(Default)]
struct ClientState {
    principal_id: Option<String>,
    access_token: Option<String>,
    expires_at: i64,
    claimed: bool,
    claim_outcome: Option<ClaimOutcome>,
    generation: u64,
    handoff_generations: HashMap<String, u64>,
}

fn generate_pkce_pair() -> Result<(String, String)> {
    let mut raw = [0u8; 32];
    getrandom::getrandom(&mut raw).map_err(|err| {
        AnonSessionError::new(
            500,
            "rng_error",
            format!("Failed to generate PKCE secret: {err}"),
        )
    })?;
    let secret = hex::encode(raw);
    let digest = Sha256::digest(secret.as_bytes());
    let challenge_hex = hex::encode(digest);
    Ok((secret, challenge_hex))
}

/// Async client for CLIs, desktop apps, workers, and autonomous AI agents.
///
/// Manages anonymous session minting, coalesced refresh-token rotation, automatic SHA-256
/// Proof-of-Work challenge solving, and PKCE human claim handoffs.
pub struct AnonSessionClient {
    http: AnonHttpClient,
    transport: SessionTransport,
    session_type: Option<SessionType>,
    storage: Arc<dyn TokenStorage>,
    storage_key: String,
    refresh_leeway_sec: i64,
    get_turnstile_token: Option<TurnstileTokenProvider>,
    auto_pow: bool,
    mint_endpoint: Option<String>,
    state: RwLock<ClientState>,
    acquire_lock: Mutex<()>,
}

impl AnonSessionClient {
    /// Creates a new configured [`AnonSessionClient`].
    pub fn new(opts: AnonSessionClientOptions) -> Self {
        let storage = opts
            .storage
            .unwrap_or_else(|| Arc::new(MemoryStorage::new()));
        let http_client = opts.http_client.unwrap_or_else(|| {
            build_default_http_client(opts.transport == SessionTransport::Cookie)
        });
        let http = AnonHttpClient::new(opts.base_url, opts.publishable_key, Some(http_client));
        Self {
            http,
            transport: opts.transport,
            session_type: opts.session_type,
            storage,
            storage_key: opts.storage_key,
            refresh_leeway_sec: opts.refresh_leeway_sec,
            get_turnstile_token: opts.get_turnstile_token,
            auto_pow: opts.auto_pow,
            mint_endpoint: opts.mint_endpoint,
            state: RwLock::new(ClientState::default()),
            acquire_lock: Mutex::new(()),
        }
    }

    /// Returns the currently active or claimed canonical principal identifier (`prn_...`), or `None`.
    pub async fn principal_id(&self) -> Option<String> {
        self.state.read().await.principal_id.clone()
    }

    /// Returns `true` once this client's anonymous session has been redeemed via a claim handoff.
    pub async fn is_claimed(&self) -> bool {
        self.state.read().await.claimed
    }

    /// Returns the completed [`ClaimOutcome`] if redeemed via handoff, otherwise `None`.
    pub async fn claim_outcome(&self) -> Option<ClaimOutcome> {
        self.state.read().await.claim_outcome.clone()
    }

    /// Clears all local in-memory and persisted credentials (including terminal claimed state).
    pub async fn reset(&self) {
        let mut st = self.state.write().await;
        let next_gen = st.generation.wrapping_add(1);
        *st = ClientState {
            generation: next_gen,
            ..ClientState::default()
        };
        if self.transport == SessionTransport::Bearer {
            self.storage.remove_item(&self.storage_key);
        }
    }

    /// Requests a stateless SHA-256 Proof-of-Work challenge (`POST /v1/challenges/pow`).
    ///
    /// # Errors
    /// Returns [`AnonSessionError`] if the API rejects the publishable key or origin.
    pub async fn request_pow_challenge(&self) -> Result<PowChallengeResponse> {
        let resp = self
            .http
            .request::<Value, PowChallengeResponse>(Method::POST, "/v1/challenges/pow", None, None)
            .await?;
        Ok(resp.data)
    }

    /// Hydrates the client with an externally minted or refreshed session.
    ///
    /// When switching to a different `principal_id` without a replacement `refresh_token` in
    /// `bearer` mode, clears any previously stored refresh token so the old session cannot
    /// overwrite the new principal on the next refresh.
    pub async fn hydrate(
        &self,
        principal_id: impl Into<String>,
        access_token: impl Into<String>,
        refresh_token: Option<&str>,
        expires_at: i64,
    ) {
        let principal_id = principal_id.into();
        let mut st = self.state.write().await;
        let principal_changed = st
            .principal_id
            .as_deref()
            .is_some_and(|prev| prev != principal_id.as_str());
        if principal_changed || st.claimed {
            st.generation = st.generation.wrapping_add(1);
            st.handoff_generations.clear();
        }
        st.principal_id = Some(principal_id);
        st.access_token = Some(access_token.into());
        st.expires_at = expires_at;
        st.claimed = false;
        st.claim_outcome = None;
        if self.transport == SessionTransport::Bearer {
            if let Some(rt) = refresh_token {
                self.storage.set_item(&self.storage_key, rt);
            } else if principal_changed {
                self.storage.remove_item(&self.storage_key);
            }
        }
    }

    async fn commit_session_if_current(
        &self,
        start_gen: u64,
        principal_id: &str,
        access_token: &str,
        refresh_token: Option<&str>,
        expires_at: i64,
    ) -> Result<bool> {
        let mut st = self.state.write().await;
        if st.claimed {
            return Err(AnonSessionError::new(
                409,
                "session_already_claimed",
                "Anonymous session has already been claimed; authenticate with your full account provider or call reset()",
            ));
        }
        if st.generation != start_gen {
            return Ok(false);
        }
        let principal_changed = st
            .principal_id
            .as_deref()
            .is_some_and(|prev| prev != principal_id);
        st.principal_id = Some(principal_id.to_string());
        st.access_token = Some(access_token.to_string());
        st.expires_at = expires_at;
        if self.transport == SessionTransport::Bearer {
            if let Some(rt) = refresh_token {
                self.storage.set_item(&self.storage_key, rt);
            } else if principal_changed {
                self.storage.remove_item(&self.storage_key);
            }
        }
        Ok(true)
    }

    async fn mint_fresh_session(&self) -> Result<MintSessionResponse> {
        if let Some(endpoint) = &self.mint_endpoint {
            let mut ep_body = serde_json::Map::new();
            ep_body.insert(
                "transport".to_string(),
                Value::String(self.transport.as_str().to_string()),
            );
            if let Some(st) = self.session_type {
                ep_body.insert(
                    "session_type".to_string(),
                    Value::String(st.as_str().to_string()),
                );
            }
            let res = self
                .http
                .raw_client()
                .post(endpoint)
                .json(&Value::Object(ep_body))
                .send()
                .await
                .map_err(|err| {
                    AnonSessionError::new(
                        503,
                        "network_error",
                        format!("mint_endpoint request failed: {err}"),
                    )
                })?;

            let status = res.status();
            let text = res.text().await.unwrap_or_default();
            if !status.is_success() {
                let code = format!("mint_endpoint_{}", status.as_u16());
                let msg = if text.is_empty() {
                    format!("mint_endpoint failed ({})", status.as_u16())
                } else {
                    text
                };
                return Err(AnonSessionError::new(status.as_u16(), code, msg));
            }
            return serde_json::from_str(&text).map_err(|err| {
                AnonSessionError::new(
                    502,
                    "invalid_response",
                    format!("mint_endpoint returned invalid JSON: {err}"),
                )
            });
        }

        let turnstile_token = match &self.get_turnstile_token {
            Some(provider) => provider().await,
            None => None,
        };

        let mut body_map = serde_json::Map::new();
        body_map.insert(
            "transport".to_string(),
            Value::String(self.transport.as_str().to_string()),
        );
        if let Some(st) = self.session_type {
            body_map.insert(
                "session_type".to_string(),
                Value::String(st.as_str().to_string()),
            );
        }
        if let Some(token) = &turnstile_token {
            body_map.insert("turnstile_token".to_string(), Value::String(token.clone()));
        }
        let body = Value::Object(body_map);

        match self
            .http
            .request::<Value, MintSessionResponse>(Method::POST, "/v1/sessions", Some(&body), None)
            .await
        {
            Ok(resp) => Ok(resp.data),
            Err(err)
                if should_retry_with_pow(AutoPowRetryContext {
                    auto_pow: self.auto_pow,
                    has_turnstile_token: turnstile_token.is_some(),
                    status: err.status,
                    error_code: &err.code,
                }) =>
            {
                let pow = self.request_pow_challenge().await?;
                let challenge = pow.challenge.clone();
                let difficulty = pow.difficulty;
                let nonce = tokio::task::spawn_blocking(move || {
                    solve_pow_challenge(&challenge, difficulty)
                })
                .await
                .map_err(|join_err| {
                    AnonSessionError::new(500, "pow_error", format!("PoW task failed: {join_err}"))
                })??;

                let mut retry_map = serde_json::Map::new();
                retry_map.insert(
                    "transport".to_string(),
                    Value::String(self.transport.as_str().to_string()),
                );
                if let Some(st) = self.session_type {
                    retry_map.insert(
                        "session_type".to_string(),
                        Value::String(st.as_str().to_string()),
                    );
                }
                retry_map.insert("pow_challenge".to_string(), Value::String(pow.challenge));
                retry_map.insert("pow_nonce".to_string(), Value::String(nonce));
                let retry_body = Value::Object(retry_map);
                let resp = self
                    .http
                    .request::<Value, MintSessionResponse>(
                        Method::POST,
                        "/v1/sessions",
                        Some(&retry_body),
                        None,
                    )
                    .await?;
                Ok(resp.data)
            }
            Err(err) => Err(err),
        }
    }

    /// Ensures an active anonymous session exists, coalescing concurrent calls and refreshing or minting as needed.
    ///
    /// Only falls through from refresh to mint on definitive `401` refresh-token authentication errors;
    /// transient `5xx`, `429`, and network errors are returned so existing identities are never silently replaced.
    ///
    /// # Errors
    /// Returns [`AnonSessionError`] when the session is already claimed (`409 session_already_claimed`),
    /// refresh encounters a transient error, or minting fails.
    pub async fn ensure_session(&self) -> Result<ActiveAnonSession> {
        // Fast path without acquiring the single-flight lock
        {
            let st = self.state.read().await;
            if st.claimed {
                return Err(AnonSessionError::new(
                    409,
                    "session_already_claimed",
                    "Anonymous session has already been claimed; authenticate with your full account provider or call reset()",
                ));
            }
            let now_sec = current_unix_sec();
            if !should_refresh_access_token(
                st.access_token.is_some() && st.principal_id.is_some(),
                st.expires_at,
                now_sec,
                self.refresh_leeway_sec,
            ) {
                return Ok(ActiveAnonSession {
                    principal_id: st.principal_id.clone().unwrap(),
                    access_token: st.access_token.clone().unwrap(),
                    expires_at: st.expires_at,
                });
            }
        }

        // Single-flight acquisition with double-checked state
        let _guard = self.acquire_lock.lock().await;
        let start_gen = {
            let st = self.state.read().await;
            if st.claimed {
                return Err(AnonSessionError::new(
                    409,
                    "session_already_claimed",
                    "Anonymous session has already been claimed; authenticate with your full account provider or call reset()",
                ));
            }
            let now_sec = current_unix_sec();
            if !should_refresh_access_token(
                st.access_token.is_some() && st.principal_id.is_some(),
                st.expires_at,
                now_sec,
                self.refresh_leeway_sec,
            ) {
                return Ok(ActiveAnonSession {
                    principal_id: st.principal_id.clone().unwrap(),
                    access_token: st.access_token.clone().unwrap(),
                    expires_at: st.expires_at,
                });
            }
            st.generation
        };

        let stored_refresh = if self.transport == SessionTransport::Bearer {
            self.storage.get_item(&self.storage_key)
        } else {
            None
        };

        if self.transport == SessionTransport::Cookie || stored_refresh.is_some() {
            match self.refresh_inner(start_gen).await {
                Ok(refreshed) => {
                    return Ok(ActiveAnonSession {
                        principal_id: refreshed.principal_id,
                        access_token: refreshed.access_token,
                        expires_at: refreshed.expires_at,
                    });
                }
                Err(err) if is_definitive_refresh_auth_error(err.status, &err.code) => {
                    let st = self.state.read().await;
                    if st.claimed {
                        return Err(AnonSessionError::new(
                            409,
                            "session_already_claimed",
                            "Anonymous session has already been claimed; authenticate with your full account provider or call reset()",
                        ));
                    }
                    if st.generation != start_gen {
                        return Err(err);
                    }
                    drop(st);
                    if self.transport == SessionTransport::Bearer {
                        self.storage.remove_item(&self.storage_key);
                    }
                }
                Err(err) => return Err(err),
            }
        }

        let minted = self.mint_fresh_session().await?;
        self.commit_session_if_current(
            start_gen,
            &minted.principal_id,
            &minted.access_token,
            minted.refresh_token.as_deref(),
            minted.expires_at,
        )
        .await?;

        Ok(ActiveAnonSession {
            principal_id: minted.principal_id,
            access_token: minted.access_token,
            expires_at: minted.expires_at,
        })
    }

    /// Returns a valid short-lived Bearer JWT, coalescing concurrent refreshes.
    ///
    /// # Errors
    /// Returns [`AnonSessionError`] when the session is already claimed or refreshing/minting fails.
    pub async fn get_access_token(&self) -> Result<String> {
        Ok(self.ensure_session().await?.access_token)
    }

    /// Rotates the opaque refresh token and updates the cached Bearer JWT.
    ///
    /// # Errors
    /// Returns [`AnonSessionError`] when the session is already claimed or the refresh token is
    /// missing, expired, revoked, or reused outside the grace window.
    pub async fn refresh(&self) -> Result<RefreshSessionResponse> {
        let _guard = self.acquire_lock.lock().await;
        let start_gen = {
            let st = self.state.read().await;
            if st.claimed {
                return Err(AnonSessionError::new(
                    409,
                    "session_already_claimed",
                    "Anonymous session has already been claimed; authenticate with your full account provider or call reset()",
                ));
            }
            st.generation
        };
        self.refresh_inner(start_gen).await
    }

    async fn refresh_inner(&self, start_gen: u64) -> Result<RefreshSessionResponse> {
        let refresh_token = if self.transport == SessionTransport::Bearer {
            self.storage.get_item(&self.storage_key)
        } else {
            None
        };
        let body = match &refresh_token {
            Some(rt) => json!({
                "refresh_token": rt,
                "transport": self.transport.as_str(),
            }),
            None => json!({
                "transport": self.transport.as_str(),
            }),
        };

        let resp = self
            .http
            .request::<Value, RefreshSessionResponse>(
                Method::POST,
                "/v1/sessions/refresh",
                Some(&body),
                None,
            )
            .await?;

        self.commit_session_if_current(
            start_gen,
            &resp.data.principal_id,
            &resp.data.access_token,
            resp.data.refresh_token.as_deref(),
            resp.data.expires_at,
        )
        .await?;

        Ok(resp.data)
    }

    /// Revokes the active anonymous refresh-token family on the server and clears local state.
    ///
    /// Local credentials are cleared even if the upstream revocation call returns an error.
    ///
    /// # Errors
    /// Returns [`AnonSessionError`] if the revocation HTTP request fails.
    pub async fn revoke(&self) -> Result<()> {
        let _guard = self.acquire_lock.lock().await;
        let refresh_token = if self.transport == SessionTransport::Bearer {
            self.storage.get_item(&self.storage_key)
        } else {
            None
        };
        let body = match &refresh_token {
            Some(rt) => json!({ "refresh_token": rt }),
            None => json!({}),
        };

        let res = self
            .http
            .request_empty(Method::POST, "/v1/sessions/revoke", Some(&body))
            .await;

        {
            let mut st = self.state.write().await;
            st.generation = st.generation.wrapping_add(1);
            st.handoff_generations.clear();
            st.principal_id = None;
            st.access_token = None;
            st.expires_at = 0;
        }
        if self.transport == SessionTransport::Bearer {
            self.storage.remove_item(&self.storage_key);
        }

        res.map(|_| ())
    }

    /// Starts a same-browser OAuth redirect upgrade intent bound to the current anonymous session.
    ///
    /// # Errors
    /// Returns [`AnonSessionError`] if the anonymous session cannot be established or the API rejects the request.
    pub async fn start_redirect_upgrade(&self) -> Result<RedirectClaimStarted> {
        self.ensure_session().await?;
        let refresh_token = if self.transport == SessionTransport::Bearer {
            self.storage.get_item(&self.storage_key)
        } else {
            None
        };
        let body = match &refresh_token {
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

    /// Starts a PKCE cross-context handoff for CLIs, extensions, desktop apps, and AI agents.
    ///
    /// Open `https://yourapp.com/claim?code=<claim_code>` in a browser tab, then poll with
    /// [`Self::poll_handoff`] or [`Self::wait_for_handoff`].
    ///
    /// # Errors
    /// Returns [`AnonSessionError`] if the anonymous session cannot be established or handoff creation fails.
    pub async fn start_handoff(&self) -> Result<ActiveHandoff> {
        self.start_handoff_with_options(StartHandoffOptions::default())
            .await
    }

    /// [`Self::start_handoff`] with options, for example to let only one email address redeem the
    /// claim code.
    ///
    /// # Errors
    /// Returns [`AnonSessionError`] if the anonymous session cannot be established or handoff creation fails.
    pub async fn start_handoff_with_options(
        &self,
        opts: StartHandoffOptions,
    ) -> Result<ActiveHandoff> {
        self.ensure_session().await?;
        let start_gen = self.state.read().await.generation;
        let (secret, challenge_hex) = generate_pkce_pair()?;
        let refresh_token = if self.transport == SessionTransport::Bearer {
            self.storage.get_item(&self.storage_key)
        } else {
            None
        };
        let mut body = json!({ "code_challenge": challenge_hex });
        if let Some(rt) = refresh_token {
            body["refresh_token"] = rt.into();
        }
        if let Some(email) = opts.expected_email {
            body["expected_email"] = email.into();
        }

        let resp = self
            .http
            .request::<Value, HandoffClaimStarted>(
                Method::POST,
                "/v1/claims/handoff",
                Some(&body),
                None,
            )
            .await?;

        {
            let mut st = self.state.write().await;
            if st.generation == start_gen {
                st.handoff_generations
                    .insert(resp.data.handoff_id.clone(), start_gen);
            }
        }

        Ok(ActiveHandoff {
            handoff_id: resp.data.handoff_id,
            claim_code: resp.data.claim_code,
            handoff_secret: secret,
            expires_at: resp.data.expires_at,
        })
    }

    /// Polls a PKCE cross-context handoff using the locally retained `handoff_secret`.
    ///
    /// Transitions this client into its terminal claimed state and clears anonymous credentials
    /// once `status == HandoffStatus::Redeemed` and the handoff still belongs to the active
    /// session generation.
    ///
    /// # Errors
    /// Returns [`AnonSessionError`] when PKCE verification fails or the handoff does not exist.
    pub async fn poll_handoff(&self, handoff: &ActiveHandoff) -> Result<HandoffPollResponse> {
        let expected_gen = self
            .state
            .read()
            .await
            .handoff_generations
            .get(&handoff.handoff_id)
            .copied();

        let body = json!({
            "handoff_id": handoff.handoff_id,
            "handoff_secret": handoff.handoff_secret,
        });
        let resp = self
            .http
            .request::<Value, HandoffPollResponse>(
                Method::POST,
                "/v1/claims/handoff/poll",
                Some(&body),
                None,
            )
            .await?;

        if resp.data.status == HandoffStatus::Redeemed {
            if let Some(claim) = &resp.data.claim {
                let mut st = self.state.write().await;
                if expected_gen.is_some_and(|gen_id| st.generation == gen_id) {
                    st.generation = st.generation.wrapping_add(1);
                    st.handoff_generations.clear();
                    st.principal_id = Some(claim.principal_id.clone());
                    st.access_token = None;
                    st.expires_at = 0;
                    st.claimed = true;
                    st.claim_outcome = Some(claim.clone());
                    if self.transport == SessionTransport::Bearer {
                        self.storage.remove_item(&self.storage_key);
                    }
                }
            }
        }

        Ok(resp.data)
    }

    /// Polls a PKCE handoff on a timer until redeemed, expired, or cancelled.
    ///
    /// # Returns
    /// `Ok(Some(outcome))` once redeemed, or `Ok(None)` if the handoff expired or was cancelled.
    ///
    /// # Errors
    /// Returns [`AnonSessionError`] if a poll request fails.
    pub async fn wait_for_handoff(
        &self,
        handoff: &ActiveHandoff,
        opts: WaitForHandoffOptions<'_>,
    ) -> Result<Option<ClaimOutcome>> {
        while opts.cancel.is_none_or(|flag| !flag.load(Ordering::Relaxed)) {
            let res = self.poll_handoff(handoff).await?;
            match res.status {
                HandoffStatus::Redeemed => return Ok(res.claim),
                HandoffStatus::Expired => return Ok(None),
                HandoffStatus::Pending => tokio::time::sleep(opts.interval).await,
            }
        }
        Ok(None)
    }
}
