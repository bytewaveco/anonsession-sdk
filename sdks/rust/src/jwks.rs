//! Zero-hop local JWKS verifier supporting `ES256`, `RS256`, and Post-Quantum `ML-DSA-44` / `ML-DSA-65`.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use fips204::traits::{SerDes, Verifier as Fips204Verifier};
use p256::ecdsa::signature::Verifier as _;
use reqwest::Client;
use rsa::pkcs1v15;
use rsa::{BigUint, RsaPublicKey};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::Sha256;
use tokio::sync::{Mutex, RwLock};

use crate::error::{AnonSessionError, Result};
use crate::http::build_default_http_client;
use crate::policy::{
    validate_jwt_claims_policy, validate_jwt_header_policy, JwtClaimsPolicyConfig,
    JwtClaimsPolicyInput,
};

/// Custom signature verification callback for overriding or extending supported algorithms.
pub type CustomVerifyFn = Arc<dyn Fn(&str, &JwkKey, &[u8], &[u8]) -> Result<bool> + Send + Sync>;

/// Single public key entry inside a JWKS document (RFC 7517 EC/RSA and RFC 9964 ML-DSA AKP).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JwkKey {
    /// Key type (`"EC"`, `"RSA"`, or RFC 9964 `"AKP"` for ML-DSA).
    pub kty: String,
    /// Key identifier (`kid`) matched against the JWT header.
    #[serde(default)]
    pub kid: Option<String>,
    /// Intended signing algorithm (`"ES256"`, `"RS256"`, `"ML-DSA-44"`, `"ML-DSA-65"`).
    #[serde(default)]
    pub alg: Option<String>,
    /// Intended key use (typically `"sig"`).
    #[serde(default, rename = "use")]
    pub key_use: Option<String>,
    /// Elliptic curve name for EC keys (e.g., `"P-256"`).
    #[serde(default)]
    pub crv: Option<String>,
    /// Base64url-encoded EC `x` coordinate.
    #[serde(default)]
    pub x: Option<String>,
    /// Base64url-encoded EC `y` coordinate.
    #[serde(default)]
    pub y: Option<String>,
    /// Base64url-encoded RSA modulus.
    #[serde(default)]
    pub n: Option<String>,
    /// Base64url-encoded RSA public exponent.
    #[serde(default)]
    pub e: Option<String>,
    /// Base64url-encoded RFC 9964 AKP raw public key for `ML-DSA-44` or `ML-DSA-65`.
    #[serde(default, rename = "pub")]
    pub pub_key: Option<String>,
}

/// JSON Web Key Set (JWKS) response document returned by `/.well-known/jwks.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JwksDocument {
    /// Active and retiring public keys published for the project.
    #[serde(default)]
    pub keys: Vec<JwkKey>,
}

/// Unverified routing fields peeked from a compact JWT payload strictly before verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnverifiedJwtPeek {
    /// Unverified `iss` claim, if present.
    pub iss: Option<String>,
    /// Unverified `aud` claim (single string or list), if present.
    pub aud: Option<Vec<String>>,
    /// Unverified `anon` claim, if present.
    pub anon: Option<bool>,
}

/// Per-call validation options for [`JwksVerifier::verify`].
#[derive(Debug, Clone, Copy, Default)]
pub struct VerifyJwtOptions {
    /// Require the verified JWT payload to include `anon == true`.
    pub require_anon: bool,
    /// Require the verified JWT payload to include a numeric `exp` claim.
    pub require_exp: bool,
    /// Optional wall-clock override in Unix seconds (primarily for deterministic tests).
    pub now_sec: Option<i64>,
}

/// Configuration options for [`JwksVerifier`].
#[derive(Clone)]
pub struct JwksVerifierOptions {
    /// Project JWKS endpoint URL (`https://<host>/v1/projects/<project_id>/.well-known/jwks.json`).
    pub jwks_url: String,
    /// Optional expected `iss` claim enforced during verification.
    pub expected_issuer: Option<String>,
    /// Optional expected `aud` claim (typically the project ID `prj_...`).
    pub expected_audience: Option<String>,
    /// In-memory JWKS cache lifetime (default: 5 minutes).
    pub cache_ttl: Duration,
    /// Maximum age to serve stale cached keys if a JWKS refresh fails during an outage (default: 1 hour).
    pub max_stale: Duration,
    /// Minimum cooldown between forced JWKS refetches triggered by an unknown `kid` (default: 30 seconds).
    pub kid_miss_cooldown: Duration,
    /// Minimum delay before retrying a failed upstream JWKS refresh while serving eligible stale keys (default: 30 seconds).
    pub failure_backoff: Duration,
    /// Allowed clock-skew tolerance in seconds for `exp` / `nbf` checks (default: `30`).
    pub clock_tolerance_sec: i64,
    /// Optional custom `reqwest::Client`.
    pub http_client: Option<Client>,
    /// Optional custom signature verifier callback.
    pub verify_algorithm: Option<CustomVerifyFn>,
}

impl JwksVerifierOptions {
    /// Creates verifier options with sensible defaults for the given `jwks_url`.
    pub fn new(jwks_url: impl Into<String>) -> Self {
        Self {
            jwks_url: jwks_url.into(),
            expected_issuer: None,
            expected_audience: None,
            cache_ttl: Duration::from_secs(5 * 60),
            max_stale: Duration::from_secs(60 * 60),
            kid_miss_cooldown: Duration::from_secs(30),
            failure_backoff: Duration::from_secs(30),
            clock_tolerance_sec: 30,
            http_client: None,
            verify_algorithm: None,
        }
    }
}

/// Decodes an RFC 4648 base64url string (with or without padding) into raw bytes.
pub fn base64url_decode(input: &str) -> Result<Vec<u8>> {
    let trimmed = input.trim_end_matches('=');
    URL_SAFE_NO_PAD
        .decode(trimmed.as_bytes())
        .map_err(|_| AnonSessionError::new(401, "malformed_jwt", "Invalid base64url encoding"))
}

/// Encodes raw bytes into an unpadded RFC 4648 base64url string.
pub fn base64url_encode(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

/// Decodes a compact JWT payload without verifying its signature strictly for pre-verification routing.
///
/// Never trust returned values for authorization decisions; always verify cryptographically via [`JwksVerifier::verify`].
pub fn peek_unverified_jwt_claims(token: &str) -> Option<UnverifiedJwtPeek> {
    let mut parts = token.split('.');
    let _header = parts.next()?;
    let payload_b64 = parts.next()?;
    let _sig = parts.next()?;
    if parts.next().is_some() || payload_b64.is_empty() {
        return None;
    }

    let bytes = base64url_decode(payload_b64).ok()?;
    let value: Value = serde_json::from_slice(&bytes).ok()?;
    let obj = value.as_object()?;

    let iss = obj
        .get("iss")
        .and_then(Value::as_str)
        .map(ToOwned::to_owned);
    let aud = match obj.get("aud") {
        Some(Value::String(s)) => Some(vec![s.clone()]),
        Some(Value::Array(arr)) => {
            let items: Option<Vec<String>> = arr
                .iter()
                .map(|v| v.as_str().map(ToOwned::to_owned))
                .collect();
            items
        }
        _ => None,
    };
    let anon = obj.get("anon").and_then(Value::as_bool);

    Some(UnverifiedJwtPeek { iss, aud, anon })
}

fn decode_fixed_be<const N: usize>(b64: &str) -> Option<[u8; N]> {
    let bytes = base64url_decode(b64).ok()?;
    if bytes.len() > N {
        return None;
    }
    let mut out = [0u8; N];
    out[N - bytes.len()..].copy_from_slice(&bytes);
    Some(out)
}

/// Verifies a JWS signature against a JWK for `ES256`, `RS256`, `ML-DSA-44`, or `ML-DSA-65`.
///
/// # Arguments
/// - `alg` - Signing algorithm identifier from the JWT header.
/// - `jwk` - Matched public [`JwkKey`] from the project's JWKS.
/// - `signing_input` - ASCII bytes of `"<header_b64>.<payload_b64>"`.
/// - `signature` - Decoded raw signature bytes.
///
/// # Returns
/// `Ok(true)` if the cryptographic signature is valid; `Ok(false)` if invalid or unsupported.
pub fn verify_signature_with_key(
    alg: &str,
    jwk: &JwkKey,
    signing_input: &[u8],
    signature: &[u8],
) -> Result<bool> {
    match alg {
        "ES256" => {
            let (Some(x_b64), Some(y_b64)) = (jwk.x.as_deref(), jwk.y.as_deref()) else {
                return Ok(false);
            };
            let (Some(x), Some(y)) = (decode_fixed_be::<32>(x_b64), decode_fixed_be::<32>(y_b64))
            else {
                return Ok(false);
            };
            let mut sec1 = [0u8; 65];
            sec1[0] = 0x04;
            sec1[1..33].copy_from_slice(&x);
            sec1[33..65].copy_from_slice(&y);

            let Ok(point) = p256::EncodedPoint::from_bytes(sec1) else {
                return Ok(false);
            };
            let Ok(verifying_key) = p256::ecdsa::VerifyingKey::from_encoded_point(&point) else {
                return Ok(false);
            };
            let Ok(sig) = p256::ecdsa::Signature::from_slice(signature) else {
                return Ok(false);
            };
            Ok(verifying_key.verify(signing_input, &sig).is_ok())
        }
        "RS256" => {
            let (Some(n_b64), Some(e_b64)) = (jwk.n.as_deref(), jwk.e.as_deref()) else {
                return Ok(false);
            };
            let (Ok(n_bytes), Ok(e_bytes)) = (base64url_decode(n_b64), base64url_decode(e_b64))
            else {
                return Ok(false);
            };
            let Ok(pub_key) = RsaPublicKey::new(
                BigUint::from_bytes_be(&n_bytes),
                BigUint::from_bytes_be(&e_bytes),
            ) else {
                return Ok(false);
            };
            let verifying_key = pkcs1v15::VerifyingKey::<Sha256>::new(pub_key);
            let Ok(sig) = pkcs1v15::Signature::try_from(signature) else {
                return Ok(false);
            };
            Ok(verifying_key.verify(signing_input, &sig).is_ok())
        }
        "ML-DSA-44" => {
            let Some(pub_b64) = jwk.pub_key.as_deref() else {
                return Ok(false);
            };
            let Ok(raw_pub) = base64url_decode(pub_b64) else {
                return Ok(false);
            };
            let Ok(pk_arr): std::result::Result<[u8; fips204::ml_dsa_44::PK_LEN], _> =
                raw_pub.try_into()
            else {
                return Ok(false);
            };
            let Ok(sig_arr): std::result::Result<[u8; fips204::ml_dsa_44::SIG_LEN], _> =
                signature.try_into()
            else {
                return Ok(false);
            };
            let Ok(pk) = fips204::ml_dsa_44::PublicKey::try_from_bytes(pk_arr) else {
                return Ok(false);
            };
            Ok(pk.verify(signing_input, &sig_arr, &[]))
        }
        "ML-DSA-65" => {
            let Some(pub_b64) = jwk.pub_key.as_deref() else {
                return Ok(false);
            };
            let Ok(raw_pub) = base64url_decode(pub_b64) else {
                return Ok(false);
            };
            let Ok(pk_arr): std::result::Result<[u8; fips204::ml_dsa_65::PK_LEN], _> =
                raw_pub.try_into()
            else {
                return Ok(false);
            };
            let Ok(sig_arr): std::result::Result<[u8; fips204::ml_dsa_65::SIG_LEN], _> =
                signature.try_into()
            else {
                return Ok(false);
            };
            let Ok(pk) = fips204::ml_dsa_65::PublicKey::try_from_bytes(pk_arr) else {
                return Ok(false);
            };
            Ok(pk.verify(signing_input, &sig_arr, &[]))
        }
        _ => Ok(false),
    }
}

#[derive(Default)]
struct CacheState {
    keys: HashMap<String, JwkKey>,
    cached_at: Option<Instant>,
    last_forced_refresh_at: Option<Instant>,
    last_failed_refresh_at: Option<Instant>,
}

/// Zero-hop local JWKS verifier supporting `ES256`, `RS256`, `ML-DSA-44`, and `ML-DSA-65`.
///
/// Caches keys in memory, coalesces concurrent refreshes, rate-limits unknown-`kid` refetches,
/// and serves bounded stale keys during upstream outages.
pub struct JwksVerifier {
    jwks_url: String,
    expected_issuer: Option<String>,
    expected_audience: Option<String>,
    cache_ttl: Duration,
    max_stale: Duration,
    kid_miss_cooldown: Duration,
    failure_backoff: Duration,
    clock_tolerance_sec: i64,
    client: Client,
    custom_verify: Option<CustomVerifyFn>,
    cache: RwLock<CacheState>,
    refresh_lock: Mutex<()>,
}

impl JwksVerifier {
    /// Creates a new [`JwksVerifier`].
    pub fn new(opts: JwksVerifierOptions) -> Self {
        Self {
            jwks_url: opts.jwks_url,
            expected_issuer: opts.expected_issuer,
            expected_audience: opts.expected_audience,
            cache_ttl: opts.cache_ttl,
            max_stale: opts.max_stale,
            kid_miss_cooldown: opts.kid_miss_cooldown,
            failure_backoff: opts.failure_backoff,
            clock_tolerance_sec: opts.clock_tolerance_sec,
            client: opts
                .http_client
                .unwrap_or_else(|| build_default_http_client(false)),
            custom_verify: opts.verify_algorithm,
            cache: RwLock::new(CacheState::default()),
            refresh_lock: Mutex::new(()),
        }
    }

    /// Fetches and replaces the cached JWKS key map from `jwks_url`, coalescing concurrent refreshes.
    ///
    /// # Errors
    /// Returns [`AnonSessionError`] with code `"jwks_fetch_failed"` if the JWKS request fails or returns invalid JSON.
    pub async fn refresh_keys(&self) -> Result<()> {
        let _guard = self.refresh_lock.lock().await;
        self.fetch_and_store_keys().await
    }

    async fn fetch_and_store_keys(&self) -> Result<()> {
        let res = self
            .client
            .get(&self.jwks_url)
            .header(
                http::header::ACCEPT,
                "application/jwk-set+json, application/json",
            )
            .send()
            .await
            .map_err(|err| {
                AnonSessionError::new(
                    503,
                    "jwks_fetch_failed",
                    format!("JWKS fetch failed: {err}"),
                )
            })?;

        if !res.status().is_success() {
            let status = res.status().as_u16();
            return Err(AnonSessionError::new(
                status,
                "jwks_fetch_failed",
                format!("JWKS fetch failed ({status})"),
            ));
        }

        let doc: JwksDocument = res.json().await.map_err(|err| {
            AnonSessionError::new(
                502,
                "jwks_fetch_failed",
                format!("JWKS JSON parse failed: {err}"),
            )
        })?;

        let mut next = HashMap::with_capacity(doc.keys.len());
        for k in doc.keys {
            if let Some(kid) = k.kid.clone() {
                next.insert(kid, k);
            }
        }

        let mut guard = self.cache.write().await;
        guard.keys = next;
        guard.cached_at = Some(Instant::now());
        guard.last_failed_refresh_at = None;
        Ok(())
    }

    async fn get_key(&self, kid: &str) -> Result<Option<JwkKey>> {
        // Fast path: non-stale cache hit or eligible stale hit during failure backoff
        {
            let guard = self.cache.read().await;
            if let Some(cached_at) = guard.cached_at {
                let elapsed = cached_at.elapsed();
                let fresh = elapsed <= self.cache_ttl;
                let in_backoff = elapsed <= self.max_stale
                    && guard
                        .last_failed_refresh_at
                        .is_some_and(|t| t.elapsed() < self.failure_backoff);
                if !guard.keys.is_empty() && (fresh || in_backoff) {
                    if let Some(key) = guard.keys.get(kid) {
                        return Ok(Some(key.clone()));
                    }
                }
            }
        }

        // Single-flight refresh / miss handling
        let _refresh_guard = self.refresh_lock.lock().await;

        let (is_empty, age, in_backoff) = {
            let guard = self.cache.read().await;
            let age = guard.cached_at.map(|t| t.elapsed());
            let in_backoff = !guard.keys.is_empty()
                && age.is_some_and(|elapsed| elapsed <= self.max_stale)
                && guard
                    .last_failed_refresh_at
                    .is_some_and(|t| t.elapsed() < self.failure_backoff);
            (guard.keys.is_empty(), age, in_backoff)
        };
        let is_stale = age.is_none_or(|elapsed| elapsed > self.cache_ttl);

        if (is_empty || is_stale) && !in_backoff {
            if let Err(err) = self.fetch_and_store_keys().await {
                {
                    let mut guard = self.cache.write().await;
                    guard.last_failed_refresh_at = Some(Instant::now());
                }
                if is_empty || age.is_none_or(|elapsed| elapsed > self.max_stale) {
                    return Err(err);
                }
            }
        }

        {
            let guard = self.cache.read().await;
            if let Some(key) = guard.keys.get(kid) {
                return Ok(Some(key.clone()));
            }
        }

        let can_force_refresh = {
            let guard = self.cache.read().await;
            guard
                .last_forced_refresh_at
                .is_none_or(|last| last.elapsed() >= self.kid_miss_cooldown)
        };

        if can_force_refresh {
            {
                let mut guard = self.cache.write().await;
                guard.last_forced_refresh_at = Some(Instant::now());
            }
            match self.fetch_and_store_keys().await {
                Ok(()) => {
                    let guard = self.cache.read().await;
                    return Ok(guard.keys.get(kid).cloned());
                }
                Err(_) => {
                    let mut guard = self.cache.write().await;
                    guard.last_failed_refresh_at = Some(Instant::now());
                }
            }
        }

        Ok(None)
    }

    /// Verifies a compact JWS/JWT signature and validates header, expiry, issuer, audience, and subject claims.
    ///
    /// # Arguments
    /// - `token` - Compact three-segment JWT string (`header.payload.signature`).
    /// - `opts` - Per-call claim enforcement flags (`require_anon`, `require_exp`, `now_sec`).
    ///
    /// # Errors
    /// Returns [`AnonSessionError`] with status `401` when the token is malformed, uses a disallowed
    /// algorithm, fails signature verification, references an unknown `kid`, or fails claim checks.
    pub async fn verify<T: DeserializeOwned>(
        &self,
        token: &str,
        opts: VerifyJwtOptions,
    ) -> Result<T> {
        let mut parts = token.split('.');
        let header_b64 = parts.next().unwrap_or("");
        let payload_b64 = parts.next().unwrap_or("");
        let sig_b64 = parts.next().unwrap_or("");
        if parts.next().is_some()
            || header_b64.is_empty()
            || payload_b64.is_empty()
            || sig_b64.is_empty()
        {
            return Err(AnonSessionError::new(
                401,
                "malformed_jwt",
                "JWT must have 3 segments",
            ));
        }

        #[derive(Deserialize)]
        struct JwtHeader {
            alg: Option<String>,
            kid: Option<String>,
        }

        let header_bytes = base64url_decode(header_b64).map_err(|_| {
            AnonSessionError::new(401, "malformed_jwt", "JWT header is not valid base64url")
        })?;
        let header: JwtHeader = serde_json::from_slice(&header_bytes).map_err(|_| {
            AnonSessionError::new(
                401,
                "malformed_jwt",
                "JWT header is not valid base64url JSON",
            )
        })?;

        if let Err(code) =
            validate_jwt_header_policy(header.alg.as_deref(), header.kid.as_deref(), None)
        {
            return Err(AnonSessionError::new(
                401,
                code.as_str(),
                format!("Invalid JWT header ({})", code.as_str()),
            ));
        }

        let alg = header.alg.as_deref().unwrap();
        let kid = header.kid.as_deref().unwrap();

        let jwk = self.get_key(kid).await?.ok_or_else(|| {
            AnonSessionError::new(401, "unknown_kid", format!("Unknown signing key: {kid}"))
        })?;

        if let Err(code) = validate_jwt_header_policy(Some(alg), Some(kid), jwk.alg.as_deref()) {
            return Err(AnonSessionError::new(
                401,
                code.as_str(),
                "JWT alg does not match JWK alg",
            ));
        }

        let signature = base64url_decode(sig_b64).map_err(|_| {
            AnonSessionError::new(401, "malformed_jwt", "JWT signature is not valid base64url")
        })?;

        let signing_input = format!("{header_b64}.{payload_b64}");
        let valid = match &self.custom_verify {
            Some(f) => f(alg, &jwk, signing_input.as_bytes(), &signature)?,
            None => verify_signature_with_key(alg, &jwk, signing_input.as_bytes(), &signature)?,
        };

        if !valid {
            return Err(AnonSessionError::new(
                401,
                "invalid_signature",
                "JWT signature verification failed",
            ));
        }

        let payload_bytes = base64url_decode(payload_b64).map_err(|_| {
            AnonSessionError::new(401, "malformed_jwt", "JWT payload is not valid base64url")
        })?;
        let raw_claims: Value = serde_json::from_slice(&payload_bytes).map_err(|_| {
            AnonSessionError::new(
                401,
                "malformed_jwt",
                "JWT payload is not valid base64url JSON",
            )
        })?;

        let obj = raw_claims.as_object().ok_or_else(|| {
            AnonSessionError::new(401, "malformed_jwt", "JWT payload must be a JSON object")
        })?;

        let aud_match = match &self.expected_audience {
            Some(expected) => match obj.get("aud") {
                Some(Value::String(s)) => s == expected,
                Some(Value::Array(arr)) => {
                    arr.iter().any(|v| v.as_str() == Some(expected.as_str()))
                }
                _ => false,
            },
            None => true,
        };

        let now_sec = opts.now_sec.unwrap_or_else(current_unix_sec);
        let policy_input = JwtClaimsPolicyInput {
            exp: obj.get("exp").and_then(Value::as_i64),
            nbf: obj.get("nbf").and_then(Value::as_i64),
            iss: obj.get("iss").and_then(Value::as_str),
            aud_match,
            sub: obj.get("sub").and_then(Value::as_str),
            anon: obj.get("anon").and_then(Value::as_bool),
        };
        let policy_cfg = JwtClaimsPolicyConfig {
            now_sec,
            clock_tolerance_sec: self.clock_tolerance_sec,
            expected_issuer: self.expected_issuer.as_deref(),
            require_audience: self.expected_audience.is_some(),
            require_anon: opts.require_anon,
            require_exp: opts.require_exp,
        };

        if let Err(code) = validate_jwt_claims_policy(policy_input, policy_cfg) {
            return Err(AnonSessionError::new(
                401,
                code.as_str(),
                format!("JWT claim validation failed ({})", code.as_str()),
            ));
        }

        serde_json::from_value(raw_claims).map_err(|err| {
            AnonSessionError::new(
                401,
                "malformed_jwt",
                format!("JWT claims deserialization failed: {err}"),
            )
        })
    }
}

pub(crate) fn current_unix_sec() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}
