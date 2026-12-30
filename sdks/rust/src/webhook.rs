//! Webhook HMAC-SHA256 signature verification and typed event dispatch.

use std::future::Future;
use std::pin::Pin;

use hmac::{Hmac, Mac};
use http::HeaderMap;
use serde_json::Value;
use sha2::Sha256;
use subtle::ConstantTimeEq as _;

use crate::error::{AnonSessionError, Result};
use crate::jwks::current_unix_sec;
use crate::policy::is_webhook_timestamp_valid;
use crate::types::{
    AnonSessionWebhookEvent, ClaimOutcome, ClaimOutcomeKind, JsonObject,
    PrincipalExpiredWebhookEvent, PrincipalMergedWebhookEvent, PrincipalPromotedWebhookEvent,
};

type HmacSha256 = Hmac<Sha256>;

/// Boxed future returned by async webhook handler callbacks.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Parameters passed to [`verify_webhook_signature`].
#[derive(Debug, Clone, Copy)]
pub struct VerifyWebhookSignatureOptions<'a> {
    /// Project webhook signing secret (`whsec_...`).
    pub secret: &'a str,
    /// Raw value of the incoming `X-AnonSession-Signature` header (`t=<unix>,v1=<hex>`).
    pub header: &'a str,
    /// Exact raw request body bytes received over the wire before JSON parsing.
    pub raw_body: &'a [u8],
    /// Maximum allowed timestamp drift in seconds (default: `300`).
    pub tolerance_sec: i64,
    /// Optional wall-clock override in Unix seconds (primarily for deterministic tests).
    pub now_sec: Option<i64>,
}

impl<'a> VerifyWebhookSignatureOptions<'a> {
    /// Creates signature verification options with the default 300-second replay window.
    pub fn new(secret: &'a str, header: &'a str, raw_body: &'a [u8]) -> Self {
        Self {
            secret,
            header,
            raw_body,
            tolerance_sec: 300,
            now_sec: None,
        }
    }
}

/// Options passed to [`verify_webhook_request`] and [`handle_webhook`].
#[derive(Debug, Clone)]
pub struct VerifyWebhookRequestOptions {
    /// Project webhook signing secret (`whsec_...`).
    pub secret: String,
    /// Maximum allowed timestamp drift in seconds (default: `300`).
    pub tolerance_sec: i64,
    /// Optional wall-clock override in Unix seconds.
    pub now_sec: Option<i64>,
}

impl VerifyWebhookRequestOptions {
    /// Creates webhook verification options with the default 300-second replay window.
    pub fn new(secret: impl Into<String>) -> Self {
        Self {
            secret: secret.into(),
            tolerance_sec: 300,
            now_sec: None,
        }
    }
}

/// Async handler callback for `principal.promoted` webhook events.
pub type PromotedWebhookHandler =
    Box<dyn Fn(&PrincipalPromotedWebhookEvent) -> BoxFuture<'_, Result<()>> + Send + Sync>;

/// Async handler callback for `principal.merged` webhook events.
pub type MergedWebhookHandler =
    Box<dyn Fn(&PrincipalMergedWebhookEvent) -> BoxFuture<'_, Result<()>> + Send + Sync>;

/// Async handler callback for `principal.expired` webhook events.
pub type ExpiredWebhookHandler =
    Box<dyn Fn(&PrincipalExpiredWebhookEvent) -> BoxFuture<'_, Result<()>> + Send + Sync>;

/// Async catch-all handler callback for every verified webhook event.
pub type AnyWebhookHandler =
    Box<dyn Fn(&AnonSessionWebhookEvent) -> BoxFuture<'_, Result<()>> + Send + Sync>;

/// Optional async event handler callbacks passed to [`handle_webhook`].
#[derive(Default)]
pub struct WebhookHandlers {
    /// Invoked when a new account adopts a guest principal (`principal.promoted`).
    pub on_promoted: Option<PromotedWebhookHandler>,
    /// Invoked when a guest principal merges into an existing account (`principal.merged`).
    pub on_merged: Option<MergedWebhookHandler>,
    /// Invoked when unclaimed anonymous principals expire (`principal.expired`).
    pub on_expired: Option<ExpiredWebhookHandler>,
    /// Catch-all callback invoked for every verified webhook event after any specific handler.
    pub on_event: Option<AnyWebhookHandler>,
}

fn parse_context_json(raw: &str) -> JsonObject {
    serde_json::from_str::<Value>(raw)
        .ok()
        .and_then(|v| v.as_object().cloned())
        .unwrap_or_default()
}

/// Verifies an `X-AnonSession-Signature: t=<unix>,v1=<hex>` header using constant-time HMAC-SHA256.
///
/// Applies constant-time digest comparison via `subtle::ConstantTimeEq` and replay-window validation
/// (default `300` seconds).
///
/// # Arguments
/// - `opts` - Webhook signing secret, raw header value, raw request body bytes, and optional clock/tolerance overrides.
///
/// # Returns
/// `true` if the timestamp is within tolerance and the HMAC-SHA256 signature matches.
pub fn verify_webhook_signature(opts: &VerifyWebhookSignatureOptions<'_>) -> bool {
    let now = opts.now_sec.unwrap_or_else(current_unix_sec);

    let mut timestamp: Option<i64> = None;
    let mut sig_hex: Option<&str> = None;

    for part in opts.header.split(',') {
        let trimmed = part.trim();
        if let Some(rest) = trimmed.strip_prefix("t=") {
            if let Ok(parsed) = rest.parse::<i64>() {
                timestamp = Some(parsed);
            }
        } else if let Some(rest) = trimmed.strip_prefix("v1=") {
            sig_hex = Some(rest);
        }
    }

    let (Some(ts), Some(sig)) = (timestamp, sig_hex) else {
        return false;
    };
    if sig.is_empty() || !is_webhook_timestamp_valid(ts, now, opts.tolerance_sec) {
        return false;
    }

    let Ok(mut mac) = HmacSha256::new_from_slice(opts.secret.as_bytes()) else {
        return false;
    };
    mac.update(ts.to_string().as_bytes());
    mac.update(b".");
    mac.update(opts.raw_body);

    let expected_hex = hex::encode(mac.finalize().into_bytes());
    let provided_lower = sig.to_ascii_lowercase();

    if expected_hex.len() != provided_lower.len() {
        return false;
    }

    bool::from(expected_hex.as_bytes().ct_eq(provided_lower.as_bytes()))
}

/// Verifies an incoming webhook request and returns the strongly typed [`AnonSessionWebhookEvent`].
///
/// Validates `X-AnonSession-Signature`, `X-AnonSession-Event`, and optional `X-AnonSession-Delivery`.
///
/// # Arguments
/// - `headers` - Incoming HTTP request headers.
/// - `raw_body` - Exact raw request body bytes received over the wire before JSON parsing.
/// - `opts` - Webhook signing secret (`whsec_...`) and optional replay tolerance.
///
/// # Errors
/// Returns [`AnonSessionError`] with status `401` (`"invalid_webhook_signature"`) on signature
/// failure or `400` (`"invalid_webhook_payload"` / `"unknown_webhook_event"`) on malformed payloads.
pub fn verify_webhook_request(
    headers: &HeaderMap,
    raw_body: &[u8],
    opts: &VerifyWebhookRequestOptions,
) -> Result<AnonSessionWebhookEvent> {
    let signature = headers
        .get("x-anonsession-signature")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let event_type = headers
        .get("x-anonsession-event")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let delivery_id = headers
        .get("x-anonsession-delivery")
        .and_then(|v| v.to_str().ok())
        .map(ToOwned::to_owned);

    let valid = verify_webhook_signature(&VerifyWebhookSignatureOptions {
        secret: &opts.secret,
        header: signature,
        raw_body,
        tolerance_sec: opts.tolerance_sec,
        now_sec: opts.now_sec,
    });

    if !valid {
        return Err(AnonSessionError::new(
            401,
            "invalid_webhook_signature",
            "X-AnonSession-Signature verification failed",
        ));
    }

    let parsed: Value = serde_json::from_slice(raw_body).map_err(|_| {
        AnonSessionError::new(
            400,
            "invalid_webhook_payload",
            "Webhook body is not valid JSON",
        )
    })?;

    let obj = parsed.as_object().ok_or_else(|| {
        AnonSessionError::new(
            400,
            "invalid_webhook_payload",
            "Webhook body must be a JSON object",
        )
    })?;

    match event_type {
        "principal.expired" => {
            let principal_ids = obj
                .get("principal_ids")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(|v| v.as_str().map(ToOwned::to_owned))
                        .collect()
                })
                .unwrap_or_default();

            Ok(AnonSessionWebhookEvent::Expired(
                PrincipalExpiredWebhookEvent {
                    delivery_id,
                    principal_ids,
                },
            ))
        }
        "principal.promoted" | "principal.merged" => {
            let Some(principal_id) = obj.get("principal_id").and_then(Value::as_str) else {
                return Err(AnonSessionError::new(
                    400,
                    "invalid_webhook_payload",
                    format!("Malformed {event_type} webhook payload"),
                ));
            };
            let Some(provider) = obj.get("provider").and_then(Value::as_str) else {
                return Err(AnonSessionError::new(
                    400,
                    "invalid_webhook_payload",
                    format!("Malformed {event_type} webhook payload"),
                ));
            };
            let Some(provider_user_id) = obj.get("provider_user_id").and_then(Value::as_str) else {
                return Err(AnonSessionError::new(
                    400,
                    "invalid_webhook_payload",
                    format!("Malformed {event_type} webhook payload"),
                ));
            };

            let context_json = obj
                .get("context_json")
                .and_then(Value::as_str)
                .unwrap_or("{}")
                .to_string();
            let merged_from = obj
                .get("merged_from_principal_id")
                .and_then(Value::as_str)
                .map(ToOwned::to_owned);
            let should_write_external_id = obj
                .get("should_write_external_id")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let idempotent_replay = obj
                .get("idempotent_replay")
                .and_then(Value::as_bool)
                .unwrap_or(false);

            let outcome_kind = if event_type == "principal.merged" {
                ClaimOutcomeKind::Merged
            } else {
                ClaimOutcomeKind::Promoted
            };

            let raw_outcome = ClaimOutcome {
                outcome: outcome_kind,
                principal_id: principal_id.to_string(),
                merged_from_principal_id: merged_from.clone(),
                provider: provider.to_string(),
                provider_user_id: provider_user_id.to_string(),
                context_json: context_json.clone(),
                should_write_external_id,
                idempotent_replay,
            };

            if event_type == "principal.merged" {
                let Some(from_id) = merged_from else {
                    return Err(AnonSessionError::new(
                        400,
                        "invalid_webhook_payload",
                        "principal.merged payload missing merged_from_principal_id",
                    ));
                };
                return Ok(AnonSessionWebhookEvent::Merged(
                    PrincipalMergedWebhookEvent {
                        delivery_id,
                        principal_id: principal_id.to_string(),
                        merged_from_principal_id: from_id,
                        provider: provider.to_string(),
                        user_id: provider_user_id.to_string(),
                        context: parse_context_json(&context_json),
                        raw: raw_outcome,
                    },
                ));
            }

            Ok(AnonSessionWebhookEvent::Promoted(
                PrincipalPromotedWebhookEvent {
                    delivery_id,
                    principal_id: principal_id.to_string(),
                    provider: provider.to_string(),
                    user_id: provider_user_id.to_string(),
                    context: parse_context_json(&context_json),
                    should_write_external_id,
                    raw: raw_outcome,
                },
            ))
        }
        other => Err(AnonSessionError::new(
            400,
            "unknown_webhook_event",
            format!(
                "Unsupported X-AnonSession-Event header: {}",
                if other.is_empty() { "(missing)" } else { other }
            ),
        )),
    }
}

/// Verifies an incoming webhook request and dispatches it to any configured [`WebhookHandlers`].
///
/// # Arguments
/// - `headers` - Incoming HTTP request headers.
/// - `raw_body` - Exact raw request body bytes received over the wire.
/// - `opts` - Webhook signing secret and replay-window options.
/// - `handlers` - Typed async callbacks for promoted, merged, expired, and catch-all events.
///
/// # Errors
/// Returns [`AnonSessionError`] if verification fails, payload parsing fails, or a handler returns an error.
pub async fn handle_webhook(
    headers: &HeaderMap,
    raw_body: &[u8],
    opts: &VerifyWebhookRequestOptions,
    handlers: &WebhookHandlers,
) -> Result<AnonSessionWebhookEvent> {
    let event = verify_webhook_request(headers, raw_body, opts)?;

    match &event {
        AnonSessionWebhookEvent::Promoted(ev) => {
            if let Some(cb) = &handlers.on_promoted {
                cb(ev).await?;
            }
        }
        AnonSessionWebhookEvent::Merged(ev) => {
            if let Some(cb) = &handlers.on_merged {
                cb(ev).await?;
            }
        }
        AnonSessionWebhookEvent::Expired(ev) => {
            if let Some(cb) = &handlers.on_expired {
                cb(ev).await?;
            }
        }
    }

    if let Some(cb) = &handlers.on_event {
        cb(&event).await?;
    }

    Ok(event)
}
