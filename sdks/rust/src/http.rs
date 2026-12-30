//! Internal HTTP client and framework-agnostic `http::HeaderMap` helpers.

use std::time::Duration;

use http::{HeaderMap, Method};
use reqwest::Client;
use serde::de::DeserializeOwned;
use serde::Serialize;
use serde_json::Value;

use crate::error::{AnonSessionError, Result};

/// Default hosted AnonSession API base URL (`https://api.anonsession.com`).
pub const DEFAULT_ANONSESSION_BASE_URL: &str = "https://api.anonsession.com";

/// Default request timeout applied to SDK-created `reqwest::Client` instances.
pub const DEFAULT_HTTP_TIMEOUT: Duration = Duration::from_secs(30);

/// Default connection timeout applied to SDK-created `reqwest::Client` instances.
pub const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

pub(crate) fn build_default_http_client(cookie_store: bool) -> Client {
    Client::builder()
        .timeout(DEFAULT_HTTP_TIMEOUT)
        .connect_timeout(DEFAULT_CONNECT_TIMEOUT)
        .cookie_store(cookie_store)
        .build()
        .unwrap_or_default()
}

/// Parsed JSON response payload paired with raw HTTP response headers.
#[derive(Debug, Clone)]
pub struct HttpResponse<T> {
    /// Deserialized response payload.
    pub data: T,
    /// HTTP response headers returned by the server.
    pub headers: HeaderMap,
}

/// Authenticated HTTP client used internally by [`crate::client::AnonSessionClient`] and [`crate::server::AnonSessionServer`].
#[derive(Debug, Clone)]
pub struct AnonHttpClient {
    /// Normalized API base URL without a trailing slash.
    pub base_url: String,
    api_key: String,
    client: Client,
}

impl AnonHttpClient {
    /// Creates an authenticated AnonSession HTTP client.
    pub fn new(
        base_url: impl Into<String>,
        api_key: impl Into<String>,
        client: Option<Client>,
    ) -> Self {
        let base_url = base_url.into().trim_end_matches('/').to_string();
        Self {
            base_url,
            api_key: api_key.into(),
            client: client.unwrap_or_else(|| build_default_http_client(false)),
        }
    }

    /// Returns a reference to the underlying `reqwest::Client`.
    pub fn raw_client(&self) -> &Client {
        &self.client
    }

    /// Sends an authenticated JSON HTTP request and deserializes the response body.
    ///
    /// # Arguments
    /// - `method` - HTTP method (for example `Method::GET`, `Method::POST`, `Method::PATCH`).
    /// - `path` - Request path relative to `base_url` (for example `"/v1/sessions"`).
    /// - `body` - Optional JSON-serializable request payload.
    /// - `cookie_header` - Optional raw `Cookie` header value.
    ///
    /// # Errors
    /// Returns [`AnonSessionError`] on network failures, non-2xx HTTP statuses, or JSON decoding errors.
    pub async fn request<B: Serialize + ?Sized, T: DeserializeOwned>(
        &self,
        method: Method,
        path: &str,
        body: Option<&B>,
        cookie_header: Option<&str>,
    ) -> Result<HttpResponse<T>> {
        let url = format!("{}{}", self.base_url, path);
        let mut builder = self.client.request(method, &url).bearer_auth(&self.api_key);

        if let Some(cookie) = cookie_header {
            builder = builder.header(http::header::COOKIE, cookie);
        }
        if let Some(payload) = body {
            builder = builder.json(payload);
        }

        let res = builder.send().await.map_err(|err| {
            AnonSessionError::new(
                503,
                "network_error",
                format!("AnonSession HTTP request failed: {err}"),
            )
        })?;

        let status = res.status();
        let headers = res.headers().clone();
        let text = res.text().await.map_err(|err| {
            AnonSessionError::new(
                502,
                "invalid_response",
                format!("Failed to read response body: {err}"),
            )
        })?;

        if !status.is_success() {
            let (code, message) = read_error_details(&text, status.as_u16());
            return Err(AnonSessionError::new(status.as_u16(), code, message));
        }

        let data = serde_json::from_str::<T>(&text).map_err(|err| {
            AnonSessionError::new(
                502,
                "invalid_response",
                format!("Failed to parse JSON response: {err}"),
            )
        })?;

        Ok(HttpResponse { data, headers })
    }

    /// Sends an authenticated HTTP request that ignores any JSON body on success (e.g., `POST /revoke`).
    ///
    /// # Errors
    /// Returns [`AnonSessionError`] on network failures or non-2xx HTTP statuses.
    pub async fn request_empty<B: Serialize + ?Sized>(
        &self,
        method: Method,
        path: &str,
        body: Option<&B>,
    ) -> Result<HeaderMap> {
        let url = format!("{}{}", self.base_url, path);
        let mut builder = self.client.request(method, &url).bearer_auth(&self.api_key);

        if let Some(payload) = body {
            builder = builder.json(payload);
        }

        let res = builder.send().await.map_err(|err| {
            AnonSessionError::new(
                503,
                "network_error",
                format!("AnonSession HTTP request failed: {err}"),
            )
        })?;

        let status = res.status();
        let headers = res.headers().clone();
        let text = res.text().await.unwrap_or_default();

        if !status.is_success() {
            let (code, message) = read_error_details(&text, status.as_u16());
            return Err(AnonSessionError::new(status.as_u16(), code, message));
        }

        Ok(headers)
    }
}

fn read_error_details(text: &str, status: u16) -> (String, String) {
    if let Ok(Value::Object(map)) = serde_json::from_str::<Value>(text) {
        let nested = map.get("error").and_then(Value::as_object);
        let code = nested
            .and_then(|e| e.get("code"))
            .and_then(Value::as_str)
            .or_else(|| map.get("code").and_then(Value::as_str))
            .map(ToOwned::to_owned)
            .unwrap_or_else(|| format!("http_{status}"));
        let message = nested
            .and_then(|e| e.get("message"))
            .and_then(Value::as_str)
            .or_else(|| map.get("message").and_then(Value::as_str))
            .map(ToOwned::to_owned)
            .unwrap_or_else(|| {
                if text.is_empty() {
                    format!("Request failed with status {status}")
                } else {
                    text.to_string()
                }
            });
        return (code, message);
    }

    let message = if text.is_empty() {
        format!("Request failed with status {status}")
    } else {
        text.to_string()
    };
    (format!("http_{status}"), message)
}

/// Extracts a named cookie value from an incoming `http::HeaderMap` (defaults to `"as_refresh"` via [`extract_refresh_cookie`]).
pub fn extract_cookie_from_headers(headers: &HeaderMap, name: &str) -> Option<String> {
    let prefix = format!("{name}=");
    for cookie_val in headers.get_all(http::header::COOKIE) {
        if let Ok(raw) = cookie_val.to_str() {
            for part in raw.split(';') {
                let trimmed = part.trim();
                if let Some(rest) = trimmed.strip_prefix(&prefix) {
                    return Some(rest.to_string());
                }
            }
        }
    }
    None
}

/// Extracts the `as_refresh` cookie from an incoming `http::HeaderMap`.
pub fn extract_refresh_cookie(headers: &HeaderMap) -> Option<String> {
    extract_cookie_from_headers(headers, "as_refresh")
}

/// Extracts a Bearer token from the `Authorization` header of an incoming `http::HeaderMap`.
pub fn extract_bearer_from_headers(headers: &HeaderMap) -> Option<String> {
    let auth = headers.get(http::header::AUTHORIZATION)?.to_str().ok()?;
    let trimmed = auth.trim();
    if trimmed.len() <= 7 {
        return None;
    }
    let prefix = &trimmed[..6];
    if !prefix.eq_ignore_ascii_case("bearer") {
        return None;
    }
    let rest = &trimmed[6..];
    if !rest.starts_with(char::is_whitespace) {
        return None;
    }
    let token = rest.trim();
    if token.is_empty() {
        None
    } else {
        Some(token.to_string())
    }
}
