//! Error types returned by the AnonSession Rust SDK.

use std::fmt;

/// Structured error returned by AnonSession HTTP clients, JWKS verification, and webhook handlers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnonSessionError {
    /// HTTP status code associated with the failure (e.g., `401`, `403`, `409`, `429`).
    pub status: u16,
    /// Machine-readable AnonSession error code (e.g., `"challenge_required"`, `"token_expired"`).
    pub code: String,
    /// Human-readable error message.
    pub message: String,
}

impl AnonSessionError {
    /// Creates a new [`AnonSessionError`].
    pub fn new(status: u16, code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            status,
            code: code.into(),
            message: message.into(),
        }
    }
}

impl fmt::Display for AnonSessionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "AnonSessionError({} {}): {}",
            self.status, self.code, self.message
        )
    }
}

impl std::error::Error for AnonSessionError {}

/// Convenience result alias for AnonSession operations.
pub type Result<T> = std::result::Result<T, AnonSessionError>;
