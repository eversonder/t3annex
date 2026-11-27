//! Native companion core. No telemetry or provider credentials are collected.
pub mod annex;
pub mod auth;
pub mod bootstrap;
pub mod credentials;
mod http;
pub mod t3;

pub use http::Origin;

use std::{collections::BTreeMap, fmt, time::Duration};

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("invalid {0}")]
    Invalid(&'static str),
    #[error("Annex request failed; check connectivity")]
    Transport,
    #[error("{0}")]
    Api(ApiError),
    #[error("Annex returned an invalid or oversized response")]
    Response,
    #[error("OS credential store unavailable; no plaintext fallback was used")]
    CredentialStore,
    /// The device sign-in ended (revoked, expired, or its approver left). Stored credentials were cleared.
    #[error("Annex sign-in ended; sign in again")]
    SignInAgain,
    #[error("{0}")]
    Sandbox(&'static str),
}

/// An Annex error response. `Display` shows only the status and code, never upstream text.
#[derive(Debug)]
pub struct ApiError {
    pub status: u16,
    /// Annex's machine-readable code, such as `sandbox_paused` (Appendix B of the Annex guide).
    pub code: Option<String>,
    /// Per-field validation messages on a 422.
    pub fields: BTreeMap<String, Vec<String>>,
    pub retry_after: Option<Duration>,
    message: Option<String>,
}

impl ApiError {
    /// Annex writes this for people. It may quote a provider, so show it in the UI; never log it.
    pub fn message(&self) -> Option<&str> {
        self.message.as_deref()
    }

    pub fn is(&self, code: &str) -> bool {
        self.code.as_deref() == Some(code)
    }
}

impl fmt::Display for ApiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.code {
            Some(code) => write!(f, "Annex returned HTTP {} ({code})", self.status),
            None => write!(f, "Annex returned HTTP {}", self.status),
        }
    }
}

pub type Result<T> = std::result::Result<T, Error>;
