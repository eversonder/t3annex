//! Native companion core. No telemetry or provider credentials are collected.
pub mod annex;
pub mod bootstrap;
pub mod credentials;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("invalid {0}")]
    Invalid(&'static str),
    #[error("Annex request failed; check connectivity")]
    Transport,
    #[error("Annex returned HTTP {0}")]
    Http(u16),
    #[error("Annex returned an invalid or oversized response")]
    Response,
    #[error("OS credential store unavailable; no plaintext fallback was used")]
    CredentialStore,
}

pub type Result<T> = std::result::Result<T, Error>;
