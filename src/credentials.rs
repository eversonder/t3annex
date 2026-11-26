use crate::{Error, Result};
use zeroize::Zeroizing;

/// Intentionally not Debug or Serialize. Errors must never contain credential values.
pub struct Secret(Zeroizing<String>);

impl Secret {
    pub fn new(value: String) -> Result<Self> {
        let value = Zeroizing::new(value);
        if value.is_empty() || value.len() > 4096 || !value.bytes().all(|b| b.is_ascii_graphic()) {
            return Err(Error::Invalid("credential"));
        }
        Ok(Self(value))
    }

    pub fn expose(&self) -> &str {
        &self.0
    }
}

/// Only the narrow storage boundary is replaceable in tests. Production uses the OS vault.
pub trait CredentialStore {
    fn save(&self, account: &str, secret: &Secret) -> Result<()>;
    fn load(&self, account: &str) -> Result<Secret>;
}

pub struct OsCredentialStore;

impl CredentialStore for OsCredentialStore {
    fn save(&self, account: &str, secret: &Secret) -> Result<()> {
        keyring::Entry::new("com.eversonder.t3annex", account)
            .and_then(|entry| entry.set_password(secret.expose()))
            .map_err(|_| Error::CredentialStore)
    }

    fn load(&self, account: &str) -> Result<Secret> {
        let value = keyring::Entry::new("com.eversonder.t3annex", account)
            .and_then(|entry| entry.get_password())
            .map_err(|_| Error::CredentialStore)?;
        Secret::new(value)
    }
}
