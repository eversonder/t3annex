use crate::{Error, Result};
use zeroize::Zeroizing;

/// Intentionally not Debug or Serialize. Errors must never contain credential values.
#[derive(Clone)]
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

    /// `Authorization` header value. The buffer it is built in is wiped; the header itself is
    /// marked sensitive so reqwest/hyper never print it.
    pub(crate) fn bearer(&self) -> Result<reqwest::header::HeaderValue> {
        let mut text = Zeroizing::new(String::with_capacity(7 + self.0.len()));
        text.push_str("Bearer ");
        text.push_str(&self.0);
        let mut value = reqwest::header::HeaderValue::from_str(&text)
            .map_err(|_| Error::Invalid("credential"))?;
        value.set_sensitive(true);
        Ok(value)
    }
}

impl PartialEq for Secret {
    /// Constant-time with respect to content (length may leak).
    fn eq(&self, other: &Self) -> bool {
        let (a, b) = (self.0.as_bytes(), other.0.as_bytes());
        a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
    }
}

/// Only the narrow storage boundary is replaceable in tests. Production uses the OS vault.
pub trait CredentialStore: Send + Sync {
    fn save(&self, account: &str, secret: &Secret) -> Result<()>;
    /// `Ok(None)` when nothing is stored; `Err` when the vault itself is unavailable.
    fn load(&self, account: &str) -> Result<Option<Secret>>;
    /// Succeeds when nothing was stored.
    fn delete(&self, account: &str) -> Result<()>;
}

const SERVICE: &str = "com.eversonder.t3annex";

pub struct OsCredentialStore;

impl CredentialStore for OsCredentialStore {
    fn save(&self, account: &str, secret: &Secret) -> Result<()> {
        keyring::Entry::new(SERVICE, account)
            .and_then(|entry| entry.set_password(secret.expose()))
            .map_err(|_| Error::CredentialStore)
    }

    fn load(&self, account: &str) -> Result<Option<Secret>> {
        let entry = keyring::Entry::new(SERVICE, account).map_err(|_| Error::CredentialStore)?;
        match entry.get_password() {
            Ok(value) => Secret::new(value).map(Some),
            Err(keyring::Error::NoEntry) => Ok(None),
            Err(_) => Err(Error::CredentialStore),
        }
    }

    fn delete(&self, account: &str) -> Result<()> {
        let entry = keyring::Entry::new(SERVICE, account).map_err(|_| Error::CredentialStore)?;
        match entry.delete_credential() {
            Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
            Err(_) => Err(Error::CredentialStore),
        }
    }
}
