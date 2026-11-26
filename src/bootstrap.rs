use crate::{
    annex::Annex,
    credentials::{CredentialStore, Secret},
    Result,
};

/// Cleanup failure is recoverable: the token is already durable in the OS store.
#[derive(Debug, PartialEq, Eq)]
pub enum Handoff {
    SavedAndRemoved,
    SavedCleanupPending,
}

pub trait TokenFile {
    fn read(&self) -> Result<Secret>;
    fn remove(&self) -> Result<()>;
}

/// No deletion until secure storage succeeds. Retrying a pending cleanup must not mint a new token.
pub fn receive(
    file: &impl TokenFile,
    store: &impl CredentialStore,
    account: &str,
) -> Result<Handoff> {
    let secret = file.read()?;
    store.save(account, &secret)?;
    Ok(if file.remove().is_ok() {
        Handoff::SavedAndRemoved
    } else {
        Handoff::SavedCleanupPending
    })
}

pub struct RemoteTokenFile<'a> {
    pub annex: &'a Annex,
    pub sandbox: &'a str,
    /// Provisioning must establish an owner-only, non-symlink file excluded from checkpoints.
    /// This API cannot establish or attest those permissions on its own.
    pub path: &'a str,
}

impl TokenFile for RemoteTokenFile<'_> {
    fn read(&self) -> Result<Secret> {
        self.annex.read_token(self.sandbox, self.path)
    }
    fn remove(&self) -> Result<()> {
        self.annex.delete_token_file(self.sandbox, self.path)
    }
}
