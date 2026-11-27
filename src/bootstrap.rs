use crate::{
    annex::Annex,
    auth::TokenSource,
    credentials::{CredentialStore, Secret},
    Result,
};
use std::future::Future;

/// Cleanup failure is recoverable: the token is already durable in the OS store.
#[derive(Debug, PartialEq, Eq)]
pub enum Handoff {
    SavedAndRemoved,
    SavedCleanupPending,
}

pub trait TokenFile {
    fn read(&self) -> impl Future<Output = Result<Secret>>;
    fn remove(&self) -> impl Future<Output = Result<()>>;
}

/// No deletion until secure storage succeeds. Retrying a pending cleanup must not mint a new token.
pub async fn receive(
    file: &impl TokenFile,
    store: &impl CredentialStore,
    account: &str,
) -> Result<Handoff> {
    let secret = file.read().await?;
    store.save(account, &secret)?;
    Ok(if file.remove().await.is_ok() {
        Handoff::SavedAndRemoved
    } else {
        Handoff::SavedCleanupPending
    })
}

pub struct RemoteTokenFile<'a, T> {
    pub annex: &'a Annex<T>,
    pub sandbox: &'a str,
    /// Provisioning must establish an owner-only, non-symlink file under a `.annex*` directory
    /// (never checkpointed). This API cannot establish or attest those properties on its own.
    pub path: &'a str,
}

impl<T: TokenSource> TokenFile for RemoteTokenFile<'_, T> {
    async fn read(&self) -> Result<Secret> {
        self.annex.read_secret_file(self.sandbox, self.path).await
    }
    async fn remove(&self) -> Result<()> {
        self.annex.delete_file(self.sandbox, self.path).await
    }
}
