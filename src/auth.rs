//! Annex device sign-in and the single-flight access-token refresher.
//!
//! The refresh token lives only in the OS credential store; access tokens live only in memory.
//! Annex rotates the refresh token on every refresh and revokes the device if a replaced one is
//! presented again, so refreshes are serialized within the process (a mutex) and across processes
//! (an OS file lock), and the store is re-read inside the lock.
//!
//! Known gap (Annex side): if the connection drops after Annex rotated the token but before the
//! response arrives, this client only holds the replaced token. Presenting it later revokes the
//! device and the person must sign in again. Annex needs a short grace window to close this.
use crate::{
    credentials::{CredentialStore, Secret},
    http::{self, identifier, Origin},
    Error, Result,
};
use reqwest::{Client, StatusCode};
use serde::{Deserialize, Serialize};
use std::{
    fs::{File, OpenOptions, TryLockError},
    future::Future,
    path::PathBuf,
    time::{Duration, Instant, SystemTime},
};
use tokio::sync::Mutex;

/// Refresh this long before the access token expires.
const EARLY: Duration = Duration::from_secs(5 * 60);
const MAX_JSON: u64 = 64 * 1024;
const MAX_RATE_LIMIT_RETRIES: u32 = 3;
/// Longer than one refresh can take in another process (request timeout plus rate-limit waits).
const LOCK_WAIT: Duration = Duration::from_secs(300);

/// Anything that can supply a bearer token for Annex calls.
pub trait TokenSource: Send + Sync {
    fn access_token(&self) -> impl Future<Output = Result<Secret>> + Send;
    /// Annex answered 401 for `token`; drop it so the next call refreshes.
    fn rejected(&self, token: &Secret) -> impl Future<Output = ()> + Send;
}

/// A fixed credential for tests and local development only. Never a desktop login mechanism.
pub struct StaticToken(pub Secret);

impl TokenSource for StaticToken {
    async fn access_token(&self) -> Result<Secret> {
        Ok(self.0.clone())
    }
    async fn rejected(&self, _: &Secret) {}
}

/// What a started sign-in shows the person. The device code is private and never exposed.
pub struct SignIn {
    device_code: Secret,
    pub user_code: String,
    pub verify_url: String,
    pub interval: Duration,
    pub expires_at: String,
}

pub enum Poll {
    Pending,
    Approved(Grant),
}

/// The non-secret part of an approved sign-in.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Grant {
    pub workspace: String,
    /// Group ids the person allowed this device to put in sandboxes. Changing them needs a new sign-in.
    pub secret_groups: Vec<String>,
}

/// Stored as one compact JSON credential so the refresh token and its grant change together.
#[derive(Serialize, Deserialize)]
struct Record {
    refresh_token: String,
    #[serde(flatten)]
    grant: Grant,
}

struct Access {
    token: Secret,
    expires: SystemTime,
}

#[derive(Default)]
struct State {
    access: Option<Access>,
    /// A rotated refresh token the store failed to save. Used before the stored one.
    unsaved: Option<Secret>,
}

pub struct Device<S> {
    client: Client,
    origin: Origin,
    store: S,
    account: String,
    lock_path: PathBuf,
    state: Mutex<State>,
}

#[derive(Deserialize)]
struct Session {
    refresh_token: String,
    access_token: String,
    access_expires_at: String,
}

impl<S: CredentialStore> Device<S> {
    /// `state_dir` is an app-private directory shared by all of the app's processes.
    pub fn new(origin: Origin, store: S, state_dir: impl Into<PathBuf>) -> Result<Self> {
        Ok(Self {
            client: http::client()?,
            account: format!("{origin}|device"),
            origin,
            store,
            lock_path: state_dir.into().join("annex-refresh.lock"),
            state: Mutex::new(State::default()),
        })
    }

    /// The stored grant, if this device is signed in. Confirm with `Annex::key_info` at app start.
    pub fn grant(&self) -> Result<Option<Grant>> {
        Ok(self.load()?.map(|r| r.grant))
    }

    /// Starts a browser sign-in. `name` is shown in the dashboard, e.g. "T3 on <computer>".
    pub async fn start(&self, name: &str) -> Result<SignIn> {
        #[derive(Deserialize)]
        struct Started {
            device_code: String,
            user_code: String,
            expires_at: String,
            interval_seconds: u64,
            verify_url: String,
        }
        let body = serde_json::json!({ "name": name, "kind": "device" });
        let s: Started = self
            .post(
                "v1/auth/cli/start",
                &body,
                "cli_login",
                &[StatusCode::CREATED],
            )
            .await?
            .ok_or(Error::Response)?;
        let verify = self
            .origin
            .join(&format!("dashboard/cli/{}", s.user_code))?;
        // Only open a page on our own origin; anything else is a malformed or hostile response.
        if s.verify_url != verify.as_str() || !plain(&s.user_code, 32) || !plain(&s.expires_at, 64)
        {
            return Err(Error::Response);
        }
        Ok(SignIn {
            device_code: Secret::new(s.device_code).map_err(|_| Error::Response)?,
            user_code: s.user_code,
            verify_url: s.verify_url,
            interval: Duration::from_secs(s.interval_seconds.clamp(1, 30)),
            expires_at: s.expires_at,
        })
    }

    /// Polls once. `Err(Api)` with status 410 (expired/collected) or 422 (a granted group was
    /// deleted) means start again. On approval the refresh token is saved before returning.
    pub async fn poll(&self, sign_in: &SignIn) -> Result<Poll> {
        #[derive(Deserialize)]
        struct Approved {
            refresh_token: String,
            access_token: String,
            access_expires_at: String,
            workspace: Workspace,
            device: DeviceInfo,
        }
        #[derive(Deserialize)]
        struct Workspace {
            id: String,
        }
        #[derive(Deserialize)]
        struct DeviceInfo {
            secret_groups: Vec<String>,
        }
        let body = serde_json::json!({ "device_code": sign_in.device_code.expose() });
        let Some(a): Option<Approved> = self
            .post(
                "v1/auth/cli/token",
                &body,
                "cli_login",
                &[StatusCode::OK, StatusCode::ACCEPTED],
            )
            .await?
        else {
            return Ok(Poll::Pending);
        };
        identifier(&a.workspace.id).map_err(|_| Error::Response)?;
        for group in &a.device.secret_groups {
            identifier(group).map_err(|_| Error::Response)?;
        }
        let grant = Grant {
            workspace: a.workspace.id,
            secret_groups: a.device.secret_groups,
        };
        let mut state = self.state.lock().await;
        let _lock = self.file_lock().await?;
        let session = Session {
            refresh_token: a.refresh_token,
            access_token: a.access_token,
            access_expires_at: a.access_expires_at,
        };
        self.accept(&mut state, session, grant.clone())?;
        Ok(Poll::Approved(grant))
    }

    /// Forgets this device locally. Revoke it in the dashboard to end it server-side.
    pub async fn sign_out(&self) -> Result<()> {
        let mut state = self.state.lock().await;
        let _lock = self.file_lock().await?;
        *state = State::default();
        self.store.delete(&self.account)
    }

    fn load(&self) -> Result<Option<Record>> {
        let Some(secret) = self.store.load(&self.account)? else {
            return Ok(None);
        };
        serde_json::from_str(secret.expose())
            .map(Some)
            .map_err(|_| Error::CredentialStore)
    }

    /// Saves the rotated refresh token first, then installs the access token in memory.
    fn accept(&self, state: &mut State, s: Session, grant: Grant) -> Result<()> {
        let access = Secret::new(s.access_token).map_err(|_| Error::Response)?;
        let refresh = Secret::new(s.refresh_token).map_err(|_| Error::Response)?;
        let expires =
            humantime::parse_rfc3339(&s.access_expires_at).map_err(|_| Error::Response)?;
        let record = Record {
            refresh_token: refresh.expose().into(),
            grant,
        };
        let json =
            zeroize::Zeroizing::new(serde_json::to_string(&record).map_err(|_| Error::Response)?);
        drop(record);
        state.access = Some(Access {
            token: access,
            expires,
        });
        match self
            .store
            .save(&self.account, &Secret::new(json.to_string())?)
        {
            Ok(()) => {
                state.unsaved = None;
                Ok(())
            }
            Err(e) => {
                // Keep the new token in memory: the stored one is now replaced and must not be used.
                state.unsaved = Some(refresh);
                Err(e)
            }
        }
    }

    async fn refresh(&self, state: &mut State) -> Result<Secret> {
        let _lock = self.file_lock().await?;
        // Re-read inside the lock: another process may have rotated it.
        let record = self.load()?;
        let Some(record) = record else {
            return Err(Error::SignInAgain);
        };
        let refresh = match &state.unsaved {
            Some(unsaved) => unsaved.clone(),
            None => {
                Secret::new(record.refresh_token.clone()).map_err(|_| Error::CredentialStore)?
            }
        };
        let body = serde_json::json!({ "refresh_token": refresh.expose() });
        let mut tries = 0;
        loop {
            let response = self
                .client
                .post(self.origin.join("v1/auth/device/refresh")?)
                .json(&body)
                .send()
                .await
                // Do not retry here: if Annex rotated before the connection dropped, a retry with
                // the same token would revoke the device. See the module note.
                .map_err(|_| Error::Transport)?;
            match response.status() {
                StatusCode::OK => {
                    let session: Session = envelope(response, "device_session").await?;
                    self.accept(state, session, record.grant)?;
                    return Ok(state.access.as_ref().ok_or(Error::Response)?.token.clone());
                }
                StatusCode::UNAUTHORIZED => {
                    *state = State::default();
                    self.store.delete(&self.account)?;
                    return Err(Error::SignInAgain);
                }
                // A 429 is never a reason to sign in again.
                StatusCode::TOO_MANY_REQUESTS if tries < MAX_RATE_LIMIT_RETRIES => {
                    tries += 1;
                    tokio::time::sleep(http::wait_for(http::retry_after(&response))).await;
                }
                _ => return Err(http::api_error(response).await),
            }
        }
    }

    /// Cross-process lock, polled with `try_lock` so no thread ever sits in a blocking OS lock
    /// call: such a thread cannot be cancelled and can keep a Windows process from exiting.
    /// The OS releases the lock when the returned `File` is dropped or its process dies.
    async fn file_lock(&self) -> Result<File> {
        let file = OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(&self.lock_path)
            .map_err(|_| Error::CredentialStore)?;
        let deadline = Instant::now() + LOCK_WAIT;
        loop {
            match file.try_lock() {
                Ok(()) => return Ok(file),
                Err(TryLockError::WouldBlock) if Instant::now() < deadline => {
                    tokio::time::sleep(Duration::from_millis(20)).await
                }
                Err(_) => return Err(Error::CredentialStore),
            }
        }
    }

    /// POST returning `Some(resource)` for 200/201, `None` for 202.
    async fn post<T: serde::de::DeserializeOwned>(
        &self,
        path: &str,
        body: &serde_json::Value,
        key: &str,
        ok: &[StatusCode],
    ) -> Result<Option<T>> {
        let response = self
            .client
            .post(self.origin.join(path)?)
            .json(body)
            .send()
            .await
            .map_err(|_| Error::Transport)?;
        let status = response.status();
        if !ok.contains(&status) {
            return Err(http::api_error(response).await);
        }
        if status == StatusCode::ACCEPTED {
            return Ok(None);
        }
        envelope(response, key).await.map(Some)
    }
}

impl<S: CredentialStore> TokenSource for Device<S> {
    async fn access_token(&self) -> Result<Secret> {
        let mut state = self.state.lock().await;
        if let Some(a) = &state.access {
            if a.expires
                .duration_since(SystemTime::now())
                .is_ok_and(|left| left > EARLY)
            {
                return Ok(a.token.clone());
            }
        }
        self.refresh(&mut state).await
    }

    async fn rejected(&self, token: &Secret) {
        let mut state = self.state.lock().await;
        if state.access.as_ref().is_some_and(|a| &a.token == token) {
            state.access = None;
        }
    }
}

async fn envelope<T: serde::de::DeserializeOwned>(
    response: reqwest::Response,
    key: &str,
) -> Result<T> {
    let bytes = zeroize::Zeroizing::new(http::read_bounded(response, MAX_JSON).await?);
    let mut value: serde_json::Value =
        serde_json::from_slice(&bytes).map_err(|_| Error::Response)?;
    serde_json::from_value(value.get_mut(key).ok_or(Error::Response)?.take())
        .map_err(|_| Error::Response)
}

fn plain(text: &str, max: usize) -> bool {
    !text.is_empty() && text.len() <= max && text.bytes().all(|b| b.is_ascii_graphic())
}
