use crate::{
    auth::TokenSource,
    credentials::Secret,
    http::{self, identifier, Origin},
    Error, Result,
};
use reqwest::{header::AUTHORIZATION, Client, Method, StatusCode, Url};
use serde::{de::DeserializeOwned, Deserialize, Serialize};

const MAX_JSON: u64 = 4 * 1024 * 1024;
const MAX_RATE_LIMIT_RETRIES: u32 = 3;
/// Annex accepts `?wait=` up to 60 seconds.
pub const MAX_COMMAND_WAIT: u32 = 60;

/// Always bound to one origin and workspace. Redirects and ambient HTTP proxies are disabled.
pub struct Annex<T> {
    client: Client,
    origin: Origin,
    workspace: String,
    tokens: T,
}

#[derive(Debug, Deserialize)]
pub struct Sandbox {
    pub id: String,
    pub task: String,
    pub provider: String,
    /// e.g. running, paused, stopped, lost.
    pub status: String,
    #[serde(default)]
    pub template: String,
    /// Present while a template's set-up commands run or after they ended.
    pub setup: Option<Setup>,
}

#[derive(Debug, Deserialize)]
pub struct Setup {
    /// running, done, failed or interrupted.
    pub state: String,
    /// Why, for failed and interrupted. Written for people; show it, never log it.
    #[serde(default)]
    pub note: String,
}

#[derive(Debug, Deserialize)]
pub struct Page {
    pub sandboxes: Vec<Sandbox>,
    pub meta: PageMeta,
}

#[derive(Debug, Deserialize)]
pub struct PageMeta {
    pub page: u32,
    #[serde(rename = "pageCount")]
    pub page_count: u32,
    pub total: u64,
}

/// Fields left out come from the template (or the workspace default template).
#[derive(Serialize, Default)]
pub struct CreateSandbox {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub template: Option<String>,
    /// Must be among the device's granted groups (including any the template lists), or Annex answers 422.
    pub secret_groups: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub route: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub region: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vcpu: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub memory_gib: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub idle_minutes: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub task: Option<String>,
}

/// Command text and output are stored and shown in Annex Activity: never put a secret in either.
#[derive(Serialize)]
pub struct RunCommand<'a> {
    pub command: &'a str,
    pub timeout_seconds: u32,
}

#[derive(Debug, Deserialize)]
pub struct Command {
    pub id: String,
    /// running, exited, timed_out or failed.
    pub status: String,
    pub exit_code: Option<i32>,
    /// First 64 KiB of stdout and stderr, only when the command ended within `wait`. Untrusted.
    pub output: Option<String>,
    #[serde(default)]
    pub truncated: bool,
}

#[derive(Debug, Deserialize)]
pub struct KeyInfo {
    pub id: String,
    pub kind: String,
    pub workspace: WorkspaceInfo,
}

#[derive(Debug, Deserialize)]
pub struct WorkspaceInfo {
    pub id: String,
    pub name: String,
}

#[derive(Serialize)]
struct Empty {}

impl<T: TokenSource> Annex<T> {
    pub fn new(origin: Origin, workspace: &str, tokens: T) -> Result<Self> {
        identifier(workspace)?;
        Ok(Self {
            client: http::client()?,
            origin,
            workspace: workspace.into(),
            tokens,
        })
    }

    pub fn tokens(&self) -> &T {
        &self.tokens
    }

    /// Credential-store account for a sandbox's T3 session: separated by origin, workspace and sandbox.
    pub fn credential_account(&self, sandbox: &str) -> Result<String> {
        identifier(sandbox)?;
        Ok(format!("{}|{}|{}|t3", self.origin, self.workspace, sandbox))
    }

    fn url(&self, sandbox: Option<&str>, suffix: &str) -> Result<Url> {
        let base = format!("v1/workspaces/{}/sandboxes", self.workspace);
        let path = match sandbox {
            Some(id) => {
                identifier(id)?;
                format!("{base}/{id}{suffix}")
            }
            None => base,
        };
        self.origin.join(&path)
    }

    /// One authenticated request. On 401 the token is dropped and the call retried once; a second
    /// 401 is `SignInAgain`. On 429 it waits Retry-After (capped) and retries a bounded number of times.
    async fn send(
        &self,
        method: Method,
        url: Url,
        json: Option<&(impl Serialize + Sync)>,
        idempotency_key: Option<&str>,
        limit: u64,
    ) -> Result<Vec<u8>> {
        let mut reauthorized = false;
        let mut rate_limited = 0;
        loop {
            let token = self.tokens.access_token().await?;
            let mut request = self
                .client
                .request(method.clone(), url.clone())
                .header(AUTHORIZATION, token.bearer()?);
            if let Some(body) = json {
                request = request.json(body);
            }
            if let Some(key) = idempotency_key {
                request = request.header("Idempotency-Key", key);
            }
            let response = request.send().await.map_err(|_| Error::Transport)?;
            match response.status() {
                s if s.is_success() => return http::read_bounded(response, limit).await,
                StatusCode::UNAUTHORIZED if !reauthorized => {
                    reauthorized = true;
                    self.tokens.rejected(&token).await;
                }
                StatusCode::UNAUTHORIZED => return Err(Error::SignInAgain),
                StatusCode::TOO_MANY_REQUESTS if rate_limited < MAX_RATE_LIMIT_RETRIES => {
                    rate_limited += 1;
                    tokio::time::sleep(http::wait_for(http::retry_after(&response))).await;
                }
                _ => return Err(http::api_error(response).await),
            }
        }
    }

    async fn json<R: DeserializeOwned>(
        &self,
        method: Method,
        url: Url,
        body: Option<&(impl Serialize + Sync)>,
        idempotency_key: Option<&str>,
        key: &str,
    ) -> Result<R> {
        let bytes = self
            .send(method, url, body, idempotency_key, MAX_JSON)
            .await?;
        let mut value: serde_json::Value =
            serde_json::from_slice(&bytes).map_err(|_| Error::Response)?;
        serde_json::from_value(value.get_mut(key).ok_or(Error::Response)?.take())
            .map_err(|_| Error::Response)
    }

    /// Which workspace this sign-in belongs to; use at app start to confirm a stored sign-in still works.
    pub async fn key_info(&self) -> Result<KeyInfo> {
        let url = self.origin.join("v1/key")?;
        self.json(Method::GET, url, None::<&Empty>, None, "key")
            .await
    }

    pub async fn list(&self, status: Option<&str>, page: u32) -> Result<Page> {
        if page == 0 {
            return Err(Error::Invalid("page"));
        }
        let mut url = self.url(None, "")?;
        {
            let mut q = url.query_pairs_mut();
            q.append_pair("page", &page.to_string());
            if let Some(status) = status {
                identifier(status)?;
                q.append_pair("status", status);
            }
        }
        let bytes = self
            .send(Method::GET, url, None::<&Empty>, None, MAX_JSON)
            .await?;
        serde_json::from_slice(&bytes).map_err(|_| Error::Response)
    }

    pub async fn get(&self, sandbox: &str) -> Result<Sandbox> {
        let url = self.url(Some(sandbox), "")?;
        self.json(Method::GET, url, None::<&Empty>, None, "sandbox")
            .await
    }

    /// Spends the person's money. The caller generates the key once per intended sandbox,
    /// persists it, and reuses it for every retry; Annex returns the same sandbox for a repeat.
    pub async fn create(&self, input: &CreateSandbox, idempotency_key: &str) -> Result<Sandbox> {
        if idempotency_key.is_empty()
            || idempotency_key.len() > 200
            || !idempotency_key.bytes().all(|b| b.is_ascii_graphic())
        {
            return Err(Error::Invalid("idempotency key"));
        }
        let url = self.url(None, "")?;
        self.json(
            Method::POST,
            url,
            Some(input),
            Some(idempotency_key),
            "sandbox",
        )
        .await
    }

    async fn lifecycle(&self, sandbox: &str, action: &str) -> Result<Sandbox> {
        let url = self.url(Some(sandbox), action)?;
        self.json(Method::POST, url, Some(&Empty {}), None, "sandbox")
            .await
    }

    pub async fn pause(&self, sandbox: &str) -> Result<Sandbox> {
        self.lifecycle(sandbox, "/pause").await
    }

    /// Same id and files; on several providers running programs end, so re-check T3 afterwards.
    pub async fn resume(&self, sandbox: &str) -> Result<Sandbox> {
        self.lifecycle(sandbox, "/resume").await
    }

    /// Deletes the sandbox.
    pub async fn stop(&self, sandbox: &str) -> Result<Sandbox> {
        self.lifecycle(sandbox, "/stop").await
    }

    /// Runs a command, waiting up to `wait` seconds (max 60) for it to end. Annex answers
    /// 409 `sandbox_setting_up` while a template's set-up runs.
    pub async fn run(&self, sandbox: &str, command: &RunCommand<'_>, wait: u32) -> Result<Command> {
        if wait > MAX_COMMAND_WAIT {
            return Err(Error::Invalid("command wait"));
        }
        let mut url = self.url(Some(sandbox), "/commands")?;
        url.query_pairs_mut().append_pair("wait", &wait.to_string());
        self.json(Method::POST, url, Some(command), None, "command")
            .await
    }

    /// Downloads a small secret file (at most 4096 bytes) without trailing whitespace.
    pub async fn read_secret_file(&self, sandbox: &str, path: &str) -> Result<Secret> {
        sandbox_path(path)?;
        let mut url = self.url(Some(sandbox), "/files/content")?;
        url.query_pairs_mut().append_pair("path", path);
        let bytes = zeroize::Zeroizing::new(
            self.send(Method::GET, url, None::<&Empty>, None, 4096)
                .await?,
        );
        let text = std::str::from_utf8(&bytes).map_err(|_| Error::Invalid("secret file"))?;
        Secret::new(text.to_owned())
    }

    /// Deletes one file (never recursively).
    pub async fn delete_file(&self, sandbox: &str, path: &str) -> Result<()> {
        sandbox_path(path)?;
        let mut url = self.url(Some(sandbox), "/files")?;
        url.query_pairs_mut().append_pair("path", path);
        // Annex refuses non-JSON writes, hence the empty JSON body.
        self.send(Method::DELETE, url, Some(&Empty {}), None, MAX_JSON)
            .await?;
        Ok(())
    }
}

/// An absolute path with no `.`/`..` segments, empty segments or control characters.
pub(crate) fn sandbox_path(path: &str) -> Result<()> {
    let ok = path.len() <= 1024
        && path.starts_with('/')
        && !path.chars().any(char::is_control)
        && path[1..]
            .split('/')
            .all(|s| !s.is_empty() && s != "." && s != "..");
    if ok {
        Ok(())
    } else {
        Err(Error::Invalid("sandbox path"))
    }
}
