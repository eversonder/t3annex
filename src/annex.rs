use crate::{credentials::Secret, Error, Result};
use reqwest::{
    blocking::Client,
    header::{HeaderValue, AUTHORIZATION},
    Method, Url,
};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use std::{io::Read, time::Duration};

const MAX_JSON: u64 = 4 * 1024 * 1024;

/// Always bound to one origin and workspace. Redirects and ambient HTTP proxies are disabled.
pub struct Annex {
    client: Client,
    origin: Url,
    workspace: String,
    authorization: HeaderValue,
}

#[derive(Debug, Deserialize)]
pub struct Sandbox {
    pub id: String,
    pub task: String,
    pub provider: String,
    pub status: String,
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

#[derive(Serialize)]
pub struct CreateSandbox {
    pub route: String,
    pub vcpu: u32,
    pub memory_gib: u32,
    pub secret_groups: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub task: Option<String>,
}

fn identifier(value: &str) -> Result<()> {
    if value.is_empty()
        || value.len() > 128
        || !value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return Err(Error::Invalid("resource identifier"));
    }
    Ok(())
}

impl Annex {
    /// `allow_loopback_http` is only for an explicitly selected local development server.
    /// Production must pass false. This client does not implement desktop device sign-in yet.
    pub fn new(
        origin: &str,
        workspace: &str,
        credential: Secret,
        allow_loopback_http: bool,
    ) -> Result<Self> {
        identifier(workspace)?;
        let origin = Url::parse(origin).map_err(|_| Error::Invalid("Annex origin"))?;
        let loopback = matches!(origin.host_str(), Some("127.0.0.1" | "[::1]"));
        if !(origin.scheme() == "https"
            || allow_loopback_http && origin.scheme() == "http" && loopback)
            || origin.host_str().is_none()
            || !origin.username().is_empty()
            || origin.password().is_some()
            || origin.path() != "/"
            || origin.query().is_some()
            || origin.fragment().is_some()
        {
            return Err(Error::Invalid("Annex origin"));
        }
        let mut authorization = HeaderValue::from_str(&format!("Bearer {}", credential.expose()))
            .map_err(|_| Error::Invalid("credential"))?;
        authorization.set_sensitive(true);
        let client = Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .connect_timeout(Duration::from_secs(10))
            .timeout(Duration::from_secs(120))
            .build()
            .map_err(|_| Error::Transport)?;
        Ok(Self {
            client,
            origin,
            workspace: workspace.into(),
            authorization,
        })
    }

    pub fn credential_account(&self, sandbox: &str) -> Result<String> {
        identifier(sandbox)?;
        Ok(format!("{}|{}|{}|t3", self.origin, self.workspace, sandbox))
    }

    fn url(&self, sandbox: Option<&str>, suffix: &str) -> Result<Url> {
        if let Some(id) = sandbox {
            identifier(id)?;
        }
        let base = format!("v1/workspaces/{}/sandboxes", self.workspace);
        let path = match sandbox {
            Some(id) => format!("{base}/{id}{suffix}"),
            None => base,
        };
        self.origin
            .join(&path)
            .map_err(|_| Error::Invalid("Annex path"))
    }

    fn send(
        &self,
        method: Method,
        url: Url,
        body: Option<&impl Serialize>,
        key: Option<&str>,
        limit: u64,
    ) -> Result<Vec<u8>> {
        let mut req = self
            .client
            .request(method, url)
            .header(AUTHORIZATION, self.authorization.clone());
        if let Some(body) = body {
            req = req.json(body);
        }
        if let Some(key) = key {
            req = req.header("Idempotency-Key", key);
        }
        let response = req.send().map_err(|_| Error::Transport)?;
        if !response.status().is_success() {
            return Err(Error::Http(response.status().as_u16()));
        }
        let mut data = Vec::new();
        response
            .take(limit + 1)
            .read_to_end(&mut data)
            .map_err(|_| Error::Transport)?;
        if data.len() as u64 > limit {
            return Err(Error::Response);
        }
        Ok(data)
    }

    fn json<T: DeserializeOwned>(
        &self,
        method: Method,
        url: Url,
        body: Option<&impl Serialize>,
        key: Option<&str>,
    ) -> Result<T> {
        serde_json::from_slice(&self.send(method, url, body, key, MAX_JSON)?)
            .map_err(|_| Error::Response)
    }

    pub fn list(&self, page: u32) -> Result<Page> {
        if page == 0 {
            return Err(Error::Invalid("page"));
        }
        let mut url = self.url(None, "")?;
        url.query_pairs_mut().append_pair("page", &page.to_string());
        self.json(Method::GET, url, None::<&()>, None)
    }

    /// The caller retains this key and reuses it for retries. Never automatically retry creates.
    pub fn create(&self, input: &CreateSandbox, idempotency_key: &str) -> Result<Sandbox> {
        if idempotency_key.is_empty()
            || idempotency_key.len() > 200
            || !idempotency_key.bytes().all(|b| b.is_ascii_graphic())
        {
            return Err(Error::Invalid("idempotency key"));
        }
        #[derive(Deserialize)]
        struct Envelope {
            sandbox: Sandbox,
        }
        let result: Envelope = self.json(
            Method::POST,
            self.url(None, "")?,
            Some(input),
            Some(idempotency_key),
        )?;
        Ok(result.sandbox)
    }

    pub fn stop(&self, sandbox: &str) -> Result<()> {
        self.send(
            Method::POST,
            self.url(Some(sandbox), "/stop")?,
            Some(&serde_json::json!({})),
            None,
            MAX_JSON,
        )?;
        Ok(())
    }

    pub fn read_token(&self, sandbox: &str, path: &str) -> Result<Secret> {
        let mut url = self.url(Some(sandbox), "/files/content")?;
        url.query_pairs_mut().append_pair("path", path);
        let bytes = self.send(Method::GET, url, None::<&()>, None, 4096)?;
        let value = String::from_utf8(bytes).map_err(|_| Error::Invalid("T3 token"))?;
        Secret::new(value)
    }

    pub fn delete_token_file(&self, sandbox: &str, path: &str) -> Result<()> {
        let mut url = self.url(Some(sandbox), "/files")?;
        url.query_pairs_mut().append_pair("path", path);
        self.send(
            Method::DELETE,
            url,
            Some(&serde_json::json!({})),
            None,
            MAX_JSON,
        )?;
        Ok(())
    }
}
