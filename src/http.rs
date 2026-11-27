use crate::{ApiError, Error, Result};
use reqwest::{header::RETRY_AFTER, Client, Response, Url};
use serde::Deserialize;
use std::{collections::BTreeMap, fmt, time::Duration};

const MAX_ERROR_BODY: u64 = 64 * 1024;
const MAX_TEXT: usize = 500;
/// Upper bound on any single Retry-After wait, so a hostile or broken server cannot stall the app.
pub(crate) const MAX_RETRY_AFTER: Duration = Duration::from_secs(60);

/// A validated Annex origin: HTTPS, no credentials, path, query or fragment.
#[derive(Clone)]
pub struct Origin(Url);

impl Origin {
    /// `allow_loopback_http` is only for an explicitly selected local development server.
    pub fn new(origin: &str, allow_loopback_http: bool) -> Result<Self> {
        let url = Url::parse(origin).map_err(|_| Error::Invalid("Annex origin"))?;
        let loopback = matches!(url.host_str(), Some("127.0.0.1" | "[::1]"));
        if !(url.scheme() == "https" || allow_loopback_http && url.scheme() == "http" && loopback)
            || url.host_str().is_none()
            || !url.username().is_empty()
            || url.password().is_some()
            || url.path() != "/"
            || url.query().is_some()
            || url.fragment().is_some()
        {
            return Err(Error::Invalid("Annex origin"));
        }
        Ok(Self(url))
    }

    pub(crate) fn join(&self, path: &str) -> Result<Url> {
        self.0.join(path).map_err(|_| Error::Invalid("Annex path"))
    }
}

impl fmt::Display for Origin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

/// Redirects and ambient HTTP proxies are disabled for every Annex call.
pub(crate) fn client() -> Result<Client> {
    Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .connect_timeout(Duration::from_secs(10))
        .timeout(Duration::from_secs(120))
        .build()
        .map_err(|_| Error::Transport)
}

pub(crate) fn identifier(value: &str) -> Result<()> {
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

pub(crate) async fn read_bounded(mut response: Response, limit: u64) -> Result<Vec<u8>> {
    let mut data = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|_| Error::Transport)? {
        if data.len() as u64 + chunk.len() as u64 > limit {
            return Err(Error::Response);
        }
        data.extend_from_slice(&chunk);
    }
    Ok(data)
}

pub(crate) fn retry_after(response: &Response) -> Option<Duration> {
    let secs: u64 = response
        .headers()
        .get(RETRY_AFTER)?
        .to_str()
        .ok()?
        .trim()
        .parse()
        .ok()?;
    Some(Duration::from_secs(secs))
}

pub(crate) fn wait_for(retry: Option<Duration>) -> Duration {
    retry.unwrap_or(Duration::from_secs(1)).min(MAX_RETRY_AFTER)
}

/// Builds an [`ApiError`] from a non-success response. Text is bounded and stripped of control characters.
pub(crate) async fn api_error(response: Response) -> Error {
    #[derive(Deserialize, Default)]
    struct Body {
        code: Option<String>,
        message: Option<String>,
        #[serde(default)]
        errors: BTreeMap<String, Vec<String>>,
    }
    let status = response.status().as_u16();
    let retry_after = retry_after(&response);
    let body: Body = match read_bounded(response, MAX_ERROR_BODY).await {
        Ok(bytes) => serde_json::from_slice(&bytes).unwrap_or_default(),
        Err(_) => Body::default(),
    };
    let code = body
        .code
        .filter(|c| c.len() <= 64 && c.bytes().all(|b| b.is_ascii_lowercase() || b == b'_'));
    let fields = body
        .errors
        .into_iter()
        .take(32)
        .filter(|(k, _)| k.len() <= 64)
        .map(|(k, v)| (clean(&k), v.iter().take(8).map(|m| clean(m)).collect()))
        .collect();
    Error::Api(ApiError {
        status,
        code,
        fields,
        retry_after,
        message: body.message.map(|m| clean(&m)),
    })
}

/// Drops control characters (terminal escapes, newlines) and bounds length.
fn clean(text: &str) -> String {
    text.chars()
        .filter(|c| !c.is_control())
        .take(MAX_TEXT)
        .collect()
}
