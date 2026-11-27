#![allow(dead_code)]
use std::{
    collections::HashMap,
    io::{Read, Write},
    net::TcpListener,
    sync::{Arc, Mutex},
    thread,
};
use t3annex::{
    credentials::{CredentialStore, Secret},
    Error, Origin, Result,
};

#[derive(Clone, Debug)]
pub struct Request {
    pub method: String,
    pub target: String,
    pub head: String,
    pub body: String,
}

impl Request {
    pub fn header(&self, name: &str) -> Option<String> {
        let prefix = format!("{}: ", name.to_lowercase());
        self.head.lines().find_map(|l| {
            l.to_lowercase()
                .starts_with(&prefix)
                .then(|| l[prefix.len()..].to_string())
        })
    }
    pub fn json(&self) -> serde_json::Value {
        serde_json::from_str(&self.body).unwrap()
    }
}

pub struct Reply {
    pub status: &'static str,
    pub headers: String,
    pub body: String,
}

pub fn reply(status: &'static str, body: impl Into<String>) -> Reply {
    Reply {
        status,
        headers: String::new(),
        body: body.into(),
    }
}

pub struct Mock {
    pub origin: Origin,
    pub requests: Arc<Mutex<Vec<Request>>>,
}

impl Mock {
    /// Serves each connection on its own thread so concurrent clients really race.
    pub fn start(handler: impl Fn(&Request) -> Reply + Send + Sync + 'static) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let requests = Arc::new(Mutex::new(Vec::new()));
        let (log, handler) = (requests.clone(), Arc::new(handler));
        thread::spawn(move || {
            for socket in listener.incoming() {
                let (log, handler) = (log.clone(), handler.clone());
                thread::spawn(move || {
                    let mut socket = socket.unwrap();
                    let mut head = Vec::new();
                    let mut byte = [0];
                    while !head.ends_with(b"\r\n\r\n") {
                        if socket.read_exact(&mut byte).is_err() {
                            return;
                        }
                        head.push(byte[0]);
                    }
                    let head = String::from_utf8(head).unwrap();
                    let mut first = head.lines().next().unwrap().split(' ');
                    let mut request = Request {
                        method: first.next().unwrap().into(),
                        target: first.next().unwrap().into(),
                        head: head.clone(),
                        body: String::new(),
                    };
                    let len = request
                        .header("content-length")
                        .map(|v| v.trim().parse().unwrap())
                        .unwrap_or(0);
                    let mut body = vec![0; len];
                    socket.read_exact(&mut body).unwrap();
                    request.body = String::from_utf8(body).unwrap();
                    let r = handler(&request);
                    log.lock().unwrap().push(request);
                    let out = format!(
                        "HTTP/1.1 {}\r\nContent-Length: {}\r\nConnection: close\r\n{}\r\n{}",
                        r.status,
                        r.body.len(),
                        r.headers,
                        r.body
                    );
                    let _ = socket.write_all(out.as_bytes());
                });
            }
        });
        Self {
            origin: Origin::new(&url, true).unwrap(),
            requests,
        }
    }

    pub fn requests(&self) -> Vec<Request> {
        self.requests.lock().unwrap().clone()
    }

    pub fn count(&self, target_prefix: &str) -> usize {
        self.requests()
            .iter()
            .filter(|r| r.target.starts_with(target_prefix))
            .count()
    }
}

pub fn secret(value: &str) -> Secret {
    Secret::new(value.into()).unwrap()
}

/// In-memory stand-in for the OS vault. `fail_save` simulates a locked keychain.
#[derive(Default, Clone)]
pub struct MemoryStore {
    pub entries: Arc<Mutex<HashMap<String, String>>>,
    pub fail_save: Arc<Mutex<bool>>,
}

impl MemoryStore {
    pub fn get(&self, account: &str) -> Option<String> {
        self.entries.lock().unwrap().get(account).cloned()
    }
}

impl CredentialStore for MemoryStore {
    fn save(&self, account: &str, secret: &Secret) -> Result<()> {
        if *self.fail_save.lock().unwrap() {
            return Err(Error::CredentialStore);
        }
        self.entries
            .lock()
            .unwrap()
            .insert(account.into(), secret.expose().into());
        Ok(())
    }
    fn load(&self, account: &str) -> Result<Option<Secret>> {
        Ok(self.get(account).map(|v| secret(&v)))
    }
    fn delete(&self, account: &str) -> Result<()> {
        self.entries.lock().unwrap().remove(account);
        Ok(())
    }
}

pub fn state_dir() -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "t3annex-test-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// An RFC 3339 time `secs` from now.
pub fn in_secs(secs: u64) -> String {
    humantime::format_rfc3339(std::time::SystemTime::now() + std::time::Duration::from_secs(secs))
        .to_string()
}
