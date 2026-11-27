mod common;
use common::*;
use std::sync::{Arc, Mutex};
use t3annex::{
    annex::Annex,
    auth::{Device, Poll, TokenSource},
    Error,
};

/// A fake Annex device-token server: rotates refresh tokens, revokes on reuse of a replaced one.
#[derive(Default)]
struct Server {
    current: String,
    previous: Vec<String>,
    generation: u32,
    revoked: bool,
    access_life: u64,
}

impl Server {
    fn new(access_life: u64) -> Arc<Mutex<Self>> {
        Arc::new(Mutex::new(Server {
            current: "anx_dvr_0".into(),
            access_life,
            ..Default::default()
        }))
    }
    fn session(&mut self) -> String {
        self.generation += 1;
        let next = format!("anx_dvr_{}", self.generation);
        self.previous
            .push(std::mem::replace(&mut self.current, next));
        format!(
            r#"{{"refresh_token":"{}","access_token":"anx_dva_{}","access_expires_at":"{}"}}"#,
            self.current,
            self.generation,
            in_secs(self.access_life)
        )
    }
    fn handle(&mut self, r: &Request) -> Reply {
        match r.target.as_str() {
            "/v1/auth/device/refresh" => {
                let presented = r.json()["refresh_token"].as_str().unwrap().to_string();
                if self.previous.contains(&presented) {
                    self.revoked = true;
                }
                if self.revoked || presented != self.current {
                    return reply("401 Unauthorized", r#"{"code":"unauthenticated"}"#);
                }
                let body = format!(r#"{{"device_session":{}}}"#, self.session());
                reply("200 OK", body)
            }
            "/v1/workspaces/wsp_a/sandboxes/sbx_a" => {
                let expected = format!("Bearer anx_dva_{}", self.generation);
                if self.revoked || r.header("authorization") != Some(expected) {
                    return reply("401 Unauthorized", r#"{"code":"unauthenticated"}"#);
                }
                reply(
                    "200 OK",
                    r#"{"sandbox":{"id":"sbx_a","task":"t","provider":"p","status":"running"}}"#,
                )
            }
            _ => reply("404 Not Found", r#"{"code":"not_found"}"#),
        }
    }
}

fn stored(store: &MemoryStore, mock: &Mock) -> serde_json::Value {
    serde_json::from_str(&store.get(&format!("{}|device", mock.origin)).unwrap()).unwrap()
}

fn seed(store: &MemoryStore, mock: &Mock, refresh: &str) {
    store.entries.lock().unwrap().insert(
        format!("{}|device", mock.origin),
        format!(r#"{{"refresh_token":"{refresh}","workspace":"wsp_a","secret_groups":["sgr_a"]}}"#),
    );
}

#[tokio::test]
async fn sign_in_stores_refresh_token_and_grant_only_in_the_vault() {
    let polls = Mutex::new(0);
    let mock = Mock::start(move |r| match r.target.as_str() {
        "/v1/auth/cli/start" => {
            assert_eq!(r.json()["kind"], "device");
            let verify = format!(
                "http://{}/dashboard/cli/KQZX-7H2M",
                r.header("host").unwrap()
            );
            reply(
                "201 Created",
                format!(
                    r#"{{"cli_login":{{"device_code":"anx_dev_secret","user_code":"KQZX-7H2M","verify_url":"{verify}","expires_at":"2026-11-27T12:00:00Z","interval_seconds":2}}}}"#
                ),
            )
        }
        "/v1/auth/cli/token" => {
            assert_eq!(r.json()["device_code"], "anx_dev_secret");
            let mut n = polls.lock().unwrap();
            *n += 1;
            if *n == 1 {
                return reply("202 Accepted", r#"{"status":"pending"}"#);
            }
            reply(
                "200 OK",
                format!(
                    r#"{{"cli_login":{{"device":{{"id":"key_a","name":"Device: T3","kind":"device","secret_groups":["sgr_a"],"expires_at":"x"}},"refresh_token":"anx_dvr_1","access_token":"anx_dva_1","access_expires_at":"{}","workspace":{{"id":"wsp_a","name":"Acme"}}}}}}"#,
                    in_secs(3600)
                ),
            )
        }
        _ => reply("404 Not Found", ""),
    });
    let store = MemoryStore::default();
    let device = Device::new(mock.origin.clone(), store.clone(), state_dir()).unwrap();
    let sign_in = device.start("T3 on test").await.unwrap();
    assert_eq!(sign_in.user_code, "KQZX-7H2M");
    assert!(matches!(
        device.poll(&sign_in).await.unwrap(),
        Poll::Pending
    ));
    let Poll::Approved(grant) = device.poll(&sign_in).await.unwrap() else {
        panic!()
    };
    assert_eq!(grant.workspace, "wsp_a");
    assert_eq!(grant.secret_groups, vec!["sgr_a"]);
    let record = stored(&store, &mock);
    assert_eq!(record["refresh_token"], "anx_dvr_1");
    assert!(
        record.get("access_token").is_none(),
        "access tokens stay in memory"
    );
    // A fresh access token is used without refreshing.
    assert_eq!(device.access_token().await.unwrap().expose(), "anx_dva_1");
    assert_eq!(mock.count("/v1/auth/device/refresh"), 0);
    assert_eq!(device.grant().unwrap().unwrap(), grant);
}

#[tokio::test]
async fn sign_in_refuses_a_verify_url_off_origin() {
    let mock = Mock::start(|_| {
        reply(
            "201 Created",
            r#"{"cli_login":{"device_code":"anx_dev_x","user_code":"ABCD","verify_url":"https://evil.example/dashboard/cli/ABCD","expires_at":"x","interval_seconds":2}}"#,
        )
    });
    let device = Device::new(mock.origin.clone(), MemoryStore::default(), state_dir()).unwrap();
    assert!(matches!(device.start("T3").await, Err(Error::Response)));
}

#[tokio::test]
async fn parallel_calls_at_expiry_cause_exactly_one_refresh() {
    // Access tokens that expire within the early-refresh window force a refresh on first use.
    let server = Server::new(3600);
    let s = server.clone();
    let mock = Mock::start(move |r| s.lock().unwrap().handle(r));
    let store = MemoryStore::default();
    seed(&store, &mock, "anx_dvr_0");
    let device = Device::new(mock.origin.clone(), store.clone(), state_dir()).unwrap();
    let api = Arc::new(Annex::new(mock.origin.clone(), "wsp_a", device).unwrap());
    let calls: Vec<_> = (0..10)
        .map(|_| {
            let api = api.clone();
            tokio::spawn(async move { api.get("sbx_a").await })
        })
        .collect();
    for call in calls {
        assert_eq!(call.await.unwrap().unwrap().id, "sbx_a");
    }
    assert_eq!(mock.count("/v1/auth/device/refresh"), 1);
    assert!(!server.lock().unwrap().revoked);
    assert_eq!(stored(&store, &mock)["refresh_token"], "anx_dvr_1");
}

#[tokio::test]
async fn two_processes_sharing_the_vault_never_reuse_a_replaced_token() {
    // Short-lived access tokens make every call refresh, the worst case for reuse.
    let server = Server::new(1);
    let s = server.clone();
    let mock = Mock::start(move |r| s.lock().unwrap().handle(r));
    let store = MemoryStore::default();
    seed(&store, &mock, "anx_dvr_0");
    let dir = state_dir();
    let a = Arc::new(Device::new(mock.origin.clone(), store.clone(), &dir).unwrap());
    let b = Arc::new(Device::new(mock.origin.clone(), store.clone(), &dir).unwrap());
    let tasks: Vec<_> = (0..10)
        .map(|i| {
            let d = if i % 2 == 0 { a.clone() } else { b.clone() };
            tokio::spawn(async move { d.access_token().await.map(|_| ()) })
        })
        .collect();
    for t in tasks {
        t.await.unwrap().unwrap();
    }
    assert!(!server.lock().unwrap().revoked);
    assert_eq!(mock.count("/v1/auth/device/refresh"), 10);
}

#[tokio::test]
async fn revoked_device_clears_the_vault_and_asks_to_sign_in_again() {
    let server = Server::new(3600);
    server.lock().unwrap().revoked = true;
    let s = server.clone();
    let mock = Mock::start(move |r| s.lock().unwrap().handle(r));
    let store = MemoryStore::default();
    seed(&store, &mock, "anx_dvr_0");
    let device = Device::new(mock.origin.clone(), store.clone(), state_dir()).unwrap();
    let api = Annex::new(mock.origin.clone(), "wsp_a", device).unwrap();
    assert!(matches!(api.get("sbx_a").await, Err(Error::SignInAgain)));
    assert!(store.entries.lock().unwrap().is_empty());
}

#[tokio::test]
async fn rate_limited_refresh_waits_instead_of_signing_out() {
    let server = Server::new(3600);
    let (s, first) = (server.clone(), Mutex::new(true));
    let mock = Mock::start(move |r| {
        if std::mem::replace(&mut *first.lock().unwrap(), false) {
            return Reply {
                status: "429 Too Many Requests",
                headers: "Retry-After: 0\r\n".into(),
                body: r#"{"code":"too_many_requests"}"#.into(),
            };
        }
        s.lock().unwrap().handle(r)
    });
    let store = MemoryStore::default();
    seed(&store, &mock, "anx_dvr_0");
    let device = Device::new(mock.origin.clone(), store.clone(), state_dir()).unwrap();
    assert_eq!(device.access_token().await.unwrap().expose(), "anx_dva_1");
    assert_eq!(stored(&store, &mock)["refresh_token"], "anx_dvr_1");
}

#[tokio::test]
async fn vault_failure_after_rotation_keeps_the_new_token_in_memory() {
    let server = Server::new(1);
    let s = server.clone();
    let mock = Mock::start(move |r| s.lock().unwrap().handle(r));
    let store = MemoryStore::default();
    seed(&store, &mock, "anx_dvr_0");
    let device = Device::new(mock.origin.clone(), store.clone(), state_dir()).unwrap();
    *store.fail_save.lock().unwrap() = true;
    assert!(matches!(
        device.access_token().await,
        Err(Error::CredentialStore)
    ));
    // The vault still holds the replaced token; the next refresh must use the unsaved new one.
    *store.fail_save.lock().unwrap() = false;
    device.access_token().await.unwrap();
    assert!(!server.lock().unwrap().revoked);
    assert_eq!(stored(&store, &mock)["refresh_token"], "anx_dvr_2");
}

#[tokio::test]
async fn sign_out_forgets_the_device() {
    let mock = Mock::start(|_| reply("404 Not Found", ""));
    let store = MemoryStore::default();
    seed(&store, &mock, "anx_dvr_0");
    let device = Device::new(mock.origin.clone(), store.clone(), state_dir()).unwrap();
    assert!(device.grant().unwrap().is_some());
    device.sign_out().await.unwrap();
    assert!(device.grant().unwrap().is_none());
    assert!(matches!(
        device.access_token().await,
        Err(Error::SignInAgain)
    ));
}
