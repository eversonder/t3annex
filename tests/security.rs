use std::{
    cell::RefCell,
    io::{Read, Write},
    net::TcpListener,
    thread,
};
use t3annex::{
    annex::{Annex, CreateSandbox},
    bootstrap::{receive, Handoff, TokenFile},
    credentials::{CredentialStore, Secret},
    Error, Result,
};

fn secret() -> Secret {
    Secret::new("test-credential".into()).unwrap()
}

fn server(status: &str, headers: &str, body: &str) -> (String, thread::JoinHandle<String>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let response = format!(
        "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n{headers}\r\n{body}",
        body.len()
    );
    let task = thread::spawn(move || {
        let (mut socket, _) = listener.accept().unwrap();
        socket
            .set_read_timeout(Some(std::time::Duration::from_secs(5)))
            .unwrap();
        let mut request = Vec::new();
        let mut byte = [0];
        while !request.ends_with(b"\r\n\r\n") {
            socket.read_exact(&mut byte).unwrap();
            request.push(byte[0]);
        }
        let head = String::from_utf8(request.clone()).unwrap();
        let len: usize = head
            .lines()
            .find_map(|line| {
                line.to_lowercase()
                    .strip_prefix("content-length: ")
                    .map(|s| s.parse().unwrap())
            })
            .unwrap_or(0);
        let mut body = vec![0; len];
        socket.read_exact(&mut body).unwrap();
        request.extend(body);
        socket.write_all(response.as_bytes()).unwrap();
        String::from_utf8(request).unwrap()
    });
    (url, task)
}

#[test]
fn rejects_unsafe_origins_and_resource_paths() {
    for url in [
        "http://annex.example",
        "http://localhost:1234",
        "https://user:password@annex.example",
        "https://annex.example/subpath",
        "https://annex.example/?token=x",
        "https://annex.example/#x",
    ] {
        assert!(Annex::new(url, "wsp_a", secret(), true).is_err());
    }
    assert!(Annex::new("http://127.0.0.1:1234", "wsp_a", secret(), false).is_err());
    assert!(Annex::new("https://annex.example", "../wsp_b", secret(), false).is_err());
    let api = Annex::new("https://annex.example", "wsp_a", secret(), false).unwrap();
    assert!(api.stop("../sbx_b").is_err());
}

#[test]
fn refuses_redirects_without_sending_credentials_to_target() {
    let target = TcpListener::bind("127.0.0.1:0").unwrap();
    target.set_nonblocking(true).unwrap();
    let headers = format!(
        "Location: http://{}/stolen\r\n",
        target.local_addr().unwrap()
    );
    let (url, request) = server("302 Found", &headers, "");
    let api = Annex::new(&url, "wsp_a", secret(), true).unwrap();
    assert!(matches!(api.list(1), Err(Error::Http(302))));
    assert!(target.accept().is_err());
    request.join().unwrap();
}

#[test]
fn creates_through_annex_with_explicit_idempotency_and_secret_groups() {
    let (url, request) = server(
        "201 Created",
        "",
        r#"{"sandbox":{"id":"sbx_a","task":"tsk_a","provider":"selfhost","status":"running"}}"#,
    );
    let api = Annex::new(&url, "wsp_a", secret(), true).unwrap();
    let input = CreateSandbox {
        route: "cheapest".into(),
        vcpu: 2,
        memory_gib: 4,
        secret_groups: vec!["models".into()],
        task: Some("tsk_a".into()),
    };
    assert_eq!(
        api.create(&input, "stable-request-id").unwrap().provider,
        "selfhost"
    );
    let request = request.join().unwrap();
    assert!(request.starts_with("POST /v1/workspaces/wsp_a/sandboxes "));
    assert!(request
        .to_lowercase()
        .contains("idempotency-key: stable-request-id"));
    let body: serde_json::Value =
        serde_json::from_str(request.split("\r\n\r\n").nth(1).unwrap()).unwrap();
    assert_eq!(body["secret_groups"][0], "models");
    assert_eq!(body["task"], "tsk_a");
}

#[test]
fn server_errors_never_echo_secrets() {
    let (url, request) = server("403 Forbidden", "", "test-credential secret-private-file");
    let api = Annex::new(&url, "wsp_a", secret(), true).unwrap();
    let error = api.list(1).unwrap_err().to_string();
    assert_eq!(error, "Annex returned HTTP 403");
    request.join().unwrap();
}

#[test]
fn token_download_is_bounded_and_uses_file_api() {
    let (url, request) = server("200 OK", "", &"a".repeat(4097));
    let api = Annex::new(&url, "wsp_a", secret(), true).unwrap();
    assert!(matches!(
        api.read_token("sbx_a", "/private/token"),
        Err(Error::Response)
    ));
    assert!(request.join().unwrap().starts_with(
        "GET /v1/workspaces/wsp_a/sandboxes/sbx_a/files/content?path=%2Fprivate%2Ftoken "
    ));
}

#[test]
fn keychain_identity_includes_origin_workspace_and_sandbox() {
    let a = Annex::new("https://a.example", "wsp_a", secret(), false).unwrap();
    let b = Annex::new("https://b.example", "wsp_a", secret(), false).unwrap();
    assert_ne!(
        a.credential_account("sbx_a").unwrap(),
        b.credential_account("sbx_a").unwrap()
    );
    assert_ne!(
        a.credential_account("sbx_a").unwrap(),
        a.credential_account("sbx_b").unwrap()
    );
}

struct Fixture {
    events: RefCell<Vec<&'static str>>,
    fail_read: bool,
    fail_save: bool,
    fail_remove: bool,
}
impl TokenFile for Fixture {
    fn read(&self) -> Result<Secret> {
        self.events.borrow_mut().push("read");
        if self.fail_read {
            Err(Error::Transport)
        } else {
            Ok(secret())
        }
    }
    fn remove(&self) -> Result<()> {
        self.events.borrow_mut().push("remove");
        if self.fail_remove {
            Err(Error::Transport)
        } else {
            Ok(())
        }
    }
}
impl CredentialStore for Fixture {
    fn save(&self, _: &str, _: &Secret) -> Result<()> {
        self.events.borrow_mut().push("save");
        if self.fail_save {
            Err(Error::CredentialStore)
        } else {
            Ok(())
        }
    }
    fn load(&self, _: &str) -> Result<Secret> {
        unreachable!()
    }
}

#[test]
fn handoff_preserves_recovery_on_network_and_keychain_failures() {
    for (read, save, remove, expected) in [
        (true, false, false, vec!["read"]),
        (false, true, false, vec!["read", "save"]),
        (false, false, true, vec!["read", "save", "remove"]),
        (false, false, false, vec!["read", "save", "remove"]),
    ] {
        let fixture = Fixture {
            events: RefCell::new(vec![]),
            fail_read: read,
            fail_save: save,
            fail_remove: remove,
        };
        let result = receive(&fixture, &fixture, "sandbox-credential");
        if read || save {
            assert!(result.is_err());
        } else {
            assert_eq!(
                result.unwrap(),
                if remove {
                    Handoff::SavedCleanupPending
                } else {
                    Handoff::SavedAndRemoved
                }
            );
        }
        assert_eq!(*fixture.events.borrow(), expected);
    }
}
