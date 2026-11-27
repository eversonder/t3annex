mod common;
use common::*;
use std::{net::TcpListener, sync::Mutex};
use t3annex::{
    annex::{Annex, CreateSandbox, RunCommand},
    auth::{StaticToken, TokenSource},
    credentials::Secret,
    Error, Origin, Result,
};

fn api(mock: &Mock) -> Annex<StaticToken> {
    Annex::new(
        mock.origin.clone(),
        "wsp_a",
        StaticToken(secret("test-credential")),
    )
    .unwrap()
}

const SANDBOX: &str =
    r#"{"sandbox":{"id":"sbx_a","task":"tsk_a","provider":"selfhost","status":"running"}}"#;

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
        assert!(Origin::new(url, true).is_err(), "{url}");
    }
    assert!(Origin::new("http://127.0.0.1:1234", false).is_err());
    assert!(Origin::new("http://[::1]:1234", true).is_ok());
    let origin = Origin::new("https://annex.example", false).unwrap();
    assert!(Annex::new(origin.clone(), "../wsp_b", StaticToken(secret("k"))).is_err());
    let api = Annex::new(origin, "wsp_a", StaticToken(secret("k"))).unwrap();
    assert!(api.credential_account("../sbx_b").is_err());
}

#[tokio::test]
async fn rejects_unsafe_sandbox_ids_and_paths_before_any_request() {
    let mock = Mock::start(|_| reply("200 OK", "{}"));
    let api = api(&mock);
    assert!(api.stop("../sbx_b").await.is_err());
    for path in ["relative", "/a/../b", "/a//b", "/a/./b", "/a\nb", ""] {
        assert!(
            api.read_secret_file("sbx_a", path).await.is_err(),
            "{path:?}"
        );
        assert!(api.delete_file("sbx_a", path).await.is_err(), "{path:?}");
    }
    assert!(api
        .run(
            "sbx_a",
            &RunCommand {
                command: "true",
                timeout_seconds: 5
            },
            61
        )
        .await
        .is_err());
    assert!(mock.requests().is_empty());
}

#[tokio::test]
async fn refuses_redirects_without_sending_credentials_to_target() {
    let target = TcpListener::bind("127.0.0.1:0").unwrap();
    target.set_nonblocking(true).unwrap();
    let location = format!(
        "Location: http://{}/stolen\r\n",
        target.local_addr().unwrap()
    );
    let mock = Mock::start(move |_| Reply {
        status: "302 Found",
        headers: location.clone(),
        body: String::new(),
    });
    let err = api(&mock).list(None, 1).await.unwrap_err();
    assert!(matches!(err, Error::Api(e) if e.status == 302));
    assert!(target.accept().is_err());
}

#[tokio::test]
async fn creates_with_idempotency_key_and_omits_unset_fields() {
    let mock = Mock::start(|_| reply("201 Created", SANDBOX));
    let input = CreateSandbox {
        template: Some("t3".into()),
        secret_groups: vec!["sgr_models".into()],
        idle_minutes: Some(60),
        ..Default::default()
    };
    let sandbox = api(&mock)
        .create(&input, "stable-request-id")
        .await
        .unwrap();
    assert_eq!(sandbox.provider, "selfhost");
    let request = &mock.requests()[0];
    assert_eq!(request.method, "POST");
    assert_eq!(request.target, "/v1/workspaces/wsp_a/sandboxes");
    assert_eq!(
        request.header("idempotency-key").unwrap(),
        "stable-request-id"
    );
    assert_eq!(
        request.header("authorization").unwrap(),
        "Bearer test-credential"
    );
    assert_eq!(
        request.json(),
        serde_json::json!({"template":"t3","secret_groups":["sgr_models"],"idle_minutes":60})
    );
}

#[tokio::test]
async fn errors_keep_code_but_never_echo_upstream_text() {
    let mock = Mock::start(|_| {
        reply(
            "409 Conflict",
            r#"{"code":"sandbox_paused","message":"Paused \u001b[31mtest-credential\nsecret"}"#,
        )
    });
    let Error::Api(e) = api(&mock).get("sbx_a").await.unwrap_err() else {
        panic!()
    };
    assert!(e.is("sandbox_paused"));
    assert_eq!(e.to_string(), "Annex returned HTTP 409 (sandbox_paused)");
    // The message is for the UI only, and is stripped of terminal controls.
    assert!(!e.message().unwrap().chars().any(char::is_control));
}

#[tokio::test]
async fn unparseable_or_hostile_codes_are_dropped() {
    let mock = Mock::start(|_| reply("403 Forbidden", r#"{"code":"x\u001b[2J","message":1}"#));
    let Error::Api(e) = api(&mock).list(None, 1).await.unwrap_err() else {
        panic!()
    };
    assert_eq!((e.status, e.code.as_deref()), (403, None));
}

#[tokio::test]
async fn validation_errors_surface_fields() {
    let mock = Mock::start(|_| {
        reply(
            "422 Unprocessable Entity",
            r#"{"code":"validation_error","message":"Fix the fields","errors":{"secret_groups":["sgr_x was not granted to this device."]}}"#,
        )
    });
    let Error::Api(e) = api(&mock)
        .create(&CreateSandbox::default(), "k")
        .await
        .unwrap_err()
    else {
        panic!()
    };
    assert!(e.is("validation_error"));
    assert_eq!(
        e.fields["secret_groups"],
        vec!["sgr_x was not granted to this device."]
    );
}

/// Hands out `first` until rejected, then `second`.
struct Rotating {
    current: Mutex<&'static str>,
    rejected: Mutex<u32>,
}

impl TokenSource for Rotating {
    async fn access_token(&self) -> Result<Secret> {
        Ok(secret(&self.current.lock().unwrap()))
    }
    async fn rejected(&self, _: &Secret) {
        *self.rejected.lock().unwrap() += 1;
        *self.current.lock().unwrap() = "second";
    }
}

#[tokio::test]
async fn unauthorized_refreshes_once_and_retries_once() {
    let mock = Mock::start(|r| match r.header("authorization").as_deref() {
        Some("Bearer second") => reply("200 OK", SANDBOX),
        _ => reply("401 Unauthorized", r#"{"code":"unauthenticated"}"#),
    });
    let tokens = Rotating {
        current: Mutex::new("first"),
        rejected: Mutex::new(0),
    };
    let api = Annex::new(mock.origin.clone(), "wsp_a", tokens).unwrap();
    assert_eq!(api.get("sbx_a").await.unwrap().id, "sbx_a");
    assert_eq!(*api.tokens().rejected.lock().unwrap(), 1);
    assert_eq!(mock.requests().len(), 2);
}

#[tokio::test]
async fn second_unauthorized_means_sign_in_again() {
    let mock = Mock::start(|_| reply("401 Unauthorized", r#"{"code":"unauthenticated"}"#));
    assert!(matches!(
        api(&mock).get("sbx_a").await,
        Err(Error::SignInAgain)
    ));
    assert_eq!(mock.requests().len(), 2);
}

#[tokio::test]
async fn rate_limit_waits_then_retries_and_is_bounded() {
    let calls = Mutex::new(0);
    let mock = Mock::start(move |_| {
        let mut n = calls.lock().unwrap();
        *n += 1;
        if *n == 1 {
            Reply {
                status: "429 Too Many Requests",
                headers: "Retry-After: 0\r\n".into(),
                body: r#"{"code":"too_many_requests"}"#.into(),
            }
        } else {
            reply("200 OK", SANDBOX)
        }
    });
    assert_eq!(api(&mock).get("sbx_a").await.unwrap().id, "sbx_a");
    assert_eq!(mock.requests().len(), 2);

    let always = Mock::start(|_| Reply {
        status: "429 Too Many Requests",
        headers: "Retry-After: 0\r\n".into(),
        body: r#"{"code":"too_many_requests"}"#.into(),
    });
    let Error::Api(e) = api(&always).get("sbx_a").await.unwrap_err() else {
        panic!()
    };
    assert_eq!(e.status, 429);
    assert_eq!(always.requests().len(), 4);
}

#[tokio::test]
async fn secret_file_download_is_bounded_and_delete_is_json() {
    let mock = Mock::start(|r| match r.method.as_str() {
        "GET" => reply("200 OK", "a".repeat(4097)),
        _ => reply("204 No Content", ""),
    });
    let api = api(&mock);
    assert!(matches!(
        api.read_secret_file("sbx_a", "/home/u/.annex-t3/session")
            .await,
        Err(Error::Response)
    ));
    api.delete_file("sbx_a", "/home/u/.annex-t3/session")
        .await
        .unwrap();
    let requests = mock.requests();
    assert_eq!(
        requests[0].target,
        "/v1/workspaces/wsp_a/sandboxes/sbx_a/files/content?path=%2Fhome%2Fu%2F.annex-t3%2Fsession"
    );
    assert_eq!(requests[1].method, "DELETE");
    assert!(!requests[1].target.contains("recursive"));
    assert!(requests[1]
        .header("content-type")
        .unwrap()
        .starts_with("application/json"));
}

#[tokio::test]
async fn lists_by_status_and_runs_with_wait() {
    let mock = Mock::start(|r| {
        if r.target.contains("/commands") {
            reply(
                "201 Created",
                r#"{"command":{"id":"cmd_a","status":"exited","exit_code":0,"output":"ok"}}"#,
            )
        } else {
            reply(
                "200 OK",
                r#"{"sandboxes":[],"meta":{"page":1,"pageCount":1,"total":0,"perPage":20}}"#,
            )
        }
    });
    let api = api(&mock);
    assert_eq!(api.list(Some("running"), 1).await.unwrap().meta.total, 0);
    let cmd = api
        .run(
            "sbx_a",
            &RunCommand {
                command: "true",
                timeout_seconds: 5,
            },
            10,
        )
        .await
        .unwrap();
    assert_eq!(
        (cmd.exit_code, cmd.output.as_deref()),
        (Some(0), Some("ok"))
    );
    let requests = mock.requests();
    assert!(requests
        .iter()
        .any(|r| r.target == "/v1/workspaces/wsp_a/sandboxes?page=1&status=running"));
    assert!(requests
        .iter()
        .any(|r| r.target == "/v1/workspaces/wsp_a/sandboxes/sbx_a/commands?wait=10"));
}

#[test]
fn keychain_identity_includes_origin_workspace_and_sandbox() {
    let a = Origin::new("https://a.example", false).unwrap();
    let b = Origin::new("https://b.example", false).unwrap();
    let a1 = Annex::new(a.clone(), "wsp_a", StaticToken(secret("k"))).unwrap();
    let a2 = Annex::new(a, "wsp_b", StaticToken(secret("k"))).unwrap();
    let b1 = Annex::new(b, "wsp_a", StaticToken(secret("k"))).unwrap();
    let id = |x: &Annex<StaticToken>, s| x.credential_account(s).unwrap();
    assert_ne!(id(&a1, "sbx_a"), id(&b1, "sbx_a"));
    assert_ne!(id(&a1, "sbx_a"), id(&a2, "sbx_a"));
    assert_ne!(id(&a1, "sbx_a"), id(&a1, "sbx_b"));
}
