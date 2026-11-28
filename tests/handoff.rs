mod common;
use common::*;
use std::sync::Mutex;
use t3annex::{
    annex::Annex,
    auth::StaticToken,
    bootstrap::{receive, Handoff, TokenFile},
    credentials::{CredentialStore, Secret},
    t3, Error, Result,
};

struct Fixture {
    events: Mutex<Vec<&'static str>>,
    fail_read: bool,
    fail_save: bool,
    fail_remove: bool,
}
impl TokenFile for Fixture {
    async fn read(&self) -> Result<Secret> {
        self.events.lock().unwrap().push("read");
        if self.fail_read {
            Err(Error::Transport)
        } else {
            Ok(secret("t3-session"))
        }
    }
    async fn remove(&self) -> Result<()> {
        self.events.lock().unwrap().push("remove");
        if self.fail_remove {
            Err(Error::Transport)
        } else {
            Ok(())
        }
    }
}
impl CredentialStore for Fixture {
    fn save(&self, _: &str, _: &Secret) -> Result<()> {
        self.events.lock().unwrap().push("save");
        if self.fail_save {
            Err(Error::CredentialStore)
        } else {
            Ok(())
        }
    }
    fn load(&self, _: &str) -> Result<Option<Secret>> {
        unreachable!()
    }
    fn delete(&self, _: &str) -> Result<()> {
        unreachable!()
    }
}

#[tokio::test]
async fn handoff_preserves_recovery_on_network_and_keychain_failures() {
    for (read, save, remove, expected) in [
        (true, false, false, vec!["read"]),
        (false, true, false, vec!["read", "save"]),
        (false, false, true, vec!["read", "save", "remove"]),
        (false, false, false, vec!["read", "save", "remove"]),
    ] {
        let fixture = Fixture {
            events: Mutex::new(vec![]),
            fail_read: read,
            fail_save: save,
            fail_remove: remove,
        };
        let result = receive(&fixture, &fixture, "sandbox-credential").await;
        if read || save {
            assert!(result.is_err());
        } else {
            let want = if remove {
                Handoff::SavedCleanupPending
            } else {
                Handoff::SavedAndRemoved
            };
            assert_eq!(result.unwrap(), want);
        }
        assert_eq!(*fixture.events.lock().unwrap(), expected);
    }
}

#[test]
fn home_from_command_output_is_validated() {
    assert_eq!(t3::parse_home("/home/agent").unwrap(), "/home/agent");
    assert_eq!(
        t3::session_path(&t3::parse_home("/").unwrap()),
        "/.annex-t3/session"
    );
    for bad in [
        "",
        "home",
        "/home/../etc",
        "/home/a\n/b",
        "/home/a\u{1b}[2J",
    ] {
        assert!(t3::parse_home(bad).is_err(), "{bad:?}");
    }
    assert_eq!(
        t3::session_path("/home/agent/"),
        "/home/agent/.annex-t3/session"
    );
}

#[test]
fn issue_command_never_carries_or_prints_the_token() {
    let c = t3::ISSUE_SESSION;
    assert!(c.contains("--token-only"));
    assert!(c.starts_with("set -euC"), "noclobber guards the file write");
    assert!(c.contains("umask 077"));
    // The only thing printed is $HOME.
    assert_eq!(c.matches("printf").count(), 2);
    assert!(c.trim_end().ends_with(r#"printf %s "$HOME""#));
}

#[tokio::test]
async fn issue_session_mints_in_sandbox_then_stores_and_deletes() {
    let mock = Mock::start(
        |r| match (r.method.as_str(), r.target.split('?').next().unwrap()) {
            ("POST", "/v1/workspaces/wsp_a/sandboxes/sbx_a/commands") => reply(
                "201 Created",
                r#"{"command":{"id":"cmd_a","status":"exited","exit_code":0,"output":"/home/agent"}}"#,
            ),
            ("GET", "/v1/workspaces/wsp_a/sandboxes/sbx_a/files/content") => {
                reply("200 OK", "t3-session-value")
            }
            ("DELETE", "/v1/workspaces/wsp_a/sandboxes/sbx_a/files") => reply("204 No Content", ""),
            _ => reply("404 Not Found", ""),
        },
    );
    let api = Annex::new(mock.origin.clone(), "wsp_a", StaticToken(secret("k"))).unwrap();
    let store = MemoryStore::default();
    assert_eq!(
        t3::issue_session(&api, "sbx_a", &store).await.unwrap(),
        Handoff::SavedAndRemoved
    );
    let account = api.credential_account("sbx_a").unwrap();
    assert_eq!(store.get(&account).unwrap(), "t3-session-value");
    let requests = mock.requests();
    assert_eq!(requests[0].json()["command"], t3::ISSUE_SESSION);
    let path = "path=%2Fhome%2Fagent%2F.annex-t3%2Fsession";
    assert!(requests[1].target.ends_with(path));
    assert!(requests[2].target.ends_with(path));
}

#[tokio::test]
async fn failed_issue_reads_nothing() {
    let mock = Mock::start(|_| {
        reply(
            "201 Created",
            r#"{"command":{"id":"cmd_a","status":"exited","exit_code":127,"output":"t3: not found"}}"#,
        )
    });
    let api = Annex::new(mock.origin.clone(), "wsp_a", StaticToken(secret("k"))).unwrap();
    assert!(matches!(
        t3::issue_session(&api, "sbx_a", &MemoryStore::default()).await,
        Err(Error::Sandbox(_))
    ));
    assert_eq!(mock.requests().len(), 1);
}

#[test]
fn both_scripts_keep_t3_signing_keys_out_of_checkpoints() {
    // Annex checkpoints everything outside `.annex*`; T3's keys must live there (stage 1.4).
    for c in [t3::ISSUE_SESSION, t3::START_SERVER] {
        assert!(c.contains(r#"ln -s "$d/t3-secrets" "$u/secrets""#));
        let refuse = c.find("exit 64").expect("refuses a planted .annex-t3");
        assert!(
            refuse < c.find("mkdir").unwrap(),
            "checks before creating anything"
        );
    }
    assert!(
        t3::START_SERVER.find("t3-secrets").unwrap()
            < t3::START_SERVER.find("t3 serve --host").unwrap()
    );
}
