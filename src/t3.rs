//! T3-specific provisioning inside a sandbox.
//!
//! T3 Code has no way to accept a session token generated elsewhere (no `--token-file`). Its
//! supported path is `t3 auth session issue --token-only` run where the server lives, which is
//! what the t3boat and t3agent37 reference projects do. So the sandbox mints the token into a
//! private `.annex-t3` file (never checkpointed by Annex) and the desktop reads it back once,
//! saves it to the OS store, and deletes the file.
//!
//! UNVERIFIED: the flags below come from reading T3 v0.1.13's source, not from running it.
//! `docs/t3-session-verification.md` is the plan that must pass before this is relied on.
use crate::{
    annex::{sandbox_path, Annex, RunCommand, MAX_COMMAND_WAIT},
    auth::TokenSource,
    bootstrap::{receive, Handoff, RemoteTokenFile},
    credentials::CredentialStore,
    Error, Result,
};

/// Pinned T3 release the template must install (`T3CODE_VERSION`).
pub const T3_VERSION: &str = "0.1.13";
pub const T3_PORT: u16 = 3773;
pub const HANDOFF_DIR: &str = ".annex-t3";

/// Shell run in the sandbox. Command text and output are stored in Annex Activity, so the token
/// never appears in either: it goes from T3 into a variable and then a fresh owner-only file.
/// `set -C` (noclobber) refuses to write through a pre-planted file or symlink. Prints only `$HOME`.
pub const ISSUE_SESSION: &str = r#"set -euC
umask 077
d="$HOME/.annex-t3"
if [ -L "$d" ] || { [ -e "$d" ] && [ ! -d "$d" ]; }; then exit 64; fi
mkdir -p "$d"
chmod 700 "$d"
f="$d/session"
rm -f "$f"
tok=$(t3 auth session issue --token-only --ttl 30d --label t3annex)
[ -n "$tok" ] || exit 65
printf %s "$tok" >"$f"
unset tok
printf %s "$HOME""#;

/// Mints a T3 session in the sandbox and stores it under the sandbox's credential account.
/// Retry on `SavedCleanupPending` by calling `finish_handoff`; do not mint again.
pub async fn issue_session<T: TokenSource>(
    annex: &Annex<T>,
    sandbox: &str,
    store: &impl CredentialStore,
) -> Result<Handoff> {
    let command = RunCommand {
        command: ISSUE_SESSION,
        timeout_seconds: MAX_COMMAND_WAIT,
    };
    let done = annex.run(sandbox, &command, MAX_COMMAND_WAIT).await?;
    if done.status != "exited" || done.exit_code != Some(0) {
        return Err(Error::Sandbox(
            "T3 could not issue a session in the sandbox",
        ));
    }
    let home = parse_home(done.output.as_deref().unwrap_or_default())?;
    finish_handoff(annex, sandbox, store, &session_path(&home)).await
}

/// Reads, stores and deletes the session file. Safe to repeat after a cleanup failure or crash.
pub async fn finish_handoff<T: TokenSource>(
    annex: &Annex<T>,
    sandbox: &str,
    store: &impl CredentialStore,
    path: &str,
) -> Result<Handoff> {
    let file = RemoteTokenFile {
        annex,
        sandbox,
        path,
    };
    receive(&file, store, &annex.credential_account(sandbox)?).await
}

pub fn session_path(home: &str) -> String {
    format!("{}/{HANDOFF_DIR}/session", home.trim_end_matches('/'))
}

/// Command output is untrusted: accept only a plain absolute path.
pub fn parse_home(output: &str) -> Result<String> {
    if output == "/" {
        return Ok(String::new());
    }
    sandbox_path(output).map_err(|_| Error::Sandbox("unexpected home directory"))?;
    Ok(output.to_owned())
}
