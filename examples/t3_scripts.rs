//! Writes the exact shell scripts the companion runs in a sandbox, for scripts/verify-t3-stage0.sh.
//! Usage: cargo run --example t3_scripts -- <dir>
use std::{env, fs, path::PathBuf};

fn main() -> std::io::Result<()> {
    let dir = PathBuf::from(env::args().nth(1).expect("usage: t3_scripts <dir>"));
    fs::write(dir.join("issue_session.sh"), t3annex::t3::ISSUE_SESSION)?;
    fs::write(dir.join("start_server.sh"), t3annex::t3::START_SERVER)?;
    Ok(())
}
