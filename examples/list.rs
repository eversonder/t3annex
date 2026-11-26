//! Developer-only, read-only API smoke check. Not a desktop authentication flow.
use t3annex::{annex::Annex, credentials::Secret};

fn main() {
    if run().is_err() {
        eprintln!("Unable to list environments. Check T3ANNEX_ORIGIN, T3ANNEX_WORKSPACE, and T3ANNEX_DEV_API_KEY. No credentials were saved.");
        std::process::exit(1);
    }
}

fn run() -> Result<(), Box<dyn std::error::Error>> {
    let origin = std::env::var("T3ANNEX_ORIGIN")?;
    let workspace = std::env::var("T3ANNEX_WORKSPACE")?;
    let credential = Secret::new(std::env::var("T3ANNEX_DEV_API_KEY")?)?;
    let api = Annex::new(&origin, &workspace, credential, false)?;
    let page = api.list(1)?;
    // JSON escaping keeps terminal controls in untrusted provider strings inert.
    for sandbox in page.sandboxes {
        println!(
            "{}",
            serde_json::json!({"id": sandbox.id, "provider": sandbox.provider, "status": sandbox.status})
        );
    }
    println!(
        "Page {} of {}; {} total",
        page.meta.page, page.meta.page_count, page.meta.total
    );
    Ok(())
}
