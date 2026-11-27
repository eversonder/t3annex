//! Developer smoke check: device sign-in through the browser, then list running sandboxes.
//! Read-only against Annex: it never starts compute. The refresh token goes to the OS vault.
use t3annex::{
    annex::Annex,
    auth::{Device, Poll},
    credentials::OsCredentialStore,
    Error, Origin,
};

#[tokio::main]
async fn main() {
    if let Err(e) = run().await {
        // Display never contains tokens or upstream text; show Annex's message for API errors.
        eprintln!("{e}");
        if let Error::Api(api) = &e {
            if let Some(m) = api.message() {
                eprintln!("{m}");
            }
        }
        std::process::exit(1);
    }
}

async fn run() -> Result<(), Error> {
    let origin =
        std::env::var("T3ANNEX_ORIGIN").unwrap_or_else(|_| "https://annex.eversonder.com".into());
    let origin = Origin::new(&origin, false)?;
    let state = std::env::temp_dir().join("t3annex-example");
    std::fs::create_dir_all(&state).map_err(|_| Error::Invalid("state directory"))?;
    let device = Device::new(origin.clone(), OsCredentialStore, state)?;

    let grant = match device.grant()? {
        Some(grant) => grant,
        None => {
            let sign_in = device.start("T3 companion (dev example)").await?;
            println!("Open {}", sign_in.verify_url);
            println!(
                "Approve only if the page shows the code {}",
                sign_in.user_code
            );
            loop {
                tokio::time::sleep(sign_in.interval).await;
                if let Poll::Approved(grant) = device.poll(&sign_in).await? {
                    break grant;
                }
            }
        }
    };

    let annex = Annex::new(origin, &grant.workspace, device)?;
    let key = annex.key_info().await?;
    println!("Signed in to workspace {} as {}", key.workspace.id, key.id);
    let page = annex.list(Some("running"), 1).await?;
    for sandbox in page.sandboxes {
        // JSON escaping keeps terminal controls in untrusted provider strings inert.
        println!(
            "{}",
            serde_json::json!({"id": sandbox.id, "provider": sandbox.provider, "status": sandbox.status})
        );
    }
    println!("{} running", page.meta.total);
    Ok(())
}
