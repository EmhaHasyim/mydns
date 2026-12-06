//! Task 9 RAM probe: start mydns_core, stay alive. Usage:
//!   MYDNS_EXTRA_ROOT=path/cert.pem cargo run --release --example ram_probe -- config.toml
//! The parent measures WorkingSet of this process. No Set-Dns (no admin).
use std::path::PathBuf;
use std::time::Duration;

#[tokio::main(flavor = "current_thread")]
async fn main() {
    let path = std::env::args()
        .nth(1)
        .expect("usage: ram_probe <config.toml>");
    let cfg = mydns_core::config::load(&PathBuf::from(path)).unwrap();
    let core = mydns_core::start(cfg).await.unwrap();
    eprintln!("listening {}", core.local_addr());
    // Measurement window: parent kills us (timeout / taskkill).
    tokio::time::sleep(Duration::from_secs(300)).await;
}
