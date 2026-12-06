//! MyDns Windows shell: records current DNS, points the active interface
//! at 127.0.0.1, runs the core, and on Ctrl-C shuts down + restores DNS.
//!
//! ```text
//! mydns-windows <config.toml>
//! ```
//!
//! Honest notes printed at startup:
//! - Needs administrator privileges (Set-DnsClientServerAddress).
//! - Killing the process without Ctrl-C can leave DNS pointing at
//!   127.0.0.1 — reset manually:
//!   `Set-DnsClientServerAddress -InterfaceIndex <idx> -ResetServerAddresses`
//! - Restore failure is a hard error (exit != 0), never silent success.

use std::path::Path;
use std::process::ExitCode;

use mydns_core::config;
use mydns_windows::dns;
use mydns_windows::plan::{plan_start, plan_stop, Step};

#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    match run().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("mydns-windows: {msg}");
            ExitCode::FAILURE
        }
    }
}

async fn run() -> Result<(), String> {
    let config_path = std::env::args()
        .nth(1)
        .ok_or_else(|| "usage: mydns-windows <config.toml>".to_string())?;
    let cfg = config::load(Path::new(&config_path)).map_err(|e| format!("config: {e}"))?;
    let mut cfg = Some(cfg);

    // Execute plan_start step by step (§Review Focus #4 ordering).
    let ifindex = dns::default_route_ifindex()
        .map_err(|e| format!("detect default-route interface (run as administrator): {e}"))?;
    println!("mydns: interface index {ifindex}");
    println!("mydns: NOTE this tool needs administrator privileges.");
    println!("mydns: stopping without Ctrl-C can leave DNS at 127.0.0.1; reset with:");
    println!("mydns:   Set-DnsClientServerAddress -InterfaceIndex {ifindex} -ResetServerAddresses");

    let mut old_servers: Vec<String> = Vec::new();
    let mut core: Option<mydns_core::CoreHandle> = None;

    for step in plan_start(ifindex) {
        match step {
            Step::RecordCurrentDns { iface_index } => {
                old_servers = dns::current_dns_servers(iface_index)?;
                println!("mydns: current DNS: {old_servers:?}");
            }
            Step::SetDns {
                iface_index,
                server,
            } => {
                dns::set_dns(iface_index, &server)?;
                println!("mydns: DNS -> {server} on interface {iface_index}");
            }
            Step::StartCore => {
                let c = cfg.take().expect("StartCore appears once in plan_start");
                // P0 rollback: SetDns already pointed this interface at
                // 127.0.0.1. If the core cannot start (e.g. port 53 taken),
                // restore the recorded servers NOW — returning the error
                // bare would strand the machine without working DNS.
                match mydns_core::start(c).await {
                    Ok(h) => {
                        core = Some(h);
                        let addr = core.as_ref().unwrap().local_addr();
                        println!("mydns: core listening on {addr} — Ctrl-C to stop");
                    }
                    Err(e) => {
                        let restore = dns::restore_dns(ifindex, &old_servers)
                            .map(|()| format!("DNS restored to {old_servers:?}"))
                            .unwrap_or_else(|re| {
                                format!(
                                    "DNS RESTORE FAILED ({re}); reset manually: \
                                     Set-DnsClientServerAddress -InterfaceIndex {ifindex} -ResetServerAddresses"
                                )
                            });
                        return Err(format!("start core: {e}; {restore}"));
                    }
                }
            }
            _ => unreachable!("plan_start only yields Record/Set/Start"),
        }
    }

    // Wait for Ctrl-C.
    let _ = tokio::signal::ctrl_c().await;

    // plan_stop: shutdown first, restore ALWAYS (even if shutdown errors).
    let mut restore_error: Option<String> = None;
    for step in plan_stop(ifindex, &old_servers) {
        match step {
            Step::ShutdownCore => {
                if let Some(c) = core.take() {
                    c.shutdown().await;
                }
            }
            Step::RestoreDns {
                iface_index,
                servers,
            } => {
                if let Err(e) = dns::restore_dns(iface_index, &servers) {
                    restore_error = Some(e);
                }
            }
            _ => unreachable!("plan_stop only yields Shutdown/Restore"),
        }
    }

    match restore_error {
        Some(e) => Err(format!(
            "FAILED to restore DNS on interface {ifindex}: {e}. \
             Reset manually: Set-DnsClientServerAddress -InterfaceIndex {ifindex} -ResetServerAddresses"
        )),
        None => {
            println!("mydns: DNS restored: {old_servers:?}");
            Ok(())
        }
    }
}
