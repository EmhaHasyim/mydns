//! MyDns Windows shell: ratatui TUI (control + observe) over the DNS
//! swap. The TUI opens STOPPED; pressing S runs the same ordered plan
//! as the old CLI (record DNS -> point iface at 127.0.0.1 -> start
//! core, rollback on failure; stop restores DNS unconditionally).
//!
//! ```text
//! mydns-windows <config.toml>
//! ```
//!
//! Honest notes:
//! - Needs administrator privileges (Set-DnsClientServerAddress).
//! - Killing the process without Q can leave DNS pointing at
//!   127.0.0.1 — reset manually:
//!   `Set-DnsClientServerAddress -InterfaceIndex <idx> -ResetServerAddresses`
//! - Restore failure is a hard error (exit != 0), never silent success.

use std::path::Path;
use std::process::ExitCode;
use std::sync::{mpsc, Arc, Mutex};
use std::time::Duration;

use mydns_core::CoreHandle;
use mydns_windows::dns;
use mydns_windows::plan::{plan_start, plan_stop, Step};
use mydns_windows::tui::{push_log, Cmd, LogRing, SharedUi};

fn main() -> ExitCode {
    let config_path = match std::env::args().nth(1) {
        Some(p) => p,
        None => {
            eprintln!("usage: mydns-windows <config.toml>");
            return ExitCode::FAILURE;
        }
    };

    // Core log sink -> TUI ring buffer. Registered before anything
    // else logs (incl. MYDNS_EXTRA_ROOT at first start) so no line is
    // lost; stderr keeps receiving the same lines (core v1 behavior).
    let ring = mydns_windows::tui::new_log_ring();
    {
        let ring2 = ring.clone();
        mydns_core::set_log_sink(move |line| push_log(&ring2, line));
    }
    push_log(
        &ring,
        "mydns: NOTE this tool needs administrator privileges.".into(),
    );
    push_log(
        &ring,
        "mydns: press S to start; stopping without Q can leave DNS at 127.0.0.1 (see header)".into(),
    );

    // Pre-load only for the header bind address; every Start reloads
    // fresh (start() consumes Config; edits between runs must apply).
    let bind = match mydns_core::config::load(Path::new(&config_path)) {
        Ok(c) => c.bind_addr.to_string(),
        Err(e) => {
            push_log(&ring, format!("mydns: config: {e}"));
            "127.0.0.1:53 (config error, see Log)".into()
        }
    };

    let ui: SharedUi = Arc::new(Mutex::new(Default::default()));
    let (tx, rx) = mpsc::channel::<Cmd>();
    let core_thread = spawn_core_thread(config_path, rx, ui.clone(), ring.clone());

    match mydns_windows::tui::run(bind, tx.clone(), ui.clone(), ring.clone()) {
        Err(e) => {
            let _ = tx.send(Cmd::Quit);
            let _ = core_thread.join();
            eprintln!("mydns-windows: {e}");
            ExitCode::FAILURE
        }
        Ok(()) => {
            let _ = core_thread.join();
            let final_err = ui.lock().unwrap().final_restore_error.clone();
            match final_err {
                Some(e) => {
                    eprintln!("mydns-windows: {e}");
                    ExitCode::FAILURE
                }
                None => ExitCode::SUCCESS,
            }
        }
    }
}

fn spawn_core_thread(
    config_path: String,
    rx: mpsc::Receiver<Cmd>,
    ui: SharedUi,
    ring: LogRing,
) -> std::thread::JoinHandle<()> {
    std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .expect("build tokio runtime");
        let mut core: Option<CoreHandle> = None;
        let mut session: Option<(u32, Vec<String>)> = None; // (iface, old DNS)
        let mut iface_cache: Option<u32> = None;

        loop {
            match rx.recv_timeout(Duration::from_millis(250)) {
                Ok(Cmd::Start) => {
                    if core.is_none() {
                        match start_sequence(&rt, &config_path, &ring, &mut iface_cache) {
                            Ok((handle, iface, old_servers)) => {
                                push_log(
                                    &ring,
                                    format!(
                                        "mydns: core listening on {} - press S to stop",
                                        handle.local_addr()
                                    ),
                                );
                                {
                                    let mut u = ui.lock().unwrap();
                                    u.running = true;
                                    u.iface = Some(iface);
                                    u.stats = handle.pool_stats();
                                    u.final_restore_error = None;
                                }
                                session = Some((iface, old_servers));
                                core = Some(handle);
                            }
                            Err(e) => push_log(&ring, format!("mydns: start failed: {e}")),
                        }
                    }
                }
                Ok(Cmd::Stop) => {
                    if core.is_some() {
                        stop_sequence(&rt, &mut core, &session, &ring, &ui);
                        session = None;
                    }
                }
                Ok(Cmd::Quit) => {
                    if core.is_some() {
                        stop_sequence(&rt, &mut core, &session, &ring, &ui);
                    }
                    break;
                }
                Err(mpsc::RecvTimeoutError::Timeout) => {
                    if let Some(h) = &core {
                        let stats = h.pool_stats();
                        ui.lock().unwrap().stats = stats;
                    }
                }
                Err(mpsc::RecvTimeoutError::Disconnected) => {
                    if core.is_some() {
                        stop_sequence(&rt, &mut core, &session, &ring, &ui);
                    }
                    break;
                }
            }
        }
    })
}

/// Ordered start, exactly the old CLI plan: load config -> detect
/// iface (lazily, cached) -> record DNS -> set DNS -> start core.
/// SetDns failure propagates bare (nothing was changed); StartCore
/// failure rolls DNS back immediately. On Err, caller stays STOPPED.
fn start_sequence(
    rt: &tokio::runtime::Runtime,
    config_path: &str,
    ring: &LogRing,
    iface_cache: &mut Option<u32>,
) -> Result<(CoreHandle, u32, Vec<String>), String> {
    let cfg = mydns_core::config::load(Path::new(config_path))
        .map_err(|e| format!("config: {e}"))?;
    let mut cfg = Some(cfg);

    let ifindex = match iface_cache {
        Some(i) => *i,
        None => {
            let i = dns::default_route_ifindex()
                .map_err(|e| format!("detect default-route interface (run as administrator): {e}"))?;
            push_log(ring, format!("mydns: interface index {i}"));
            *iface_cache = Some(i);
            i
        }
    };

    let mut old_servers: Vec<String> = Vec::new();
    let mut handle: Option<CoreHandle> = None;
    for step in plan_start(ifindex) {
        match step {
            Step::RecordCurrentDns { iface_index } => {
                old_servers = dns::current_dns_servers(iface_index)?;
                push_log(ring, format!("mydns: current DNS: {old_servers:?}"));
            }
            Step::SetDns { iface_index, server } => {
                dns::set_dns(iface_index, &server)?;
                push_log(ring, format!("mydns: DNS -> {server} on interface {iface_index}"));
            }
            Step::StartCore => {
                let c = cfg.take().expect("StartCore appears once in plan_start");
                match rt.block_on(mydns_core::start(c)) {
                    Ok(h) => handle = Some(h),
                    Err(e) => {
                        // P0 rollback: DNS already points at localhost;
                        // restore NOW or the machine has no working DNS.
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
    Ok((handle.expect("StartCore ran"), ifindex, old_servers))
}

/// Ordered stop: core shutdown first, DNS restore ALWAYS (even if
/// shutdown errored). Restore failure is logged loudly and recorded
/// in UiState so main exits nonzero after quit.
fn stop_sequence(
    rt: &tokio::runtime::Runtime,
    core: &mut Option<CoreHandle>,
    session: &Option<(u32, Vec<String>)>,
    ring: &LogRing,
    ui: &SharedUi,
) {
    let mut restore_error: Option<String> = None;
    if let Some((ifindex, old_servers)) = session {
        for step in plan_stop(*ifindex, old_servers) {
            match step {
                Step::ShutdownCore => {
                    if let Some(h) = core.take() {
                        rt.block_on(h.shutdown());
                    }
                }
                Step::RestoreDns { iface_index, servers } => match dns::restore_dns(iface_index, &servers) {
                    Ok(()) => push_log(ring, format!("mydns: DNS restored: {servers:?}")),
                    Err(e) => restore_error = Some(e),
                },
                _ => unreachable!("plan_stop only yields Shutdown/Restore"),
            }
        }
    } else if let Some(h) = core.take() {
        rt.block_on(h.shutdown());
    }

    {
        let mut u = ui.lock().unwrap();
        u.running = false;
        u.stats.clear();
        if let Some(e) = &restore_error {
            let ifindex = session.as_ref().map(|(i, _)| *i).unwrap_or(0);
            u.final_restore_error = Some(format!(
                "FAILED to restore DNS on interface {ifindex}: {e}. \
                 Reset manually: Set-DnsClientServerAddress -InterfaceIndex {ifindex} -ResetServerAddresses"
            ));
        }
    }
    if let Some(e) = &restore_error {
        push_log(ring, format!("mydns: DNS RESTORE FAILED: {e}"));
    }
}
