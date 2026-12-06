//! MyDns Windows shell: ratatui TUI (control + observe) over the DNS
//! swap. The TUI opens STOPPED; pressing S runs the same ordered plan
//! as the old CLI (record DNS -> point iface at 127.0.0.1 -> start
//! core, rollback on failure; stop restores DNS unconditionally).
//!
//! ```text
//! mydns <config.toml>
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

use std::os::windows::ffi::OsStrExt;

fn is_elevated() -> bool {
    #[link(name = "shell32")]
    unsafe extern "system" {
        fn IsUserAnAdmin() -> i32;
    }
    unsafe { IsUserAnAdmin() != 0 }
}

fn elevate_if_needed() {
    if is_elevated() {
        return;
    }
    // Relaunch elevated via UAC ("runas"). Build a quoted command line
    // from argv[1..]; the elevated copy re-enters main() with the same
    // args and passes is_elevated(), so no loop guard is needed.
    let mut cmdline: Vec<u16> = Vec::new();
    for arg in std::env::args_os().skip(1) {
        cmdline.push(0x22); // "
        cmdline.extend(arg.as_os_str().encode_wide());
        cmdline.push(0x22); // "
        cmdline.push(0x20); // space
    }
    cmdline.push(0);
    let exe: Vec<u16> = match std::env::current_exe() {
        Ok(p) => p
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect(),
        Err(_) => Vec::new(),
    };
    let verb: Vec<u16> = "runas".encode_utf16().chain(std::iter::once(0)).collect();
    #[link(name = "shell32")]
    unsafe extern "system" {
        fn ShellExecuteW(
            hwnd: *mut std::ffi::c_void,
            op: *const u16,
            file: *const u16,
            params: *const u16,
            dir: *const u16,
            show: i32,
        ) -> isize;
    }
    let r = unsafe {
        ShellExecuteW(
            std::ptr::null_mut(),
            verb.as_ptr(),
            exe.as_ptr(),
            cmdline.as_ptr(),
            std::ptr::null(),
            1, // SW_SHOWNORMAL
        )
    };
    if r > 32 {
        std::process::exit(0); // elevated copy takes over
    }
    eprintln!("mydns: administrator rights are required, and elevation was cancelled/failed.");
    eprintln!("mydns: run PowerShell/cmd as Administrator, then: mydns <config.toml>");
    std::process::exit(1);
}

fn main() -> ExitCode {
    let config_path = match std::env::args().nth(1) {
        Some(p) => p,
        None => {
            eprintln!("usage: mydns <config.toml>");
            return ExitCode::FAILURE;
        }
    };

    elevate_if_needed();

    // Core log sink -> TUI ring buffer. Registered before anything
    // else logs (incl. MYDNS_EXTRA_ROOT at first start) so no line is
    // lost; stderr keeps receiving the same lines (core v1 behavior).
    let ring = mydns_windows::tui::new_log_ring();
    {
        let ring2 = ring.clone();
        mydns_core::set_log_sink(move |line| push_log(&ring2, stamped(line)));
    }
    push_log(
        &ring,
        "mydns: NOTE this tool needs administrator privileges.".into(),
    );
    push_log(
        &ring,
        "mydns: press S to start; stopping without Q can leave DNS at 127.0.0.1 (see header)"
            .into(),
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

    // Effective DNS list for the panel: mydns-dns.txt if it exists
    // and is non-empty, else the TOML [[upstreams]] (serialized).
    // First Add/Remove seeds the WHOLE effective list into the file
    // (spec #2) so TOML entries are never silently lost.
    let initial_rows = effective_rows(&config_path);
    let rows_broken = match &initial_rows {
        Ok(rows) => {
            push_log(&ring, format!("mydns: {} upstream(s) loaded", rows.len()));
            false
        }
        Err(e) => {
            push_log(&ring, format!("mydns: dns list: {e}"));
            true
        }
    };

    let ui: SharedUi = Arc::new(Mutex::new(Default::default()));
    {
        let mut u = ui.lock().unwrap();
        u.rows = initial_rows.unwrap_or_default();
        // ponytail: rows empty because the load FAILED (not because
        // the list is empty) — Add/Remove must refuse to persist
        // (would seed the file with a truncated list, spec #2).
        u.rows_broken = rows_broken;
    }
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
        let dns_path = mydns_core::config::dns_list_path(Path::new(&config_path));

        loop {
            match rx.recv_timeout(Duration::from_millis(250)) {
                Ok(Cmd::Start) => {
                    if core.is_none() {
                        ui.lock().unwrap().starting = true;
                        match start_sequence(&rt, &config_path, &ring, &mut iface_cache) {
                            Ok((handle, iface, old_servers, started_rows)) => {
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
                                    u.starting = false;
                                    u.pending_restart = false;
                                    u.iface = Some(iface);
                                    u.rows = started_rows;
                                    u.rows_broken = false;
                                    u.stats = handle.pool_stats();
                                    u.final_restore_error = None;
                                }
                                session = Some((iface, old_servers));
                                core = Some(handle);
                            }
                            Err(e) => {
                                ui.lock().unwrap().starting = false;
                                push_log(&ring, format!("mydns: start failed: {e}"));
                            }
                        }
                    }
                }
                Ok(Cmd::Add(cfg)) => {
                    let mut u = ui.lock().unwrap();
                    if u.rows_broken {
                        drop(u);
                        push_log(
                            &ring,
                            "mydns: add refused — dns list failed to load at startup (fix config/file, restart)".into(),
                        );
                    } else if u
                        .rows
                        .iter()
                        .any(|r| mydns_core::upstream::same_upstream(r, &cfg))
                    {
                        drop(u);
                        push_log(&ring, "mydns: add: sudah ada (duplicate)".into());
                    } else {
                        u.rows.push(cfg);
                        let snapshot: Vec<_> = u
                            .rows
                            .iter()
                            .map(mydns_core::upstream::clone_upstream)
                            .collect();
                        let was_pending = u.pending_restart;
                        if core.is_some() {
                            u.pending_restart = true;
                        }
                        drop(u);
                        if let Err(e) = mydns_core::config::write_dns_list(&dns_path, &snapshot) {
                            // Roll back: UI must never show a list
                            // that is not on disk (next Start reloads
                            // disk and the edit would silently vanish).
                            let mut u = ui.lock().unwrap();
                            u.rows.pop();
                            u.pending_restart = was_pending;
                            drop(u);
                            push_log(&ring, format!("mydns: FAILED to save mydns-dns.txt: {e} — change rolled back"));
                        } else {
                            push_log(&ring, format!("mydns: saved {} upstream(s) to mydns-dns.txt", snapshot.len()));
                        }
                    }
                }
                Ok(Cmd::Remove(idx)) => {
                    let mut u = ui.lock().unwrap();
                    if u.rows_broken {
                        drop(u);
                        push_log(
                            &ring,
                            "mydns: remove refused — dns list failed to load at startup (fix config/file, restart)".into(),
                        );
                    } else if idx < u.rows.len() {
                        let removed = u.rows.remove(idx);
                        let snapshot: Vec<_> = u
                            .rows
                            .iter()
                            .map(mydns_core::upstream::clone_upstream)
                            .collect();
                        let was_pending = u.pending_restart;
                        if core.is_some() {
                            u.pending_restart = true;
                        }
                        drop(u);
                        push_log(
                            &ring,
                            format!(
                                "mydns: removed {}",
                                mydns_core::upstream::dns_url_for(&removed)
                            ),
                        );
                        if let Err(e) = mydns_core::config::write_dns_list(&dns_path, &snapshot) {
                            let mut u = ui.lock().unwrap();
                            u.rows.insert(idx, removed);
                            u.pending_restart = was_pending;
                            drop(u);
                            push_log(&ring, format!("mydns: FAILED to save mydns-dns.txt: {e} — change rolled back"));
                        } else {
                            push_log(&ring, format!("mydns: saved {} upstream(s) to mydns-dns.txt", snapshot.len()));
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
) -> Result<(CoreHandle, u32, Vec<String>, Vec<mydns_core::upstream::UpstreamCfg>), String> {
    let mut cfg =
        mydns_core::config::load(Path::new(config_path)).map_err(|e| format!("config: {e}"))?;
    // mydns-dns.txt, if present and non-empty, replaces the TOML
    // upstream list entirely (spec §2). Missing/empty = TOML as-is.
    // A bad line fails the Start loud (line number) — no silent TOML
    // fallback. `cfg` is re-wrapped in Option for the Take idiom below.
    let list_path = mydns_core::config::dns_list_path(Path::new(config_path));
    let file_rows =
        mydns_core::config::load_dns_list(&list_path).map_err(|e| format!("dns list: {e}"))?;
    if !file_rows.is_empty() {
        push_log(
            ring,
            format!("mydns: {} upstream(s) from mydns-dns.txt", file_rows.len()),
        );
        cfg.upstreams = file_rows;
    }
    let mut cfg = Some(cfg);
    // Snapshot of the exact list handed to the pool (after the
    // file override above) — returned so the UI panel resyncs to
    // the pool that actually started, never to a stale list joined
    // by index onto wrong rows (reviewer Important).
    let started_rows: Vec<_> = cfg
        .as_ref()
        .expect("cfg present")
        .upstreams
        .iter()
        .map(mydns_core::upstream::clone_upstream)
        .collect();

    let ifindex = match iface_cache {
        Some(i) => *i,
        None => {
            let i = dns::default_route_ifindex().map_err(|e| {
                format!("detect default-route interface (run as administrator): {e}")
            })?;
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
            Step::SetDns {
                iface_index,
                server,
            } => {
                dns::set_dns(iface_index, &server)?;
                push_log(
                    ring,
                    format!("mydns: DNS -> {server} on interface {iface_index}"),
                );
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
    Ok((handle.expect("StartCore ran"), ifindex, old_servers, started_rows))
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
                Step::RestoreDns {
                    iface_index,
                    servers,
                } => match dns::restore_dns(iface_index, &servers) {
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

/// Effective rows shown in the panel: `mydns-dns.txt` when it
/// exists and parses non-empty, else TOML `[[upstreams]]`.
fn effective_rows(config_path: &str) -> Result<Vec<mydns_core::upstream::UpstreamCfg>, String> {
    let list_path = mydns_core::config::dns_list_path(Path::new(config_path));
    let file_rows =
        mydns_core::config::load_dns_list(&list_path).map_err(|e| format!("dns list: {e}"))?;
    if !file_rows.is_empty() {
        return Ok(file_rows);
    }
    let cfg =
        mydns_core::config::load(Path::new(config_path)).map_err(|e| format!("config: {e}"))?;
    Ok(cfg.upstreams)
}


/// `HH:MM:SS ` prefix for NEW sink lines only (ring lines from
/// `push_log` elsewhere stay unstamped — spec §3, timestamps only
/// on new incoming lines). ponytail: local-time via the Windows
/// clock is overkill here; the sink stamps with UTC clock time.
/// Upgrade path: chrono Local if users need local time.
fn stamped(line: String) -> String {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() % 86_400)
        .unwrap_or(0);
    format!(
        "{:02}:{:02}:{:02} {line}",
        secs / 3600,
        (secs % 3600) / 60,
        secs % 60
    )
}
