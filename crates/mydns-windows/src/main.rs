//! MyDns Windows shell: ratatui TUI (control + observe) over the DNS
//! swap. The TUI opens STOPPED; pressing S runs the ordered start plan
//! (record DNS -> point iface at 127.0.0.1 -> start core, rollback on
//! failure; stop restores DNS unconditionally).
//!
//! ```text
//! mydns [config.toml]
//! ```
//!
//! When launched without arguments (e.g. double-clicking `mydns.exe`),
//! looks for `config.toml` in the working directory or next to the
//! executable, creating a safe default config if none exists yet.

use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::{mpsc, Arc, Mutex};
use std::time::Duration;

use mydns_core::upstream::UpstreamCfg;
use mydns_core::CoreHandle;
use mydns_windows::dns;
use mydns_windows::plan::{plan_start, plan_stop, Step};
use mydns_windows::tui::{lock_ui, push_log, Cmd, LogRing, SharedUi};
use mydns_windows::tunnel::{self, TunnelHandle};

use std::os::windows::ffi::OsStrExt;

const DEFAULT_CONFIG: &str = r#"# MyDns default configuration (auto-created on first launch).
# Edit freely; mydns-dns.txt takes priority for upstream lists edited in the UI.

[[upstreams]]
protocol = "doh"
host = "1.1.1.1"
sni = "cloudflare-dns.com"
port = 443
path = "/dns-query"

[[upstreams]]
protocol = "dot"
host = "8.8.8.8"
sni = "dns.google"
port = 853

[keepalive]
interval_secs = 30

[server]
bind = "127.0.0.1:53"
"#;

/// Resolve the config path to load. An explicit CLI argument is used verbatim;
/// otherwise search `cwd`, `exe_dir`, and `localappdata\MyDns` for an existing
/// `config.toml` before creating a default one in the first writable location.
fn resolve_config_in(
    arg: Option<String>,
    cwd: Option<&Path>,
    exe_dir: Option<&Path>,
    local_app_data: Option<&Path>,
) -> Result<(PathBuf, bool), String> {
    if let Some(p) = arg {
        return Ok((PathBuf::from(p), false));
    }
    let mut search_dirs: Vec<PathBuf> = Vec::new();
    if let Some(d) = cwd {
        search_dirs.push(d.to_path_buf());
    }
    if let Some(d) = exe_dir {
        search_dirs.push(d.to_path_buf());
    }
    if let Some(d) = local_app_data {
        search_dirs.push(d.join("MyDns"));
    }

    for dir in &search_dirs {
        let candidate = dir.join("config.toml");
        if candidate.is_file() {
            return Ok((candidate, false));
        }
    }

    // Prefer writing next to the executable first, then CWD, then LOCALAPPDATA.
    let mut create_dirs: Vec<PathBuf> = Vec::new();
    if let Some(d) = exe_dir {
        create_dirs.push(d.to_path_buf());
    }
    if let Some(d) = cwd {
        create_dirs.push(d.to_path_buf());
    }
    if let Some(d) = local_app_data {
        create_dirs.push(d.join("MyDns"));
    }

    let mut last_err = String::from("no writable location for default config.toml");
    for dir in create_dirs {
        let target = dir.join("config.toml");
        let _ = std::fs::create_dir_all(&dir);
        match std::fs::write(&target, DEFAULT_CONFIG) {
            Ok(()) => return Ok((target, true)),
            Err(e) => last_err = format!("{}: {e}", target.display()),
        }
    }
    Err(last_err)
}

fn resolve_config_path(arg: Option<String>) -> Result<(PathBuf, bool), String> {
    let cwd = std::env::current_dir().ok();
    let exe_dir = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(Path::to_path_buf));
    let local = std::env::var_os("LOCALAPPDATA").map(PathBuf::from);
    resolve_config_in(arg, cwd.as_deref(), exe_dir.as_deref(), local.as_deref())
}

fn is_elevated() -> bool {
    #[link(name = "shell32")]
    unsafe extern "system" {
        fn IsUserAnAdmin() -> i32;
    }
    unsafe { IsUserAnAdmin() != 0 }
}

fn elevate_if_needed(config_path: &Path) {
    if is_elevated() {
        return;
    }
    // Relaunch elevated via UAC ("runas") with the resolved config path so
    // double-clicking mydns.exe preserves the exact config location even when
    // the elevated process starts in System32.
    let mut cmdline: Vec<u16> = Vec::new();
    cmdline.push(0x22); // "
    cmdline.extend(config_path.as_os_str().encode_wide());
    cmdline.push(0x22); // "
    for arg in std::env::args_os().skip(2) {
        cmdline.push(0x20); // space
        cmdline.push(0x22);
        cmdline.extend(arg.as_os_str().encode_wide());
        cmdline.push(0x22);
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
    eprintln!("mydns: administrator rights are required, and elevation was cancelled or failed.");
    eprintln!("mydns: run PowerShell/cmd as Administrator, then: mydns <config.toml>");
    std::process::exit(1);
}

fn main() -> ExitCode {
    let arg = std::env::args().nth(1);
    let (resolved_path, created_default) = match resolve_config_path(arg) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("mydns: could not locate or create config.toml: {e}");
            eprintln!("usage: mydns <config.toml>");
            return ExitCode::FAILURE;
        }
    };
    let config_path = resolved_path.to_string_lossy().into_owned();

    elevate_if_needed(&resolved_path);

    // Core log sink -> TUI ring buffer. Registered before anything
    // else logs (incl. MYDNS_EXTRA_ROOT at first start) so no line is
    // lost; stderr keeps receiving the same lines (core v1 behavior).
    let ring = mydns_windows::tui::new_log_ring();
    {
        let ring2 = ring.clone();
        mydns_core::set_log_sink(move |line| push_log(&ring2, stamped(line)));
    }
    {
        // MASQUE (tunnel) errors must reach the same log pane, not just stderr.
        let ring2 = ring.clone();
        mydns_masque::set_log_sink(move |line| push_log(&ring2, stamped(line)));
    }
    if created_default {
        push_log(
            &ring,
            format!("mydns: created default config at {config_path}"),
        );
    }
    push_log(
        &ring,
        "mydns: press [S] to start; closing without [Q]/Ctrl-C can leave DNS at 127.0.0.1".into(),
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
    // First Add/Remove/Reorder seeds the WHOLE effective list into the file
    // so TOML entries are never silently lost.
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
        let mut u = lock_ui(&ui);
        u.rows = initial_rows.unwrap_or_default();
        // rows empty because the load FAILED (not because the list is empty) —
        // Add/Remove/Reorder refuse to persist (seeding would truncate).
        u.rows_broken = rows_broken;
        u.vpn_available = mydns_windows::tunnel::is_enabled(Path::new(&config_path));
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
            let final_err = lock_ui(&ui).final_restore_error.clone();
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

/// Snapshot `ui.rows`, mark `pending_restart` if `core_running`, and persist
/// atomically to `dns_path`. On write failure, restores `prev_rows` &
/// `prev_pending` and logs the error loudly so UI never diverges from disk.
fn persist_or_rollback(
    ui: &SharedUi,
    dns_path: &Path,
    ring: &LogRing,
    prev_rows: Vec<UpstreamCfg>,
    prev_pending: bool,
    success_log: Option<String>,
) {
    let snapshot: Vec<UpstreamCfg> = {
        let u = lock_ui(ui);
        u.rows
            .iter()
            .map(mydns_core::upstream::clone_upstream)
            .collect()
    };
    if let Err(e) = mydns_core::config::write_dns_list(dns_path, &snapshot) {
        let mut u = lock_ui(ui);
        u.rows = prev_rows;
        u.pending_restart = prev_pending;
        drop(u);
        push_log(
            ring,
            format!("mydns: FAILED to save mydns-dns.txt: {e} — change rolled back"),
        );
    } else {
        if let Some(msg) = success_log {
            push_log(ring, msg);
        }
        push_log(
            ring,
            format!(
                "mydns: saved {} upstream(s) to mydns-dns.txt",
                snapshot.len()
            ),
        );
    }
}

/// Run a UI row mutation (`Add`/`Remove`/`MoveUp`/`MoveDown`), mark
/// `pending_restart` when running, and persist atomically with rollback.
fn mutate_rows(
    ui: &SharedUi,
    dns_path: &Path,
    ring: &LogRing,
    action_name: &str,
    core_running: bool,
    apply: impl FnOnce(&mut Vec<UpstreamCfg>) -> Result<Option<String>, String>,
) {
    let (prev_rows, prev_pending, success_log) = {
        let mut u = lock_ui(ui);
        if u.rows_broken {
            drop(u);
            push_log(
                ring,
                format!(
                    "mydns: {action_name} refused — dns list failed to load at startup (fix config/file, restart)"
                ),
            );
            return;
        }
        let prev_rows: Vec<_> = u
            .rows
            .iter()
            .map(mydns_core::upstream::clone_upstream)
            .collect();
        let prev_pending = u.pending_restart;
        match apply(&mut u.rows) {
            Ok(msg) => {
                if core_running {
                    u.pending_restart = true;
                }
                (prev_rows, prev_pending, msg)
            }
            Err(msg) => {
                drop(u);
                if !msg.is_empty() {
                    push_log(ring, msg);
                }
                return;
            }
        }
    };
    persist_or_rollback(ui, dns_path, ring, prev_rows, prev_pending, success_log);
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
        let mut tunnel: Option<TunnelHandle> = None;
        let mut session: Option<(u32, OldDns)> = None; // (iface, old DNS per family)
        let mut iface_cache: Option<u32> = None;
        let dns_path = mydns_core::config::dns_list_path(Path::new(&config_path));

        loop {
            match rx.recv_timeout(Duration::from_millis(250)) {
                Ok(Cmd::Start) => {
                    if core.is_none() {
                        {
                            let mut u = lock_ui(&ui);
                            u.starting = true;
                            u.last_error = None;
                        }
                        match start_sequence(&rt, &config_path, &ring, &mut iface_cache) {
                            Ok(started) => {
                                let Started {
                                    handle,
                                    iface,
                                    old_servers,
                                    rows,
                                    tunnel: new_tunnel,
                                } = started;
                                let vpn = new_tunnel.is_some();
                                push_log(
                                    &ring,
                                    format!(
                                        "mydns: core listening on {} — press [S] to stop",
                                        handle.local_addr()
                                    ),
                                );
                                {
                                    let mut u = lock_ui(&ui);
                                    u.running = true;
                                    u.starting = false;
                                    u.pending_restart = false;
                                    u.last_error = None;
                                    u.iface = Some(iface);
                                    u.rows = rows;
                                    u.rows_broken = false;
                                    u.stats = handle.pool_stats();
                                    u.final_restore_error = None;
                                    u.vpn = vpn;
                                }
                                session = Some((iface, old_servers));
                                tunnel = new_tunnel;
                                core = Some(handle);
                            }
                            Err(e) => {
                                {
                                    let mut u = lock_ui(&ui);
                                    u.starting = false;
                                    u.last_error = Some(e.clone());
                                }
                                push_log(&ring, format!("mydns: start failed: {e}"));
                            }
                        }
                    }
                }
                Ok(Cmd::Add(cfg)) => {
                    mutate_rows(&ui, &dns_path, &ring, "add", core.is_some(), |rows| {
                        if rows
                            .iter()
                            .any(|r| mydns_core::upstream::same_upstream(r, &cfg))
                        {
                            Err("mydns: add: already configured (duplicate)".into())
                        } else {
                            rows.push(cfg);
                            Ok(None)
                        }
                    });
                }
                Ok(Cmd::Remove(idx)) => {
                    mutate_rows(&ui, &dns_path, &ring, "remove", core.is_some(), |rows| {
                        if idx < rows.len() {
                            let removed = rows.remove(idx);
                            Ok(Some(format!(
                                "mydns: removed {}",
                                mydns_core::upstream::dns_url_for(&removed)
                            )))
                        } else {
                            Err(String::new())
                        }
                    });
                }
                Ok(Cmd::MoveUp(idx)) => {
                    mutate_rows(&ui, &dns_path, &ring, "reorder", core.is_some(), |rows| {
                        if idx > 0 && idx < rows.len() {
                            rows.swap(idx - 1, idx);
                            Ok(Some(format!(
                                "mydns: moved upstream #{} to #{}",
                                idx + 1,
                                idx
                            )))
                        } else {
                            Err(String::new())
                        }
                    });
                }
                Ok(Cmd::MoveDown(idx)) => {
                    mutate_rows(&ui, &dns_path, &ring, "reorder", core.is_some(), |rows| {
                        if idx + 1 < rows.len() {
                            rows.swap(idx, idx + 1);
                            Ok(Some(format!(
                                "mydns: moved upstream #{} to #{}",
                                idx + 1,
                                idx + 2
                            )))
                        } else {
                            Err(String::new())
                        }
                    });
                }
                Ok(Cmd::Stop) => {
                    if core.is_some() {
                        stop_sequence(&rt, &mut core, &mut tunnel, &session, &ring, &ui);
                        session = None;
                    }
                }
                Ok(Cmd::Quit) => {
                    if core.is_some() {
                        stop_sequence(&rt, &mut core, &mut tunnel, &session, &ring, &ui);
                    }
                    break;
                }
                Err(mpsc::RecvTimeoutError::Timeout) => {
                    if let Some(h) = &core {
                        let stats = h.pool_stats();
                        lock_ui(&ui).stats = stats;
                    }
                    if tunnel.as_ref().map(TunnelHandle::is_lost).unwrap_or(false) {
                        if let Some(t) = tunnel.take() {
                            t.stop();
                        }
                        push_log(
                            &ring,
                            "mydns: TUN/pump stopped - VPN stopped, traffic now exits via the physical network (egress visible to ISP); DNS still running on the local core".into(),
                        );
                        lock_ui(&ui).vpn = false;
                    }
                }
                Err(mpsc::RecvTimeoutError::Disconnected) => {
                    if core.is_some() {
                        stop_sequence(&rt, &mut core, &mut tunnel, &session, &ring, &ui);
                    }
                    break;
                }
            }
        }
    })
}

/// Old DNS servers per family recorded at Start: (IPv4, IPv6).
type OldDns = (Vec<String>, Vec<String>);

/// Result of one successful Start.
struct Started {
    handle: CoreHandle,
    iface: u32,
    old_servers: OldDns,
    rows: Vec<UpstreamCfg>,
    tunnel: Option<TunnelHandle>,
}

/// Ordered start, exactly the CLI plan: load config -> detect iface (lazily,
/// cached) -> record DNS -> set DNS -> start core -> (VPN) start tunnel.
/// SetDns failure propagates bare (nothing changed); core or tunnel failure
/// rolls DNS back immediately.
fn start_sequence(
    rt: &tokio::runtime::Runtime,
    config_path: &str,
    ring: &LogRing,
    iface_cache: &mut Option<u32>,
) -> Result<Started, String> {
    let mut cfg =
        mydns_core::config::load(Path::new(config_path)).map_err(|e| format!("config: {e}"))?;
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
    let bind_addr = cfg.bind_addr;
    let mut cfg = Some(cfg);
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

    let masque_conf = tunnel::masque_conf_path(Path::new(config_path));
    let vpn = tunnel::is_enabled(Path::new(config_path));
    if vpn {
        push_log(
            ring,
            format!("mydns: VPN mode (masque config {})", masque_conf.display()),
        );
    }

    let mut old_servers: OldDns = (Vec::new(), Vec::new());
    let mut handle: Option<CoreHandle> = None;
    let mut tunnel_handle: Option<TunnelHandle> = None;
    for step in plan_start(ifindex, vpn) {
        match step {
            Step::RecordCurrentDns { iface_index } => {
                old_servers.0 = dns::current_dns_servers(iface_index, "IPv4")?;
                old_servers.1 = dns::current_dns_servers(iface_index, "IPv6")?;
                push_log(
                    ring,
                    format!(
                        "mydns: current DNS IPv4: {:?} IPv6: {:?}",
                        old_servers.0, old_servers.1
                    ),
                );
            }
            Step::SetDns {
                iface_index,
                family,
                server,
            } => {
                dns::set_dns(iface_index, family, &server)?;
                push_log(
                    ring,
                    format!("mydns: DNS {family} -> {server} on interface {iface_index}"),
                );
            }
            Step::StartCore => {
                let c = cfg.take().expect("StartCore appears once in plan_start");
                match rt.block_on(mydns_core::start(c)) {
                    Ok(h) => handle = Some(h),
                    Err(e) => {
                        let restore = restore_note(ifindex, &old_servers);
                        return Err(format!("start core: {e}; {restore}"));
                    }
                }
            }
            Step::StartTunnel => {
                let ring2 = ring.clone();
                let log: std::sync::Arc<dyn Fn(String) + Send + Sync> =
                    std::sync::Arc::new(move |line| push_log(&ring2, line));
                match rt.block_on(tunnel::start(&masque_conf, bind_addr, log)) {
                    Ok(t) => tunnel_handle = Some(t),
                    Err(e) => {
                        if let Some(h) = handle.take() {
                            rt.block_on(h.shutdown());
                        }
                        let restore = restore_note(ifindex, &old_servers);
                        return Err(format!("start tunnel: {e}; {restore}"));
                    }
                }
            }
            _ => unreachable!("plan_start only yields Record/Set/Start/StartTunnel"),
        }
    }
    Ok(Started {
        handle: handle.expect("StartCore ran"),
        iface: ifindex,
        old_servers,
        rows: started_rows,
        tunnel: tunnel_handle,
    })
}

/// Human note for rollback: restored, or loud manual instructions.
fn restore_note(ifindex: u32, old: &OldDns) -> String {
    let (old4, old6) = old;
    match (
        dns::restore_dns(ifindex, "IPv4", old4),
        dns::restore_dns(ifindex, "IPv6", old6),
    ) {
        (Ok(()), Ok(())) => format!("DNS restored (IPv4 {old4:?}, IPv6 {old6:?})"),
        (r4, r6) => format!(
            "DNS RESTORE FAILED (IPv4: {r4:?}; IPv6: {r6:?}); reset manually: \
             Set-DnsClientServerAddress -InterfaceIndex {ifindex} -ResetServerAddresses"
        ),
    }
}

/// Ordered stop: core shutdown first, then the tunnel, DNS restore ALWAYS
/// (even if shutdown errored). Restore failure is logged loudly and recorded
/// in UiState so main exits nonzero after quit.
fn stop_sequence(
    rt: &tokio::runtime::Runtime,
    core: &mut Option<CoreHandle>,
    tunnel: &mut Option<TunnelHandle>,
    session: &Option<(u32, OldDns)>,
    ring: &LogRing,
    ui: &SharedUi,
) {
    let mut restore_error: Option<String> = None;
    if let Some((ifindex, (old4, old6))) = session {
        for step in plan_stop(*ifindex, old4, old6, tunnel.is_some()) {
            match step {
                Step::ShutdownCore => {
                    if let Some(h) = core.take() {
                        rt.block_on(h.shutdown());
                    }
                }
                Step::StopTunnel => {
                    if let Some(t) = tunnel.take() {
                        t.stop();
                        push_log(ring, "mydns: VPN tunnel stopped".into());
                    }
                }
                Step::RestoreDns {
                    iface_index,
                    family,
                    servers,
                } => match dns::restore_dns(iface_index, family, &servers) {
                    Ok(()) => push_log(ring, format!("mydns: DNS {family} restored: {servers:?}")),
                    Err(e) => {
                        restore_error = Some(match &restore_error {
                            Some(prev) => format!("{prev}; {family}: {e}"),
                            None => format!("{family}: {e}"),
                        })
                    }
                },
                _ => unreachable!("plan_stop only yields Shutdown/StopTunnel/Restore"),
            }
        }
    } else if let Some(h) = core.take() {
        rt.block_on(h.shutdown());
    }

    {
        let mut u = lock_ui(ui);
        u.running = false;
        u.vpn = false;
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
fn effective_rows(config_path: &str) -> Result<Vec<UpstreamCfg>, String> {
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

#[cfg(windows)]
fn local_hms() -> (u16, u16, u16) {
    #[repr(C)]
    #[derive(Default)]
    struct SystemTime {
        year: u16,
        month: u16,
        day_of_week: u16,
        day: u16,
        hour: u16,
        minute: u16,
        second: u16,
        milliseconds: u16,
    }
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetLocalTime(st: *mut SystemTime);
    }
    let mut st = SystemTime::default();
    unsafe { GetLocalTime(&mut st) };
    (st.hour, st.minute, st.second)
}

#[cfg(not(windows))]
fn local_hms() -> (u16, u16, u16) {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| (d.as_secs() % 86_400) as u16)
        .unwrap_or(0);
    (secs / 3600, (secs % 3600) / 60, secs % 60)
}

/// Local `HH:MM:SS ` prefix for incoming core sink lines.
fn stamped(line: String) -> String {
    let (h, m, s) = local_hms();
    format!("{h:02}:{m:02}:{s:02} {line}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolve_config_reuses_existing_fallback_without_overwriting() {
        let base = std::env::temp_dir().join(format!("mydns-win-cfg-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let cwd = base.join("cwd");
        let exe = base.join("exe");
        let local = base.join("local");
        std::fs::create_dir_all(&cwd).unwrap();
        std::fs::create_dir_all(&exe).unwrap();
        std::fs::create_dir_all(local.join("MyDns")).unwrap();

        let existing = local.join("MyDns").join("config.toml");
        std::fs::write(&existing, "# custom user file").unwrap();

        let (picked, created) =
            resolve_config_in(None, Some(&cwd), Some(&exe), Some(&local)).unwrap();
        assert_eq!(picked, existing);
        assert!(!created);
        assert_eq!(
            std::fs::read_to_string(&existing).unwrap(),
            "# custom user file"
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn resolve_config_creates_default_when_missing() {
        let base = std::env::temp_dir().join(format!("mydns-win-new-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let cwd = base.join("cwd");
        let exe = base.join("exe");
        std::fs::create_dir_all(&cwd).unwrap();
        std::fs::create_dir_all(&exe).unwrap();

        let (picked, created) = resolve_config_in(None, Some(&cwd), Some(&exe), None).unwrap();
        assert_eq!(picked, exe.join("config.toml"));
        assert!(created);
        assert!(mydns_core::config::load(&picked).is_ok());
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn effective_rows_prefers_non_empty_dns_list_and_falls_back_to_toml() {
        let base = std::env::temp_dir().join(format!("mydns-win-eff-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        let cfg_path = base.join("config.toml");
        std::fs::write(&cfg_path, DEFAULT_CONFIG).unwrap();

        let from_toml = effective_rows(cfg_path.to_str().unwrap()).unwrap();
        assert_eq!(from_toml.len(), 2);

        let dns_path = base.join("mydns-dns.txt");
        std::fs::write(&dns_path, "quic://doh.tiar.app\n").unwrap();
        let from_file = effective_rows(cfg_path.to_str().unwrap()).unwrap();
        assert_eq!(from_file.len(), 1);
        assert_eq!(from_file[0].host, "doh.tiar.app");
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn mutate_rows_persists_and_rolls_back_on_write_failure() {
        let base = std::env::temp_dir().join(format!("mydns-win-mut-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();

        let ui: SharedUi = Arc::new(Mutex::new(Default::default()));
        let ring = mydns_windows::tui::new_log_ring();
        let first = mydns_core::upstream::parse_dns_url("quic://doh.tiar.app")
            .unwrap()
            .cfg;
        let second = mydns_core::upstream::parse_dns_url("dot.tiar.app")
            .unwrap()
            .cfg;
        lock_ui(&ui).rows.push(first);

        let good_path = base.join("mydns-dns.txt");
        mutate_rows(&ui, &good_path, &ring, "add", true, |rows| {
            rows.push(second);
            Ok(None)
        });
        assert_eq!(lock_ui(&ui).rows.len(), 2);
        assert!(lock_ui(&ui).pending_restart);
        assert!(std::fs::read_to_string(&good_path)
            .unwrap()
            .contains("tls://dot.tiar.app:853"));

        // Passing an existing directory path forces write failure and rollback.
        let bad_dir = base.join("cannot_write_here");
        std::fs::create_dir_all(&bad_dir).unwrap();
        let third = mydns_core::upstream::parse_dns_url("doh.tiar.app")
            .unwrap()
            .cfg;
        mutate_rows(&ui, &bad_dir, &ring, "add", true, |rows| {
            rows.push(third);
            Ok(None)
        });
        assert_eq!(
            lock_ui(&ui).rows.len(),
            2,
            "failed write must roll back rows"
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn stamped_adds_hms_prefix() {
        let s = stamped("hello".into());
        assert_eq!(s.len(), 14);
        assert_eq!(&s[2..3], ":");
        assert_eq!(&s[5..6], ":");
        assert!(s.ends_with(" hello"), "{s:?}");
    }
}
