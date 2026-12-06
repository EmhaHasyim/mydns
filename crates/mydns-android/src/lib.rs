//! Android shell: JNI shim over mydns-core.
//!
//! Kotlin (`com.mydns.MyDnsService`) loads `libmydns_android.so` and binds:
//! - instance lifecycle: `nativeStart(configPath)` / `nativeStop()`
//! - companion queries/helpers (`@JvmStatic`): `nativeState()`, `nativeLastError()`,
//!   `nativeStats()`, `nativeLogs()`, `nativeParseDns(input)`,
//!   `nativeEffectiveUpstreams(configPath)`, `nativeSaveDnsList(configPath, rawLines)`
//!
//! Ceilings & invariants:
//! - One global core at a time. `IS_STARTING` / `IS_RUNNING` track lifecycle without
//!   deprecated `ActivityManager.getRunningServices` polling.
//! - Dedicated `current_thread` Tokio runtime; core outbound sockets bypass TUN so
//!   `protect()` is unnecessary.
//! - `#[cfg(target_os = "android")]` gates JNI exports; host builds compile all
//!   `jni_*` functions so `jni_host_check` tests them directly without a JVM.

use std::collections::VecDeque;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex as StdMutex, Once};

use mydns_core::pool::Pool;
use mydns_core::upstream::{dns_url_for, parse_dns_url, same_upstream, Proto, UpstreamCfg};

/// Android app processes cannot bind TCP/UDP ports below 1024
/// (`CAP_NET_BIND_SERVICE` is held by system services such as `netd`).
/// `MyDnsService` advertises `fd00::3:53` to Android's resolver and forwards
/// DNS queries arriving on the TUN to this unprivileged IPv6 loopback listener.
pub const ANDROID_BIND: &str = "[::1]:15353";

const LOG_CAP: usize = 100;

static STATE: StdMutex<Option<std::thread::JoinHandle<()>>> = StdMutex::new(None);
static STOP_TX: StdMutex<Option<tokio::sync::oneshot::Sender<()>>> = StdMutex::new(None);
static POOL: StdMutex<Option<Arc<Pool>>> = StdMutex::new(None);
static LAST_ERROR: StdMutex<Option<String>> = StdMutex::new(None);
static LOG_RING: StdMutex<VecDeque<String>> = StdMutex::new(VecDeque::new());
static LOG_INIT: Once = Once::new();
static IS_STARTING: AtomicBool = AtomicBool::new(false);
static IS_RUNNING: AtomicBool = AtomicBool::new(false);

fn push_android_log(line: String) {
    let mut q = LOG_RING.lock().unwrap_or_else(|p| p.into_inner());
    q.push_back(line);
    while q.len() > LOG_CAP {
        q.pop_front();
    }
}

fn ensure_log_sink() {
    LOG_INIT.call_once(|| {
        mydns_core::set_log_sink(push_android_log);
    });
}

fn set_last_error(msg: Option<String>) {
    *LAST_ERROR.lock().unwrap_or_else(|p| p.into_inner()) = msg;
}

fn record_failure(msg: impl Into<String>) {
    let m = msg.into();
    eprintln!("mydns-android: {m}");
    push_android_log(format!("mydns-android: {m}"));
    set_last_error(Some(m));
}

fn sanitize_field(s: &str) -> String {
    s.replace(['|', '\r', '\n'], " ")
}

fn proto_code(p: Proto) -> &'static str {
    match p {
        Proto::Doh => "DOH",
        Proto::Dot => "DOT",
        Proto::Doq => "DOQ",
        Proto::Doh3 => "DOH3",
    }
}

/// Load the Android-effective configuration. A non-empty `mydns-dns.txt`
/// next to `config.toml` replaces the TOML upstream list exactly as on
/// Windows; a malformed list fails loudly. Privileged loopback binds (<1024)
/// are mapped to [`ANDROID_BIND`].
pub fn effective_config(config_path: &Path) -> Result<mydns_core::config::Config, String> {
    let mut cfg = mydns_core::config::load(config_path).map_err(|e| format!("config: {e}"))?;
    let list_path: PathBuf = mydns_core::config::dns_list_path(config_path);
    let file_rows =
        mydns_core::config::load_dns_list(&list_path).map_err(|e| format!("dns list: {e}"))?;
    if !file_rows.is_empty() {
        cfg.upstreams = file_rows;
    }
    if cfg.bind_addr.ip().is_loopback() && cfg.bind_addr.port() < 1024 {
        cfg.bind_addr = ANDROID_BIND
            .parse::<SocketAddr>()
            .expect("static Android bind address");
    }
    Ok(cfg)
}

/// Start the core from a config file path. Returns `false` on any error
/// (bad config, already running, bind failure) — never panics.
pub fn jni_start(config_path: &str) -> bool {
    ensure_log_sink();
    let mut state = STATE.lock().unwrap_or_else(|p| p.into_inner());
    if state.is_some() {
        eprintln!("mydns-android: already running");
        return false;
    }
    set_last_error(None);
    IS_RUNNING.store(false, Ordering::SeqCst);
    IS_STARTING.store(true, Ordering::SeqCst);

    let cfg = match effective_config(Path::new(config_path)) {
        Ok(c) => c,
        Err(e) => {
            IS_STARTING.store(false, Ordering::SeqCst);
            record_failure(e);
            return false;
        }
    };
    push_android_log(format!(
        "mydns-android: starting ({} upstream(s), bind {})",
        cfg.upstreams.len(),
        cfg.bind_addr
    ));

    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    let (started_tx, started_rx) = std::sync::mpsc::channel::<Result<(), String>>();
    let handle = std::thread::spawn(move || {
        let rt = match tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .enable_io()
            .build()
        {
            Ok(r) => r,
            Err(e) => {
                let _ = started_tx.send(Err(format!("runtime build failed: {e}")));
                return;
            }
        };
        rt.block_on(async move {
            let core = match mydns_core::start(cfg).await {
                Ok(c) => c,
                Err(e) => {
                    let _ = started_tx.send(Err(format!("core start failed: {e}")));
                    return;
                }
            };
            *POOL.lock().unwrap_or_else(|p| p.into_inner()) = Some(core.pool_handle());
            IS_RUNNING.store(true, Ordering::SeqCst);
            IS_STARTING.store(false, Ordering::SeqCst);
            push_android_log(format!("mydns-android: listening on {}", core.local_addr()));
            let _ = started_tx.send(Ok(()));
            let _ = stop_rx.await;
            *POOL.lock().unwrap_or_else(|p| p.into_inner()) = None;
            IS_RUNNING.store(false, Ordering::SeqCst);
            core.shutdown().await;
        });
    });
    *state = Some(handle);
    *STOP_TX.lock().unwrap_or_else(|p| p.into_inner()) = Some(stop_tx);
    drop(state);

    // 30s ceiling: bootstrap tries up to 2 fallbacks x 3s per upstream sequentially.
    match started_rx.recv_timeout(std::time::Duration::from_secs(30)) {
        Ok(Ok(())) => true,
        Ok(Err(e)) => {
            IS_STARTING.store(false, Ordering::SeqCst);
            record_failure(e);
            jni_stop();
            false
        }
        Err(_) => {
            IS_STARTING.store(false, Ordering::SeqCst);
            record_failure("startup timed out after 30s");
            jni_stop();
            false
        }
    }
}

/// Stop the core. Safe to call when not running (no-op) or twice.
pub fn jni_stop() {
    *POOL.lock().unwrap_or_else(|p| p.into_inner()) = None;
    IS_STARTING.store(false, Ordering::SeqCst);
    IS_RUNNING.store(false, Ordering::SeqCst);
    if let Some(tx) = STOP_TX.lock().unwrap_or_else(|p| p.into_inner()).take() {
        let _ = tx.send(());
    }
    if let Some(h) = STATE.lock().unwrap_or_else(|p| p.into_inner()).take() {
        let _ = h.join();
    }
}

/// Lifecycle state token for UI polling (`STARTING`, `RUNNING`, or `STOPPED`).
pub fn jni_state() -> &'static str {
    if IS_RUNNING.load(Ordering::SeqCst) {
        "RUNNING"
    } else if IS_STARTING.load(Ordering::SeqCst) {
        "STARTING"
    } else {
        "STOPPED"
    }
}

/// Most recent startup/config error message, or empty string if healthy.
pub fn jni_last_error() -> String {
    LAST_ERROR
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .clone()
        .unwrap_or_default()
}

/// Per-upstream stats encoded as newline-separated pipe rows:
/// `label|attempts|successes|failures|unresolved|cooldown|pq_group`
pub fn jni_stats() -> String {
    let pool = POOL.lock().unwrap_or_else(|p| p.into_inner()).clone();
    let Some(pool) = pool else {
        return String::new();
    };
    pool.stats()
        .into_iter()
        .map(|s| {
            format!(
                "{}|{}|{}|{}|{}|{}|{}",
                sanitize_field(&s.label),
                s.attempts,
                s.successes,
                s.failures,
                s.unresolved,
                s.cooldown_active,
                sanitize_field(s.pq_group.as_deref().unwrap_or("")),
            )
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// Recent log lines from the core sink and Android shell (newest last).
pub fn jni_logs() -> String {
    let q = LOG_RING.lock().unwrap_or_else(|p| p.into_inner());
    q.iter().cloned().collect::<Vec<_>>().join("\n")
}

/// Validate and normalize one free-form DNS input via the core parser:
/// - `OK|<PROTO>|<host>|<port>|<path>|<sni>|<canonical_url>|<warnings>`
/// - `ERR|<reason>`
pub fn jni_parse_dns(input: &str) -> String {
    match parse_dns_url(input) {
        Ok(out) => {
            let canonical = dns_url_for(&out.cfg);
            let warnings = out.warnings.join("; ");
            format!(
                "OK|{}|{}|{}|{}|{}|{}|{}",
                proto_code(out.cfg.protocol),
                sanitize_field(&out.cfg.host),
                out.cfg.port,
                sanitize_field(&out.cfg.path),
                sanitize_field(&out.cfg.sni),
                sanitize_field(&canonical),
                sanitize_field(&warnings),
            )
        }
        Err(e) => format!("ERR|{}", sanitize_field(&e)),
    }
}

/// Load saved DNS profile options (`mydns-profiles.txt`) and the single active
/// selection (`mydns-dns.txt`, 1 entry only — no automatic fallback).
///
/// If `mydns-profiles.txt` does not exist yet, it is seeded once from existing
/// `mydns-dns.txt` entries (or `config.toml` `[[upstreams]]`) and `mydns-dns.txt`
/// is normalized to keep only the selected entry.
///
/// Output format:
/// - `OK\n<selected_index>\n<PROTO>|<host>|<port>|<path>|<sni>|<canonical>\n...`
/// - `ERR|<reason>`
pub fn jni_dns_profiles(config_path: &str) -> String {
    let cfg_path = Path::new(config_path);
    let profiles_file = cfg_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .map(|d| d.join("mydns-profiles.txt"))
        .unwrap_or_else(|| PathBuf::from("mydns-profiles.txt"));
    let active_file = mydns_core::config::dns_list_path(cfg_path);

    let active_rows = match mydns_core::config::load_dns_list(&active_file) {
        Ok(r) => r,
        Err(e) => return format!("ERR|{}", sanitize_field(&format!("dns list: {e}"))),
    };

    let mut profiles = match mydns_core::config::load_dns_list(&profiles_file) {
        Ok(r) => r,
        Err(e) => return format!("ERR|{}", sanitize_field(&format!("profiles: {e}"))),
    };

    if profiles.is_empty() {
        if !active_rows.is_empty() {
            profiles = active_rows
                .iter()
                .map(mydns_core::upstream::clone_upstream)
                .collect();
        } else {
            let base = match mydns_core::config::load(cfg_path) {
                Ok(c) => c,
                Err(e) => return format!("ERR|{}", sanitize_field(&format!("config: {e}"))),
            };
            profiles = base.upstreams;
        }
        if !profiles.is_empty() {
            if let Err(e) = mydns_core::config::write_dns_list(&profiles_file, &profiles) {
                return format!("ERR|{}", sanitize_field(&e.to_string()));
            }
        }
    }

    if profiles.is_empty() {
        return "OK\n-1".to_string();
    }

    let selected_idx = if let Some(first_active) = active_rows.first() {
        if let Some(pos) = profiles.iter().position(|p| same_upstream(p, first_active)) {
            pos
        } else {
            profiles.insert(0, mydns_core::upstream::clone_upstream(first_active));
            let _ = mydns_core::config::write_dns_list(&profiles_file, &profiles);
            0
        }
    } else {
        0
    };

    // Enforce single-entry active file (no fallback) when active_file differs.
    let needs_active_sync = active_rows.len() != 1
        || !same_upstream(&active_rows[0], &profiles[selected_idx]);
    if needs_active_sync {
        if let Err(e) =
            mydns_core::config::write_dns_list(&active_file, &profiles[selected_idx..=selected_idx])
        {
            return format!("ERR|{}", sanitize_field(&e.to_string()));
        }
    }

    let mut out = Vec::with_capacity(profiles.len() + 2);
    out.push("OK".to_string());
    out.push(selected_idx.to_string());
    for u in &profiles {
        out.push(format!(
            "{}|{}|{}|{}|{}|{}",
            proto_code(u.protocol),
            sanitize_field(&u.host),
            u.port,
            sanitize_field(&u.path),
            sanitize_field(&u.sni),
            sanitize_field(&dns_url_for(u)),
        ));
    }
    out.join("\n")
}

/// Save all profile options to `mydns-profiles.txt` and write ONLY the single
/// selected entry (`selected_index`) to `mydns-dns.txt` (no fallback).
/// Returns `OK|<count>|<clamped_selected_index>` or `ERR|<reason>`.
pub fn jni_save_dns_selection(config_path: &str, raw_lines: &str, selected_index: i32) -> String {
    let mut cfgs: Vec<UpstreamCfg> = Vec::new();
    for (idx, raw) in raw_lines.lines().enumerate() {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        match parse_dns_url(trimmed) {
            Ok(out) => {
                if cfgs.iter().any(|existing| same_upstream(existing, &out.cfg)) {
                    return format!(
                        "ERR|line {}: duplicate upstream ({})",
                        idx + 1,
                        sanitize_field(&dns_url_for(&out.cfg))
                    );
                }
                cfgs.push(out.cfg);
            }
            Err(e) => return format!("ERR|line {}: {}", idx + 1, sanitize_field(&e)),
        }
    }

    let cfg_path = Path::new(config_path);
    let profiles_file = cfg_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .map(|d| d.join("mydns-profiles.txt"))
        .unwrap_or_else(|| PathBuf::from("mydns-profiles.txt"));
    let active_file = mydns_core::config::dns_list_path(cfg_path);

    if let Err(e) = mydns_core::config::write_dns_list(&profiles_file, &cfgs) {
        return format!("ERR|{}", sanitize_field(&e.to_string()));
    }
    if cfgs.is_empty() {
        if let Err(e) = mydns_core::config::write_dns_list(&active_file, &[]) {
            return format!("ERR|{}", sanitize_field(&e.to_string()));
        }
        return "OK|0|-1".to_string();
    }

    let idx = (selected_index.max(0) as usize).min(cfgs.len() - 1);
    if let Err(e) = mydns_core::config::write_dns_list(&active_file, &cfgs[idx..=idx]) {
        return format!("ERR|{}", sanitize_field(&e.to_string()));
    }
    format!("OK|{}|{}", cfgs.len(), idx)
}

/// Load effective upstream rows (from `mydns-dns.txt` if non-empty, else `config.toml`):
/// - `OK` followed by `PROTO|host|port|path|sni|canonical` lines
/// - `ERR|<reason>`
pub fn jni_effective_upstreams(config_path: &str) -> String {
    let cfg = match effective_config(Path::new(config_path)) {
        Ok(c) => c,
        Err(e) => return format!("ERR|{}", sanitize_field(&e)),
    };
    let mut lines = Vec::with_capacity(cfg.upstreams.len() + 1);
    lines.push("OK".to_string());
    for u in &cfg.upstreams {
        lines.push(format!(
            "{}|{}|{}|{}|{}|{}",
            proto_code(u.protocol),
            sanitize_field(&u.host),
            u.port,
            sanitize_field(&u.path),
            sanitize_field(&u.sni),
            sanitize_field(&dns_url_for(u)),
        ));
    }
    lines.join("\n")
}

/// Parse, deduplicate, and atomically persist `mydns-dns.txt` next to `config_path`.
/// Returns `OK|<count>` or `ERR|<reason>`.
pub fn jni_save_dns_list(config_path: &str, raw_lines: &str) -> String {
    let mut cfgs: Vec<UpstreamCfg> = Vec::new();
    for (idx, raw) in raw_lines.lines().enumerate() {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        match parse_dns_url(trimmed) {
            Ok(out) => {
                if cfgs.iter().any(|existing| same_upstream(existing, &out.cfg)) {
                    return format!(
                        "ERR|line {}: duplicate upstream ({})",
                        idx + 1,
                        sanitize_field(&dns_url_for(&out.cfg))
                    );
                }
                cfgs.push(out.cfg);
            }
            Err(e) => return format!("ERR|line {}: {}", idx + 1, sanitize_field(&e)),
        }
    }
    let list_path = mydns_core::config::dns_list_path(Path::new(config_path));
    match mydns_core::config::write_dns_list(&list_path, &cfgs) {
        Ok(()) => format!("OK|{}", cfgs.len()),
        Err(e) => format!("ERR|{}", sanitize_field(&e.to_string())),
    }
}

// ---------------------------------------------------------------------------
// JNI exports (Android only)
// ---------------------------------------------------------------------------

#[cfg(target_os = "android")]
fn read_jstring(env: &mut jni::JNIEnv, s: &jni::objects::JString) -> Option<String> {
    env.get_string(s)
        .ok()
        .map(|j| j.to_string_lossy().into_owned())
}

#[cfg(target_os = "android")]
fn make_jstring(env: &mut jni::JNIEnv, value: &str) -> jni::sys::jstring {
    match env.new_string(value) {
        Ok(s) => s.into_raw(),
        Err(_) => std::ptr::null_mut(),
    }
}

#[cfg(target_os = "android")]
#[no_mangle]
pub extern "system" fn Java_com_mydns_MyDnsService_nativeStart(
    mut env: jni::JNIEnv,
    _this: jni::objects::JObject,
    config_path: jni::objects::JString,
) -> jni::sys::jboolean {
    let Some(path) = read_jstring(&mut env, &config_path) else {
        return 0;
    };
    if jni_start(&path) {
        1
    } else {
        0
    }
}

#[cfg(target_os = "android")]
#[no_mangle]
pub extern "system" fn Java_com_mydns_MyDnsService_nativeStop(
    _env: jni::JNIEnv,
    _this: jni::objects::JObject,
) {
    jni_stop();
}

#[cfg(target_os = "android")]
#[no_mangle]
pub extern "system" fn Java_com_mydns_MyDnsService_nativeState(
    mut env: jni::JNIEnv,
    _cls: jni::objects::JClass,
) -> jni::sys::jstring {
    make_jstring(&mut env, jni_state())
}

#[cfg(target_os = "android")]
#[no_mangle]
pub extern "system" fn Java_com_mydns_MyDnsService_nativeLastError(
    mut env: jni::JNIEnv,
    _cls: jni::objects::JClass,
) -> jni::sys::jstring {
    make_jstring(&mut env, &jni_last_error())
}

#[cfg(target_os = "android")]
#[no_mangle]
pub extern "system" fn Java_com_mydns_MyDnsService_nativeStats(
    mut env: jni::JNIEnv,
    _cls: jni::objects::JClass,
) -> jni::sys::jstring {
    make_jstring(&mut env, &jni_stats())
}

#[cfg(target_os = "android")]
#[no_mangle]
pub extern "system" fn Java_com_mydns_MyDnsService_nativeLogs(
    mut env: jni::JNIEnv,
    _cls: jni::objects::JClass,
) -> jni::sys::jstring {
    make_jstring(&mut env, &jni_logs())
}

#[cfg(target_os = "android")]
#[no_mangle]
pub extern "system" fn Java_com_mydns_MyDnsService_nativeParseDns(
    mut env: jni::JNIEnv,
    _cls: jni::objects::JClass,
    input: jni::objects::JString,
) -> jni::sys::jstring {
    let text = read_jstring(&mut env, &input).unwrap_or_default();
    make_jstring(&mut env, &jni_parse_dns(&text))
}

#[cfg(target_os = "android")]
#[no_mangle]
pub extern "system" fn Java_com_mydns_MyDnsService_nativeDnsProfiles(
    mut env: jni::JNIEnv,
    _cls: jni::objects::JClass,
    config_path: jni::objects::JString,
) -> jni::sys::jstring {
    let Some(path) = read_jstring(&mut env, &config_path) else {
        return make_jstring(&mut env, "ERR|invalid config path");
    };
    make_jstring(&mut env, &jni_dns_profiles(&path))
}

#[cfg(target_os = "android")]
#[no_mangle]
pub extern "system" fn Java_com_mydns_MyDnsService_nativeSaveDnsSelection(
    mut env: jni::JNIEnv,
    _cls: jni::objects::JClass,
    config_path: jni::objects::JString,
    raw_lines: jni::objects::JString,
    selected_index: jni::sys::jint,
) -> jni::sys::jstring {
    let Some(path) = read_jstring(&mut env, &config_path) else {
        return make_jstring(&mut env, "ERR|invalid config path");
    };
    let lines = read_jstring(&mut env, &raw_lines).unwrap_or_default();
    make_jstring(&mut env, &jni_save_dns_selection(&path, &lines, selected_index))
}

#[cfg(target_os = "android")]
#[no_mangle]
pub extern "system" fn Java_com_mydns_MyDnsService_nativeEffectiveUpstreams(
    mut env: jni::JNIEnv,
    _cls: jni::objects::JClass,
    config_path: jni::objects::JString,
) -> jni::sys::jstring {
    let Some(path) = read_jstring(&mut env, &config_path) else {
        return make_jstring(&mut env, "ERR|invalid config path");
    };
    make_jstring(&mut env, &jni_effective_upstreams(&path))
}

#[cfg(target_os = "android")]
#[no_mangle]
pub extern "system" fn Java_com_mydns_MyDnsService_nativeSaveDnsList(
    mut env: jni::JNIEnv,
    _cls: jni::objects::JClass,
    config_path: jni::objects::JString,
    raw_lines: jni::objects::JString,
) -> jni::sys::jstring {
    let Some(path) = read_jstring(&mut env, &config_path) else {
        return make_jstring(&mut env, "ERR|invalid config path");
    };
    let lines = read_jstring(&mut env, &raw_lines).unwrap_or_default();
    make_jstring(&mut env, &jni_save_dns_list(&path, &lines))
}
