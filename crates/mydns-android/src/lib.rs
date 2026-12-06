//! Android shell: JNI shim over mydns-core (plan Task 8).
//!
//! Kotlin: `System.loadLibrary("mydns_android")`, class `com.mydns.MyDnsService`
//! declares `external fun nativeStart(configPath: String): Boolean` /
//! `external fun nativeStop()`.
//!
//! ponytail ceilings:
//! - One global core at a time (service starts/stops it once). State behind
//!   a Mutex; double-start returns false, double-stop is a no-op.
//! - Runtime is a dedicated thread with `current_thread` flavor — same
//!   constraint as Windows. `protect()` is NOT needed: core sockets go out
//!   the physical route, never through the TUN (plan Task 8 Interfaces).
//! - `#[cfg(target_os = "android")]` gates the JNI exports; host builds
//!   still compile the shim functions so the host test can drive them.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Mutex as StdMutex;

/// Android app processes cannot bind TCP/UDP ports below 1024
/// (CAP_NET_BIND_SERVICE is held by system services such as netd).
/// The VPN advertises ::1 to Android's resolver, which always uses
/// destination port 53, so Android's local address is mapped to this
/// unprivileged listener by the service. IPv6 loopback is also the
/// only tunnel address Android accepts for the VPN interface.
/// Keeping the mapping in the JNI shell leaves shared Windows config
/// semantics intact.
pub const ANDROID_BIND: &str = "[::1]:15353";

/// Load the Android-effective configuration. A non-empty
/// `mydns-dns.txt` next to `config.toml` replaces the TOML upstream
/// list exactly as on Windows; a malformed list is an error, never a
/// silent fallback. The configured loopback bind is then mapped to
/// [ANDROID_BIND] on Android because port 53 is privileged.
pub fn effective_config(config_path: &Path) -> Result<mydns_core::config::Config, String> {
    let mut cfg = mydns_core::config::load(config_path)
        .map_err(|e| format!("config: {e}"))?;
    let list_path: PathBuf = mydns_core::config::dns_list_path(config_path);
    let file_rows = mydns_core::config::load_dns_list(&list_path)
        .map_err(|e| format!("dns list: {e}"))?;
    if !file_rows.is_empty() {
        cfg.upstreams = file_rows;
    }
    // Intentionally unconditional: this function is the Android shell's
    // effective-config constructor, and the host test exercises the same
    // privileged-port mapping that Android will use.
    if cfg.bind_addr.ip().is_loopback() && cfg.bind_addr.port() < 1024 {
        let requested = cfg.bind_addr;
        cfg.bind_addr = ANDROID_BIND
            .parse::<SocketAddr>()
            .expect("static Android bind address");
        eprintln!(
            "mydns-android: privileged loopback bind {requested} unavailable to app; using {}",
            cfg.bind_addr
        );
    }
    Ok(cfg)
}

static STATE: StdMutex<Option<std::thread::JoinHandle<()>>> = StdMutex::new(None);
static STOP_TX: StdMutex<Option<tokio::sync::oneshot::Sender<()>>> = StdMutex::new(None);

/// Start the core from a config file path. Returns false on any error
/// (bad config, already running, bind failure) — never panics.
pub fn jni_start(config_path: &str) -> bool {
    let cfg = match effective_config(Path::new(config_path)) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("mydns-android: {e}");
            return false;
        }
    };
    let mut state = match STATE.lock() {
        Ok(g) => g,
        Err(p) => p.into_inner(),
    };
    if state.is_some() {
        eprintln!("mydns-android: already running");
        return false;
    }
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    // Startup handshake replaces the old 50×10ms poll: the thread reports
    // Ok/Err over this channel, and jni_start blocks on it with a generous
    // timeout (bootstrap can take seconds per upstream). STOP_TX is stored
    // BEFORE waiting, so a timeout can still signal the thread (oneshot
    // buffers the value) and join it — the old poll held stop_tx in this
    // frame while joining, which deadlocked on slow starts.
    let (started_tx, started_rx) = std::sync::mpsc::channel::<bool>();
    let handle = std::thread::spawn(move || {
        let rt = match tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .enable_io()
            .build()
        {
            Ok(r) => r,
            Err(e) => {
                eprintln!("mydns-android: runtime build failed: {e}");
                let _ = started_tx.send(false);
                return;
            }
        };
        rt.block_on(async move {
            let core = match mydns_core::start(cfg).await {
                Ok(c) => c,
                Err(e) => {
                    eprintln!("mydns-android: core start failed: {e}");
                    let _ = started_tx.send(false);
                    return;
                }
            };
            let _ = started_tx.send(true);
            let _ = stop_rx.await;
            core.shutdown().await;
        });
    });
    *state = Some(handle);
    *STOP_TX.lock().unwrap_or_else(|p| p.into_inner()) = Some(stop_tx);
    drop(state);
    // 30s ceiling: bootstrap tries up to 2 fallbacks × 3s per upstream,
    // sequentially — slow-but-progressing starts must not be killed at 500ms.
    match started_rx.recv_timeout(std::time::Duration::from_secs(30)) {
        Ok(true) => true,
        Ok(false) => {
            jni_stop();
            false
        }
        Err(_) => {
            eprintln!("mydns-android: startup timed out; stopping");
            jni_stop();
            false
        }
    }
}

/// Stop the core. Safe to call when not running (no-op), safe twice.
pub fn jni_stop() {
    if let Some(tx) = STOP_TX.lock().unwrap_or_else(|p| p.into_inner()).take() {
        let _ = tx.send(());
    }
    if let Some(h) = STATE.lock().unwrap_or_else(|p| p.into_inner()).take() {
        let _ = h.join();
    }
}

// ---------------------------------------------------------------------------
// JNI exports (Android only). Symbol names follow the JNI convention for
// class `com.mydns.MyDnsService` methods nativeStart/nativeStop.
// ---------------------------------------------------------------------------

#[cfg(target_os = "android")]
#[no_mangle]
pub extern "system" fn Java_com_mydns_MyDnsService_nativeStart(
    mut env: jni::JNIEnv,
    _this: jni::objects::JObject,
    config_path: jni::objects::JString,
) -> jni::sys::jboolean {
    let path = match env.get_string(&config_path) {
        Ok(s) => s.to_string_lossy().into_owned(),
        Err(_) => return 0,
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
