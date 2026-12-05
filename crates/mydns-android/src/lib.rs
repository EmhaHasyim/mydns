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

use std::sync::Mutex as StdMutex;

static STATE: StdMutex<Option<std::thread::JoinHandle<()>>> = StdMutex::new(None);
static STOP_TX: StdMutex<Option<tokio::sync::oneshot::Sender<()>>> = StdMutex::new(None);

/// Start the core from a config file path. Returns false on any error
/// (bad config, already running, bind failure) — never panics.
pub fn jni_start(config_path: &str) -> bool {
    let cfg = match mydns_core::config::load(std::path::Path::new(config_path)) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("mydns-android: config load failed: {e}");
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
    let started = std::sync::Arc::new((StdMutex::new(false), StdMutex::new(false)));
    let started_flag = started.clone();
    let handle = std::thread::spawn(move || {
        let rt = match tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .enable_io()
            .build()
        {
            Ok(r) => r,
            Err(e) => {
                eprintln!("mydns-android: runtime build failed: {e}");
                return;
            }
        };
        rt.block_on(async move {
            let core = match mydns_core::start(cfg).await {
                Ok(c) => c,
                Err(e) => {
                    eprintln!("mydns-android: core start failed: {e}");
                    return;
                }
            };
            {
                let mut s = started_flag.0.lock().unwrap();
                *s = true;
            }
            let _ = stop_rx.await;
            core.shutdown().await;
            let mut s = started_flag.1.lock().unwrap();
            *s = true;
        });
    });
    *state = Some(handle);
    drop(state);
    // Wait briefly for the thread to report startup so Kotlin gets a
    // truthful Boolean. ponytail: poll 50×10ms = 500ms ceiling.
    for _ in 0..50 {
        {
            let s = started.0.lock().unwrap();
            if *s {
                *STOP_TX.lock().unwrap_or_else(|p| p.into_inner()) = Some(stop_tx);
                return true;
            }
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    jni_stop();
    false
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
