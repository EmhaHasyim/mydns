//! Self-check Task 8 (Step 1): host-side JNI shim start/stop must not panic.
//! Uses a localhost config with NO upstreams reachable dial-wise is fine —
//! start on 127.0.0.1:0 needs no network; stop must be safe to call twice.
//! ponytail: this does NOT load the cdylib through a JVM (no Java here);
//! it calls the same Rust functions the JNI exports wrap.

use std::io::Write;

#[test]
fn jni_start_stop_do_not_panic_on_host() {
    // Localhost-only config: local server binds 127.0.0.1:0, upstream entry
    // points at a dead local port (bootstrap: IP literal, zero network).
    let toml = "\
[[upstreams]]
protocol = \"dot\"\nhost = \"127.0.0.1\"\nport = 9\nsni = \"localhost\"\n\n[server]\nbind = \"127.0.0.1:0\"\n";
    let dir = std::env::temp_dir().join("mydns-android-jni-check");
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("config.toml");
    {
        let mut f = std::fs::File::create(&path).unwrap();
        f.write_all(toml.as_bytes()).unwrap();
    }
    let ok = mydns_android::jni_start(path.to_str().unwrap());
    assert!(ok, "start with a valid local config must return true");
    mydns_android::jni_stop();
    mydns_android::jni_stop(); // double stop must be safe too
}

#[test]
fn jni_start_bad_config_returns_false_not_panic() {
    assert!(!mydns_android::jni_start("/nonexistent/mydns/config.toml"));
}
