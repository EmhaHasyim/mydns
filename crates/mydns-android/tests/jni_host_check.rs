//! Self-check Task 8 (Step 1): host-side JNI shim start/stop must not panic.
//! Uses a localhost config with NO upstreams reachable dial-wise is fine —
//! start on 127.0.0.1:0 needs no network; stop must be safe to call twice.
//! ponytail: this does NOT load the cdylib through a JVM (no Java here);
//! it calls the same Rust functions the JNI exports wrap.

use std::io::Write;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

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
fn android_config_rewrites_privileged_port_and_applies_dns_list() {
    let logs = Arc::new(Mutex::new(Vec::<String>::new()));
    let seen = logs.clone();
    mydns_core::set_log_sink(move |line| seen.lock().unwrap().push(line));

    let dir = std::env::temp_dir().join("mydns-android-effective-config");
    std::fs::create_dir_all(&dir).unwrap();
    let config = dir.join("config.toml");
    std::fs::write(
        &config,
        "[[upstreams]]\nprotocol = \"doh\"\nhost = \"127.0.0.1\"\nport = 9\nsni = \"localhost\"\n\n[server]\nbind = \"127.0.0.1:53\"\n",
    )
    .unwrap();
    std::fs::write(dir.join("mydns-dns.txt"), "tls://127.0.0.1:853?sni=localhost\n").unwrap();

    let cfg = mydns_android::effective_config(&config).expect("Android effective config");
    assert_eq!(cfg.bind_addr, "[::1]:15353".parse::<SocketAddr>().unwrap());
    assert_eq!(cfg.upstreams.len(), 1);
    assert_eq!(cfg.upstreams[0].port, 853);
}

#[test]
fn jni_start_bad_config_returns_false_not_panic() {
    assert!(!mydns_android::jni_start("/nonexistent/mydns/config.toml"));
}
