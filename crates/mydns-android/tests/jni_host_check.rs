//! Host-side checks for the Android JNI shim without needing a JVM.
//! Drives the same `jni_*` functions wrapped by `Java_com_mydns_MyDnsService_*`.

use std::io::Write;
use std::net::SocketAddr;
use std::sync::Mutex;

static RUNTIME_LOCK: Mutex<()> = Mutex::new(());

#[test]
fn jni_start_stop_exposes_state_and_stats_on_host() {
    let _guard = RUNTIME_LOCK.lock().unwrap_or_else(|p| p.into_inner());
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
    assert_eq!(mydns_android::jni_state(), "RUNNING");
    assert_eq!(mydns_android::jni_last_error(), "");

    let stats = mydns_android::jni_stats();
    assert!(
        stats.contains("Dot 127.0.0.1:9|0|0|0|false|false|"),
        "unexpected stats string: {stats:?}"
    );
    let logs = mydns_android::jni_logs();
    assert!(
        logs.contains("listening on"),
        "expected startup log entry, got: {logs:?}"
    );

    mydns_android::jni_stop();
    mydns_android::jni_stop(); // double stop must be safe too
    assert_eq!(mydns_android::jni_state(), "STOPPED");
    assert_eq!(mydns_android::jni_stats(), "");
}

#[test]
fn android_config_rewrites_privileged_port_and_applies_dns_list() {
    let dir = std::env::temp_dir().join("mydns-android-effective-config");
    std::fs::create_dir_all(&dir).unwrap();
    let config = dir.join("config.toml");
    std::fs::write(
        &config,
        "[[upstreams]]\nprotocol = \"doh\"\nhost = \"127.0.0.1\"\nport = 9\nsni = \"localhost\"\n\n[server]\nbind = \"127.0.0.1:53\"\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("mydns-dns.txt"),
        "tls://127.0.0.1:853?sni=localhost\n",
    )
    .unwrap();

    let cfg = mydns_android::effective_config(&config).expect("Android effective config");
    assert_eq!(cfg.bind_addr, "[::1]:15353".parse::<SocketAddr>().unwrap());
    assert_eq!(cfg.upstreams.len(), 1);
    assert_eq!(cfg.upstreams[0].port, 853);

    let eff = mydns_android::jni_dns_profiles(config.to_str().unwrap());
    assert!(
        eff.starts_with(
            "OK\n0\nDOT|127.0.0.1|853|/dns-query|localhost|tls://127.0.0.1:853?sni=localhost"
        ),
        "unexpected profiles output: {eff:?}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn jni_start_bad_config_records_last_error_and_stops_cleanly() {
    let _guard = RUNTIME_LOCK.lock().unwrap_or_else(|p| p.into_inner());
    assert!(!mydns_android::jni_start("/nonexistent/mydns/config.toml"));
    assert_eq!(mydns_android::jni_state(), "STOPPED");
    let err = mydns_android::jni_last_error();
    assert!(
        err.contains("config:"),
        "expected config error, got {err:?}"
    );
}

#[test]
fn jni_parse_and_save_dns_selection_validate_and_deduplicate() {
    let ok = mydns_android::jni_parse_dns("quic://doh.tiar.app");
    assert_eq!(
        ok,
        "OK|DOQ|doh.tiar.app|784|/dns-query|doh.tiar.app|quic://doh.tiar.app:784|"
    );
    let err = mydns_android::jni_parse_dns("1.1.1.1");
    assert!(
        err.starts_with("ERR|") && err.contains("sni"),
        "got {err:?}"
    );

    let dir = std::env::temp_dir().join("mydns-android-save-list");
    std::fs::create_dir_all(&dir).unwrap();
    let config = dir.join("config.toml");
    std::fs::write(
        &config,
        "[[upstreams]]\nprotocol = \"doh\"\nhost = \"1.1.1.1\"\nsni = \"cloudflare-dns.com\"\n",
    )
    .unwrap();

    let dup = mydns_android::jni_save_dns_selection(
        config.to_str().unwrap(),
        "doh.tiar.app\nhttps://doh.tiar.app:443/dns-query\n",
        0,
    );
    assert!(dup.starts_with("ERR|line 2: duplicate"), "got {dup:?}");

    let saved = mydns_android::jni_save_dns_selection(
        config.to_str().unwrap(),
        "quic://doh.tiar.app\ntls://8.8.8.8?sni=dns.google\n",
        1,
    );
    assert_eq!(saved, "OK|2|1");
    let profiles = std::fs::read_to_string(dir.join("mydns-profiles.txt")).unwrap();
    assert_eq!(
        profiles,
        "quic://doh.tiar.app:784\ntls://8.8.8.8:853?sni=dns.google\n"
    );
    let active = std::fs::read_to_string(dir.join("mydns-dns.txt")).unwrap();
    assert_eq!(active, "tls://8.8.8.8:853?sni=dns.google\n");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn jni_single_selection_keeps_profiles_without_fallback() {
    let dir = std::env::temp_dir().join("mydns-android-single-select");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let config = dir.join("config.toml");
    std::fs::write(
        &config,
        "[[upstreams]]\nprotocol = \"doh\"\nhost = \"1.1.1.1\"\nsni = \"cloudflare-dns.com\"\nport = 443\n\n[[upstreams]]\nprotocol = \"dot\"\nhost = \"8.8.8.8\"\nsni = \"dns.google\"\nport = 853\n",
    )
    .unwrap();

    // First load seeds mydns-profiles.txt with both, and locks mydns-dns.txt to ONLY index 0.
    let loaded = mydns_android::jni_dns_profiles(config.to_str().unwrap());
    let lines: Vec<&str> = loaded.lines().collect();
    assert_eq!(lines[0], "OK");
    assert_eq!(lines[1], "0");
    assert_eq!(lines.len(), 4);
    assert_eq!(
        std::fs::read_to_string(dir.join("mydns-dns.txt")).unwrap(),
        "https://1.1.1.1:443/dns-query?sni=cloudflare-dns.com\n"
    );

    // Selecting index 1 keeps all profiles in mydns-profiles.txt, but writes ONLY index 1 to mydns-dns.txt (no fallback).
    let res = mydns_android::jni_save_dns_selection(
        config.to_str().unwrap(),
        "https://1.1.1.1:443/dns-query?sni=cloudflare-dns.com\ntls://8.8.8.8:853?sni=dns.google\n",
        1,
    );
    assert_eq!(res, "OK|2|1");
    assert_eq!(
        std::fs::read_to_string(dir.join("mydns-dns.txt")).unwrap(),
        "tls://8.8.8.8:853?sni=dns.google\n"
    );
    let cfg = mydns_android::effective_config(&config).unwrap();
    assert_eq!(
        cfg.upstreams.len(),
        1,
        "active core config must have no fallback"
    );
    assert_eq!(cfg.upstreams[0].host, "8.8.8.8");

    let reloaded = mydns_android::jni_dns_profiles(config.to_str().unwrap());
    assert_eq!(reloaded.lines().nth(1), Some("1"));
    let _ = std::fs::remove_dir_all(&dir);
}
