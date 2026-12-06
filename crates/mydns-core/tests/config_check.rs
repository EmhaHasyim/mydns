//! Self-check Task 4: config TOML (§6 spec) + bootstrap IP-literal.
//! ponytail: file config contoh ditulis ke temp oleh test sendiri —
//! tidak ada fixture biner yang disimpan di repo.
use std::net::IpAddr;

use mydns_core::bootstrap::resolve_host;
use mydns_core::config::{load_str, Proto};

const FALLBACK: [IpAddr; 2] = [
    IpAddr::V4(std::net::Ipv4Addr::new(1, 1, 1, 1)),
    IpAddr::V4(std::net::Ipv4Addr::new(8, 8, 8, 8)),
];

#[tokio::test(flavor = "current_thread")]
async fn ip_literal_needs_no_network() {
    assert_eq!(
        resolve_host("1.1.1.1", FALLBACK).await.unwrap(),
        IpAddr::V4(std::net::Ipv4Addr::new(1, 1, 1, 1))
    );
}

#[test]
fn config_example_parses() {
    // §6 spec persis: 1 upstream doh + keepalive 30
    let toml = r#"
[[upstreams]]
protocol = "doh"
host = "1.1.1.1"
port = 443
path = "/dns-query"
sni = "cloudflare-dns.com"

[keepalive]
interval_secs = 30
"#;
    let cfg = load_str(toml).expect("contoh §6 harus parse");
    assert_eq!(cfg.upstreams.len(), 1);
    let u = &cfg.upstreams[0];
    assert_eq!(u.protocol, Proto::Doh);
    assert_eq!(u.host, "1.1.1.1");
    assert_eq!(u.port, 443);
    assert_eq!(u.path, "/dns-query");
    assert_eq!(u.sni, "cloudflare-dns.com");
    assert_eq!(cfg.keepalive_interval.as_secs(), 30);
}

#[test]
fn config_rejects_bad_protocol_and_missing_sni() {
    let bad = r#"
[[upstreams]]
protocol = "gopher"
host = "1.1.1.1"
"#;
    assert!(load_str(bad).is_err(), "protokol tak dikenal harus ditolak");

    // host IP literal wajib sni (cert tidak bisa diverifikasi tanpa nama)
    let no_sni = r#"
[[upstreams]]
protocol = "doh"
host = "1.1.1.1"
"#;
    assert!(
        load_str(no_sni).is_err(),
        "host IP literal tanpa sni harus ditolak"
    );
}

#[test]
fn config_defaults() {
    // path/port/sni default: port 443, path /dns-query, sni = host bila bukan IP
    let minimal = r#"
[[upstreams]]
protocol = "dot"
host = "dns.google"
"#;
    let cfg = load_str(minimal).expect("parse minimal");
    let u = &cfg.upstreams[0];
    assert_eq!(u.port, 443);
    assert_eq!(u.path, "/dns-query");
    assert_eq!(u.sni, "dns.google");
    // keepalive default 30 (§7 spec)
    assert_eq!(cfg.keepalive_interval.as_secs(), 30);
}
