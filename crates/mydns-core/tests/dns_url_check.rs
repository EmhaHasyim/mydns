//! Free-form DNS parser: every example from the approved spec
//! (2026-12-06-mydns-ui-redesign-design.md) is a row here, plus the
//! builder-check precedence rules.

use mydns_core::upstream::{dns_url_for, parse_dns_url, same_upstream, Proto};
use mydns_core::config::load_dns_list;

fn ok(input: &str) -> (Proto, String, u16, String, String) {
    let o = parse_dns_url(input).unwrap_or_else(|e| panic!("{input:?}: {e}"));
    (
        o.cfg.protocol,
        o.cfg.host.clone(),
        o.cfg.port,
        o.cfg.path.clone(),
        o.cfg.sni.clone(),
    )
}

#[test]
fn spec_examples() {
    assert_eq!(
        ok("quic://doh.tiar.app"),
        (
            Proto::Doq,
            "doh.tiar.app".into(),
            784,
            "/dns-query".into(),
            "doh.tiar.app".into()
        )
    );
    assert_eq!(
        ok("doh.tiar.app"),
        (
            Proto::Doh,
            "doh.tiar.app".into(),
            443,
            "/dns-query".into(),
            "doh.tiar.app".into()
        )
    );
    assert_eq!(
        ok("dot.tiar.app"),
        (
            Proto::Dot,
            "dot.tiar.app".into(),
            853,
            "/dns-query".into(),
            "dot.tiar.app".into()
        )
    );
    assert_eq!(
        ok("https://doh.tiar.app/dns-query"),
        (
            Proto::Doh,
            "doh.tiar.app".into(),
            443,
            "/dns-query".into(),
            "doh.tiar.app".into()
        )
    );
    assert_eq!(
        ok("doh.tiar.app:8443/custom"),
        (
            Proto::Doh,
            "doh.tiar.app".into(),
            8443,
            "/custom".into(),
            "doh.tiar.app".into()
        )
    );
    assert_eq!(
        ok("tls://8.8.8.8?sni=dns.google"),
        (
            Proto::Dot,
            "8.8.8.8".into(),
            853,
            "/dns-query".into(),
            "dns.google".into()
        )
    );
}

#[test]
fn rejected() {
    for bad in [
        "1.1.1.1",
        "dns://8.8.8.8",
        "doh.tiar.app?bogus=1",
        "tls://8.8.8.8",
        "",
        "doh.tiar.app:0",
        "doh.tiar.app:99999",
        "https://doh.tiar.app/x#frag",
        "udp://8.8.8.8",
        "example.com",
        "doh.tiar.app:53",
    ] {
        assert!(parse_dns_url(bad).is_err(), "{bad:?} harus ditolak");
    }
    // IP ambiguity error must show the ?sni= example.
    let e = parse_dns_url("1.1.1.1").unwrap_err();
    assert!(e.contains("sni"), "{e}");
    let e = parse_dns_url("tls://8.8.8.8").unwrap_err();
    assert!(e.contains("sni"), "{e}");
}

#[test]
fn precedence_and_labels() {
    // Explicit port always wins over the hostname label hint.
    assert_eq!(ok("doh.host:853").0, Proto::Dot);
    assert_eq!(ok("doh3.host").0, Proto::Doh3);
    assert_eq!(ok("doh://doh.tiar.app").0, Proto::Doh);
    assert_eq!(ok("doq://doh.tiar.app").0, Proto::Doq);
    assert_eq!(ok("h3://doh.tiar.app").0, Proto::Doh3);
    // Path on DoQ: accepted, ignored, warned (never an error).
    let o = parse_dns_url("quic://doh.tiar.app/dns-query").unwrap();
    assert_eq!(o.cfg.protocol, Proto::Doq);
    assert!(!o.warnings.is_empty(), "path DoQ harus jadi warning");
}

#[test]
fn canonical_roundtrip() {
    for input in [
        "quic://doh.tiar.app",
        "doh.tiar.app",
        "dot.tiar.app",
        "https://doh.tiar.app/dns-query",
        "doh.tiar.app:8443/custom",
        "tls://8.8.8.8?sni=dns.google",
    ] {
        let c1 = dns_url_for(&parse_dns_url(input).unwrap().cfg);
        let c2 = dns_url_for(&parse_dns_url(&c1).unwrap().cfg);
        assert_eq!(c1, c2, "round-trip {input:?} -> {c1:?}");
    }
    assert_eq!(
        dns_url_for(&parse_dns_url("quic://doh.tiar.app").unwrap().cfg),
        "quic://doh.tiar.app:784"
    );
    assert_eq!(
        dns_url_for(&parse_dns_url("tls://8.8.8.8?sni=dns.google").unwrap().cfg),
        "tls://8.8.8.8:853?sni=dns.google"
    );
    assert_eq!(
        dns_url_for(&parse_dns_url("doh.tiar.app").unwrap().cfg),
        "https://doh.tiar.app:443/dns-query"
    );
}

#[test]
fn same_upstream_identity() {
    let a = parse_dns_url("doh.tiar.app").unwrap().cfg;
    let b = parse_dns_url("https://doh.tiar.app:443/dns-query")
        .unwrap()
        .cfg;
    assert!(same_upstream(&a, &b));
    let c = parse_dns_url("doh.tiar.app:8443/custom").unwrap().cfg;
    assert!(!same_upstream(&a, &c));
}

#[test]
fn reviewer_regressions() {
    // Non-numeric port must error, not be absorbed into the host.
    assert!(parse_dns_url("doh.tiar.app:abc").is_err());
    assert!(parse_dns_url("doh.tiar.app:").is_err());
    // Bracketed non-IP host must error.
    assert!(parse_dns_url("tls://[notanip]:853").is_err());
    // DoT rows differing only by (runtime-ignored) path still dedupe.
    let dot_plain = parse_dns_url("dot.tiar.app").unwrap().cfg;
    let mut dot_path = parse_dns_url("dot.tiar.app").unwrap().cfg;
    dot_path.path = "/custom".into();
    assert!(same_upstream(&dot_plain, &dot_path));
    // SNI case-insensitive identity (host is lowercased, SNI kept).
    let a = parse_dns_url("tls://8.8.8.8?sni=dns.google").unwrap().cfg;
    let b = parse_dns_url("tls://8.8.8.8?sni=DNS.GOOGLE").unwrap().cfg;
    assert!(same_upstream(&a, &b));
}

#[test]
fn file_fragment_rejected_loud() {
    let dir = std::env::temp_dir().join(format!("mydns-frag-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("mydns-dns.txt");
    std::fs::write(&path, "doh.tiar.app#frag\n").unwrap();
    let err = load_dns_list(&path).err().expect("fragment line must fail");
    assert!(err.to_string().contains("line 1"), "got: {err}");
    let _ = std::fs::remove_dir_all(&dir);
}
