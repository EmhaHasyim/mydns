//! Manual public-upstream smoke (roadmap Tahap 5 langkah 18).
//!
//! NOT a test: hits real public resolvers. Run explicitly:
//!   cargo run --release -p mydns-core --example smoke_public
//!
//! Sends one A query for example.com through a 3-entry pool
//! (DoT 8.8.8.8, DoH cloudflare-dns.com, DoT 1.1.1.1) and prints, per
//! entry: success/failure and the negotiated kx group. DoT/DoH report
//! the true group; QUIC (not used here) would report None — documented
//! in README. ponytail: throwaway diagnostic, deleted after recording
//! results in docs/research/.

use std::net::IpAddr;
use std::time::Duration;

use mydns_core::pool::Pool;
use mydns_core::upstream::{Proto, UpstreamCfg};

fn cfg(proto: Proto, host: &str, port: u16, sni: &str) -> UpstreamCfg {
    UpstreamCfg {
        protocol: proto,
        host: host.to_string(),
        port,
        sni: sni.to_string(),
        path: "/dns-query".to_string(),
        addr: std::sync::Arc::new(std::sync::Mutex::new(
            host.parse::<IpAddr>().ok(),
        )),
        root_store: std::sync::Arc::new(rustls::RootCertStore::empty()),
    }
}

#[tokio::main(flavor = "multi_thread", worker_threads = 2)]
async fn main() {
    let cfgs = vec![
        cfg(Proto::Dot, "8.8.8.8", 853, "dns.google"),
        cfg(Proto::Doh, "1.1.1.1", 443, "cloudflare-dns.com"),
        cfg(Proto::Dot, "1.1.1.1", 853, "cloudflare-dns.com"),
    ];
    let pool = Pool::build(cfgs, [IpAddr::from([1, 1, 1, 1]), IpAddr::from([8, 8, 8, 8])], Duration::from_secs(0))
        .await
        .expect("pool build");

    // Query: example.com A, ID 0x1234 (+ OPT, some DoH servers reject bare queries).
    let mut q = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 1, 0, 0];
    q.extend([7, b'e', b'x', b'a', b'm', b'p', b'l', b'e']);
    q.extend([3, b'c', b'o', b'm']);
    q.push(0);
    q.extend([0, 1, 0, 1]);
    q.push(0); // OPT root name
    q.extend([0, 41, 0x10, 0x00, 0, 0, 0, 0, 0, 0]); // OPT udp 4096

    // Single-entry pools so each upstream is exercised on its own merit
    // (pool.query stops at first success; per-entry stats below show it).
    let _ = &pool;
    for (i, (proto, host, port, sni)) in [
        (Proto::Dot, "8.8.8.8", 853, "dns.google"),
        (Proto::Doh, "1.1.1.1", 443, "cloudflare-dns.com"),
        (Proto::Dot, "1.1.1.1", 853, "cloudflare-dns.com"),
    ]
    .iter()
    .enumerate()
    {
        let single = Pool::build(
            vec![cfg(*proto, host, *port, sni)],
            [IpAddr::from([1, 1, 1, 1]), IpAddr::from([8, 8, 8, 8])],
            Duration::from_secs(0),
        )
        .await
        .expect("pool build");
        match single.query(&q).await {
            Ok(resp) => {
                println!(
                    "[{}] {proto:?} {host}:{port} OK resp={}B groups={:?}",
                    i + 1,
                    resp.len(),
                    single.negotiated_groups()
                );
            }
            Err(e) => {
                println!("[{}] {proto:?} {host}:{port} FAILED: {e}", i + 1);
            }
        }
        println!("     stats: {:?}", single.stats());
    }
}
