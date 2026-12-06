//! Self-check UI Tugas 1+2: `CoreHandle::pool_stats()` counters move
//! after a failed query, and the registered log sink captures the
//! pool failure line (stderr behavior is unchanged v1).
//!
//! Single test on purpose: the log sink is a process-global OnceLock,
//! so this file registers it exactly once.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use mydns_core::config::Config;
use mydns_core::upstream::{Proto, UpstreamCfg};
use tokio::net::UdpSocket;

fn wire_query(id: u16) -> Vec<u8> {
    let mut p = vec![
        (id >> 8) as u8,
        id as u8,
        0x01,
        0x00,
        0,
        1,
        0,
        0,
        0,
        0,
        0,
        0,
    ];
    p.extend([7, b'e', b'x', b'a', b'm', b'p', b'l', b'e']);
    p.extend([3, b'c', b'o', b'm']);
    p.push(0);
    p.extend([0, 1, 0, 1]);
    p
}

#[tokio::test(flavor = "current_thread")]
async fn pool_stats_and_log_sink_observe_failure() {
    let captured: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let sink_cap = captured.clone();
    mydns_core::set_log_sink(move |line| sink_cap.lock().unwrap().push(line));

    // Dead upstream: nothing listens on 127.0.0.1:9, dial is refused.
    let cfg = Config {
        upstreams: vec![UpstreamCfg {
            protocol: Proto::Dot,
            host: "127.0.0.1".into(),
            addr: Arc::new(Mutex::new(None)),
            port: 9,
            path: "/dns-query".into(),
            sni: "localhost".into(),
            root_store: Arc::new(rustls::RootCertStore::empty()),
        }],
        keepalive_interval: Duration::ZERO,
        bind_addr: "127.0.0.1:0".parse().unwrap(),
    };
    let core = mydns_core::start(cfg).await.expect("core starts");

    let before = core.pool_stats();
    assert_eq!(before.len(), 1, "one upstream configured");
    assert_eq!(before[0].attempts, 0, "no queries yet: {before:?}");
    assert_eq!(before[0].successes, 0);
    assert_eq!(before[0].failures, 0);
    assert!(!before[0].unresolved, "IP literal always resolves");

    let srv: SocketAddr = core.local_addr();
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    sock.connect(srv).await.unwrap();
    sock.send(&wire_query(0x5151)).await.unwrap();
    let mut buf = [0u8; 2048];
    let (n, _) = tokio::time::timeout(Duration::from_secs(8), sock.recv_from(&mut buf))
        .await
        .expect("response within 8s")
        .unwrap();
    let resp = &buf[..n];
    assert!(
        resp.len() >= 12 && resp[2] & 0x80 != 0 && resp[3] & 0x0F == 2,
        "dead upstream must yield SERVFAIL: {resp:02x?}"
    );

    let after = core.pool_stats();
    assert_eq!(after[0].attempts, 1, "one query reached the upstream");
    assert_eq!(after[0].failures, 1, "dial refused counts as failure");
    assert_eq!(after[0].successes, 0);

    let lines = captured.lock().unwrap().clone();
    assert!(
        lines.iter().any(|l| l.contains("upstream") && l.contains("failed")),
        "sink must capture the pool failure line, got: {lines:?}"
    );

    core.shutdown().await;
}
