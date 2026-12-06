//! Self-check Task 6: local UDP server -> pool -> fake DoT upstream.
//! - valid query: response comes back byte-for-byte from the upstream
//! - malformed query (pointer loop): local SERVFAIL, upstream sees nothing
//! - ID-mismatch response: pool falls through to the next upstream (#2)

use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

mod common;

use mydns_core::config::Config;
use mydns_core::upstream::{Proto, UpstreamCfg};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};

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

fn wire_response(query: &[u8]) -> Vec<u8> {
    let mut r = query.to_vec();
    r[2] |= 0x80;
    r[3] = 0x80;
    r
}

/// Fake DoT upstream. Behavior flag per server instance:
/// - Good: echo a proper response.
/// - WrongId: echo with a mangled transaction ID (pool must reject).
/// - Tc: echo with the TC bit set (pool must forward it, not SERVFAIL).
///
/// Counts how many queries it received.
#[derive(Clone, Copy)]
enum FakeBehavior {
    Good,
    WrongId,
    Tc,
}

async fn spawn_fake_dot(behavior: FakeBehavior) -> (SocketAddr, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let hits = Arc::new(AtomicUsize::new(0));
    let hits2 = hits.clone();
    let (certs, key) = common::load_test_cert_key();
    let acceptor = common::tls_acceptor(certs, key);
    tokio::spawn(async move {
        loop {
            let (sock, _) = match listener.accept().await {
                Ok(v) => v,
                Err(_) => return,
            };
            let acceptor = acceptor.clone();
            let hits = hits2.clone();
            tokio::spawn(async move {
                let mut tls = match acceptor.accept(sock).await {
                    Ok(s) => s,
                    Err(_) => return,
                };
                loop {
                    let mut lenb = [0u8; 2];
                    if tls.read_exact(&mut lenb).await.is_err() {
                        return;
                    }
                    let n = u16::from_be_bytes(lenb) as usize;
                    let mut buf = vec![0u8; n];
                    if tls.read_exact(&mut buf).await.is_err() {
                        return;
                    }
                    hits.fetch_add(1, Ordering::SeqCst);
                    let mut resp = wire_response(&buf);
                    match behavior {
                        FakeBehavior::WrongId => resp[0] ^= 0xFF,
                        FakeBehavior::Tc => resp[2] |= 0x02,
                        FakeBehavior::Good => {}
                    }
                    let lb = (resp.len() as u16).to_be_bytes();
                    if tls.write_all(&lb).await.is_err() || tls.write_all(&resp).await.is_err() {
                        return;
                    }
                    let _ = tls.flush().await;
                }
            });
        }
    });
    (addr, hits)
}

fn cfg_for(addr: SocketAddr, root_store: Arc<rustls::RootCertStore>) -> UpstreamCfg {
    UpstreamCfg {
        protocol: Proto::Dot,
        host: "127.0.0.1".into(),
        addr: std::sync::Arc::new(std::sync::Mutex::new(None)),
        port: addr.port(),
        path: "/dns-query".into(),
        sni: "localhost".into(),
        root_store,
    }
}

async fn udp_exchange(server: SocketAddr, query: &[u8]) -> Vec<u8> {
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    sock.connect(server).await.unwrap();
    sock.send(query).await.unwrap();
    let mut buf = [0u8; 2048];
    let (n, _) = tokio::time::timeout(Duration::from_secs(5), sock.recv_from(&mut buf))
        .await
        .expect("UDP response within 5s")
        .unwrap();
    buf[..n].to_vec()
}

fn is_servfail(resp: &[u8]) -> bool {
    resp.len() >= 12 && resp[2] & 0x80 != 0 && resp[3] & 0x0F == 2
}

#[tokio::test(flavor = "current_thread")]
async fn e2e_valid_query_reaches_upstream() {
    let (up_addr, hits) = spawn_fake_dot(FakeBehavior::Good).await;
    let cfg = Config {
        upstreams: vec![cfg_for(up_addr, common::root_store_with_test_cert())],
        keepalive_interval: Duration::ZERO,
        bind_addr: "127.0.0.1:0".parse().unwrap(),
    };
    let core = mydns_core::start(cfg).await.expect("core starts");
    let srv = core.local_addr();
    let q = wire_query(0x1234);
    let resp = udp_exchange(srv, &q).await;
    assert_eq!(
        resp,
        wire_response(&q),
        "response must be upstream bytes unchanged"
    );
    assert_eq!(
        hits.load(Ordering::SeqCst),
        1,
        "upstream saw exactly one query"
    );
    core.shutdown().await;
}

#[tokio::test(flavor = "current_thread")]
async fn e2e_malformed_query_servfail_upstream_untouched() {
    let (up_addr, hits) = spawn_fake_dot(FakeBehavior::Good).await;
    let cfg = Config {
        upstreams: vec![cfg_for(up_addr, common::root_store_with_test_cert())],
        keepalive_interval: Duration::ZERO,
        bind_addr: "127.0.0.1:0".parse().unwrap(),
    };
    let core = mydns_core::start(cfg).await.expect("core starts");
    let srv = core.local_addr();
    // pointer loop: question name is a pointer to itself (offset 12 -> 12)
    let mut bad = vec![0xAB, 0xCD, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
    bad.extend([0xC0, 0x0C, 0, 1, 0, 1]);
    let resp = udp_exchange(srv, &bad).await;
    assert!(
        is_servfail(&resp),
        "expected local SERVFAIL, got: {resp:02x?}"
    );
    assert_eq!(
        hits.load(Ordering::SeqCst),
        0,
        "upstream must not receive malformed queries"
    );
    core.shutdown().await;
}

#[tokio::test(flavor = "current_thread")]
async fn e2e_id_mismatch_falls_through_to_next_upstream() {
    // First upstream answers with a wrong transaction ID; pool must reject
    // that response and use the second (good) upstream.
    let (bad_addr, _bad_hits) = spawn_fake_dot(FakeBehavior::WrongId).await;
    let (good_addr, good_hits) = spawn_fake_dot(FakeBehavior::Good).await;
    let root = common::root_store_with_test_cert();
    let cfg = Config {
        upstreams: vec![cfg_for(bad_addr, root.clone()), cfg_for(good_addr, root)],
        keepalive_interval: Duration::ZERO,
        bind_addr: "127.0.0.1:0".parse().unwrap(),
    };
    let core = mydns_core::start(cfg).await.expect("core starts");
    let srv = core.local_addr();
    let q = wire_query(0x2222);
    let resp = udp_exchange(srv, &q).await;
    assert_eq!(
        resp,
        wire_response(&q),
        "must come from the second (good) upstream"
    );
    assert_eq!(good_hits.load(Ordering::SeqCst), 1);
    core.shutdown().await;
}

#[tokio::test(flavor = "current_thread")]
async fn e2e_tcp_local_query_reaches_upstream() {
    let (up_addr, hits) = spawn_fake_dot(FakeBehavior::Good).await;
    let cfg = Config {
        upstreams: vec![cfg_for(up_addr, common::root_store_with_test_cert())],
        keepalive_interval: Duration::ZERO,
        bind_addr: "127.0.0.1:0".parse().unwrap(),
    };
    let core = mydns_core::start(cfg).await.expect("core starts");
    let mut tcp = TcpStream::connect(core.tcp_addr()).await.unwrap();
    let q = wire_query(0x3333);
    let lb = (q.len() as u16).to_be_bytes();
    tcp.write_all(&lb).await.unwrap();
    tcp.write_all(&q).await.unwrap();
    let mut lenb = [0u8; 2];
    tokio::time::timeout(Duration::from_secs(5), tcp.read_exact(&mut lenb))
        .await
        .expect("TCP response within 5s")
        .unwrap();
    let n = u16::from_be_bytes(lenb) as usize;
    let mut buf = vec![0u8; n];
    tcp.read_exact(&mut buf).await.unwrap();
    assert_eq!(buf, wire_response(&q));
    assert_eq!(hits.load(Ordering::SeqCst), 1);
    core.shutdown().await;
}

#[tokio::test(flavor = "current_thread")]
async fn e2e_tc_response_forwarded_not_servfail() {
    // Upstream answers with TC=1: the pool must forward it untouched
    // (RFC 1035 §6.1 — client retries over TCP), NOT turn it into a
    // SERVFAIL and NOT fall through to a second upstream.
    let (tc_addr, tc_hits) = spawn_fake_dot(FakeBehavior::Tc).await;
    let (good_addr, good_hits) = spawn_fake_dot(FakeBehavior::Good).await;
    let root = common::root_store_with_test_cert();
    let cfg = Config {
        upstreams: vec![cfg_for(tc_addr, root.clone()), cfg_for(good_addr, root)],
        keepalive_interval: Duration::ZERO,
        bind_addr: "127.0.0.1:0".parse().unwrap(),
    };
    let core = mydns_core::start(cfg).await.expect("core starts");
    let srv = core.local_addr();
    // EDNS client advertising 4096 so the (short) TC response fits UDP.
    let mut q = wire_query(0x4444);
    q[11] = 1; // ARCOUNT=1
    q.push(0);
    q.extend([0, 41, 0x10, 0x00, 0, 0, 0, 0, 0, 0]); // OPT, 4096
    let resp = udp_exchange(srv, &q).await;
    assert_eq!(
        resp[2] & 0x02,
        0x02,
        "TC must reach the client: {resp:02x?}"
    );
    assert!(!is_servfail(&resp), "TC must not become SERVFAIL");
    assert_eq!(tc_hits.load(Ordering::SeqCst), 1);
    assert_eq!(
        good_hits.load(Ordering::SeqCst),
        0,
        "second upstream must not be consulted for a valid TC response"
    );
    core.shutdown().await;
}
