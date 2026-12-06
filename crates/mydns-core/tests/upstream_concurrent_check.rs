//! Concurrency check (Tahap 2 roadmap §2): parallel queries must run
//! CONCURRENTLY on h2/QUIC upstreams, not serialize on a Mutex.
//! Proof strategy: the fake server delays every response by
//! SERVER_DELAY; N parallel queries then take ~SERVER_DELAY total
//! when concurrent vs N×SERVER_DELAY when serialized. Timeout wraps
//! the whole batch well below the serialized floor, so a
//! serialization regression fails fast instead of hanging.
//! Responses are matched per-query by transaction ID (each query uses
//! a unique ID; echo server mirrors the request ID).

mod common;

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use mydns_core::upstream::Upstream;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

// 250ms per server response; 8 parallel queries: serial = 2.0s+,
// concurrent batches of 4 (DoT pool) = ~0.5s, unlimited (QUIC/h2) = ~0.25s.
const SERVER_DELAY: Duration = Duration::from_millis(250);
const PARALLEL: usize = 8;

fn wire_query(id: u16) -> Vec<u8> {
    let mut p = vec![(id >> 8) as u8, id as u8, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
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

fn id_of(resp: &[u8]) -> u16 {
    u16::from_be_bytes([resp[0], resp[1]])
}

/// Fake DoT server: delays EVERY response by SERVER_DELAY, accepts any
/// number of connections (DoT pool dials several), echoes per request.
async fn spawn_slow_dot() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (certs, key) = common::load_test_cert_key();
    let acceptor = common::tls_acceptor(certs, key);
    tokio::spawn(async move {
        loop {
            let (sock, _) = match listener.accept().await {
                Ok(v) => v,
                Err(_) => return,
            };
            let acceptor = acceptor.clone();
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
                    tokio::time::sleep(SERVER_DELAY).await;
                    let resp = wire_response(&buf);
                    let lb = (resp.len() as u16).to_be_bytes();
                    if tls.write_all(&lb).await.is_err() || tls.write_all(&resp).await.is_err() {
                        return;
                    }
                    let _ = tls.flush().await;
                }
            });
        }
    });
    addr
}

use futures_util::StreamExt as _;

/// Fake DoH (h2) server: delays every stream response by SERVER_DELAY,
/// handles streams concurrently (one task per stream like the DoH check).
async fn spawn_slow_doh() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (certs, key) = common::load_test_cert_key();
    let acceptor = common::tls_acceptor(certs, key);
    tokio::spawn(async move {
        loop {
            let (sock, _) = match listener.accept().await {
                Ok(v) => v,
                Err(_) => return,
            };
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let tls = match acceptor.accept(sock).await {
                    Ok(s) => s,
                    Err(_) => return,
                };
                let mut conn = match h2::server::handshake(tls).await {
                    Ok(c) => c,
                    Err(_) => return,
                };
                loop {
                    let req = match conn.next().await {
                        Some(Ok(v)) => v,
                        _ => return,
                    };
                    tokio::spawn(async move {
                        let (req, mut responder) = req;
                        let mut body = req.into_body();
                        let mut buf = Vec::new();
                        while let Some(chunk) = body.data().await {
                            match chunk {
                                Ok(c) => buf.extend_from_slice(&c),
                                Err(_) => return,
                            }
                        }
                        tokio::time::sleep(SERVER_DELAY).await;
                        let resp = http::Response::builder()
                            .status(200)
                            .header("content-type", "application/dns-message")
                            .body(())
                            .unwrap();
                        let mut send = match responder.send_response(resp, false) {
                            Ok(s) => s,
                            Err(_) => return,
                        };
                        let _ = send.send_data(bytes::Bytes::from(wire_response(&buf)), true);
                    });
                }
            });
        }
    });
    addr
}

fn cfg(addr: SocketAddr, proto: mydns_core::upstream::Proto) -> mydns_core::upstream::UpstreamCfg {
    mydns_core::upstream::UpstreamCfg {
        protocol: proto,
        host: "127.0.0.1".into(),
        addr: std::sync::Arc::new(std::sync::Mutex::new(None)),
        port: addr.port(),
        path: "/dns-query".into(),
        sni: "localhost".into(),
        root_store: common::root_store_with_test_cert(),
    }
}

/// Run `n` parallel queries against `up`; assert every response echoes
/// its own transaction ID, and the whole batch finishes well under the
/// serialized floor (n × SERVER_DELAY).
async fn assert_parallel(up: Arc<dyn Upstream>, label: &str) {
    let label: &'static str = Box::leak(label.to_string().into_boxed_str());
    let start = Instant::now();
    let mut handles = Vec::new();
    for i in 0..PARALLEL {
        let up = up.clone();
        let id = 0x1000 + i as u16;
        handles.push(tokio::spawn(async move {
            let q = wire_query(id);
            let resp = up.query(&q).await.expect("parallel query");
            assert_eq!(id_of(&resp), id, "{label}: response ID mismatch");
            assert_eq!(resp, wire_response(&q), "{label}: bytes mismatch");
        }));
    }
    // Serial floor = 8×250ms = 2.0s. Concurrent (even DoT pool of 4)
    // must land under 1.5s. Timeout makes a regression fail, not hang.
    let batch = async {
        for h in handles {
            h.await.expect("spawned query task");
        }
    };
    tokio::time::timeout(Duration::from_millis(1500), batch)
        .await
        .unwrap_or_else(|_| {
            panic!(
                "{label}: {PARALLEL} parallel queries did not finish in 1.5s \
                 (serialized floor is 2.0s) — upstream lock regression"
            )
        });
    let elapsed = start.elapsed();
    eprintln!("{label}: {PARALLEL} parallel queries in {elapsed:?}");
    assert!(
        elapsed < Duration::from_millis(1500),
        "{label}: took {elapsed:?}, expected < 1.5s"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dot_parallel_queries_run_concurrently() {
    let addr = spawn_slow_dot().await;
    let up = Arc::new(mydns_core::upstream::DotUpstream::new(cfg(
        addr,
        mydns_core::upstream::Proto::Dot,
    ))) as Arc<dyn Upstream>;
    assert_parallel(up, "DoT").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn doh_parallel_queries_run_concurrently() {
    let addr = spawn_slow_doh().await;
    let up = Arc::new(mydns_core::upstream::DohUpstream::new(cfg(
        addr,
        mydns_core::upstream::Proto::Doh,
    ))) as Arc<dyn Upstream>;
    assert_parallel(up, "DoH").await;
}
