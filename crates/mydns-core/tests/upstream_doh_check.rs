//! Self-check Task 3 untuk jalur DoH: server TLS+h2 lokal (sertifikat
//! fixture yang sama, di-pin sebagai root di test config), POST wire DNS,
//! body balasan identik diterima kembali. Plus: status non-200 →
//! UpError::Http, server mati → Err (bukan panic/hang).
//!
//! ponytail: server h2 memakai crate `h2` yang sama dengan client —
//! ini membuktikan framing DoH kami benar terhadap h2, bukan terhadap
//! server DoH publik. Perilaku terhadap Cloudflare/Google = Task 9.

mod common;

use std::net::SocketAddr;

use futures_util::StreamExt as _;
use tokio::net::TcpListener;

fn wire_query() -> Vec<u8> {
    let mut p = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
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

/// Server DoH test: TLS accept -> h2 server handshake -> per stream, baca
/// body satu frame, balas body yang sama persis (echo), status 200
/// (atau `status` terpilih untuk jalur error).
async fn spawn_doh_echo_server(status: u16) -> SocketAddr {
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
                        let resp = if status == 200 {
                            http::Response::builder()
                                .status(200)
                                .header("content-type", "application/dns-message")
                                .body(())
                                .unwrap()
                        } else {
                            http::Response::builder().status(status).body(()).unwrap()
                        };
                        let mut send = match responder.send_response(resp, false) {
                            Ok(s) => s,
                            Err(_) => return,
                        };
                        if status == 200 {
                            let _ = send.send_data(bytes::Bytes::from(wire_response(&buf)), true);
                        } else {
                            let _ = send.send_data(bytes::Bytes::new(), true);
                        }
                    });
                }
            });
        }
    });
    addr
}

fn doh_cfg(addr: SocketAddr) -> mydns_core::upstream::UpstreamCfg {
    mydns_core::upstream::UpstreamCfg {
        protocol: mydns_core::upstream::Proto::Doh,
        host: "127.0.0.1".into(),
        addr: std::sync::Arc::new(std::sync::Mutex::new(None)),
        port: addr.port(),
        path: "/dns-query".into(),
        sni: "localhost".into(),
        root_store: common::root_store_with_test_cert(),
    }
}

#[tokio::test(flavor = "current_thread")]
async fn doh_echo_roundtrip_and_keepalive() {
    use mydns_core::upstream::{DohUpstream, Upstream};
    let addr = spawn_doh_echo_server(200).await;
    let up = DohUpstream::new(doh_cfg(addr));
    let q = wire_query();
    let resp = up.query(&q).await.expect("DoH echo harus berhasil");
    assert_eq!(resp, wire_response(&q));
    let resp2 = up.query(&q).await.expect("query kedua di koneksi sama");
    assert_eq!(resp2, resp);
    up.keepalive_ping().await.expect("keepalive DoH");
    let g = up.negotiated_group();
    assert!(
        g.as_ref().is_none_or(|s| s.starts_with("tls:")),
        "grup: {g:?}"
    );
}

#[tokio::test(flavor = "current_thread")]
async fn doh_non200_is_http_error() {
    use mydns_core::upstream::{DohUpstream, UpError, Upstream};
    let addr = spawn_doh_echo_server(404).await;
    let up = DohUpstream::new(doh_cfg(addr));
    match up.query(&wire_query()).await {
        Err(UpError::Http(404)) => {}
        other => panic!("harap Http(404), dapat: {other:?}"),
    }
}

/// Like `spawn_doh_echo_server` but the body is fixed `body_len` zero
/// bytes (Tahap 4 oversized-body test): a hostile DoH upstream must not
/// be able to OOM the client by streaming an unbounded body.
async fn spawn_doh_bigbody_server(body_len: usize) -> SocketAddr {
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
                        let (_req, mut responder) = req;
                        let resp = http::Response::builder()
                            .status(200)
                            .header("content-length", body_len.to_string())
                            .body(())
                            .unwrap();
                        let mut send = match responder.send_response(resp, false) {
                            Ok(s) => s,
                            Err(_) => return,
                        };
                        // Chunked: one huge DATA frame would trip h2's
                        // max-frame/flow-control instead of reaching the
                        // client's body accumulator.
                        let chunk = 8192usize;
                        let mut sent = 0usize;
                        while sent < body_len {
                            let n = chunk.min(body_len - sent);
                            let last = sent + n >= body_len;
                            if send
                                .send_data(bytes::Bytes::from(vec![0u8; n]), last)
                                .is_err()
                            {
                                return;
                            }
                            sent += n;
                        }
                    });
                }
            });
        }
    });
    addr
}

#[tokio::test(flavor = "current_thread")]
async fn doh_dead_server_is_error_not_panic() {
    use mydns_core::upstream::{DohUpstream, Upstream};
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    drop(l);
    let up = DohUpstream::new(doh_cfg(SocketAddr::from(([127, 0, 0, 1], port))));
    let r = up.query(&wire_query()).await;
    assert!(r.is_err(), "server mati harus Err, bukan panic/hang");
}

#[tokio::test(flavor = "current_thread")]
async fn doh_oversized_body_is_badframe_not_oom() {
    use mydns_core::upstream::{DohUpstream, UpError, Upstream};
    // 70000 > 65535 cap: client must reject with BadFrame promptly,
    // not accumulate an unbounded body.
    let addr = spawn_doh_bigbody_server(70_000).await;
    let up = DohUpstream::new(doh_cfg(addr));
    match up.query(&wire_query()).await {
        Err(UpError::BadFrame(m)) => {
            assert!(m.contains("65535"), "error harus menyebut cap: {m}");
        }
        other => panic!("harap BadFrame(oversized), dapat: {other:?}"),
    }
}
