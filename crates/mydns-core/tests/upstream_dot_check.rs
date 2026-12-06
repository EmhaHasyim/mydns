//! Self-check Task 3 untuk jalur DoT: server TLS+DNS lokal (sertifikat
//! self-signed di fixtures/, di-pin sebagai root di test config — bukan
//! webpki-roots), query wire dikirim, balasan identik diterima kembali.
//! Juga membuktikan lazy redial (Review Focus #3): server menutup koneksi
//! di tengah, query berikutnya berhasil setelah dial ulang.
//!
//! ponytail: sertifikat fixture dibuat sekali via openssl (SAN localhost /
//! example.test / 127.0.0.1); bukan rcgen — tanpa dependency dev tambahan
//! selain parser PEM lokal (pem.rs) untuk membaca PEM.

use std::net::SocketAddr;

mod common;

use mydns_core::dns_wire::validate_response;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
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

/// Server DoT test: terima koneksi, baca satu frame DNS, balas (atau tutup
/// koneksi bila `close_first` untuk jalur redial).
async fn spawn_dot_echo_server(close_first: bool) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (certs, key) = common::load_test_cert_key();
    let acceptor = common::tls_acceptor(certs, key);
    tokio::spawn(async move {
        let mut first = true;
        loop {
            let (sock, _) = match listener.accept().await {
                Ok(v) => v,
                Err(_) => return,
            };
            let acceptor = acceptor.clone();
            let close_this = close_first && first;
            first = false;
            tokio::spawn(async move {
                let mut tls = match acceptor.accept(sock).await {
                    Ok(s) => s,
                    Err(_) => return,
                };
                if close_this {
                    // tutup di tengah: baca pun tidak, langsung drop (FIN)
                    drop(tls);
                    return;
                }
                // loop baca frame sampai client tutup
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

fn client_cfg(addr: SocketAddr) -> mydns_core::upstream::UpstreamCfg {
    mydns_core::upstream::UpstreamCfg {
        protocol: mydns_core::upstream::Proto::Dot,
        host: "127.0.0.1".into(),
        addr: std::sync::Arc::new(std::sync::Mutex::new(None)),
        port: addr.port(),
        path: "/dns-query".into(),
        sni: "localhost".into(),
        root_store: common::root_store_with_test_cert(),
    }
}

#[tokio::test(flavor = "current_thread")]
async fn dot_echo_roundtrip_and_keepalive() {
    use mydns_core::upstream::{DotUpstream, Upstream};
    let addr = spawn_dot_echo_server(false).await;
    let up = DotUpstream::new(client_cfg(addr));
    let q = wire_query();
    let resp = up.query(&q).await.expect("DoT echo harus berhasil");
    assert_eq!(resp, wire_response(&q));
    assert!(validate_response(&resp, 0x1234).is_ok());
    // koneksi sama dipakai lagi (reuse) — tidak ada dial baru yang terlihat dari luar
    let resp2 = up.query(&q).await.expect("query kedua di koneksi sama");
    assert_eq!(resp2, resp);
    up.keepalive_ping().await.expect("keepalive DoT");
    // grup ternegosiasi tercatat sebagai string terstruktur, bukan klaim PQ
    let g = up.negotiated_group();
    assert_eq!(
        g.as_deref(),
        Some("tls:X25519MLKEM768"),
        "server PQ lokal harus menegosiasikan grup hybrid pertama"
    );
}

#[tokio::test(flavor = "current_thread")]
async fn dot_lazy_redial_after_silent_close() {
    use mydns_core::upstream::{DotUpstream, Upstream};
    let addr = spawn_dot_echo_server(true).await; // koneksi pertama ditutup server
    let up = DotUpstream::new(client_cfg(addr));
    let q = wire_query();
    // percobaan pertama boleh gagal (dial ke koneksi yang ditutup) atau berhasil
    // bila redial internal menanganinya; yang wajib: query berikutnya berhasil.
    let _ = up.query(&q).await;
    let resp = up
        .query(&q)
        .await
        .expect("setelah close, redial lazy harus berhasil");
    assert_eq!(resp, wire_response(&q));
}

#[tokio::test(flavor = "current_thread")]
async fn dot_dead_server_is_error_not_panic() {
    use mydns_core::upstream::{DotUpstream, UpError, Upstream};
    // port tak terpakai: bind lalu lepas untuk dapat port mati
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    drop(l);
    let cfg = mydns_core::upstream::UpstreamCfg {
        protocol: mydns_core::upstream::Proto::Dot,
        host: "127.0.0.1".into(),
        addr: std::sync::Arc::new(std::sync::Mutex::new(None)),
        port,
        path: "/dns-query".into(),
        sni: "localhost".into(),
        root_store: common::root_store_with_test_cert(),
    };
    let up = DotUpstream::new(cfg);
    let r: Result<Vec<u8>, UpError> = up.query(&wire_query()).await;
    assert!(r.is_err(), "server mati harus Err, bukan panic/hang");
}

/// Server hasil spawn di atas hanya bisa dibuat dengan acceptor PQ;
/// untuk kasus classical-only kita butuh listener sendiri.
#[tokio::test(flavor = "current_thread")]
async fn dot_refuses_classical_only_server() {
    use mydns_core::upstream::{DotUpstream, Upstream};
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (certs, key) = common::load_test_cert_key();
    let acceptor = common::tls_acceptor_classical_only(certs, key);
    tokio::spawn(async move {
        loop {
            let (sock, _) = match listener.accept().await {
                Ok(v) => v,
                Err(_) => return,
            };
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                // Handshake harus gagal di acceptor (client menolak grup
                // klasik); bila lolos, baca/balas seperti echo biasa.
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
                    let resp = wire_response(&buf);
                    let lb = (resp.len() as u16).to_be_bytes();
                    if tls.write_all(&lb).await.is_err() || tls.write_all(&resp).await.is_err() {
                        return;
                    }
                }
            });
        }
    });

    let up = DotUpstream::new(client_cfg(addr));
    let r = up.query(&wire_query()).await;
    assert!(
        r.is_err(),
        "klien PQC-only harus menolak server klasik-only, dapat {r:?}"
    );
    assert!(
        up.negotiated_group().is_none(),
        "tidak boleh ada grup ternegosiasi dari handshake yang ditolak"
    );
}
