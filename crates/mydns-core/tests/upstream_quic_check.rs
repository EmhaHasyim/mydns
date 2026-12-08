// Task 5: DoQ + DoH3. Server QUIC lokal (quinn) memakai sertifikat fixture
// yang sama dengan DoT/DoH. BUKTI LOKAL saja — handshake ke server publik
// nyata adalah Task 9 (§9 spec), tidak diklaim di sini.
mod common;

use std::net::SocketAddr;
use std::sync::Arc;

use mydns_core::upstream::{Doh3Upstream, DoqUpstream, Proto, Upstream};
use quinn::crypto::rustls::QuicClientConfig;

// ----- helpers -------------------------------------------------------------

fn quic_client_config(
    root_store: &Arc<rustls::RootCertStore>,
    alpn: &[&[u8]],
) -> quinn::ClientConfig {
    let provider = mydns_core::pq::crypto_provider();
    let mut tls_cfg = rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("tls13")
        .with_root_certificates((*root_store).clone())
        .with_no_client_auth();
    tls_cfg.alpn_protocols = alpn.iter().map(|a| a.to_vec()).collect();
    tls_cfg.enable_early_data = true;
    let quic_crypto = QuicClientConfig::try_from(Arc::new(tls_cfg)).expect("initial suite present");
    let mut client = quinn::ClientConfig::new(Arc::new(quic_crypto));
    let mut transport = quinn::TransportConfig::default();
    transport.max_idle_timeout(Some(
        quinn::IdleTimeout::try_from(std::time::Duration::from_secs(60)).unwrap(),
    ));
    transport.keep_alive_interval(Some(std::time::Duration::from_secs(5)));
    client.transport_config(Arc::new(transport));
    client
}

// ----- DoQ server ----------------------------------------------------------

fn server_config(alpn: &[&[u8]]) -> quinn::ServerConfig {
    let (certs, key) = common::load_test_cert_key();
    let mut tls_cfg =
        rustls::ServerConfig::builder_with_provider(mydns_core::pq::crypto_provider())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .expect("tls13 server")
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .expect("test cert server");
    tls_cfg.alpn_protocols = alpn.iter().map(|a| a.to_vec()).collect();
    let crypto = quinn::crypto::rustls::QuicServerConfig::try_from(Arc::new(tls_cfg))
        .expect("quic server crypto");
    quinn::ServerConfig::with_crypto(Arc::new(crypto))
}

async fn spawn_doq_server() -> SocketAddr {
    let mut server_cfg = server_config(&[b"doq"]);
    let mut transport = quinn::TransportConfig::default();
    transport.max_idle_timeout(Some(
        quinn::IdleTimeout::try_from(std::time::Duration::from_secs(10)).unwrap(),
    ));
    server_cfg.transport_config(Arc::new(transport));

    let endpoint = quinn::Endpoint::server(server_cfg, "127.0.0.1:0".parse().unwrap()).unwrap();
    let addr = endpoint.local_addr().unwrap();
    tokio::spawn(async move {
        while let Some(incoming) = endpoint.accept().await {
            tokio::spawn(async move {
                let Ok(conn) = incoming.await else { return };
                loop {
                    let Ok((mut send, mut recv)) = conn.accept_bi().await else {
                        break;
                    };
                    let Ok(bytes) = recv.read_to_end(65535).await else {
                        continue;
                    };
                    let resp = common::wire_response(&bytes);
                    let _ = send.write_all(&resp).await;
                    let _ = send.finish();
                }
            });
        }
    });
    addr
}

// ----- DoH3 server ---------------------------------------------------------

async fn spawn_doh3_server(status: u16) -> SocketAddr {
    let server_cfg = server_config(&[b"h3"]);
    let endpoint = quinn::Endpoint::server(server_cfg, "127.0.0.1:0".parse().unwrap()).unwrap();
    let addr = endpoint.local_addr().unwrap();
    tokio::spawn(async move {
        while let Some(incoming) = endpoint.accept().await {
            tokio::spawn(async move {
                let Ok(conn) = incoming.await else { return };
                let Ok(mut h3_conn) = h3::server::builder()
                    .build(h3_quinn::Connection::new(conn))
                    .await
                else {
                    return;
                };
                loop {
                    let Ok(Some(resolver)) = h3_conn.accept().await else {
                        break;
                    };
                    let Ok((req, mut stream)) = resolver.resolve_request().await else {
                        continue;
                    };
                    let _ = req;
                    let mut body: Vec<u8> = Vec::new();
                    while let Ok(Some(chunk)) = stream.recv_data().await {
                        use bytes::Buf as _;
                        body.extend_from_slice(chunk.chunk());
                    }
                    let _ = stream
                        .send_response(http::Response::builder().status(status).body(()).unwrap())
                        .await;
                    if status == 200 {
                        let resp = common::wire_response(&body);
                        let _ = stream.send_data(bytes::Bytes::from(resp)).await;
                    }
                    let _ = stream.finish().await;
                }
            });
        }
    });
    addr
}

#[tokio::test(flavor = "current_thread")]
async fn doq_echo_roundtrip_and_keepalive() {
    let server_addr = spawn_doq_server().await;
    let mut endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    endpoint.set_default_client_config(quic_client_config(
        &common::root_store_with_test_cert(),
        &[b"doq"],
    ));

    let up = DoqUpstream::new(
        common::upstream_cfg(
            Proto::Doq,
            "127.0.0.1",
            server_addr.port(),
            common::root_store_with_test_cert(),
        ),
        endpoint.clone(),
        std::time::Duration::from_secs(30),
    );

    // no connection yet: ping must not dial
    up.keepalive_ping().await.expect("ping without conn is Ok");

    let q = common::wire_query(0x1020);
    let resp = up.query(&q).await.expect("doq echo");
    assert_eq!(resp.len(), q.len());
    assert_eq!(&resp[0..2], &[0x10, 0x20]);
    assert!(resp[2] & 0x80 != 0, "QR bit");

    up.keepalive_ping().await.expect("ping on live conn");

    // Grup kx ternegosiasi harus terbaca dari handshake data quinn
    // (feature __rustls-post-quantum-test) — server PQ lokal
    // menegosiasikan grup hybrid pertama.
    assert_eq!(
        up.negotiated_group().as_deref(),
        Some("tls:X25519MLKEM768"),
        "DoQ harus melaporkan grup PQ ternegosiasi"
    );
}

#[tokio::test(flavor = "current_thread")]
async fn doh3_echo_roundtrip_and_keepalive() {
    let server_addr = spawn_doh3_server(200).await;
    let mut endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    endpoint.set_default_client_config(quic_client_config(
        &common::root_store_with_test_cert(),
        &[b"h3"],
    ));

    let up = Doh3Upstream::new(
        common::upstream_cfg(
            Proto::Doh3,
            "127.0.0.1",
            server_addr.port(),
            common::root_store_with_test_cert(),
        ),
        endpoint.clone(),
        std::time::Duration::from_secs(30),
    );

    up.keepalive_ping().await.expect("ping without conn is Ok");
    let q = common::wire_query(0x3030);
    let resp = up.query(&q).await.expect("doh3 echo");
    assert_eq!(&resp[0..2], &[0x30, 0x30]);
    up.keepalive_ping().await.expect("ping on live h3 conn");
    assert_eq!(
        up.negotiated_group().as_deref(),
        Some("tls:X25519MLKEM768"),
        "DoH3 harus melaporkan grup PQ ternegosiasi"
    );
}

#[tokio::test(flavor = "current_thread")]
async fn doh3_non200_is_http_error() {
    use mydns_core::upstream::UpError;
    let server_addr = spawn_doh3_server(502).await;
    let mut endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    endpoint.set_default_client_config(quic_client_config(
        &common::root_store_with_test_cert(),
        &[b"h3"],
    ));
    let up = Doh3Upstream::new(
        common::upstream_cfg(
            Proto::Doh3,
            "127.0.0.1",
            server_addr.port(),
            common::root_store_with_test_cert(),
        ),
        endpoint,
        std::time::Duration::from_secs(30),
    );
    match up.query(&common::wire_query(0x3031)).await {
        Err(UpError::Http(502)) => {}
        other => panic!("expected Http(502), got {other:?}"),
    }
}

#[tokio::test(flavor = "current_thread")]
async fn doq_dead_server_is_error_not_panic() {
    let mut endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    endpoint.set_default_client_config(quic_client_config(
        &common::root_store_with_test_cert(),
        &[b"doq"],
    ));
    let up = DoqUpstream::new(
        common::upstream_cfg(
            Proto::Doq,
            "127.0.0.1",
            9,
            common::root_store_with_test_cert(),
        ),
        endpoint,
        std::time::Duration::from_secs(30),
    );
    let r = up.query(&common::wire_query(0x4040)).await;
    assert!(r.is_err(), "dead server must error, got {r:?}");
}
