//! CONNECT-IP over HTTP/2 against a local mock MASQUE server.
//!
//! Plain TCP (no TLS) on purpose: this exercises the CONNECT request
//! shape, capsule framing, and the session API. TLS/pinning is covered
//! by unit tests in `tls`/`spki`; the live WARP path is the `spike`
//! example.
//!
//! The mock server answers 200 only when the CONNECT request has the
//! expected method/header/authority, so the client-side assertions
//! (session opens, capsules round-trip) observe the server checks too.

use std::time::Duration;

use bytes::Bytes;
use h2::server;
use mydns_masque::h2_connect::{Event, MasqueSession};
use mydns_masque::varint;
use tokio::net::{TcpListener, TcpStream};

const TIMEOUT: Duration = Duration::from_secs(5);

/// One CONNECT-IP stream: 200 + ADDRESS_ASSIGN, then optionally echo
/// every payload capsule. Keeps driving the h2 connection until the
/// client ends the stream.
async fn mock_connect_ip(listener: TcpListener, echo: bool) {
    let (stream, _) = listener.accept().await.unwrap();
    let mut conn = server::handshake(stream).await.unwrap();
    let (request, mut respond) = conn.accept().await.unwrap().unwrap();

    let valid = request.method() == http::Method::CONNECT
        && request
            .headers()
            .get("cf-connect-proto")
            .map(|v| v.as_bytes())
            == Some(b"cf-connect-ip".as_slice())
        && request.uri().authority().map(|a| a.as_str()) == Some("test.example:443");
    let mut body = request.into_body();
    let status = if valid { 200 } else { 400 };
    let response = http::Response::builder().status(status).body(()).unwrap();
    let mut send = respond.send_response(response, false).unwrap();
    if !valid {
        return;
    }

    // ADDRESS_ASSIGN: request id 0, 172.16.0.2/32.
    let mut payload = Vec::new();
    varint::encode(&mut payload, 0);
    payload.extend_from_slice(&[4, 172, 16, 0, 2, 32]);
    let mut frame = Vec::new();
    varint::encode(&mut frame, 1);
    varint::encode(&mut frame, payload.len() as u64);
    frame.extend_from_slice(&payload);
    send.send_data(Bytes::from(frame), false).unwrap();

    loop {
        tokio::select! {
            chunk = body.data() => match chunk {
                Some(Ok(chunk)) if echo => send.send_data(chunk, false).unwrap(),
                Some(Ok(_)) => {}
                _ => break,
            },
            // The h2 connection must keep being polled or neither reads
            // nor writes make progress.
            _ = conn.accept() => {}
        }
    }
}

async fn connect(addr: std::net::SocketAddr) -> MasqueSession {
    let stream = TcpStream::connect(addr).await.unwrap();
    tokio::time::timeout(
        TIMEOUT,
        MasqueSession::connect_over(stream, "test.example:443", 1280),
    )
    .await
    .expect("connect_over finished")
    .expect("CONNECT-IP accepted")
}

#[tokio::test]
async fn connect_ip_over_h2_roundtrip() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(mock_connect_ip(listener, true));

    let mut session = connect(addr).await;

    let first = tokio::time::timeout(TIMEOUT, session.recv_event())
        .await
        .expect("first capsule arrived")
        .unwrap();
    match first {
        Event::AddressAssign(addrs) => {
            assert_eq!(addrs.len(), 1);
            assert_eq!(
                addrs[0].prefix.addr,
                std::net::IpAddr::V4(std::net::Ipv4Addr::new(172, 16, 0, 2))
            );
            assert_eq!(addrs[0].prefix.prefix_len, 32);
        }
        other => panic!("expected ADDRESS_ASSIGN, got {other:?}"),
    }

    let packet = [
        0x45u8, 0, 0, 21, 0, 1, 0, 0, 64, 1, 0, 0, 172, 16, 0, 2, 1, 1, 1, 1, 8,
    ];
    session.send_packet(&packet).await.unwrap();
    let echoed = tokio::time::timeout(TIMEOUT, session.recv_event())
        .await
        .expect("echo arrived")
        .unwrap();
    match echoed {
        Event::Packet(p) => assert_eq!(p, packet),
        other => panic!("expected echoed packet, got {other:?}"),
    }
}

#[tokio::test]
async fn oversized_packet_is_rejected_before_the_wire() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(mock_connect_ip(listener, false));

    let mut session = connect(addr).await;
    let too_big = vec![0u8; 1281];
    let err = session.send_packet(&too_big).await.unwrap_err();
    assert!(err.to_string().contains("mtu"), "{err}");
}
