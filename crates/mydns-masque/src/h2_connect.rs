//! CONNECT-IP session over HTTP/2 (the path usque calls HTTP/2 mode).
//!
//! Request: `CONNECT` to the configured authority with
//! `cf-connect-proto: cf-connect-ip`. Request and response bodies carry
//! Capsule Protocol frames. WARP's h2 transport uses `DATAGRAM`
//! capsules for payload (assigned addresses come from the enrolled
//! config), but control capsules from the server are surfaced too.

use bytes::{Bytes, BytesMut};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

use crate::capsule::{self, AssignedAddress, IpRoute};
use crate::config::MasqueConfig;
use crate::MasqueError;

#[derive(Debug)]
pub enum Event {
    /// One raw IP packet from the tunnel.
    Packet(Vec<u8>),
    AddressAssign(Vec<AssignedAddress>),
    AddressRequest(Vec<AssignedAddress>),
    RouteAdvertisement(Vec<IpRoute>),
    /// Capsule type we do not handle yet; payload was consumed.
    Unknown(u64),
    /// Peer finished the stream.
    Closed,
}

pub struct MasqueSession {
    sender: MasqueSender,
    receiver: MasqueReceiver,
}

/// Write half of a CONNECT-IP session (one task owns it).
pub struct MasqueSender {
    send: h2::SendStream<Bytes>,
    mtu: usize,
}

/// Read half of a CONNECT-IP session (one task owns it).
pub struct MasqueReceiver {
    recv: h2::RecvStream,
    buf: BytesMut,
}

impl MasqueSession {
    /// Dial the MASQUE edge over TLS and start a CONNECT-IP session.
    pub async fn open(cfg: &MasqueConfig) -> Result<Self, MasqueError> {
        let tls = crate::tls::client_config(cfg)?;
        let tcp = TcpStream::connect(cfg.endpoint).await?;
        tcp.set_nodelay(true)?;
        let sni = rustls::pki_types::ServerName::try_from(cfg.sni.clone())
            .map_err(|e| MasqueError::Tls(format!("sni {}: {e}", cfg.sni)))?;
        let stream = TlsConnector::from(tls).connect(sni, tcp).await?;
        Self::connect_over(stream, &cfg.authority, cfg.mtu as usize).await
    }

    /// Start CONNECT-IP on any HTTP/2 byte stream. Transport-agnostic so
    /// tests run over plain TCP without TLS.
    pub async fn connect_over<S>(io: S, authority: &str, mtu: usize) -> Result<Self, MasqueError>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let (send_req, conn) = h2::client::handshake(io).await?;
        tokio::spawn(async move {
            if let Err(e) = conn.await {
                crate::emit_log(format!("mydns-masque: h2 connection ended: {e}"));
            }
        });
        let mut send_req = send_req.ready().await?;
        let req = http::Request::builder()
            .method(http::Method::CONNECT)
            .version(http::Version::HTTP_2)
            .uri(format!("https://{authority}"))
            .header("cf-connect-proto", "cf-connect-ip")
            // Mirrors usque's WARP h2 handshake headers. NOTE: this says
            // PQ is not used at the CONNECT layer — but our tunnel TLS
            // now offers PQ hybrids first (tls::tunnel_crypto_provider),
            // so sending `false` may tell the edge to skip PQ even when
            // it could negotiate it. Kept for wire compatibility with
            // the observed working spike; verify live before changing.
            .header("pq-enabled", "false")
            .header("user-agent", "")
            .body(())?;
        let (response, send) = send_req.send_request(req, false)?;
        let response = response.await?;
        let status = response.status();
        if !status.is_success() {
            return Err(MasqueError::ConnectStatus(status.as_u16()));
        }
        Ok(MasqueSession {
            sender: MasqueSender { send, mtu },
            receiver: MasqueReceiver {
                recv: response.into_body(),
                buf: BytesMut::new(),
            },
        })
    }

    /// Send one raw IP packet as a `DATAGRAM` capsule.
    pub async fn send_packet(&mut self, packet: &[u8]) -> Result<(), MasqueError> {
        self.sender.send_packet(packet).await
    }

    /// Next tunnel event. Reads more stream data as needed.
    pub async fn recv_event(&mut self) -> Result<Event, MasqueError> {
        self.receiver.recv_event().await
    }

    /// Split into independent write/read halves (TUN pump: one task each).
    pub fn split(self) -> (MasqueSender, MasqueReceiver) {
        (self.sender, self.receiver)
    }
}

impl MasqueSender {
    /// Send one raw IP packet as a `DATAGRAM` capsule.
    pub async fn send_packet(&mut self, packet: &[u8]) -> Result<(), MasqueError> {
        if packet.len() > self.mtu {
            return Err(MasqueError::Io(format!(
                "packet {} bytes exceeds mtu {}",
                packet.len(),
                self.mtu
            )));
        }
        // ponytail: send_data buffers without capacity reservation; fine
        // for a spike, the TUN pump must reserve_capacity before this.
        self.send
            .send_data(Bytes::from(capsule::encode_datagram(packet)), false)?;
        Ok(())
    }

    /// Gracefully finish the request stream (sends END_STREAM).
    pub async fn close(mut self) -> Result<(), MasqueError> {
        self.send.send_data(Bytes::new(), true)?;
        Ok(())
    }
}

impl MasqueReceiver {
    /// Next tunnel event. Reads more stream data as needed.
    pub async fn recv_event(&mut self) -> Result<Event, MasqueError> {
        loop {
            if let Some(c) = capsule::parse(&mut self.buf)? {
                return Ok(match c {
                    capsule::Capsule::Datagram(p) => Event::Packet(p),
                    capsule::Capsule::AddressAssign(a) => Event::AddressAssign(a),
                    capsule::Capsule::AddressRequest(a) => Event::AddressRequest(a),
                    capsule::Capsule::RouteAdvertisement(r) => Event::RouteAdvertisement(r),
                    capsule::Capsule::Unknown { typ, .. } => Event::Unknown(typ),
                });
            }
            match self.recv.data().await {
                Some(Ok(chunk)) => self.buf.extend_from_slice(&chunk),
                Some(Err(e)) => return Err(e.into()),
                None => return Ok(Event::Closed),
            }
        }
    }
}
