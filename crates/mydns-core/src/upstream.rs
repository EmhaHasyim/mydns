//! Upstream trait + DoT/DoH implementations.
//!
//! ponytail ceiling: one connection per upstream, kept in the struct itself
//! behind a Mutex; concurrent queries on the same upstream serialize on it.
//! v1 is single-short-path by design (§6 spec: no racing/load-balancing);
//! upgrade path is a session pool (Task 6 wraps these impls if needed).
//! TCP half-close / silent-dead connection: query fails once, next query
//! redials lazily (Review Focus #3) — no background reconnect loop.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use rustls::pki_types::ServerName;
use rustls::ClientConfig;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::Mutex as AsyncMutex;
use tokio::time::timeout;
use tokio_rustls::TlsConnector;

/// Dial timeout shared by every impl (plan Task 6 uses 5s per query; the dial
/// itself gets the same budget — ponytail: one constant, no config knob).
pub const DIAL_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug)]
pub enum UpError {
    /// TCP/TLS dial failed (server down, refused, SNI/cert mismatch).
    Dial(String),
    /// Connection died mid-query (FIN/RST); caller should retry — redial is lazy.
    Io(String),
    /// Upstream replied with a non-200 HTTP status (DoH).
    Http(u16),
    /// Framing broken (length mismatch, empty body).
    BadFrame(String),
}

impl std::fmt::Display for UpError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            UpError::Dial(m) => write!(f, "dial: {m}"),
            UpError::Io(m) => write!(f, "io: {m}"),
            UpError::Http(c) => write!(f, "http {c}"),
            UpError::BadFrame(m) => write!(f, "bad frame: {m}"),
        }
    }
}
impl std::error::Error for UpError {}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Proto {
    Dot,
    Doh,
    Doq,
    Doh3,
}

/// Field-for-field the §6 spec config shape; Task 4's config.rs parses TOML
/// into this exact struct (field names are the contract, per the plan).
pub struct UpstreamCfg {
    pub protocol: Proto,
    /// Configured host exactly as written in TOML: IP literal preferred,
    /// hostname preserved for SNI/bootstrap (Task 4).
    pub host: String,
    pub port: u16,
    pub path: String,
    pub sni: String,
    /// Resolved dial address for `host`, filled by bootstrap (Task 4).
    /// None = not resolved yet. Task 3 dials only when `host` itself parses
    /// as an IP literal (bootstrap lands in Task 4).
    pub addr: Option<IpAddr>,
    /// Root store to verify against. Production: webpki-roots.
    /// Tests: the pinned test cert (Task 3, fixtures/).
    pub root_store: Arc<rustls::RootCertStore>,
}

/// ponytail: UpstreamCfg is built by config.rs (Task 4); no Default, no builder.
impl UpstreamCfg {
    /// Address to dial: explicit `addr` (bootstrap) wins; otherwise `host`
    /// must itself be an IP literal — hostname resolution is bootstrap's job
    /// (Task 4), never this layer's.
    pub fn dial_addr(&self) -> Result<IpAddr, UpError> {
        if let Some(a) = self.addr {
            return Ok(a);
        }
        self.host.parse::<IpAddr>().map_err(|_| {
            UpError::Dial(format!(
                "host {} is not an IP literal; bootstrap (Task 4) must resolve it first",
                self.host
            ))
        })
    }
}

#[async_trait::async_trait]
pub trait Upstream: Send + Sync {
    /// Send one DNS wire query, return one DNS wire response (bytes unchanged).
    async fn query(&self, wire: &[u8]) -> Result<Vec<u8>, UpError>;
    /// Cheap liveness probe over the EXISTING connection. Must never dial.
    async fn keepalive_ping(&self) -> Result<(), UpError>;
    /// Negotiated key-exchange group, e.g. "tls:X25519MLKEM768" — or None
    /// before first handshake. Debug-format of the rustls NamedGroup.
    fn negotiated_group(&self) -> Option<String>;
}

/// The one TLS client config shape used by DoT and DoH: PQ group first
/// (Task 1), ALPN per protocol. Rebuilt per dial — cheap, no shared state.
fn tls_config(root_store: &Arc<rustls::RootCertStore>, alpn: &[&[u8]]) -> Arc<ClientConfig> {
    let mut cfg = ClientConfig::builder_with_provider(crate::pq::crypto_provider())
        .with_safe_default_protocol_versions()
        .expect("tls12+tls13 always available in aws-lc-rs provider")
        .with_root_certificates((*root_store).clone())
        .with_no_client_auth();
    cfg.alpn_protocols = alpn.iter().map(|a| a.to_vec()).collect();
    Arc::new(cfg)
}

fn server_name(sni: &str) -> Result<ServerName<'static>, UpError> {
    ServerName::try_from(sni.to_string()).map_err(|e| UpError::Dial(format!("sni: {e}")))
}

/// NamedGroup has no Display; Debug gives the variant name ("X25519MLKEM768").
fn group_label(g: &dyn rustls::crypto::SupportedKxGroup) -> String {
    format!("tls:{:?}", g.name())
}

/// DNS-over-TLS (RFC 7858): 2-byte BE length prefix, one query in flight per
/// connection (Mutex serializes; reuse across queries).
pub struct DotUpstream {
    cfg: UpstreamCfg,
    conn: AsyncMutex<Option<tokio_rustls::client::TlsStream<TcpStream>>>,
    group: AsyncMutex<Option<String>>,
}

impl DotUpstream {
    pub fn new(cfg: UpstreamCfg) -> Self {
        DotUpstream { cfg, conn: AsyncMutex::new(None), group: AsyncMutex::new(None) }
    }

    async fn dial(&self) -> Result<tokio_rustls::client::TlsStream<TcpStream>, UpError> {
        let addr = self.cfg.dial_addr()?;
        let tcp = timeout(
            DIAL_TIMEOUT,
            TcpStream::connect((addr, self.cfg.port)),
        )
        .await
        .map_err(|_| UpError::Dial("tcp connect timeout".into()))?
        .map_err(|e| UpError::Dial(e.to_string()))?;
        let connector = TlsConnector::from(tls_config(&self.cfg.root_store, &[b"dot"]));
        let name = server_name(&self.cfg.sni)?;
        let tls = timeout(DIAL_TIMEOUT, connector.connect(name, tcp))
            .await
            .map_err(|_| UpError::Dial("tls handshake timeout".into()))?
            .map_err(|e| UpError::Dial(e.to_string()))?;
        if let Some(g) = tls.get_ref().1.negotiated_key_exchange_group() {
            *self.group.lock().await = Some(group_label(g));
        }
        Ok(tls)
    }

    async fn query_on(
        tls: &mut tokio_rustls::client::TlsStream<TcpStream>,
        wire: &[u8],
    ) -> Result<Vec<u8>, UpError> {
        let lb = (wire.len() as u16).to_be_bytes();
        tls.write_all(&lb).await.map_err(|e| UpError::Io(e.to_string()))?;
        tls.flush().await.map_err(|e| UpError::Io(e.to_string()))?;
        tls.write_all(wire).await.map_err(|e| UpError::Io(e.to_string()))?;
        tls.flush().await.map_err(|e| UpError::Io(e.to_string()))?;
        let mut lenb = [0u8; 2];
        tls.read_exact(&mut lenb).await.map_err(|e| UpError::Io(e.to_string()))?;
        let n = u16::from_be_bytes(lenb) as usize;
        let mut buf = vec![0u8; n];
        tls.read_exact(&mut buf).await.map_err(|e| UpError::Io(e.to_string()))?;
        Ok(buf)
    }
}

#[async_trait::async_trait]
impl Upstream for DotUpstream {
    async fn query(&self, wire: &[u8]) -> Result<Vec<u8>, UpError> {
        let mut guard = self.conn.lock().await;
        if guard.is_none() {
            *guard = Some(self.dial().await?);
        }
        let tls = guard.as_mut().expect("just dialed");
        match Self::query_on(tls, wire).await {
            Ok(r) => Ok(r),
            Err(e) => {
                // dead connection: drop it; next query redials lazily.
                *guard = None;
                Err(e)
            }
        }
    }

    async fn keepalive_ping(&self) -> Result<(), UpError> {
        // Only probes an already-open connection; never dials (§7 spec).
        let ping = minimal_query();
        let mut guard = self.conn.lock().await;
        let Some(tls) = guard.as_mut() else { return Ok(()) };
        match Self::query_on(tls, &ping).await {
            Ok(_) => Ok(()),
            Err(e) => {
                *guard = None; // mark dead; next real query redials
                Err(e)
            }
        }
    }

    fn negotiated_group(&self) -> Option<String> {
        // try_lock is fine here: group is set once at dial time.
        self.group.try_lock().ok().and_then(|g| g.clone())
    }
}

/// One cheap, cacheable query reused by every keepalive ping (example.com/A).
fn minimal_query() -> Vec<u8> {
    let mut p = vec![0u8; 12];
    p[0] = 0xAB;
    p[1] = 0xCD;
    p[2] = 0x01; // RD
    p[5] = 1; // QDCOUNT=1
    p.extend([7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 3, b'c', b'o', b'm', 0]);
    p.extend([0, 1, 0, 1]);
    p
}

/// DNS-over-HTTPS (RFC 8484) on HTTP/2 (RFC 9113): one TLS connection,
/// one h2 stream per query on top of it. Method POST, body = wire bytes.
pub struct DohUpstream {
    cfg: UpstreamCfg,
    sender: AsyncMutex<Option<h2::client::SendRequest<bytes::Bytes>>>,
    group: AsyncMutex<Option<String>>,
}

impl DohUpstream {
    pub fn new(cfg: UpstreamCfg) -> Self {
        DohUpstream { cfg, sender: AsyncMutex::new(None), group: AsyncMutex::new(None) }
    }

    async fn dial(&self) -> Result<h2::client::SendRequest<bytes::Bytes>, UpError> {
        let addr = self.cfg.dial_addr()?;
        let tcp = timeout(
            DIAL_TIMEOUT,
            TcpStream::connect((addr, self.cfg.port)),
        )
        .await
        .map_err(|_| UpError::Dial("tcp connect timeout".into()))?
        .map_err(|e| UpError::Dial(e.to_string()))?;
        let connector = TlsConnector::from(tls_config(&self.cfg.root_store, &[b"h2"]));
        let name = server_name(&self.cfg.sni)?;
        let tls = timeout(DIAL_TIMEOUT, connector.connect(name, tcp))
            .await
            .map_err(|_| UpError::Dial("tls handshake timeout".into()))?
            .map_err(|e| UpError::Dial(e.to_string()))?;
        if let Some(g) = tls.get_ref().1.negotiated_key_exchange_group() {
            *self.group.lock().await = Some(group_label(g));
        }
        let (sender, connection) = timeout(DIAL_TIMEOUT, h2::client::handshake(tls))
            .await
            .map_err(|_| UpError::Io("h2 handshake timeout".into()))?
            .map_err(|e| UpError::Io(format!("h2 handshake: {e}")))?;
        tokio::spawn(async move {
            let _ = connection.await;
        });
        Ok(sender)
    }

    async fn do_query_locked(
        &self,
        guard: &mut Option<h2::client::SendRequest<bytes::Bytes>>,
        wire: &[u8],
    ) -> Result<Vec<u8>, UpError> {
        let sender = guard.as_mut().expect("sender present");
        let req = http::Request::builder()
            .method(http::Method::POST)
            .uri(https_uri(&self.cfg))
            .header("content-type", "application/dns-message")
            .header("accept", "application/dns-message")
            .body(())
            .map_err(|e| UpError::BadFrame(e.to_string()))?;
        let (resp_fut, mut send_stream) = sender
            .send_request(req, false)
            .map_err(|e| UpError::Io(format!("h2 stream closed: {e}")))?;
        send_stream
            .send_data(bytes::Bytes::copy_from_slice(wire), true)
            .map_err(|e| UpError::Io(format!("h2 send data: {e}")))?;
        let resp = resp_fut
            .await
            .map_err(|e| UpError::Io(format!("h2 response: {e}")))?;
        let status = resp.status();
        if status != http::StatusCode::OK {
            return Err(UpError::Http(status.as_u16()));
        }
        let mut body = resp.into_body();
        let mut out = Vec::new();
        while let Some(chunk) = body.data().await {
            let chunk = chunk.map_err(|e| UpError::Io(e.to_string()))?;
            out.extend_from_slice(&chunk);
        }
        if out.is_empty() {
            return Err(UpError::BadFrame("empty DoH body".into()));
        }
        Ok(out)
    }
}

#[async_trait::async_trait]
impl Upstream for DohUpstream {
    async fn query(&self, wire: &[u8]) -> Result<Vec<u8>, UpError> {
        let mut guard = self.sender.lock().await;
        if guard.is_none() {
            *guard = Some(self.dial().await?);
        }
        // ponytail: dead cached sender fails the first request; do_query_locked
        // drops it so the next query redials. No in-query retry loop.
        match self.do_query_locked(&mut guard, wire).await {
            Ok(r) => Ok(r),
            Err(e) => {
                *guard = None;
                Err(e)
            }
        }
    }

    async fn keepalive_ping(&self) -> Result<(), UpError> {
        let mut guard = self.sender.lock().await;
        if guard.is_none() {
            return Ok(()); // never dials (§7 spec)
        }
        // Real cheap query over the existing connection, like DoT — a dead
        // h2 connection fails here; never dials a fresh one.
        let ping = minimal_query();
        let r = self.do_query_locked(&mut guard, &ping).await;
        match r {
            Ok(_) => Ok(()),
            Err(e) => {
                *guard = None;
                Err(e)
            }
        }
    }

    fn negotiated_group(&self) -> Option<String> {
        self.group.try_lock().ok().and_then(|g| g.clone())
    }
}

fn https_uri(cfg: &UpstreamCfg) -> String {
    // Authority is the SNI (the name on the cert); the wire goes to the
    // dialed addr:port. h2 ignores the URI host anyway — authority is the
    // TLS SNI + :authority from the request target, both derived from SNI.
    format!("https://{}:{}{}", cfg.sni, cfg.port, cfg.path)
}

// ---------------------------------------------------------------------------
// Task 5: DoQ + DoH3 over ONE shared quinn::Endpoint (pool creates it once).
//
// ponytail ceilings (deliberate, §9 evidence honest):
// - quinn CANNOT report the negotiated kx group in a normal build
//   (`HandshakeData.negotiated_key_exchange_group` is behind
//   `__rustls-post-quantum-test` in quinn-proto): negotiated_group() for
//   DoQ/DoH3 returns None. Server-side PQ support is [UNVERIFIED] until
//   Task 9 — upgrade path: enable that quinn-proto feature or read group
//   from rustls connection state directly.
// - keepalive_ping for QUIC = check `close_reason()` only; actual wire
//   keepalive is TransportConfig::keep_alive_interval (QUIC PING frames),
//   set by the endpoint builder. Never dials (§7 spec).
// ---------------------------------------------------------------------------

/// Build ONE quinn client config for `alpn` (b"doq" or b"h3") using our
/// PQ-first provider. Endpoint is created once by the pool (Task 6);
/// per-upstream ClientConfig variants let DoQ/DoH3 share it.
///
/// `QuicClientConfig::new(verifier)` is pub(crate) in quinn-proto, so the
/// public path is: rustls ClientConfig (our provider + root store) ->
/// TryFrom -> ClientConfig::new. `enable_early_data` set manually (quinn
/// does it internally in new()/inner()).
pub fn quic_client_config(
    root_store: &Arc<rustls::RootCertStore>,
    alpn: &[&[u8]],
) -> Result<quinn::ClientConfig, UpError> {
    let mut tls_cfg = ClientConfig::builder_with_provider(crate::pq::crypto_provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| UpError::Dial(format!("tls versions: {e}")))?
        .with_root_certificates((*root_store).clone())
        .with_no_client_auth();
    tls_cfg.alpn_protocols = alpn.iter().map(|a| a.to_vec()).collect();
    tls_cfg.enable_early_data = true;
    let quic_crypto = quinn::crypto::rustls::QuicClientConfig::try_from(Arc::new(tls_cfg))
        .map_err(|e| UpError::Dial(format!("quic client crypto: {e:?}")))?;
    let mut client = quinn::ClientConfig::new(Arc::new(quic_crypto));
    let mut transport = quinn::TransportConfig::default();
    // plan Task 5: max_idle_timeout = max(2× keepalive interval, 60s),
    // keep-alive PING frames at the keepalive interval. ponytail: 30s is the
    // spec default interval (§7); Task 6 may override per-config.
    transport.max_idle_timeout(Some(
        quinn::IdleTimeout::try_from(Duration::from_secs(60))
            .map_err(|e| UpError::Dial(format!("idle timeout: {e}")))?,
    ));
    transport.keep_alive_interval(Some(Duration::from_secs(30)));
    client.transport_config(Arc::new(transport));
    Ok(client)
}

async fn dial_quic(
    endpoint: &quinn::Endpoint,
    cfg: &UpstreamCfg,
    alpn: &[&[u8]],
) -> Result<quinn::Connection, UpError> {
    let addr = SocketAddr::new(cfg.dial_addr()?, cfg.port);
    let client_cfg = quic_client_config(&cfg.root_store, alpn)?;
    let connecting = endpoint
        .connect_with(client_cfg, addr, &cfg.sni)
        .map_err(|e| UpError::Dial(format!("quic connect: {e}")))?;
    timeout(DIAL_TIMEOUT, connecting)
        .await
        .map_err(|_| UpError::Dial("quic handshake timeout".into()))?
        .map_err(|e| UpError::Dial(format!("quic handshake: {e}")))
}

/// DNS-over-QUIC (RFC 9250): one bidirectional stream per query, wire bytes
/// raw (no length prefix), stream finished after the query, response read
/// to EOF. Connection reused across queries.
pub struct DoqUpstream {
    cfg: UpstreamCfg,
    endpoint: quinn::Endpoint,
    conn: AsyncMutex<Option<quinn::Connection>>,
}

impl DoqUpstream {
    pub fn new(cfg: UpstreamCfg, endpoint: quinn::Endpoint) -> Self {
        DoqUpstream { cfg, endpoint, conn: AsyncMutex::new(None) }
    }

    /// Test/diagnostic surface: None while healthy, Some(reason) after close.
    pub fn connection_closed_reason(&self) -> Option<String> {
        self.conn.try_lock().ok().and_then(|g| {
            g.as_ref().and_then(|c| c.close_reason().map(|e| e.to_string()))
        })
    }

    async fn do_query_on(
        conn: &quinn::Connection,
        wire: &[u8],
    ) -> Result<Vec<u8>, UpError> {
        let (mut send, mut recv) = conn
            .open_bi()
            .await
            .map_err(|e| UpError::Io(format!("doq open_bi: {e}")))?;
        send.write_all(wire)
            .await
            .map_err(|e| UpError::Io(format!("doq write: {e}")))?;
        send.finish().map_err(|e| UpError::Io(format!("doq finish: {e}")))?;
        let resp = timeout(DIAL_TIMEOUT, recv.read_to_end(65535))
            .await
            .map_err(|_| UpError::Io("doq read timeout".into()))?
            .map_err(|e| UpError::Io(format!("doq read: {e}")))?;
        if resp.is_empty() {
            return Err(UpError::BadFrame("empty DoQ response".into()));
        }
        Ok(resp)
    }
}

#[async_trait::async_trait]
impl Upstream for DoqUpstream {
    async fn query(&self, wire: &[u8]) -> Result<Vec<u8>, UpError> {
        let mut guard = self.conn.lock().await;
        if guard.is_none() {
            *guard = Some(dial_quic(&self.endpoint, &self.cfg, &[b"doq"]).await?);
        }
        let conn = guard.as_ref().expect("just dialed").clone();
        match Self::do_query_on(&conn, wire).await {
            Ok(r) => Ok(r),
            Err(e) => {
                *guard = None; // dead conn: drop, next query redials lazily
                Err(e)
            }
        }
    }

    async fn keepalive_ping(&self) -> Result<(), UpError> {
        // Never dials; wire keepalive is TransportConfig keep_alive_interval.
        let guard = self.conn.lock().await;
        match guard.as_ref() {
            None => Ok(()),
            Some(c) => match c.close_reason() {
                None => Ok(()),
                Some(e) => Err(UpError::Io(format!("doq conn closed: {e}"))),
            },
        }
    }

    fn negotiated_group(&self) -> Option<String> {
        None // ponytail: quinn hides the kx group in normal builds (see header)
    }
}

/// DNS-over-HTTPS/3 (RFC 8484 over RFC 9114): one QUIC connection (ALPN
/// `h3`, separate from DoQ), one H3 stream per query, POST dns-message.
pub struct Doh3Upstream {
    cfg: UpstreamCfg,
    endpoint: quinn::Endpoint,
    // h3::client::Connection owns the control/QPACK streams — dropping it
    // closes them (H3_CLOSED_CRITICAL_STREAM on next request). Keep it.
    h3_conn: AsyncMutex<Option<h3::client::Connection<h3_quinn::Connection, bytes::Bytes>>>,
    sender: AsyncMutex<
        Option<h3::client::SendRequest<h3_quinn::OpenStreams, bytes::Bytes>>,
    >,
}

impl Doh3Upstream {
    pub fn new(cfg: UpstreamCfg, endpoint: quinn::Endpoint) -> Self {
        Doh3Upstream { cfg, endpoint, h3_conn: AsyncMutex::new(None), sender: AsyncMutex::new(None) }
    }

    async fn dial(&self) -> Result<h3::client::SendRequest<h3_quinn::OpenStreams, bytes::Bytes>, UpError> {
        let conn = dial_quic(&self.endpoint, &self.cfg, &[b"h3"]).await?;
        let (h3_conn, sender) = timeout(
            DIAL_TIMEOUT,
            h3::client::new(h3_quinn::Connection::new(conn)),
        )
        .await
        .map_err(|_| UpError::Io("h3 handshake timeout".into()))?
        .map_err(|e| UpError::Io(format!("h3 handshake: {e}")))?;
        *self.h3_conn.lock().await = Some(h3_conn);
        Ok(sender)
    }

    async fn do_query_locked(
        &self,
        guard: &mut Option<h3::client::SendRequest<h3_quinn::OpenStreams, bytes::Bytes>>,
        wire: &[u8],
    ) -> Result<Vec<u8>, UpError> {
        use bytes::Buf as _;
        let sender = guard.as_mut().expect("sender present");
        let req = http::Request::builder()
            .method(http::Method::POST)
            .uri(https_uri(&self.cfg))
            .header("content-type", "application/dns-message")
            .header("accept", "application/dns-message")
            .body(())
            .map_err(|e| UpError::BadFrame(e.to_string()))?;
        let mut stream = sender
            .send_request(req)
            .await
            .map_err(|e| UpError::Io(format!("h3 stream closed: {e}")))?;
        stream
            .send_data(bytes::Bytes::copy_from_slice(wire))
            .await
            .map_err(|e| UpError::Io(format!("h3 send data: {e}")))?;
        stream
            .finish()
            .await
            .map_err(|e| UpError::Io(format!("h3 finish: {e}")))?;
        let resp = stream
            .recv_response()
            .await
            .map_err(|e| UpError::Io(format!("h3 response: {e}")))?;
        let status = resp.status();
        if status != http::StatusCode::OK {
            return Err(UpError::Http(status.as_u16()));
        }
        let mut out = Vec::new();
        while let Some(chunk) = stream.recv_data().await.map_err(|e| UpError::Io(e.to_string()))? {
            out.extend_from_slice(chunk.chunk());
        }
        if out.is_empty() {
            return Err(UpError::BadFrame("empty DoH3 body".into()));
        }
        Ok(out)
    }
}

#[async_trait::async_trait]
impl Upstream for Doh3Upstream {
    async fn query(&self, wire: &[u8]) -> Result<Vec<u8>, UpError> {
        let mut guard = self.sender.lock().await;
        if guard.is_none() {
            *guard = Some(self.dial().await?);
        }
        match self.do_query_locked(&mut guard, wire).await {
            Ok(r) => Ok(r),
            Err(e) => {
                *guard = None; // dead conn: drop, next query redials lazily
                *self.h3_conn.lock().await = None;
                Err(e)
            }
        }
    }

    async fn keepalive_ping(&self) -> Result<(), UpError> {
        let mut guard = self.sender.lock().await;
        if guard.is_none() {
            return Ok(()); // never dials (§7 spec)
        }
        // Cheap real query over the existing H3 connection (like DoH/DoT);
        // wire keepalive also runs via keep_alive_interval.
        let r = self.do_query_locked(&mut guard, &minimal_query()).await;
        match r {
            Ok(_) => Ok(()),
            Err(e) => {
                *guard = None;
                *self.h3_conn.lock().await = None;
                Err(e)
            }
        }
    }

    fn negotiated_group(&self) -> Option<String> {
        None // ponytail: quinn hides the kx group in normal builds (see header)
    }
}
