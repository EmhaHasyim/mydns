//! Upstream trait + DoT/DoH/DoQ/DoH3 implementations.
//!
//! ponytail ceiling: DoT uses a small fixed connection pool (see
//! `dot::DotUpstream`); DoH/DoQ/DoH3 multiplex concurrent streams over one
//! connection (h2/QUIC are built for that). TCP half-close /
//! silent-dead connection: query fails once, next query redials lazily
//! (Review Focus #3) — no background reconnect loop.

pub mod doh;
pub mod dot;
pub mod quic;

pub use doh::DohUpstream;
pub use dot::DotUpstream;
pub use quic::{Doh3Upstream, DoqUpstream};

use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use rustls::pki_types::ServerName;
use rustls::ClientConfig;
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_rustls::TlsConnector;

/// Dial + in-flight query IO timeout shared by every impl (plan Task 6
/// uses 5s per query; the dial itself gets the same budget — ponytail: one
/// constant, no config knob). The pool wraps queries with the same 5s
/// budget, so an upstream IO timeout may race the pool's; either way the
/// error path drops the cached connection, so a cancelled read can never
/// desync the next query on a half-read stream.
pub(crate) const DIAL_TIMEOUT: Duration = Duration::from_secs(5);

/// Hard cap on any upstream response body (Tahap 4). A DNS message fits
/// in 65535 bytes by wire format; anything larger is a hostile or broken
/// upstream trying to OOM us. DoQ already capped via `read_to_end(65535)`;
/// DoH/DoH3 accumulate chunks here instead.
pub(crate) const MAX_RESPONSE_BODY: usize = 65535;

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
    /// Shared (`Arc<Mutex<…>>`) so the pool can re-resolve in place when
    /// bootstrap initially fails or the cached TTL expires — the dial
    /// path only ever reads it via `dial_addr()`. None = not resolved yet.
    pub addr: std::sync::Arc<std::sync::Mutex<Option<IpAddr>>>,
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
        // Poison-tolerant: critical sections are single assignments.
        let resolved = self.addr.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(a) = *resolved {
            return Ok(a);
        }
        drop(resolved);
        self.host.parse::<IpAddr>().map_err(|_| {
            UpError::Dial(format!(
                "host {} is not an IP literal; bootstrap (Task 4) must resolve it first",
                self.host
            ))
        })
    }

    /// Store a (re-)resolved address; subsequent dials use it. Existing
    /// open connections are unaffected — they belong to the old address
    /// until they die, which is the desired drain behaviour.
    pub fn set_addr(&self, ip: IpAddr) {
        *self.addr.lock().unwrap_or_else(|e| e.into_inner()) = Some(ip);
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
pub(crate) fn tls_config(
    root_store: &Arc<rustls::RootCertStore>,
    alpn: &[&[u8]],
) -> Result<Arc<ClientConfig>, UpError> {
    let mut cfg = ClientConfig::builder_with_provider(crate::pq::crypto_provider())
        .with_safe_default_protocol_versions()
        .map_err(|e| UpError::Dial(format!("tls versions: {e}")))?
        .with_root_certificates((*root_store).clone())
        .with_no_client_auth();
    cfg.alpn_protocols = alpn.iter().map(|a| a.to_vec()).collect();
    Ok(Arc::new(cfg))
}

pub(crate) fn server_name(sni: &str) -> Result<ServerName<'static>, UpError> {
    ServerName::try_from(sni.to_string()).map_err(|e| UpError::Dial(format!("sni: {e}")))
}

/// NamedGroup has no Display; Debug gives the variant name ("X25519MLKEM768").
pub(crate) fn group_label(g: &dyn rustls::crypto::SupportedKxGroup) -> String {
    format!("tls:{:?}", g.name())
}

/// DNS-over-HTTPS request URI: authority is the SNI (the name on the
/// cert); the wire goes to the dialed addr:port.
pub(crate) fn https_uri(cfg: &UpstreamCfg) -> String {
    if cfg.port == 443 {
        format!("https://{}{}", cfg.sni, cfg.path)
    } else {
        format!("https://{}:{}{}", cfg.sni, cfg.port, cfg.path)
    }
}

/// Shared TCP+TLS dial for DoT/DoH (identical except ALPN). Returns the
/// stream plus its negotiated-group label, if any.
pub(crate) async fn dial_tls_tcp(
    cfg: &UpstreamCfg,
    alpn: &[&[u8]],
) -> Result<(tokio_rustls::client::TlsStream<TcpStream>, Option<String>), UpError> {
    let addr = cfg.dial_addr()?;
    let tcp = timeout(DIAL_TIMEOUT, TcpStream::connect((addr, cfg.port)))
        .await
        .map_err(|_| UpError::Dial("tcp connect timeout".into()))?
        .map_err(|e| UpError::Dial(e.to_string()))?;
    let connector = TlsConnector::from(tls_config(&cfg.root_store, alpn)?);
    let name = server_name(&cfg.sni)?;
    let tls = timeout(DIAL_TIMEOUT, connector.connect(name, tcp))
        .await
        .map_err(|_| UpError::Dial("tls handshake timeout".into()))?
        .map_err(|e| UpError::Dial(e.to_string()))?;
    let group = tls
        .get_ref()
        .1
        .negotiated_key_exchange_group()
        .map(group_label);
    Ok((tls, group))
}

/// One cheap, cacheable query reused by every keepalive ping (example.com/A):
/// ID 0xABCD, RD, QDCOUNT=1, A/IN. Constant — no per-ping allocation.
pub(crate) const MINIMAL_QUERY: [u8; 29] = [
    0xAB, 0xCD, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0, // header
    7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 3, b'c', b'o', b'm', 0, // QNAME
    0, 1, 0, 1, // QTYPE=A QCLASS=IN
];
