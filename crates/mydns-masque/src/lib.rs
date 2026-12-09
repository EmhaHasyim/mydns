//! `mydns-masque` spike: MASQUE CONNECT-IP client for the WARP edge.
//!
//! Scope of this crate right now: HTTP/2 CONNECT-IP over TLS (the path
//! usque calls HTTP/2 mode), plus the capsule codec shared by both
//! transports. No TUN, no routing, no registration API: an enrolled
//! device config is read from disk (see `config::MasqueConfig`).
//!
//! HTTP/3 CONNECT-IP is the intended production transport but the
//! workspace `h3 0.0.8` exposes no public API for HTTP datagrams
//! (needed by WARP's CONNECT-IP), so the H2 path is the one that can be
//! built with today's dependencies.

pub mod capsule;
pub mod config;
pub mod h2_connect;
pub mod icmp;
pub mod spki;
pub mod tls;
pub mod varint;

/// Optional log sink (the Windows app registers one so MASQUE errors reach
/// the TUI log pane, not just stderr).
static LOG_SINK: std::sync::OnceLock<std::sync::Arc<dyn Fn(String) + Send + Sync>> =
    std::sync::OnceLock::new();

/// Register the log sink. Only the first call takes effect.
pub fn set_log_sink(f: impl Fn(String) + Send + Sync + 'static) {
    let _ = LOG_SINK.set(std::sync::Arc::new(f));
}

pub(crate) fn emit_log(line: String) {
    eprintln!("{line}");
    if let Some(sink) = LOG_SINK.get() {
        sink(line);
    }
}

#[derive(Debug)]
pub enum MasqueError {
    Io(String),
    Tls(String),
    Http(String),
    Capsule(crate::capsule::CapsuleError),
    /// CONNECT request answered with a non-2xx status.
    ConnectStatus(u16),
    /// Session ended by the peer.
    Closed,
}

impl std::fmt::Display for MasqueError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            MasqueError::Io(m) => write!(f, "io: {m}"),
            MasqueError::Tls(m) => write!(f, "tls: {m}"),
            MasqueError::Http(m) => write!(f, "http: {m}"),
            MasqueError::Capsule(e) => write!(f, "capsule: {e}"),
            MasqueError::ConnectStatus(s) => write!(f, "CONNECT-IP refused with status {s}"),
            MasqueError::Closed => write!(f, "session closed"),
        }
    }
}
impl std::error::Error for MasqueError {}

impl From<std::io::Error> for MasqueError {
    fn from(e: std::io::Error) -> Self {
        MasqueError::Io(e.to_string())
    }
}
impl From<h2::Error> for MasqueError {
    fn from(e: h2::Error) -> Self {
        MasqueError::Http(e.to_string())
    }
}
impl From<http::Error> for MasqueError {
    fn from(e: http::Error) -> Self {
        MasqueError::Http(e.to_string())
    }
}
impl From<rustls::Error> for MasqueError {
    fn from(e: rustls::Error) -> Self {
        MasqueError::Tls(e.to_string())
    }
}
impl From<crate::capsule::CapsuleError> for MasqueError {
    fn from(e: crate::capsule::CapsuleError) -> Self {
        MasqueError::Capsule(e)
    }
}
