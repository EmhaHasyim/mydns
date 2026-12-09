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

impl Proto {
    pub const fn code(self) -> &'static str {
        match self {
            Proto::Dot => "DOT",
            Proto::Doh => "DOH",
            Proto::Doq => "DOQ",
            Proto::Doh3 => "DOH3",
        }
    }

    pub const fn scheme(self) -> &'static str {
        match self {
            Proto::Doh => "https",
            Proto::Dot => "tls",
            Proto::Doq => "quic",
            Proto::Doh3 => "h3",
        }
    }

    pub const fn display_name(self) -> &'static str {
        match self {
            Proto::Dot => "DoT",
            Proto::Doh => "DoH",
            Proto::Doq => "DoQ",
            Proto::Doh3 => "DoH3",
        }
    }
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

pub(crate) fn record_negotiated_group(
    group_cell: &std::sync::Mutex<Option<String>>,
    cfg: &UpstreamCfg,
    group: Option<String>,
) {
    if let Some(g) = &group {
        crate::log!(
            "mydns: upstream {:?} {}:{} negotiated {g}",
            cfg.protocol,
            cfg.host,
            cfg.port
        );
    }
    *group_cell.lock().unwrap_or_else(|e| e.into_inner()) = group;
}

pub(crate) fn build_doh_request(
    cfg: &UpstreamCfg,
    wire_len: usize,
) -> Result<http::Request<()>, UpError> {
    http::Request::builder()
        .method(http::Method::POST)
        .uri(https_uri(cfg))
        .header("content-type", "application/dns-message")
        .header("accept", "application/dns-message")
        .header("content-length", wire_len.to_string())
        .body(())
        .map_err(|e| UpError::BadFrame(e.to_string()))
}

pub(crate) fn check_doh_content_length(
    headers: &http::HeaderMap,
    proto: &str,
) -> Result<(), UpError> {
    if let Some(cl) = headers.get(http::header::CONTENT_LENGTH) {
        match cl.to_str().unwrap_or("").parse::<usize>() {
            Ok(n) if n > MAX_RESPONSE_BODY => {
                return Err(UpError::BadFrame(format!(
                    "{proto} content-length {n} exceeds {MAX_RESPONSE_BODY} bytes"
                )));
            }
            Ok(_) => {}
            // Unparseable length: reject early instead of silently
            // falling back to the chunk cap (which still enforces MAX).
            Err(_) => {
                return Err(UpError::BadFrame(format!(
                    "{proto} invalid content-length header"
                )));
            }
        }
    }
    Ok(())
}

pub(crate) fn append_doh_chunk(
    out: &mut Vec<u8>,
    chunk: &[u8],
    proto: &str,
) -> Result<(), UpError> {
    if out.len().saturating_add(chunk.len()) > MAX_RESPONSE_BODY {
        return Err(UpError::BadFrame(format!(
            "{proto} body exceeds {MAX_RESPONSE_BODY} bytes"
        )));
    }
    out.extend_from_slice(chunk);
    Ok(())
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

// ---------------------------------------------------------------------------
// Free-form DNS input parser (spec 2026-12-06): one pure function, no
// network, no new deps — manual parsing like config.rs. The same
// function will serve the Android phase, so its outcome shape
// ({cfg, warnings}) is locked now.
// ---------------------------------------------------------------------------

pub struct ParseOutcome {
    pub cfg: UpstreamCfg,
    pub warnings: Vec<String>,
}

impl std::fmt::Debug for ParseOutcome {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ParseOutcome")
            .field("url", &dns_url_for(&self.cfg))
            .field("warnings", &self.warnings)
            .finish()
    }
}

fn default_path() -> String {
    "/dns-query".to_string()
}

fn proto_default_port(p: Proto) -> u16 {
    match p {
        Proto::Dot => 853,
        Proto::Doh | Proto::Doh3 => 443,
        Proto::Doq => 784,
    }
}

/// Parse one free-form DNS address. Detection order (spec): explicit
/// scheme wins; otherwise an explicit port wins over a hostname label
/// hint; a path alone implies DoH. Ambiguous bare IP/hostname input
/// is rejected with examples — never guessed.
pub fn parse_dns_url(input: &str) -> Result<ParseOutcome, String> {
    let input = input.trim();
    if input.is_empty() {
        return Err("DNS address is empty".into());
    }
    if input.contains('#') {
        return Err("fragment (#...) is not supported".into());
    }
    // Query: only ?sni=<name> is known; anything else is a hard error
    // (same policy as config.rs: typos must fail loudly).
    let (addr_part, query) = match input.split_once('?') {
        Some((a, q)) => (a, Some(q)),
        None => (input, None),
    };
    let mut sni_query: Option<String> = None;
    if let Some(q) = query {
        if q.is_empty() {
            return Err("empty query (? with nothing after it)".into());
        }
        for pair in q.split('&') {
            let (k, v) = pair
                .split_once('=')
                .ok_or_else(|| format!("query parameter {pair:?} needs a value (key=value)"))?;
            if k == "sni" {
                if sni_query.is_some() {
                    return Err("duplicate sni query parameter".into());
                }
                if v.is_empty() {
                    return Err("sni query parameter is empty".into());
                }
                sni_query = Some(v.to_string());
            } else {
                return Err(format!(
                    "unknown query parameter {k:?} (only sni is supported)"
                ));
            }
        }
    }

    let mut warnings: Vec<String> = Vec::new();
    // (protocol, host, explicit port, url path)
    let (protocol, host_raw, explicit_port, url_path): (
        Proto,
        String,
        Option<u16>,
        Option<String>,
    ) = if let Some((scheme, rest)) = addr_part.split_once("://") {
        let p = match scheme.to_ascii_lowercase().as_str() {
                "https" | "doh" => Proto::Doh,
                "tls" | "dot" => Proto::Dot,
                "quic" | "doq" => Proto::Doq,
                "h3" | "doh3" => Proto::Doh3,
                other => {
                    return Err(format!(
                        "unsupported format {other:?} (supported: https://, tls://, quic://, h3:// — plain DNS over UDP is not supported)"
                    ))
                }
            };
        let (hp, path) = split_path(rest);
        let (h, port) = split_host_port(&hp)?;
        (p, h, port, path)
    } else {
        // Without a scheme, an unbracketed IPv6 literal is
        // ambiguous with host:port — require the bracketed or
        // scheme form.
        let (hp, path) = split_path(addr_part);
        if hp.starts_with('[') {
            let (h, port) = split_host_port(&hp)?;
            // [::1] alone still needs a hint: port decides below
            // if present; without port it is as ambiguous as a
            // bare hostname, so fall through to the label rules
            // with p = None.
            match port {
                Some(port) => (port_or_path(port, &h, path.is_some())?, h, Some(port), path),
                None => {
                    return Err(ip_hint(&h));
                }
            }
        } else if hp.matches(':').count() > 1 {
            return Err(format!(
                "IPv6 address {hp:?} needs a scheme, e.g. doh://[{hp}]?sni=<name>"
            ));
        } else {
            let (h, port) = split_host_port(&hp)?;
            if let Some(port) = port {
                (port_or_path(port, &h, path.is_some())?, h, Some(port), path)
            } else {
                let label = h.split('.').next().unwrap_or("").to_ascii_lowercase();
                let p = match label.as_str() {
                    "doh" => Some(Proto::Doh),
                    "dot" => Some(Proto::Dot),
                    "doq" | "quic" => Some(Proto::Doq),
                    "h3" | "doh3" => Some(Proto::Doh3),
                    _ => None,
                };
                match p {
                    Some(p) => (p, h, None, path),
                    None if path.is_some() => (Proto::Doh, h, None, path),
                    None => return Err(ambiguous_hint(&h)),
                }
            }
        }
    };

    let host = normalize_host(&host_raw)?;
    let port = explicit_port.unwrap_or_else(|| proto_default_port(protocol));
    let host_is_ip = host.parse::<IpAddr>().is_ok();
    let sni = match sni_query {
        Some(s) => s,
        None if host_is_ip => return Err(ip_hint(&host)),
        None => host.clone(),
    };
    let path = match protocol {
        Proto::Doh | Proto::Doh3 => url_path.unwrap_or_else(default_path),
        _ => {
            if let Some(p) = &url_path {
                warnings.push(format!(
                    "path {p:?} ignored for {} (only DoH/DoH3 use a path)",
                    protocol.display_name()
                ));
            }
            default_path()
        }
    };
    Ok(ParseOutcome {
        cfg: UpstreamCfg {
            protocol,
            host,
            port,
            path,
            sni,
            addr: Arc::new(std::sync::Mutex::new(None)),
            root_store: Arc::new(rustls::RootCertStore::empty()),
        },
        warnings,
    })
}

fn ip_hint(host: &str) -> String {
    format!(
        "IP literal {host:?} cannot decide the protocol or TLS name — write the scheme and SNI, e.g. doh://{host}?sni=<name> or tls://{host}?sni=<name>"
    )
}

fn ambiguous_hint(host: &str) -> String {
    if host.parse::<IpAddr>().is_ok() {
        ip_hint(host)
    } else {
        format!(
            "cannot tell the protocol of {host:?} — prefix it: doh.{host} (DoH), dot.{host} (DoT), quic.{host} (DoQ), or write the scheme, e.g. https://{host}"
        )
    }
}

/// Bare `host:port` without a scheme: the port decides.
/// 853 → DoT, 784 → DoQ, 443 → DoH; anything else is rejected
/// (port 53 cannot be guessed) — EXCEPT when a path is present:
/// only DoH/DoH3 carry a path, so the path decides and the port
/// is just an explicit port (spec example `doh.tiar.app:8443/custom`).
fn port_or_path(port: u16, host: &str, has_path: bool) -> Result<Proto, String> {
    match port_proto(port, host) {
        Ok(p) => Ok(p),
        Err(_) if has_path => Ok(Proto::Doh),
        Err(e) => Err(e),
    }
}

fn port_proto(port: u16, host: &str) -> Result<Proto, String> {
    match port {
        853 => Ok(Proto::Dot),
        784 => Ok(Proto::Doq),
        443 => Ok(Proto::Doh),
        _ => Err(format!(
            "port {port} for {host:?} cannot decide the protocol (53-style ports are ambiguous) — write the scheme, e.g. tls://{host}:{port}"
        )),
    }
}

/// Split `host[:port][/path]` authority from the first `/`.
fn split_path(s: &str) -> (String, Option<String>) {
    match s.find('/') {
        Some(i) => (s[..i].to_string(), Some(s[i..].to_string())),
        None => (s.to_string(), None),
    }
}

/// Split `host[:port]`; bracketed IPv6 (`[::1]:443`) supported.
fn split_host_port(s: &str) -> Result<(String, Option<u16>), String> {
    if let Some(rest) = s.strip_prefix('[') {
        let end = rest
            .find(']')
            .ok_or_else(|| format!("IPv6 host {s:?} is missing the closing ]"))?;
        let host = &rest[..end];
        if host.parse::<IpAddr>().is_err() {
            return Err(format!("bracketed host {host:?} is not an IP address"));
        }
        let after = &rest[end + 1..];
        if after.is_empty() {
            return Ok((host.to_string(), None));
        }
        let port_str = after
            .strip_prefix(':')
            .ok_or_else(|| format!("unexpected {after:?} after IPv6 host {s:?}"))?;
        return Ok((host.to_string(), Some(parse_port(port_str)?)));
    }
    match s.rsplit_once(':') {
        Some((_, "")) => Err(format!("host {s:?} ends with ':' — port missing")),
        Some((h, p)) if p.bytes().all(|b| b.is_ascii_digit()) => {
            Ok((h.to_string(), Some(parse_port(p)?)))
        }
        Some((_, p)) => Err(format!("port {p:?} is not a number")),
        _ => Ok((s.to_string(), None)),
    }
}

fn parse_port(s: &str) -> Result<u16, String> {
    let p: u32 = s
        .parse()
        .map_err(|_| format!("port {s:?} is not a number"))?;
    if p == 0 || p > 65535 {
        return Err(format!("port {p} is out of range (1-65535)"));
    }
    Ok(p as u16)
}

fn normalize_host(h: &str) -> Result<String, String> {
    if h.is_empty() {
        return Err("host is empty".into());
    }
    if h.starts_with('.') {
        return Err(format!("host {h:?} starts with a dot"));
    }
    if h.parse::<IpAddr>().is_ok() {
        return Ok(h.to_string());
    }
    if h.contains(':') {
        return Err(format!(
            "host {h:?} contains ':' — use [ipv6]:port or write host:port"
        ));
    }
    Ok(h.to_ascii_lowercase())
}

/// Canonical URL for display/storage: original host (never the SNI),
/// always-explicit port, `?sni=` only when sni ≠ host, path only
/// for DoH/DoH3. parse(canonical) is a fixed point (round-trip test).
pub fn dns_url_for(cfg: &UpstreamCfg) -> String {
    let scheme = cfg.protocol.scheme();
    let host_disp = if cfg.host.contains(':') && !cfg.host.starts_with('[') {
        format!("[{}]", cfg.host)
    } else {
        cfg.host.clone()
    };
    let mut url = format!("{}://{}:{}", scheme, host_disp, cfg.port);
    if matches!(cfg.protocol, Proto::Doh | Proto::Doh3) {
        url.push_str(&cfg.path);
    }
    if !cfg.sni.eq_ignore_ascii_case(&cfg.host) {
        url.push_str(&format!("?sni={}", cfg.sni));
    }
    url
}

/// Duplicate identity for the Add-DNS duplicate check. Path counts
/// only for Doh/Doh3 (it is ignored at runtime for Dot/Doq, so a
/// TOML DoT row with a custom path must still dedupe); SNI compares
/// case-insensitively (DNS names are case-insensitive).
pub fn same_upstream(a: &UpstreamCfg, b: &UpstreamCfg) -> bool {
    let path_eq = if matches!(a.protocol, Proto::Doh | Proto::Doh3) {
        a.path == b.path
    } else {
        true
    };
    a.protocol == b.protocol
        && a.host == b.host
        && a.port == b.port
        && path_eq
        && a.sni.eq_ignore_ascii_case(&b.sni)
}

/// Fresh-config copy (resolved addr dropped, empty root store like
/// `parse_dns_url`) for handing a row snapshot to `write_dns_list`.
/// Field copy, NOT a URL round-trip: TOML rows may carry values the
/// canonical URL drops (DoT/DoQ custom path), and a panic here —
/// while the caller holds the UI mutex — would kill both threads.
pub fn clone_upstream(c: &UpstreamCfg) -> UpstreamCfg {
    UpstreamCfg {
        protocol: c.protocol,
        host: c.host.clone(),
        port: c.port,
        path: c.path.clone(),
        sni: c.sni.clone(),
        addr: std::sync::Arc::new(std::sync::Mutex::new(None)),
        root_store: std::sync::Arc::new(rustls::RootCertStore::empty()),
    }
}
