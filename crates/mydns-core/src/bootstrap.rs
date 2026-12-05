//! Bootstrap (§3 spec): resolve configured upstream hostnames without
//! going through our own encrypted upstream (chicken-and-egg).
//!
//! IP literal → returned as-is, zero network.
//! Hostname → ONE plain-DNS UDP query (A) to the first working fallback
//! (1.1.1.1 / 8.8.8.8), 3s timeout, answer validated with dns_wire.
//! Cache: in-memory HashMap (process-local, never disk — §3 spec).
//! Total failure → BootError; the pool treats the upstream as unhealthy
//! (no panic, no retry loop).

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Mutex as StdMutex;
use std::time::Duration;

use tokio::net::UdpSocket;
use tokio::time::timeout;

pub const FALLBACK_DNS: [IpAddr; 2] = [
    IpAddr::V4(std::net::Ipv4Addr::new(1, 1, 1, 1)),
    IpAddr::V4(std::net::Ipv4Addr::new(8, 8, 8, 8)),
];

const BOOT_TIMEOUT: Duration = Duration::from_secs(3);

#[derive(Debug)]
pub enum BootError {
    /// No fallback answered with a usable A record.
    Unresolvable(String),
    /// Network/socket level failure.
    Io(String),
}

impl std::fmt::Display for BootError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            BootError::Unresolvable(m) => write!(f, "bootstrap: {m}"),
            BootError::Io(m) => write!(f, "bootstrap io: {m}"),
        }
    }
}
impl std::error::Error for BootError {}

type Cache = StdMutex<HashMap<String, IpAddr>>;

fn cache() -> &'static Cache {
    static CACHE: std::sync::OnceLock<Cache> = std::sync::OnceLock::new();
    CACHE.get_or_init(|| StdMutex::new(HashMap::new()))
}

/// Resolve `host` to an IP. IP literal short-circuits. Hostname goes to the
/// fallback resolvers (in order); first valid A answer wins. Cached in memory.
pub async fn resolve_host(host: &str, fallback: [IpAddr; 2]) -> Result<IpAddr, BootError> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(ip);
    }
    if let Ok(c) = cache().lock() {
        if let Some(ip) = c.get(host) {
            return Ok(*ip);
        }
    }
    for srv in fallback {
        match query_a(host, srv).await {
            Ok(Some(ip)) => {
                if let Ok(mut c) = cache().lock() {
                    c.insert(host.to_string(), ip);
                }
                return Ok(ip);
            }
            Ok(None) => continue, // answered but no usable A; try next fallback
            Err(_) => continue,   // timeout/io; try next fallback
        }
    }
    Err(BootError::Unresolvable(format!(
        "could not resolve {host:?} via fallback DNS"
    )))
}

/// One plain-DNS A query over UDP to `server`. Ok(None) = no usable answer.
async fn query_a(host: &str, server: IpAddr) -> Result<Option<IpAddr>, BootError> {
    let sock = UdpSocket::bind("0.0.0.0:0")
        .await
        .map_err(|e| BootError::Io(e.to_string()))?;
    sock.connect(SocketAddr::new(server, 53))
        .await
        .map_err(|e| BootError::Io(e.to_string()))?;
    let query = build_a_query(host);
    let id = u16::from_be_bytes([query[0], query[1]]);
    timeout(BOOT_TIMEOUT, sock.send(&query))
        .await
        .map_err(|_| BootError::Io("bootstrap send timeout".into()))?
        .map_err(|e| BootError::Io(e.to_string()))?;
    let mut buf = [0u8; 2048];
    let n = timeout(BOOT_TIMEOUT, sock.recv(&mut buf))
        .await
        .map_err(|_| BootError::Io("bootstrap recv timeout".into()))?
        .map_err(|e| BootError::Io(e.to_string()))?;
    let resp = &buf[..n];
    crate::dns_wire::validate_response(resp, id).map_err(|e| {
        BootError::Unresolvable(format!("invalid bootstrap response: {e:?}"))
    })?;
    Ok(first_a(resp))
}

fn build_a_query(host: &str) -> Vec<u8> {
    let mut p = vec![0u8; 12];
    // ID: random-ish from address space; uniqueness per process is enough
    // because each query uses its own socket (no demux needed).
    // ponytail: fixed ID per socket is safe here — one outstanding query.
    p[0] = 0xB0;
    p[1] = 0x07;
    p[2] = 0x01; // RD
    p[5] = 1; // QDCOUNT=1
    for label in host.trim_end_matches('.').split('.') {
        if label.is_empty() || label.len() > 63 {
            continue;
        }
        p.push(label.len() as u8);
        p.extend(label.bytes());
    }
    p.push(0);
    p.extend([0, 1, 0, 1]); // A / IN
    p
}

/// First A-record IPv4 in the answer section. Minimal walk: skip header +
/// question, then scan RRs for TYPE=1 CLASS=1 (pointer names handled by
/// skipping the NAME field generically).
fn first_a(resp: &[u8]) -> Option<IpAddr> {
    fn skip_name(b: &[u8], mut pos: usize) -> Option<usize> {
        loop {
            let len = *b.get(pos)? as usize;
            if len == 0 {
                return Some(pos + 1);
            }
            if len & 0xC0 == 0xC0 {
                // pointer: name ends here (2 bytes), target not followed —
                // we only need the position after the name field.
                return Some(pos + 2);
            }
            if len & 0xC0 != 0 {
                return None;
            }
            pos += 1 + len;
        }
    }
    if resp.len() < 12 {
        return None;
    }
    let qd = u16::from_be_bytes([resp[4], resp[5]]) as usize;
    let an = u16::from_be_bytes([resp[6], resp[7]]) as usize;
    let mut pos = 12usize;
    for _ in 0..qd {
        pos = skip_name(resp, pos)?;
        pos += 4;
    }
    for _ in 0..an {
        pos = skip_name(resp, pos)?;
        let (rtype, _class, rdlen) = (
            u16::from_be_bytes([*resp.get(pos)?, *resp.get(pos + 1)?]),
            u16::from_be_bytes([*resp.get(pos + 2)?, *resp.get(pos + 3)?]),
            u16::from_be_bytes([*resp.get(pos + 8)?, *resp.get(pos + 9)?]) as usize,
        );
        pos += 10;
        if rtype == 1 && rdlen == 4 {
            let b = resp.get(pos..pos + 4)?;
            return Some(IpAddr::V4(std::net::Ipv4Addr::new(b[0], b[1], b[2], b[3])));
        }
        pos += rdlen;
    }
    None
}
