//! Bootstrap (§3 spec): resolve configured upstream hostnames without
//! going through our own encrypted upstream (chicken-and-egg).
//!
//! IP literal → returned as-is, zero network.
//! Hostname → plain-DNS UDP queries (A, then AAAA fallback for IPv6-only
//! hosts) to the first working fallback (1.1.1.1 / 8.8.8.8), 3s timeout,
//! validated with `dns_wire`. `A` is preferred when both exist because
//! upstreams speak TCP/UDP sockets where family only matters on IPv6-only
//! networks.
//! Cache: in-memory HashMap with per-entry TTL (clamped 60s..=3600s;
//! expired entries re-resolve on next use).
//! Total failure → `BootError`; the pool marks the entry unresolved and
//! retries on keepalive ticks (no panic, no busy retry loop).

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Mutex as StdMutex;
use std::time::{Duration, Instant};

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

/// How long a cached bootstrap answer is trusted before re-resolution.
/// The DNS TTL is clamped into [MIN_TTL, MAX_TTL]: a hostile/useless
/// TTL=0 must not turn every pool build into a network round-trip, and
/// a TTL=86400 must not pin a stale address for a day.
const MIN_TTL: Duration = Duration::from_secs(60);
const MAX_TTL: Duration = Duration::from_secs(3600);

struct Cached {
    ip: IpAddr,
    expires: Instant,
}

type Cache = StdMutex<HashMap<String, Cached>>;

fn cache() -> &'static Cache {
    static CACHE: std::sync::OnceLock<Cache> = std::sync::OnceLock::new();
    CACHE.get_or_init(|| StdMutex::new(HashMap::new()))
}

/// Cache expiry for an answer TTL in seconds, clamped (see MIN_TTL).
fn ttl_expiry(ttl_secs: u32) -> Instant {
    let d = Duration::from_secs(ttl_secs as u64).clamp(MIN_TTL, MAX_TTL);
    Instant::now() + d
}

/// Random bootstrap transaction ID (RFC 5452 anti-spoofing): per-query
/// `SystemTime` nanos mixed with a process counter so two queries in
/// the same nanosecond still differ. ponytail: not CSPRNG (no new dep
/// in core for 16 bits) — the ephemeral source port adds ~14 bits
/// more, the socket is connected (only the fallback can answer), and
/// every candidate answer is validated; upgrade path: getrandom crate
/// (already transitive in the workspace lockfile) if the threat
/// model ever grows teeth.
fn random_id() -> u16 {
    static COUNTER: AtomicU32 = AtomicU32::new(0);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() as u32)
        .unwrap_or(0);
    let c = COUNTER.fetch_add(1, Ordering::Relaxed);
    let mixed = nanos ^ c.wrapping_mul(0x9E37_79B9);
    (mixed >> 16) as u16
}

/// Resolve `host` to an IP. IP literal short-circuits. Hostname goes to
/// the fallback resolvers (in order); per fallback one A and one AAAA
/// query — first usable answer wins (A preferred over AAAA when both
/// exist, see module doc). Cached until its (clamped) TTL expires.
pub async fn resolve_host(host: &str, fallback: [IpAddr; 2]) -> Result<IpAddr, BootError> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(ip);
    }
    if let Ok(c) = cache().lock() {
        if let Some(cached) = c.get(host) {
            if cached.expires > Instant::now() {
                return Ok(cached.ip);
            }
        }
    }
    for srv in fallback {
        // Ask A first, then AAAA; stop at the first usable answer.
        // AAAA-only hosts (no A record) fall through to the AAAA query.
        for qtype in [QTYPE_A, QTYPE_AAAA] {
            match query_type(host, srv, qtype).await {
                Ok(Some((ip, ttl))) => {
                    if let Ok(mut c) = cache().lock() {
                        c.insert(
                            host.to_string(),
                            Cached {
                                ip,
                                expires: ttl_expiry(ttl),
                            },
                        );
                    }
                    return Ok(ip);
                }
                Ok(None) => continue, // answered but no usable record; next type/fallback
                Err(_) => continue,   // timeout/io; try next type/fallback
            }
        }
    }
    Err(BootError::Unresolvable(format!(
        "could not resolve {host:?} via fallback DNS"
    )))
}

const QTYPE_A: u16 = 1;
const QTYPE_AAAA: u16 = 28;

/// One plain-DNS query of `qtype` over UDP to `server`.
/// Ok(None) = no usable answer; Ok(Some((ip, ttl))) = first matching
/// record + its TTL (seconds).
async fn query_type(
    host: &str,
    server: IpAddr,
    qtype: u16,
) -> Result<Option<(IpAddr, u32)>, BootError> {
    // Bind matching the fallback's family (an IPv6 fallback on an
    // IPv4-only bind could never receive its answer).
    let bind = match server {
        IpAddr::V4(_) => "0.0.0.0:0",
        IpAddr::V6(_) => "[::]:0",
    };
    let sock = UdpSocket::bind(bind)
        .await
        .map_err(|e| BootError::Io(e.to_string()))?;
    sock.connect(SocketAddr::new(server, 53))
        .await
        .map_err(|e| BootError::Io(e.to_string()))?;
    let query = build_query(host, qtype);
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
    crate::dns_wire::validate_response(resp, id)
        .map_err(|e| BootError::Unresolvable(format!("invalid bootstrap response: {e:?}")))?;
    Ok(first_ip(resp, qtype))
}

fn build_query(host: &str, qtype: u16) -> Vec<u8> {
    let mut p = vec![0u8; 12];
    // Random ID per query (see random_id) — the old fixed 0xB007 was
    // trivially spoofable on a hostile local network.
    p[0..2].copy_from_slice(&random_id().to_be_bytes());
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
    p.extend(qtype.to_be_bytes()); // QTYPE (A=1 / AAAA=28)
    p.extend([0, 1]); // QCLASS IN
    p
}

/// First answer record of `qtype` (A → IPv4, AAAA → IPv6) with its TTL.
/// Minimal walk: skip header + question, scan RRs for matching TYPE
/// (pointer names handled by skipping the NAME field generically —
/// validity was already established by dns_wire::validate_response).
fn first_ip(resp: &[u8], qtype: u16) -> Option<(IpAddr, u32)> {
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
        let (rtype, ttl, rdlen) = (
            u16::from_be_bytes([*resp.get(pos)?, *resp.get(pos + 1)?]),
            u32::from_be_bytes([
                *resp.get(pos + 4)?,
                *resp.get(pos + 5)?,
                *resp.get(pos + 6)?,
                *resp.get(pos + 7)?,
            ]),
            u16::from_be_bytes([*resp.get(pos + 8)?, *resp.get(pos + 9)?]) as usize,
        );
        pos += 10;
        if rtype == qtype {
            if qtype == QTYPE_A && rdlen == 4 {
                let b = resp.get(pos..pos + 4)?;
                return Some((
                    IpAddr::V4(std::net::Ipv4Addr::new(b[0], b[1], b[2], b[3])),
                    ttl,
                ));
            }
            if qtype == QTYPE_AAAA && rdlen == 16 {
                let b = resp.get(pos..pos + 16)?;
                let mut octets = [0u8; 16];
                octets.copy_from_slice(b);
                return Some((IpAddr::V6(std::net::Ipv6Addr::from(octets)), ttl));
            }
        }
        pos += rdlen;
    }
    None
}
