//! Local DNS server (§7 spec): UDP + TCP on the configured bind address.
//! This is the ONLY entry point for client queries. Trust boundary:
//! query validated by dns_wire before it touches the pool; invalid →
//! local SERVFAIL, upstream never sees it.
//!
//! When the configured bind is a loopback address (127.0.0.1 / ::1), a
//! sibling listener on the OTHER loopback family is opened best-effort:
//! Windows swaps both IPv4 and IPv6 DNS to localhost, and a client that
//! asks ::1 must reach the core too. Failure is logged, never fatal.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::Semaphore;
use tokio::time::timeout;

use crate::dns_wire;
use crate::pool::Pool;

/// Max queries/connections processed concurrently so a flooding local client
/// cannot grow memory or tasks without limit.
const MAX_INFLIGHT: usize = 256;
/// Idle timeout between DNS frames on a local TCP connection so idle clients
/// cannot hold semaphore permits indefinitely and starve UDP/TCP.
const TCP_IDLE_TIMEOUT: Duration = Duration::from_secs(30);
/// Read timeout for the body of a DNS-over-TCP frame after its length prefix.
const TCP_FRAME_TIMEOUT: Duration = Duration::from_secs(5);

pub struct LocalServer {
    udp_addr: SocketAddr,
    tcp_addr: SocketAddr,
    tasks: Vec<tokio::task::JoinHandle<()>>,
}

impl LocalServer {
    pub async fn bind(pool: Arc<Pool>, bind: SocketAddr) -> std::io::Result<LocalServer> {
        let udp = UdpSocket::bind(bind).await?;
        let udp_addr = udp.local_addr()?;
        // TCP binds the same address (port may differ if bind was :0 — tests
        // use :0; both get distinct ephemeral ports, fine for v1).
        let tcp = TcpListener::bind(udp_addr).await?;
        let tcp_addr = tcp.local_addr()?;
        let permits = Arc::new(Semaphore::new(MAX_INFLIGHT));
        let mut tasks = vec![
            tokio::spawn(udp_loop(udp, pool.clone(), permits.clone())),
            tokio::spawn(tcp_loop(tcp, pool.clone(), permits.clone())),
        ];
        // Sibling loopback family (see module docs): only when the
        // primary bind is loopback, so a configured LAN bind keeps its
        // single-family semantics.
        if udp_addr.ip().is_loopback() {
            let sibling: SocketAddr = match udp_addr.ip() {
                IpAddr::V4(_) => {
                    SocketAddr::new("::1".parse::<IpAddr>().expect("static"), udp_addr.port())
                }
                IpAddr::V6(_) => SocketAddr::new(
                    "127.0.0.1".parse::<IpAddr>().expect("static"),
                    udp_addr.port(),
                ),
            };
            match UdpSocket::bind(sibling).await {
                Ok(sudp) => {
                    let saddr = sudp.local_addr().unwrap_or(sibling);
                    crate::log!("mydns: sibling loopback listener {saddr}");
                    tasks.push(tokio::spawn(udp_loop(sudp, pool.clone(), permits.clone())));
                    match TcpListener::bind(saddr).await {
                        Ok(stcp) => {
                            tasks.push(tokio::spawn(tcp_loop(stcp, pool.clone(), permits.clone())))
                        }
                        Err(e) => {
                            crate::log!("mydns: sibling loopback TCP {saddr} unavailable: {e}")
                        }
                    }
                }
                Err(e) => crate::log!(
                    "mydns: sibling loopback {sibling} unavailable (continuing single-family): {e}"
                ),
            }
        }
        Ok(LocalServer {
            udp_addr,
            tcp_addr,
            tasks,
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.udp_addr
    }
    pub fn tcp_addr(&self) -> SocketAddr {
        self.tcp_addr
    }

    pub async fn shutdown(mut self) {
        for t in self.tasks.drain(..) {
            t.abort();
        }
    }
}

/// One query → response bytes. TCP clients get the response as-is
/// (no size limit, RFC 1035 §6.1). UDP clients get byte-identical
/// pass-through *only* when it fits their advertised size (512 by
/// default, or EDNS OPT): an oversized UDP datagram is silently dropped
/// by the peer, so shrink it to the TC-form (`dns_wire::truncate_for_udp`)
/// and let the client retry via TCP.
async fn handle_query(pool: &Pool, query: &[u8], via_tcp: bool) -> Vec<u8> {
    // Malformed (pointer loop, truncated, …) → local SERVFAIL; the upstream
    // must never see it (Review Focus #1/#2).
    if dns_wire::validate_query(query).is_err() {
        return dns_wire::servfail_response(query);
    }
    match pool.query(query).await {
        Ok(resp) if via_tcp => resp,
        Ok(resp) => {
            let max = dns_wire::udp_payload_size(query);
            dns_wire::truncate_for_udp(&resp, max)
        }
        Err(_) => dns_wire::servfail_response(query),
    }
}

async fn udp_loop(sock: UdpSocket, pool: Arc<Pool>, permits: Arc<Semaphore>) {
    let sock = Arc::new(sock);
    // ponytail: 65535-byte stack buffer, every recv reuses it. A DNS
    // datagram can never exceed 65535; truncation happens at send time
    // per the client's advertised size (see handle_query).
    let mut buf = [0u8; 65535];
    loop {
        let (n, peer) = match sock.recv_from(&mut buf).await {
            Ok(v) => v,
            Err(e) => {
                // Transient socket errors (e.g. ICMP port-unreachable on
                // Windows UDP) are routine — log and keep serving instead
                // of silently killing the only DNS entry point.
                crate::log!("mydns: local UDP recv error (continuing): {e}");
                tokio::time::sleep(Duration::from_millis(10)).await;
                continue;
            }
        };
        // Bounded concurrency (Tahap 4): beyond MAX_INFLIGHT the packet
        // is dropped (udp semantics: the client retries) instead of
        // spawning an unbounded task per packet.
        let permit = match permits.clone().try_acquire_owned() {
            Ok(p) => p,
            Err(_) => {
                crate::log!("mydns: local UDP saturated ({MAX_INFLIGHT} in flight), dropping packet from {peer}");
                continue;
            }
        };
        let query = buf[..n].to_vec();
        let pool2 = pool.clone();
        let sock2 = sock.clone();
        tokio::spawn(async move {
            let _permit = permit; // held for the whole query
            let resp = handle_query(&pool2, &query, false).await;
            let _ = sock2.send_to(&resp, peer).await;
        });
    }
}

async fn tcp_loop(listener: TcpListener, pool: Arc<Pool>, permits: Arc<Semaphore>) {
    loop {
        // Acquire permit BEFORE accepting so excess connections wait in the
        // OS listen backlog instead of spawning unbounded waiting tasks.
        let permit = match permits.clone().try_acquire_owned() {
            Ok(p) => p,
            Err(_) => {
                // Saturated (256 in flight): briefly back off and retry —
                // the backlog holds the connection meanwhile.
                tokio::time::sleep(Duration::from_millis(10)).await;
                continue;
            }
        };
        let (stream, _) = match listener.accept().await {
            Ok(v) => v,
            Err(e) => {
                // Release the pre-acquired permit via drop at loop end is
                // impossible here (continue re-acquires); drop explicitly
                // before retrying so permits cannot leak on error paths.
                drop(permit);
                crate::log!("mydns: local TCP accept error (continuing): {e}");
                tokio::time::sleep(Duration::from_millis(10)).await;
                continue;
            }
        };
        let pool2 = pool.clone();
        tokio::spawn(async move {
            let _permit = permit;
            handle_tcp_conn(stream, pool2).await;
        });
    }
}

async fn handle_tcp_conn(mut stream: TcpStream, pool: Arc<Pool>) {
    loop {
        let mut lenb = [0u8; 2];
        match timeout(TCP_IDLE_TIMEOUT, stream.read_exact(&mut lenb)).await {
            Ok(Ok(_)) => {}
            _ => return,
        }
        let n = u16::from_be_bytes(lenb) as usize;
        let mut buf = vec![0u8; n];
        match timeout(TCP_FRAME_TIMEOUT, stream.read_exact(&mut buf)).await {
            Ok(Ok(_)) => {}
            _ => return,
        }
        let resp = handle_query(&pool, &buf, true).await;
        let mut out = Vec::with_capacity(2 + resp.len());
        out.extend_from_slice(&(resp.len() as u16).to_be_bytes());
        out.extend_from_slice(&resp);
        if timeout(TCP_FRAME_TIMEOUT, stream.write_all(&out))
            .await
            .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "write timeout"))
            .and_then(|r| r)
            .is_err()
        {
            return;
        }
        let _ = timeout(TCP_FRAME_TIMEOUT, stream.flush()).await;
    }
}
