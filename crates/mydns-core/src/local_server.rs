//! Local DNS server (§7 spec): UDP + TCP on the configured bind address.
//! This is the ONLY entry point for client queries. Trust boundary:
//! query validated by dns_wire before it touches the pool; invalid →
//! local SERVFAIL, upstream never sees it.

use std::net::SocketAddr;
use std::sync::Arc;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::Semaphore;

use crate::dns_wire;
use crate::pool::Pool;

/// Max queries processed concurrently (Tahap 4): bounds spawned tasks so
/// a flooding local client cannot grow memory without limit. UDP excess
/// is dropped (query lost → client retries), TCP excess waits for a slot
/// (bounded by the connection itself closing). ponytail: fixed 256 — a
/// home forwarder never holds that many in flight; raise only with load
/// evidence.
const MAX_INFLIGHT: usize = 256;

pub struct LocalServer {
    pool: Arc<Pool>,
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
        Ok(LocalServer {
            pool,
            udp_addr,
            tcp_addr,
            tasks: Vec::new(),
        })
        .map(|mut s| {
            let permits = Arc::new(Semaphore::new(MAX_INFLIGHT));
            s.tasks.push(tokio::spawn(udp_loop(udp, s.pool.clone(), permits.clone())));
            s.tasks.push(tokio::spawn(tcp_loop(tcp, s.pool.clone(), permits)));
            s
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
/// pass-through *only* when it fits their advertised size (fileder
/// 512 by default, or EDNS OPT): an oversized UDP datagram is
/// silently dropped by the peer, so shrink it to the TC-form
/// (`dns_wire::truncate_for_udp`) and let the client retry via TCP.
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
            Err(_) => return,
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
        let (stream, _) = match listener.accept().await {
            Ok(v) => v,
            Err(_) => return,
        };
        let pool2 = pool.clone();
        let permits2 = permits.clone();
        // Same bound as UDP (Tahap 4): an accepted connection holds one
        // permit for its lifetime; beyond the bound, new connections
        // wait in the listen backlog (no unbounded spawn).
        tokio::spawn(async move {
            let _permit = match permits2.acquire().await {
                Ok(p) => p,
                Err(_) => return, // semaphore closed (shutdown)
            };
            handle_tcp_conn(stream, pool2).await;
        });
    }
}

async fn handle_tcp_conn(mut stream: TcpStream, pool: Arc<Pool>) {
    loop {
        let mut lenb = [0u8; 2];
        if stream.read_exact(&mut lenb).await.is_err() {
            return;
        }
        let n = u16::from_be_bytes(lenb) as usize;
        let mut buf = vec![0u8; n];
        if stream.read_exact(&mut buf).await.is_err() {
            return;
        }
        let resp = handle_query(&pool, &buf, true).await;
        let mut out = Vec::with_capacity(2 + resp.len());
        out.extend_from_slice(&(resp.len() as u16).to_be_bytes());
        out.extend_from_slice(&resp);
        if stream.write_all(&out).await.is_err() {
            return;
        }
        let _ = stream.flush().await;
    }
}
