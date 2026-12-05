//! Local DNS server (§7 spec): UDP + TCP on the configured bind address.
//! This is the ONLY entry point for client queries. Trust boundary:
//! query validated by dns_wire before it touches the pool; invalid →
//! local SERVFAIL, upstream never sees it.

use std::net::SocketAddr;
use std::sync::Arc;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};

use crate::dns_wire;
use crate::pool::Pool;

pub struct LocalServer {
    pool: Arc<Pool>,
    udp_addr: SocketAddr,
    tcp_addr: SocketAddr,
    tasks: Vec<tokio::task::JoinHandle<()>>,
}

impl LocalServer {
    pub async fn bind(pool: Arc<Pool>, bind: &str) -> std::io::Result<LocalServer> {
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
            s.tasks.push(tokio::spawn(udp_loop(udp, s.pool.clone())));
            s.tasks.push(tokio::spawn(tcp_loop(tcp, s.pool.clone())));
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

async fn handle_query(pool: &Pool, query: &[u8]) -> Vec<u8> {
    // Malformed (pointer loop, truncated, …) → local SERVFAIL; the upstream
    // must never see it (Review Focus #1/#2).
    if dns_wire::validate_query(query).is_err() {
        return dns_wire::servfail_response(query);
    }
    match pool.query(query).await {
        Ok(resp) => resp,
        Err(_) => dns_wire::servfail_response(query),
    }
}

async fn udp_loop(sock: UdpSocket, pool: Arc<Pool>) {
    let sock = Arc::new(sock);
    let mut buf = [0u8; 4096];
    loop {
        let (n, peer) = match sock.recv_from(&mut buf).await {
            Ok(v) => v,
            Err(_) => return,
        };
        let query = buf[..n].to_vec();
        let pool2 = pool.clone();
        let sock2 = sock.clone();
        // ponytail: spawn per packet — clients are local apps, volume is low;
        // upgrade path: bounded semaphore if a hostile local client floods.
        tokio::spawn(async move {
            let resp = handle_query(&pool2, &query).await;
            let _ = sock2.send_to(&resp, peer).await;
        });
    }
}

async fn tcp_loop(listener: TcpListener, pool: Arc<Pool>) {
    loop {
        let (stream, _) = match listener.accept().await {
            Ok(v) => v,
            Err(_) => return,
        };
        let pool2 = pool.clone();
        tokio::spawn(async move {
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
        let resp = handle_query(&pool, &buf).await;
        let lb = (resp.len() as u16).to_be_bytes();
        if stream.write_all(&lb).await.is_err() || stream.write_all(&resp).await.is_err() {
            return;
        }
        let _ = stream.flush().await;
    }
}
