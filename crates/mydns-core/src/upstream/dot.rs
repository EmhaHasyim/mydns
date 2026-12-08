//! DNS-over-TLS (RFC 7858). Split from upstream.rs in Tahap 6; behaviour unchanged.

use std::sync::{Arc, Mutex as StdMutex};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{Mutex as AsyncMutex, Semaphore};
use tokio::time::timeout;

use super::{
    dial_tls_tcp, record_negotiated_group, UpError, Upstream, UpstreamCfg, DIAL_TIMEOUT,
    MINIMAL_QUERY,
};
/// DNS-over-TLS (RFC 7858): 2-byte BE length prefix, one query in flight
/// per connection: a small fixed pool of `DOT_POOL_SIZE` connections behind
/// a counting semaphore, so queries run concurrently up to the pool size
/// and queue with the pool's 5s timeout visible to the caller — never
/// unbounded spawn, never unbounded wait. Dead connection: dropped on
/// error, next query redials lazily.
pub struct DotUpstream {
    cfg: UpstreamCfg,
    /// Idle pool: connections available for immediate reuse.
    idle: AsyncMutex<Vec<tokio_rustls::client::TlsStream<TcpStream>>>,
    /// Slots in use OR reserved-for-dial. Acquire before dialing/taking;
    /// permit returned when the query's connection goes back (or drops).
    slots: Arc<Semaphore>,
    group: StdMutex<Option<String>>,
}

/// Max concurrent DoT connections (and thus concurrent in-flight
/// queries) per upstream entry. Fixed 4 — a home/forwarder workload
/// never queues deeper; raise only with load evidence.
const DOT_POOL_SIZE: usize = 4;

impl DotUpstream {
    pub fn new(cfg: UpstreamCfg) -> Self {
        DotUpstream {
            cfg,
            idle: AsyncMutex::new(Vec::new()),
            slots: Arc::new(Semaphore::new(DOT_POOL_SIZE)),
            group: StdMutex::new(None),
        }
    }

    async fn dial(&self) -> Result<tokio_rustls::client::TlsStream<TcpStream>, UpError> {
        let (tls, group) = dial_tls_tcp(&self.cfg, &[b"dot"]).await?;
        record_negotiated_group(&self.group, &self.cfg, group);
        Ok(tls)
    }

    /// Take a connection for one query: reuse idle first, else dial.
    /// `idle.pop()` moves exclusive ownership of the stream to the caller,
    /// so no generation counter is needed (unlike multiplexed h2/QUIC).
    async fn take_conn(&self) -> Result<tokio_rustls::client::TlsStream<TcpStream>, UpError> {
        if let Some(tls) = self.idle.lock().await.pop() {
            return Ok(tls);
        }
        self.dial().await
    }

    /// Return a connection after a query. `ok=false` drops it immediately
    /// instead of recycling a half-read or broken stream.
    async fn release(&self, tls: tokio_rustls::client::TlsStream<TcpStream>, ok: bool) {
        if ok {
            self.idle.lock().await.push(tls);
        }
    }

    async fn query_on(
        tls: &mut tokio_rustls::client::TlsStream<TcpStream>,
        wire: &[u8],
    ) -> Result<Vec<u8>, UpError> {
        timeout(DIAL_TIMEOUT, async {
            // One write: length prefix + payload (was two writes + flushes).
            let mut out = Vec::with_capacity(2 + wire.len());
            out.extend_from_slice(&(wire.len() as u16).to_be_bytes());
            out.extend_from_slice(wire);
            tls.write_all(&out)
                .await
                .map_err(|e| UpError::Io(e.to_string()))?;
            tls.flush().await.map_err(|e| UpError::Io(e.to_string()))?;
            let mut lenb = [0u8; 2];
            tls.read_exact(&mut lenb)
                .await
                .map_err(|e| UpError::Io(e.to_string()))?;
            let n = u16::from_be_bytes(lenb) as usize;
            if n == 0 {
                return Err(UpError::BadFrame("empty DoT response".into()));
            }
            let mut buf = vec![0u8; n];
            tls.read_exact(&mut buf)
                .await
                .map_err(|e| UpError::Io(e.to_string()))?;
            Ok(buf)
        })
        .await
        .map_err(|_| UpError::Io("dot query timeout".into()))?
    }
}

#[async_trait::async_trait]
impl Upstream for DotUpstream {
    async fn query(&self, wire: &[u8]) -> Result<Vec<u8>, UpError> {
        // Acquire a pool slot; the wait itself is bounded by the caller's
        // pool timeout (5s) — beyond pool size, queries queue briefly
        // rather than spawning connections without bound.
        let _permit = self
            .slots
            .clone()
            .acquire_owned()
            .await
            .map_err(|_| UpError::Io("dot pool closed".into()))?;
        let mut tls = self.take_conn().await?;
        let r = Self::query_on(&mut tls, wire).await;
        self.release(tls, r.is_ok()).await;
        r
    }

    async fn keepalive_ping(&self) -> Result<(), UpError> {
        // Only probes an already-open connection; never dials (§7 spec).
        // try_acquire: if all slots busy, the ping skips (next tick
        // retries) instead of queueing behind user queries.
        let Ok(_permit) = self.slots.clone().try_acquire_owned() else {
            return Ok(());
        };
        let mut tls = {
            let mut idle = self.idle.lock().await;
            let Some(tls) = idle.pop() else {
                return Ok(()); // nothing dialed yet: probe is a no-op
            };
            tls
        };
        let r = Self::query_on(&mut tls, &MINIMAL_QUERY).await;
        self.release(tls, r.is_ok()).await;
        r.map(|_| ())
    }

    fn negotiated_group(&self) -> Option<String> {
        self.group.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }
}
