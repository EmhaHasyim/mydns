//! DNS-over-TLS (RFC 7858). Split from upstream.rs in Tahap 6; behaviour unchanged.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{Mutex as AsyncMutex, Semaphore};
use tokio::time::timeout;

use super::{dial_tls_tcp, UpError, Upstream, UpstreamCfg, DIAL_TIMEOUT, MINIMAL_QUERY};
/// DNS-over-TLS (RFC 7858): 2-byte BE length prefix, one query in flight
/// per connection (old ponytail ceiling, Task 2.4 of the 10/10 roadmap):
/// a small fixed pool of `DOT_POOL_SIZE` connections behind a counting
/// semaphore, so queries run concurrently up to the pool size and queue
/// *with* the pool's 5s timeout visible to the caller — never unbounded
/// spawn, never unbounded wait. Dead connection: dropped from the pool
/// (+ poisoned generation so concurrent in-flight clones on the same
/// connection don't re-add it), next query redials lazily.
pub struct DotUpstream {
    cfg: UpstreamCfg,
    /// Idle pool: connections available for immediate reuse.
    idle: AsyncMutex<Vec<tokio_rustls::client::TlsStream<TcpStream>>>,
    /// Slots in use OR reserved-for-dial. Acquire before dialing/taking;
    /// permit returned when the query's connection goes back (or drops).
    slots: Arc<Semaphore>,
    /// Generation counter: bumped whenever a pooled connection is
    /// dropped as dead, so a concurrent query that borrowed the same
    /// (now dead) connection can't put it back into the idle pool.
    gen: AtomicU64,
    group: AsyncMutex<Option<String>>,
}

/// Max concurrent DoT connections (and thus concurrent in-flight
/// queries) per upstream entry. ponytail: fixed 4 — a home/forwarder
/// workload never queues deeper; raise only with load evidence.
const DOT_POOL_SIZE: usize = 4;

impl DotUpstream {
    pub fn new(cfg: UpstreamCfg) -> Self {
        DotUpstream {
            cfg,
            idle: AsyncMutex::new(Vec::new()),
            slots: Arc::new(Semaphore::new(DOT_POOL_SIZE)),
            gen: AtomicU64::new(0),
            group: AsyncMutex::new(None),
        }
    }

    async fn dial(&self) -> Result<tokio_rustls::client::TlsStream<TcpStream>, UpError> {
        let (tls, group) = dial_tls_tcp(&self.cfg, &[b"dot"]).await?;
        if let Some(g) = group {
            crate::log!("mydns: upstream {:?} {}:{} negotiated {g}", self.cfg.protocol, self.cfg.host, self.cfg.port);
            *self.group.lock().await = Some(g);
        }
        Ok(tls)
    }

    /// Take a connection for one query: reuse idle first, else dial.
    /// The caller must hold a `slots` permit and return/drop it via
    /// `release` (or just drop the connection and the permit either
    /// way — `release` is the ONLY path that pushes back to `idle`).
    async fn take_conn(
        &self,
    ) -> Result<(tokio_rustls::client::TlsStream<TcpStream>, u64), UpError> {
        let gen = self.gen.load(Ordering::SeqCst);
        if let Some(tls) = self.idle.lock().await.pop() {
            return Ok((tls, gen));
        }
        Ok((self.dial().await?, gen))
    }

    /// Return a connection after a query. `ok=false` (or a stale
    /// generation: another query already found this conn dead) ⇒ drop
    /// it and never reuse; bump generation so other in-flight holders
    /// of the same connection don't recycle it either.
    async fn release(
        &self,
        tls: Option<tokio_rustls::client::TlsStream<TcpStream>>,
        gen: u64,
        ok: bool,
    ) {
        if !ok || gen != self.gen.load(Ordering::SeqCst) {
            self.gen.fetch_add(1, Ordering::SeqCst);
            return; // `tls` (if any) dropped here
        }
        if let Some(tls) = tls {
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
        let (mut tls, gen) = self.take_conn().await?;
        let r = Self::query_on(&mut tls, wire).await;
        self.release(Some(tls), gen, r.is_ok()).await;
        r
    }

    async fn keepalive_ping(&self) -> Result<(), UpError> {
        // Only probes an already-open connection; never dials (§7 spec).
        // try_acquire: if all slots busy, the ping skips (next tick
        // retries) instead of queueing behind user queries.
        let Ok(_permit) = self.slots.clone().try_acquire_owned() else {
            return Ok(());
        };
        let mut idle = self.idle.lock().await;
        let Some(mut tls) = idle.pop() else {
            return Ok(()); // nothing dialed yet: probe is a no-op
        };
        let gen = self.gen.load(Ordering::SeqCst);
        drop(idle);
        let r = Self::query_on(&mut tls, &MINIMAL_QUERY).await;
        self.release(Some(tls), gen, r.is_ok()).await;
        r.map(|_| ())
    }

    fn negotiated_group(&self) -> Option<String> {
        // try_lock is fine here: group is set once at dial time.
        self.group.try_lock().ok().and_then(|g| g.clone())
    }
}
