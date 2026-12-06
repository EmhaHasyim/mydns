//! DNS-over-QUIC (RFC 9250) + DNS-over-HTTPS/3 (RFC 9114) over one shared quinn endpoint. Split from upstream.rs in Tahap 6; behaviour unchanged.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use rustls::ClientConfig;
use tokio::sync::Mutex as AsyncMutex;
use tokio::time::timeout;

use super::{
    https_uri, UpError, Upstream, UpstreamCfg, DIAL_TIMEOUT, MAX_RESPONSE_BODY, MINIMAL_QUERY,
};

// ---------------------------------------------------------------------------
// Task 5: DoQ + DoH3 over ONE shared quinn::Endpoint (pool creates it once).
//
// ponytail ceilings (deliberate, §9 evidence honest):
// - The negotiated kx group IS reported for DoQ/DoH3: quinn feature
//   `__rustls-post-quantum-test` exposes
//   `HandshakeData.negotiated_key_exchange_group`, read in `dial_quic`
//   and stored per upstream like DoT/DoH. The feature ALSO enables
//   rustls `prefer-post-quantum` — harmless here because our provider
//   already restricts groups to the two PQ hybrids.
// - keepalive_ping for QUIC = check `close_reason()` only; actual wire
//   keepalive is TransportConfig::keep_alive_interval (QUIC PING frames),
//   set by the endpoint builder. Never dials (§7 spec).
// ---------------------------------------------------------------------------

/// Build ONE quinn client config for `alpn` (b"doq" or b"h3") using our
/// PQ-first provider. Endpoint is created once by the pool (Task 6);
/// per-upstream ClientConfig variants let DoQ/DoH3 share it.
///
/// `QuicClientConfig::new(verifier)` is pub(crate) in quinn-proto, so the
/// public path is: rustls ClientConfig (our provider + root store) ->
/// TryFrom -> ClientConfig::new. `enable_early_data` set manually (quinn
/// does it internally in new()/inner()).
pub(crate) fn quic_client_config(
    root_store: &Arc<rustls::RootCertStore>,
    alpn: &[&[u8]],
    keepalive_interval: Duration,
) -> Result<quinn::ClientConfig, UpError> {
    let mut tls_cfg = ClientConfig::builder_with_provider(crate::pq::crypto_provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| UpError::Dial(format!("tls versions: {e}")))?
        .with_root_certificates((*root_store).clone())
        .with_no_client_auth();
    tls_cfg.alpn_protocols = alpn.iter().map(|a| a.to_vec()).collect();
    tls_cfg.enable_early_data = true;
    let quic_crypto = quinn::crypto::rustls::QuicClientConfig::try_from(Arc::new(tls_cfg))
        .map_err(|e| UpError::Dial(format!("quic client crypto: {e:?}")))?;
    let mut client = quinn::ClientConfig::new(Arc::new(quic_crypto));
    let mut transport = quinn::TransportConfig::default();
    // max_idle_timeout = max(2× keepalive interval, 60s) (§7). Interval 0 =
    // wire keepalive off; idle still bounded at 60s so a silent peer dies.
    let idle = Duration::from_secs(60).max(keepalive_interval.saturating_mul(2));
    transport.max_idle_timeout(Some(
        quinn::IdleTimeout::try_from(idle)
            .map_err(|e| UpError::Dial(format!("idle timeout: {e}")))?,
    ));
    if !keepalive_interval.is_zero() {
        transport.keep_alive_interval(Some(keepalive_interval));
    }
    client.transport_config(Arc::new(transport));
    Ok(client)
}

async fn dial_quic(
    endpoint: &quinn::Endpoint,
    cfg: &UpstreamCfg,
    alpn: &[&[u8]],
    keepalive_interval: Duration,
) -> Result<(quinn::Connection, Option<String>), UpError> {
    let addr = SocketAddr::new(cfg.dial_addr()?, cfg.port);
    let client_cfg = quic_client_config(&cfg.root_store, alpn, keepalive_interval)?;
    let connecting = endpoint
        .connect_with(client_cfg, addr, &cfg.sni)
        .map_err(|e| UpError::Dial(format!("quic connect: {e}")))?;
    let conn = timeout(DIAL_TIMEOUT, connecting)
        .await
        .map_err(|_| UpError::Dial("quic handshake timeout".into()))?
        .map_err(|e| UpError::Dial(format!("quic handshake: {e}")))?;
    Ok((conn.clone(), negotiated_group_label(&conn)))
}

/// Negotiated kx group label (`tls:<group>`) from quinn handshake data,
/// `None` until the handshake data is ready (it is, right after connect).
fn negotiated_group_label(conn: &quinn::Connection) -> Option<String> {
    let data = conn.handshake_data()?;
    let hd = data.downcast::<quinn::crypto::rustls::HandshakeData>().ok()?;
    Some(format!("tls:{:?}", hd.negotiated_key_exchange_group))
}

/// DNS-over-QUIC (RFC 9250): one bidirectional stream per query, wire bytes
/// raw (no length prefix), stream finished after the query, response read
/// to EOF. Connection reused across queries.
///
/// Concurrency (Tahap 2): `quinn::Connection` is `Clone + Send + Sync`
/// and built for many concurrent streams — the lock is held only to
/// clone/dial/drop it, never across the query. Same generation guard
/// as DoH for the drop-on-error path.
pub struct DoqUpstream {
    cfg: UpstreamCfg,
    endpoint: quinn::Endpoint,
    keepalive_interval: Duration,
    conn: AsyncMutex<Option<quinn::Connection>>,
    group: std::sync::Mutex<Option<String>>,
    gen: AtomicU64,
}

impl DoqUpstream {
    pub fn new(cfg: UpstreamCfg, endpoint: quinn::Endpoint, keepalive_interval: Duration) -> Self {
        DoqUpstream {
            cfg,
            endpoint,
            keepalive_interval,
            conn: AsyncMutex::new(None),
            group: std::sync::Mutex::new(None),
            gen: AtomicU64::new(0),
        }
    }

    /// Test/diagnostic surface: None while healthy, Some(reason) after close.
    pub fn connection_closed_reason(&self) -> Option<String> {
        self.conn.try_lock().ok().and_then(|g| {
            g.as_ref()
                .and_then(|c| c.close_reason().map(|e| e.to_string()))
        })
    }

    /// Get (dialing if needed) a connection clone + its generation.
    async fn take_conn(&self) -> Result<(quinn::Connection, u64), UpError> {
        let mut guard = self.conn.lock().await;
        if guard.is_none() {
            let (conn, group) = dial_quic(
                &self.endpoint,
                &self.cfg,
                &[b"doq"],
                self.keepalive_interval,
            )
            .await?;
            if let Some(g) = &group {
                crate::log!(
                    "mydns: upstream {:?} {}:{} negotiated {g}",
                    self.cfg.protocol,
                    self.cfg.host,
                    self.cfg.port
                );
            }
            *self.group.lock().unwrap() = group;
            *guard = Some(conn);
        }
        Ok((guard.as_ref().expect("just dialed").clone(), self.gen.load(Ordering::SeqCst)))
    }

    async fn drop_conn_if_current(&self, gen: u64) {
        if gen != self.gen.load(Ordering::SeqCst) {
            return;
        }
        let mut guard = self.conn.lock().await;
        if gen == self.gen.load(Ordering::SeqCst) {
            *guard = None;
            self.gen.fetch_add(1, Ordering::SeqCst);
        }
    }

    async fn do_query_on(conn: &quinn::Connection, wire: &[u8]) -> Result<Vec<u8>, UpError> {
        let (mut send, mut recv) = conn
            .open_bi()
            .await
            .map_err(|e| UpError::Io(format!("doq open_bi: {e}")))?;
        send.write_all(wire)
            .await
            .map_err(|e| UpError::Io(format!("doq write: {e}")))?;
        send.finish()
            .map_err(|e| UpError::Io(format!("doq finish: {e}")))?;
        let resp = timeout(DIAL_TIMEOUT, recv.read_to_end(MAX_RESPONSE_BODY))
            .await
            .map_err(|_| UpError::Io("doq read timeout".into()))?
            .map_err(|e| UpError::Io(format!("doq read: {e}")))?;
        if resp.is_empty() {
            return Err(UpError::BadFrame("empty DoQ response".into()));
        }
        Ok(resp)
    }
}

#[async_trait::async_trait]
impl Upstream for DoqUpstream {
    async fn query(&self, wire: &[u8]) -> Result<Vec<u8>, UpError> {
        let (conn, gen) = self.take_conn().await?;
        match Self::do_query_on(&conn, wire).await {
            Ok(r) => Ok(r),
            Err(e) => {
                self.drop_conn_if_current(gen).await;
                Err(e)
            }
        }
    }

    async fn keepalive_ping(&self) -> Result<(), UpError> {
        // Never dials; wire keepalive is TransportConfig keep_alive_interval.
        // A known-closed conn is dropped here so the next query redials
        // instead of failing on the dead connection first.
        let (conn, gen) = {
            let guard = match self.conn.try_lock() {
                Ok(g) => g,
                Err(_) => return Ok(()), // dial in progress: someone else owns it
            };
            match guard.as_ref() {
                None => return Ok(()),
                Some(c) => (c.clone(), self.gen.load(Ordering::SeqCst)),
            }
        };
        match conn.close_reason() {
            None => Ok(()),
            Some(e) => {
                self.drop_conn_if_current(gen).await;
                Err(UpError::Io(format!("doq conn closed: {e}")))
            }
        }
    }

    fn negotiated_group(&self) -> Option<String> {
        self.group.try_lock().ok().and_then(|g| g.clone())
    }
}

/// DNS-over-HTTPS/3 (RFC 8484 over RFC 9114): one QUIC connection (ALPN
/// `h3`, separate from DoQ), one H3 stream per query, POST dns-message.
///
/// Concurrency (Tahap 2): `h3::client::SendRequest` is `Clone` (cheap
/// channel handle) — but unlike h2/quinn it is NOT documented
/// `Sync`: `send_request` takes `&mut self`. So concurrent queries
/// clone the sender and serialize ONLY the request-opening on a short
/// lock; the body exchange (send_data + recv) runs lock-free on the
/// owned stream. Same generation guard as DoH for drop-on-error
/// (drops sender + owned h3 connection together).
pub struct Doh3Upstream {
    cfg: UpstreamCfg,
    endpoint: quinn::Endpoint,
    keepalive_interval: Duration,
    // h3::client::Connection owns the control/QPACK streams — dropping it
    // closes them (H3_CLOSED_CRITICAL_STREAM on next request). Keep it.
    h3_conn: AsyncMutex<Option<h3::client::Connection<h3_quinn::Connection, bytes::Bytes>>>,
    sender: AsyncMutex<Option<h3::client::SendRequest<h3_quinn::OpenStreams, bytes::Bytes>>>,
    group: std::sync::Mutex<Option<String>>,
    gen: AtomicU64,
}

impl Doh3Upstream {
    pub fn new(cfg: UpstreamCfg, endpoint: quinn::Endpoint, keepalive_interval: Duration) -> Self {
        Doh3Upstream {
            cfg,
            endpoint,
            keepalive_interval,
            h3_conn: AsyncMutex::new(None),
            sender: AsyncMutex::new(None),
            group: std::sync::Mutex::new(None),
            gen: AtomicU64::new(0),
        }
    }

    async fn dial(
        &self,
    ) -> Result<h3::client::SendRequest<h3_quinn::OpenStreams, bytes::Bytes>, UpError> {
        let (conn, group) = dial_quic(&self.endpoint, &self.cfg, &[b"h3"], self.keepalive_interval).await?;
        if let Some(g) = &group {
            crate::log!(
                "mydns: upstream {:?} {}:{} negotiated {g}",
                self.cfg.protocol,
                self.cfg.host,
                self.cfg.port
            );
        }
        *self.group.lock().unwrap() = group;
        let (h3_conn, sender) = timeout(
            DIAL_TIMEOUT,
            h3::client::new(h3_quinn::Connection::new(conn)),
        )
        .await
        .map_err(|_| UpError::Io("h3 handshake timeout".into()))?
        .map_err(|e| UpError::Io(format!("h3 handshake: {e}")))?;
        *self.h3_conn.lock().await = Some(h3_conn);
        Ok(sender)
    }

    /// Open one request stream on a fresh sender clone. The `&mut`
    /// requirement of h3's SendRequest is confined to this call:
    /// caller holds the sender lock only until the stream exists.
    /// Whole stream under one timeout (open + data + response):
    /// on timeout the caller drops sender + h3_conn.
    async fn do_query(
        &self,
        mut sender: h3::client::SendRequest<h3_quinn::OpenStreams, bytes::Bytes>,
        wire: &[u8],
    ) -> Result<Vec<u8>, UpError> {
        use bytes::Buf as _;
        timeout(DIAL_TIMEOUT, async {
            let req = http::Request::builder()
                .method(http::Method::POST)
                .uri(https_uri(&self.cfg))
                .header("content-type", "application/dns-message")
                .header("accept", "application/dns-message")
                .header("content-length", wire.len().to_string())
                .body(())
                .map_err(|e| UpError::BadFrame(e.to_string()))?;
            let mut stream = sender
                .send_request(req)
                .await
                .map_err(|e| UpError::Io(format!("h3 stream closed: {e}")))?;
            stream
                .send_data(bytes::Bytes::copy_from_slice(wire))
                .await
                .map_err(|e| UpError::Io(format!("h3 send data: {e}")))?;
            stream
                .finish()
                .await
                .map_err(|e| UpError::Io(format!("h3 finish: {e}")))?;
            let resp = stream
                .recv_response()
                .await
                .map_err(|e| UpError::Io(format!("h3 response: {e}")))?;
            let status = resp.status();
            if status != http::StatusCode::OK {
                return Err(UpError::Http(status.as_u16()));
            }
            if let Some(cl) = resp.headers().get(http::header::CONTENT_LENGTH) {
                if let Ok(n) = cl.to_str().unwrap_or("").parse::<usize>() {
                    if n > MAX_RESPONSE_BODY {
                        return Err(UpError::BadFrame(format!(
                            "doh3 content-length {n} exceeds {MAX_RESPONSE_BODY} bytes"
                        )));
                    }
                }
            }
            let mut out = Vec::new();
            while let Some(chunk) = stream
                .recv_data()
                .await
                .map_err(|e| UpError::Io(e.to_string()))?
            {
            {
                let bytes = chunk.chunk();
                if out.len() + bytes.len() > MAX_RESPONSE_BODY {
                    return Err(UpError::BadFrame(format!(
                        "doh3 body exceeds {MAX_RESPONSE_BODY} bytes"
                    )));
                }
                out.extend_from_slice(bytes);
            }
            }
            if out.is_empty() {
                return Err(UpError::BadFrame("empty DoH3 body".into()));
            }
            Ok(out)
        })
        .await
        .map_err(|_| UpError::Io("doh3 query timeout".into()))?
    }

    /// Get (dialing if needed) a sender clone + its generation.
    /// Lock held only to clone/dial.
    async fn take_sender(
        &self,
    ) -> Result<(
        h3::client::SendRequest<h3_quinn::OpenStreams, bytes::Bytes>,
        u64,
    ), UpError> {
        let mut guard = self.sender.lock().await;
        if guard.is_none() {
            *guard = Some(self.dial().await?);
        }
        Ok((guard.as_ref().expect("just dialed").clone(), self.gen.load(Ordering::SeqCst)))
    }

    async fn drop_conn_if_current(&self, gen: u64) {
        if gen != self.gen.load(Ordering::SeqCst) {
            return;
        }
        let mut guard = self.sender.lock().await;
        if gen == self.gen.load(Ordering::SeqCst) {
            *guard = None;
            *self.h3_conn.lock().await = None;
            self.gen.fetch_add(1, Ordering::SeqCst);
        }
    }
}

#[async_trait::async_trait]
impl Upstream for Doh3Upstream {
    async fn query(&self, wire: &[u8]) -> Result<Vec<u8>, UpError> {
        let (sender, gen) = self.take_sender().await?;
        match self.do_query(sender, wire).await {
            Ok(r) => Ok(r),
            Err(e) => {
                self.drop_conn_if_current(gen).await;
                Err(e)
            }
        }
    }

    async fn keepalive_ping(&self) -> Result<(), UpError> {
        let (sender, gen) = {
            let guard = match self.sender.try_lock() {
                Ok(g) => g,
                Err(_) => return Ok(()), // dial in progress: owned elsewhere
            };
            match guard.as_ref() {
                None => return Ok(()), // never dials (§7 spec)
                Some(s) => (s.clone(), self.gen.load(Ordering::SeqCst)),
            }
        };
        // Cheap real query over the existing H3 connection (like DoH/DoT);
        // wire keepalive also runs via keep_alive_interval.
        let r = self.do_query(sender, &MINIMAL_QUERY).await;
        match r {
            Ok(_) => Ok(()),
            Err(e) => {
                self.drop_conn_if_current(gen).await;
                Err(e)
            }
        }
    }

    fn negotiated_group(&self) -> Option<String> {
        self.group.try_lock().ok().and_then(|g| g.clone())
    }
}
