//! DNS-over-HTTPS (RFC 8484) over HTTP/2. Split from upstream.rs in Tahap 6; behaviour unchanged.

use std::sync::atomic::{AtomicU64, Ordering};

use tokio::sync::Mutex as AsyncMutex;
use tokio::time::timeout;

use super::{
    dial_tls_tcp, https_uri, UpError, Upstream, UpstreamCfg, DIAL_TIMEOUT, MAX_RESPONSE_BODY,
    MINIMAL_QUERY,
};
/// DNS-over-HTTPS (RFC 8484) on HTTP/2 (RFC 9113): one TLS connection,
/// one h2 stream per query on top of it. Method POST, body = wire bytes.
///
/// Concurrency (Tahap 2): `h2::client::SendRequest` is `Clone + Send`
/// and designed for concurrent streams — the lock is now held only to
/// clone/dial/drop the sender (microseconds), never across the query
/// exchange. A generation counter guards the drop-on-error path:
/// only the query that actually saw the failure may clear the cached
/// sender, and only if nobody already replaced it.
pub struct DohUpstream {
    cfg: UpstreamCfg,
    sender: AsyncMutex<Option<h2::client::SendRequest<bytes::Bytes>>>,
    gen: AtomicU64,
    group: AsyncMutex<Option<String>>,
}

impl DohUpstream {
    pub fn new(cfg: UpstreamCfg) -> Self {
        DohUpstream {
            cfg,
            sender: AsyncMutex::new(None),
            gen: AtomicU64::new(0),
            group: AsyncMutex::new(None),
        }
    }

    async fn dial(&self) -> Result<h2::client::SendRequest<bytes::Bytes>, UpError> {
        let (tls, group) = dial_tls_tcp(&self.cfg, &[b"h2"]).await?;
        if let Some(g) = group {
            crate::log!("mydns: upstream {:?} {}:{} negotiated {g}", self.cfg.protocol, self.cfg.host, self.cfg.port);
            *self.group.lock().await = Some(g);
        }
        let (sender, connection) = timeout(DIAL_TIMEOUT, h2::client::handshake(tls))
            .await
            .map_err(|_| UpError::Io("h2 handshake timeout".into()))?
            .map_err(|e| UpError::Io(format!("h2 handshake: {e}")))?;
        tokio::spawn(async move {
            let _ = connection.await;
        });
        Ok(sender)
    }

    /// Exchange one query on an owned sender clone (no lock held).
    /// Whole exchange under one timeout: a pool-side cancellation
    /// mid-read lands here as Err so the caller drops the cached
    /// sender instead of reusing a stream with a half-read body.
    async fn do_query(
        &self,
        mut sender: h2::client::SendRequest<bytes::Bytes>,
        wire: &[u8],
    ) -> Result<Vec<u8>, UpError> {
        timeout(DIAL_TIMEOUT, async {
            let req = http::Request::builder()
                .method(http::Method::POST)
                .uri(https_uri(&self.cfg))
                .header("content-type", "application/dns-message")
                .header("accept", "application/dns-message")
                .header("content-length", wire.len().to_string())
                .body(())
                .map_err(|e| UpError::BadFrame(e.to_string()))?;
            let (resp_fut, mut send_stream) = sender
                .send_request(req, false)
                .map_err(|e| UpError::Io(format!("h2 stream closed: {e}")))?;
            send_stream
                .send_data(bytes::Bytes::copy_from_slice(wire), true)
                .map_err(|e| UpError::Io(format!("h2 send data: {e}")))?;
            let resp = resp_fut
                .await
                .map_err(|e| UpError::Io(format!("h2 response: {e}")))?;
            let status = resp.status();
            if status != http::StatusCode::OK {
                // Diagnostic (Tahap 6): keep the server's own words visible
                // — a bare status code hides *why* (e.g. pub DoH 400).
                let hdrs: Vec<String> = resp
                    .headers()
                    .iter()
                    .map(|(k, v)| format!("{}: {}", k, v.to_str().unwrap_or("?")))
                    .collect();
                let mut b = resp.into_body();
                let mut txt = Vec::new();
                while let Some(chunk) = b.data().await {
                    if let Ok(c) = chunk {
                        txt.extend_from_slice(&c);
                        if txt.len() > 512 { break; }
                    }
                }
                crate::log!(
                    "mydns: doh http {} headers=[{}] body={:?}",
                    status,
                    hdrs.join(" "),
                    String::from_utf8_lossy(&txt)
                );
                return Err(UpError::Http(status.as_u16()));
            }
            // Early reject (Tahap 4): a declared length over the cap can
            // never be a valid DNS message — fail before reading a byte.
            // (Accumulation below still caps chunked/lying servers.)
            if let Some(cl) = resp.headers().get(http::header::CONTENT_LENGTH) {
                if let Ok(n) = cl.to_str().unwrap_or("").parse::<usize>() {
                    if n > MAX_RESPONSE_BODY {
                        return Err(UpError::BadFrame(format!(
                            "doh content-length {n} exceeds {MAX_RESPONSE_BODY} bytes"
                        )));
                    }
                }
            }
            let mut body = resp.into_body();
            let mut out = Vec::new();
            while let Some(chunk) = body.data().await {
                let chunk = chunk.map_err(|e| UpError::Io(e.to_string()))?;
                if out.len() + chunk.len() > MAX_RESPONSE_BODY {
                    return Err(UpError::BadFrame(format!(
                        "doh body exceeds {MAX_RESPONSE_BODY} bytes"
                    )));
                }
                out.extend_from_slice(&chunk);
            }
            if out.is_empty() {
                return Err(UpError::BadFrame("empty DoH body".into()));
            }
            Ok(out)
        })
        .await
        .map_err(|_| UpError::Io("doh query timeout".into()))?
    }

    /// Get (dialing if needed) a sender clone + its generation.
    /// Lock held only here — microseconds.
    async fn take_sender(
        &self,
    ) -> Result<(h2::client::SendRequest<bytes::Bytes>, u64), UpError> {
        let mut guard = self.sender.lock().await;
        if guard.is_none() {
            *guard = Some(self.dial().await?);
        }
        Ok((guard.as_ref().expect("just dialed").clone(), self.gen.load(Ordering::SeqCst)))
    }

    /// On failure, drop the cached sender — but only if it is still the
    /// same generation the failing query borrowed. A concurrent query
    /// may already have replaced it with a fresh dial; clearing that
    /// would force a spurious redial (harmless but wasteful), and
    /// clearing a *newer* healthy sender is the bug this guards.
    async fn drop_sender_if_current(&self, gen: u64) {
        if gen != self.gen.load(Ordering::SeqCst) {
            return;
        }
        let mut guard = self.sender.lock().await;
        if gen == self.gen.load(Ordering::SeqCst) {
            *guard = None;
            self.gen.fetch_add(1, Ordering::SeqCst);
        }
    }
}

#[async_trait::async_trait]
impl Upstream for DohUpstream {
    async fn query(&self, wire: &[u8]) -> Result<Vec<u8>, UpError> {
        let (sender, gen) = self.take_sender().await?;
        // ponytail: dead cached sender fails the first request; the
        // generation-guarded drop makes the next query redial. No
        // in-query retry loop.
        match self.do_query(sender, wire).await {
            Ok(r) => Ok(r),
            Err(e) => {
                self.drop_sender_if_current(gen).await;
                Err(e)
            }
        }
    }

    async fn keepalive_ping(&self) -> Result<(), UpError> {
        // try_lock: never queue behind a dial in progress; a contended
        // sender means someone else is actively using this connection.
        let (sender, gen) = {
            let guard = match self.sender.try_lock() {
                Ok(g) => g,
                Err(_) => return Ok(()),
            };
            match guard.as_ref() {
                None => return Ok(()), // never dials (§7 spec)
                Some(s) => (s.clone(), self.gen.load(Ordering::SeqCst)),
            }
        };
        // Real cheap query over the existing connection, like DoT — a dead
        // h2 connection fails here; never dials a fresh one.
        let r = self.do_query(sender, &MINIMAL_QUERY).await;
        match r {
            Ok(_) => Ok(()),
            Err(e) => {
                self.drop_sender_if_current(gen).await;
                Err(e)
            }
        }
    }

    fn negotiated_group(&self) -> Option<String> {
        self.group.try_lock().ok().and_then(|g| g.clone())
    }
}
