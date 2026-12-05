//! Upstream pool (§6 spec): one `Box<dyn Upstream>` per config entry,
//! tried strictly in config order — no racing, no load balancing, no cache.
//!
//! Failure of one upstream (dial error, timeout, invalid response,
//! ID mismatch, TC=1) moves to the next. All failing → local SERVFAIL.
//! Bootstrap failure marks an entry unhealthy at start (no panic).

use std::sync::Arc;
use std::time::Duration;

use tokio::time::timeout;

use crate::dns_wire;
use crate::upstream::{
    Doh3Upstream, DohUpstream, DoqUpstream, DotUpstream, Proto, UpError, Upstream, UpstreamCfg,
};

pub const QUERY_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug)]
pub enum PoolError {
    /// Every upstream failed; caller serves local SERVFAIL.
    AllFailed(String),
    /// Bootstrap could not resolve a hostname.
    Bootstrap(String),
}

impl std::fmt::Display for PoolError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PoolError::AllFailed(m) => write!(f, "all upstreams failed: {m}"),
            PoolError::Bootstrap(m) => write!(f, "bootstrap: {m}"),
        }
    }
}
impl std::error::Error for PoolError {}

struct Entry {
    up: Box<dyn Upstream>,
    /// None = bootstrap failed at start; entry skipped until a later
    /// resolve succeeds (ponytail: re-resolve only when start() runs again;
    /// v1 keeps it simple — failed bootstrap stays skipped).
    healthy: bool,
    label: String,
}

pub struct Pool {
    entries: Vec<Entry>,
}

impl Pool {
    /// Build the pool from config. Async because bootstrap does UDP queries
    /// and one shared QUIC endpoint is created here (once).
    pub async fn build(
        cfgs: Vec<UpstreamCfg>,
        fallback_dns: [std::net::IpAddr; 2],
    ) -> Result<Pool, PoolError> {
        // Production root store (webpki-roots) replaces the empty store
        // config.rs leaves behind, unless the caller pinned a store already
        // (tests pin the fixture cert).
        let prod_roots = production_root_store();

        let needs_quic = cfgs.iter().any(|c| matches!(c.protocol, Proto::Doq | Proto::Doh3));
        let endpoint: Option<quinn::Endpoint> = if needs_quic {
            Some(
                quinn::Endpoint::client("0.0.0.0:0".parse().unwrap())
                    .map_err(|e| PoolError::Bootstrap(format!("quic endpoint: {e}")))?,
            )
        } else {
            None
        };

        let mut entries = Vec::with_capacity(cfgs.len());
        for mut cfg in cfgs {
            let label = format!("{:?} {}:{}", cfg.protocol, cfg.host, cfg.port);
            // Fill default roots if the caller left the store empty.
            if cfg.root_store.is_empty() {
                cfg.root_store = prod_roots.clone();
            }
            // Bootstrap: resolve hostname -> addr. Failure = unhealthy entry,
            // never panic, never abort the whole pool (§3 spec).
            let healthy = match crate::bootstrap::resolve_host(&cfg.host, fallback_dns).await {
                Ok(ip) => {
                    cfg.addr = Some(ip);
                    true
                }
                Err(e) => {
                    eprintln!("mydns: bootstrap failed for {label}: {e}; entry unhealthy");
                    false
                }
            };
            let up: Box<dyn Upstream> = match cfg.protocol {
                Proto::Dot => Box::new(DotUpstream::new(cfg)),
                Proto::Doh => Box::new(DohUpstream::new(cfg)),
                Proto::Doq => Box::new(DoqUpstream::new(
                    cfg,
                    endpoint
                        .clone()
                        .expect("endpoint exists when a QUIC upstream is configured"),
                )),
                Proto::Doh3 => Box::new(Doh3Upstream::new(
                    cfg,
                    endpoint
                        .clone()
                        .expect("endpoint exists when a QUIC upstream is configured"),
                )),
            };
            entries.push(Entry { up, healthy, label });
        }
        Ok(Pool { entries })
    }

    /// Send one validated query through the pool. Returns response bytes
    /// UNCHANGED from the upstream (validated, never rewritten).
    pub async fn query(&self, wire: &[u8]) -> Result<Vec<u8>, PoolError> {
        let id = if wire.len() >= 2 {
            u16::from_be_bytes([wire[0], wire[1]])
        } else {
            0
        };
        let mut last_err = String::from("no upstreams configured");
        for entry in &self.entries {
            if !entry.healthy {
                last_err = format!("{} (bootstrap failed)", entry.label);
                continue;
            }
            let r = timeout(QUERY_TIMEOUT, entry.up.query(wire)).await;
            let resp = match r {
                Ok(Ok(bytes)) => bytes,
                Ok(Err(e)) => {
                    last_err = format!("{}: {e}", entry.label);
                    continue;
                }
                Err(_) => {
                    last_err = format!("{}: query timeout ({}s)", entry.label, QUERY_TIMEOUT.as_secs());
                    continue;
                }
            };
            // Trust boundary (§Review Focus #2): response must validate and
            // carry our transaction ID; otherwise fall to the next upstream.
            match dns_wire::validate_response(&resp, id) {
                Ok(()) => return Ok(resp),
                Err(e) => {
                    last_err = format!("{}: invalid response ({e:?})", entry.label);
                }
            }
        }
        Err(PoolError::AllFailed(last_err))
    }

    /// Keepalive pass: probe every healthy entry's EXISTING connection.
    /// Never dials (keepalive_ping contract). Returns count of failures.
    pub async fn keepalive_pass(&self) -> usize {
        let mut failures = 0;
        for entry in &self.entries {
            if !entry.healthy {
                continue;
            }
            if entry.up.keepalive_ping().await.is_err() {
                failures += 1;
            }
        }
        failures
    }

    /// Diagnostic: negotiated kx group per entry (None for QUIC, see Task 5 note).
    pub fn negotiated_groups(&self) -> Vec<(String, Option<String>)> {
        self.entries
            .iter()
            .map(|e| (e.label.clone(), e.up.negotiated_group()))
            .collect()
    }
}

fn production_root_store() -> Arc<rustls::RootCertStore> {
    let mut store = rustls::RootCertStore::empty();
    store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    // MYDNS_EXTRA_ROOT=<path.pem>: operator-pinned extra root (e.g. a
    // local test CA or a home resolver with a private CA). Appended after
    // the public roots; parse failures are loud, never silent.
    if let Ok(path) = std::env::var("MYDNS_EXTRA_ROOT") {
        match std::fs::read(&path) {
            Ok(pem) => {
                use rustls_pemfile::certs;
                use std::io::Cursor;
                let mut added = 0;
                match certs(&mut Cursor::new(&pem)).collect::<Result<Vec<_>, _>>() {
                    Ok(list) => {
                        for c in list {
                            store.add(c).expect("extra root cert");
                            added += 1;
                        }
                    }
                    Err(e) => eprintln!("mydns: MYDNS_EXTRA_ROOT parse failed ({path}): {e}"),
                }
                if added > 0 {
                    eprintln!("mydns: MYDNS_EXTRA_ROOT added {added} root(s) from {path}");
                }
            }
            Err(e) => eprintln!("mydns: MYDNS_EXTRA_ROOT unreadable ({path}): {e}"),
        }
    }
    Arc::new(store)
}

// Keep UpError reachable for callers matching on pool-internal errors.
#[allow(unused_imports)]
use UpError as _UpErrorUnused;
