//! Upstream pool (§6 spec): one `Arc<dyn Upstream>` per config entry,
//! tried strictly in config order — no racing, no load balancing, no cache.
//!
//! Failure of one upstream (dial error, timeout, invalid response,
//! ID mismatch) moves to the next. All failing → local SERVFAIL.
//! Bootstrap failure marks an entry unhealthy at start (no panic).
//!
//! Reliability (Tahap 3): per-entry circuit breaker — after a failure the
//! entry is skipped for a cooldown that doubles per consecutive failure
//! (5s → 10s → 20s → … capped at 60s), so a dead primary costs one 5s
//! timeout per cooldown window instead of one per query, forever.
//! A success resets the cooldown. The keepalive pass additionally
//! re-resolves entries whose bootstrap failed (or whose cached address
//! expired) and re-enables them when resolution succeeds.

use std::sync::Arc;
use std::time::Duration;

use tokio::time::timeout;

use crate::dns_wire;
use crate::upstream::{
    Doh3Upstream, DohUpstream, DoqUpstream, DotUpstream, Proto, Upstream, UpstreamCfg,
};

pub const QUERY_TIMEOUT: Duration = Duration::from_secs(5);

/// First skip window after a failure; doubles per consecutive failure.
const BREAKER_BASE: Duration = Duration::from_secs(5);
/// Longest skip window.
const BREAKER_MAX: Duration = Duration::from_secs(60);

/// Cooldown after `failures` consecutive failures (failures >= 1):
/// 5s, 10s, 20s, 40s, 60s, 60s, …
fn breaker_cooldown(failures: u32) -> Duration {
    if failures == 0 {
        return Duration::ZERO;
    }
    let shift = failures.saturating_sub(1).min(16);
    BREAKER_BASE.saturating_mul(1u32 << shift).min(BREAKER_MAX)
}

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

/// Circuit-breaker + health state for one entry. Lock held only for
/// field reads/writes (no awaits), so `std::Mutex` is enough.
#[derive(Debug, Default)]
struct Breaker {
    /// Consecutive failures since the last success.
    failures: u32,
    /// Skip the entry until this instant (None = eligible now).
    cooldown_until: Option<std::time::Instant>,
    /// Bootstrap failed / never resolved: entry is skipped entirely
    /// until the keepalive pass re-resolves it successfully.
    unresolved: bool,
    /// Totals since pool build (Tahap 5): attempts that reached the
    /// upstream (breaker-skipped queries don't count), successes,
    /// failures fed to the breaker. Monotonic; never reset.
    attempts: u64,
    successes: u64,
    upstream_failures: u64,
}

impl Breaker {
    fn eligible(&self) -> bool {
        !self.unresolved
            && self
                .cooldown_until
                .map(|t| t <= std::time::Instant::now())
                .unwrap_or(true)
    }

    fn on_failure(&mut self) {
        self.failures = self.failures.saturating_add(1);
        self.upstream_failures = self.upstream_failures.saturating_add(1);
        self.cooldown_until = Some(std::time::Instant::now() + breaker_cooldown(self.failures));
    }

    fn on_success(&mut self) {
        self.failures = 0;
        self.successes = self.successes.saturating_add(1);
        self.cooldown_until = None;
    }

    fn on_attempt(&mut self) {
        self.attempts = self.attempts.saturating_add(1);
    }
}

/// Per-entry counters snapshot (Tahap 5 observability):
/// totals since pool build, never reset.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EntryStats {
    pub label: String,
    /// Queries that reached this upstream (breaker-skipped don't count).
    pub attempts: u64,
    pub successes: u64,
    pub failures: u64,
    pub unresolved: bool,
    pub cooldown_active: bool,
    /// Negotiated TLS/QUIC key-exchange group (e.g. `tls:X25519MLKEM768`),
    /// or `None` before the first successful handshake.
    pub pq_group: Option<String>,
}

struct Entry {
    up: Arc<dyn Upstream>,
    /// Clone of the cfg's shared addr cell: re-resolve writes here and
    /// every dial (incl. in-flight redials) sees the fresh address.
    addr: Arc<std::sync::Mutex<Option<std::net::IpAddr>>>,
    host: String,
    fallback: [std::net::IpAddr; 2],
    label: String,
    breaker: std::sync::Mutex<Breaker>,
}

impl Entry {
    fn breaker(&self) -> std::sync::MutexGuard<'_, Breaker> {
        self.breaker.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Apply cooldown bookkeeping for one failed attempt.
    fn record_failure(&self) {
        self.breaker().on_failure();
    }

    /// Count one query that reached this upstream (Tahap 5 counters).
    fn record_attempt(&self) {
        self.breaker().on_attempt();
    }

    fn record_success(&self) {
        self.breaker().on_success();
    }

    /// Snapshot this entry's counters/health for `Pool::stats()`.
    fn stats(&self) -> EntryStats {
        let b = self.breaker();
        let now = std::time::Instant::now();
        EntryStats {
            label: self.label.clone(),
            attempts: b.attempts,
            successes: b.successes,
            failures: b.upstream_failures,
            unresolved: b.unresolved,
            cooldown_active: b.cooldown_until.map(|t| t > now).unwrap_or(false),
            pq_group: self.up.negotiated_group(),
        }
    }

    /// Refresh the resolved address from bootstrap. Returns true when
    /// the entry is (now) resolved. Cheap when the bootstrap cache is
    /// fresh (no network); blocks on real DNS only on cache miss/expiry.
    /// ponytail: runs on the keepalive tick (30s default), not per query —
    /// a permanently-unresolved entry costs one bootstrap attempt per tick.
    async fn refresh_addr(&self) -> bool {
        if self.host.parse::<std::net::IpAddr>().is_ok() {
            return true; // IP literal: dial_addr uses host directly
        }
        match crate::bootstrap::resolve_host(&self.host, self.fallback).await {
            Ok(ip) => {
                *self.addr.lock().unwrap_or_else(|e| e.into_inner()) = Some(ip);
                self.breaker().unresolved = false;
                true
            }
            Err(_) => false,
        }
    }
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
        keepalive_interval: Duration,
    ) -> Result<Pool, PoolError> {
        // Production root store (webpki-roots) replaces the empty store
        // config.rs leaves behind, unless the caller pinned a store already
        // (tests pin the fixture cert).
        let prod_roots = production_root_store();

        let needs_quic = cfgs
            .iter()
            .any(|c| matches!(c.protocol, Proto::Doq | Proto::Doh3));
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
            // Bootstrap: resolve hostname -> addr. Failure = unresolved entry,
            // never panic, never abort the whole pool (§3 spec). The
            // keepalive pass retries resolution on every tick (Tahap 3).
            let mut breaker = Breaker::default();
            match crate::bootstrap::resolve_host(&cfg.host, fallback_dns).await {
                Ok(ip) => cfg.set_addr(ip),
                Err(e) => {
                    crate::log!("mydns: bootstrap failed for {label}: {e}; entry unresolved (retries on keepalive tick)");
                    breaker.unresolved = true;
                }
            }
            let addr = Arc::clone(&cfg.addr);
            let host = cfg.host.clone();
            let up: Arc<dyn Upstream> = match cfg.protocol {
                Proto::Dot => Arc::new(DotUpstream::new(cfg)),
                Proto::Doh => Arc::new(DohUpstream::new(cfg)),
                Proto::Doq => Arc::new(DoqUpstream::new(
                    cfg,
                    endpoint
                        .clone()
                        .expect("endpoint exists when a QUIC upstream is configured"),
                    keepalive_interval,
                )),
                Proto::Doh3 => Arc::new(Doh3Upstream::new(
                    cfg,
                    endpoint
                        .clone()
                        .expect("endpoint exists when a QUIC upstream is configured"),
                    keepalive_interval,
                )),
            };
            entries.push(Entry {
                up,
                addr,
                host,
                fallback: fallback_dns,
                label,
                breaker: std::sync::Mutex::new(breaker),
            });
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
            {
                let b = entry.breaker();
                if b.unresolved {
                    last_err = format!("{} (bootstrap unresolved)", entry.label);
                    continue;
                }
                if !b.eligible() {
                    // Breaker open: skip without paying the dial/timeout cost.
                    last_err = format!("{} (circuit open)", entry.label);
                    continue;
                }
            }
            entry.record_attempt();
            let up = Arc::clone(&entry.up);
            let r = timeout(QUERY_TIMEOUT, up.query(wire)).await;
            let resp = match r {
                Ok(Ok(bytes)) => bytes,
                Ok(Err(e)) => {
                    entry.record_failure();
                    // Operator-visible (Tahap 5): upstream label + reason,
                    // instead of the failure vanishing into SERVFAIL.
                    crate::log!("mydns: upstream {} failed: {e}", entry.label);
                    last_err = format!("{}: {e}", entry.label);
                    continue;
                }
                Err(_) => {
                    entry.record_failure();
                    crate::log!(
                        "mydns: upstream {} failed: query timeout ({}s)",
                        entry.label,
                        QUERY_TIMEOUT.as_secs()
                    );
                    last_err = format!(
                        "{}: query timeout ({}s)",
                        entry.label,
                        QUERY_TIMEOUT.as_secs()
                    );
                    continue;
                }
            };
            // Trust boundary (§Review Focus #2): response must validate and
            // carry our transaction ID; otherwise fall to the next upstream.
            match dns_wire::validate_response(&resp, id) {
                Ok(()) => {
                    entry.record_success();
                    return Ok(resp);
                }
                Err(e) => {
                    entry.record_failure();
                    crate::log!(
                        "mydns: upstream {} failed: invalid response ({e:?})",
                        entry.label
                    );
                    last_err = format!("{}: invalid response ({e:?})", entry.label);
                }
            }
        }
        Err(PoolError::AllFailed(last_err))
    }

    /// Keepalive pass over every entry:
    /// - unresolved entries: retry bootstrap resolution (Tahap 3);
    /// - resolved entries: refresh the address (TTL expiry picked up here)
    ///   and probe the EXISTING connection (never dials).
    ///
    /// Returns count of ping failures on resolved entries.
    pub async fn keepalive_pass(&self) -> usize {
        let mut failures = 0;
        for entry in &self.entries {
            let unresolved = entry.breaker().unresolved;
            if unresolved {
                let _ = entry.refresh_addr().await;
                continue;
            }
            let _ = entry.refresh_addr().await;
            if entry.up.keepalive_ping().await.is_err() {
                failures += 1;
            }
        }
        failures
    }

    /// Counters snapshot per entry (Tahap 5): totals (attempts/successes/
    /// failures) plus current health (unresolved / cooldown active).
    pub fn stats(&self) -> Vec<EntryStats> {
        self.entries.iter().map(|e| e.stats()).collect()
    }

    /// One-line change summary for the keepalive tick (Tahap 5): compares
    /// against the previous call's totals and returns None when nothing
    /// moved (idle process logs nothing). Format:
    /// `mydns: pool ok=<n> fail=<n> | <label> ok=<n> fail=<n> ...`
    pub fn stats_summary(&self, prev: &mut Option<Vec<(String, u64, u64)>>) -> Option<String> {
        let cur: Vec<(String, u64, u64)> = self
            .entries
            .iter()
            .map(|e| {
                let b = e.breaker();
                (e.label.clone(), b.successes, b.upstream_failures)
            })
            .collect();
        let changed = match prev.as_deref() {
            None => cur.iter().any(|(_, s, f)| *s > 0 || *f > 0),
            Some(p) => p
                .iter()
                .zip(cur.iter())
                .any(|((_, ps, pf), (_, cs, cf))| ps != cs || pf != cf),
        };
        if !changed {
            return None;
        }
        let (ok, fail): (u64, u64) = cur
            .iter()
            .fold((0, 0), |(o, f), (_, s, fl)| (o + s, f + fl));
        let mut line = format!("mydns: pool ok={ok} fail={fail}");
        for (label, s, f) in &cur {
            line.push_str(&format!(" | {label} ok={s} fail={f}"));
        }
        *prev = Some(cur);
        Some(line)
    }
}

fn production_root_store() -> Arc<rustls::RootCertStore> {
    let mut store = rustls::RootCertStore::empty();
    store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    // MYDNS_EXTRA_ROOT=<path.pem>: operator-pinned extra root (e.g. a
    // local test CA or a home resolver with a private CA). Appended after
    // the public roots; parse failures are loud, never silent.
    if let Ok(path) = std::env::var("MYDNS_EXTRA_ROOT") {
        // Operator file, but bound the read: a stray huge file must not
        // be slurped whole into memory at startup.
        const MAX_EXTRA_ROOT_BYTES: u64 = 16 * 1024 * 1024;
        let pem = match std::fs::metadata(&path) {
            Ok(m) if m.len() > MAX_EXTRA_ROOT_BYTES => {
                crate::log!("mydns: MYDNS_EXTRA_ROOT too large ({} bytes): {path}", m.len());
                Vec::new()
            }
            Ok(_) => match std::fs::read(&path) {
                Ok(p) => p,
                Err(e) => {
                    crate::log!("mydns: MYDNS_EXTRA_ROOT unreadable ({path}): {e}");
                    Vec::new()
                }
            },
            Err(e) => {
                crate::log!("mydns: MYDNS_EXTRA_ROOT unreadable ({path}): {e}");
                Vec::new()
            }
        };
        if !pem.is_empty() {
            let list = crate::pem::certs(&pem);
            let mut added = 0;
            if list.is_empty() {
                crate::log!("mydns: MYDNS_EXTRA_ROOT no certs parsed ({path})");
            }
            for c in list {
                // A bad cert must never panic the process
                // (Tahap 3): log and continue with the rest.
                if let Err(e) = store.add(c) {
                    crate::log!("mydns: MYDNS_EXTRA_ROOT cert rejected ({path}): {e}");
                    continue;
                }
                added += 1;
            }
            if added > 0 {
                crate::log!("mydns: MYDNS_EXTRA_ROOT added {added} root(s) from {path}");
            }
        }
    }
    Arc::new(store)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cooldown_doubles_and_caps() {
        assert_eq!(breaker_cooldown(0), Duration::ZERO);
        assert_eq!(breaker_cooldown(1), Duration::from_secs(5));
        assert_eq!(breaker_cooldown(2), Duration::from_secs(10));
        assert_eq!(breaker_cooldown(3), Duration::from_secs(20));
        assert_eq!(breaker_cooldown(4), Duration::from_secs(40));
        assert_eq!(breaker_cooldown(5), Duration::from_secs(60));
        assert_eq!(breaker_cooldown(100), Duration::from_secs(60));
    }

    #[test]
    fn breaker_opens_then_success_resets() {
        let mut b = Breaker::default();
        assert!(b.eligible());
        b.on_failure();
        assert!(!b.eligible(), "cooldown must make the entry ineligible");
        b.on_success();
        assert!(b.eligible());
        assert_eq!(b.failures, 0);
        assert!(b.cooldown_until.is_none());
    }

    #[test]
    fn unresolved_is_never_eligible() {
        let mut b = Breaker {
            unresolved: true,
            ..Default::default()
        };
        assert!(!b.eligible());
        b.on_success();
        assert!(!b.eligible(), "success must not clear unresolved");
    }

    #[test]
    fn breaker_counts_attempts_and_totals() {
        let mut b = Breaker::default();
        b.on_attempt();
        b.on_failure();
        b.on_attempt();
        b.on_success();
        assert_eq!(b.attempts, 2);
        assert_eq!(b.successes, 1);
        assert_eq!(b.upstream_failures, 1);
        // Totals are monotonic: a later failure can't erase the success.
        b.on_failure();
        assert_eq!(b.successes, 1);
        assert_eq!(b.upstream_failures, 2);
    }

    #[test]
    fn summary_is_silent_until_something_moves() {
        // Minimal pool: reuse Breaker state through stats_summary on an
        // entry-less pool — simpler: assert the compare logic via a
        // two-entry manual check is overkill; here we just verify an
        // empty pool yields no line.
        let pool = Pool {
            entries: Vec::new(),
        };
        let mut prev: Option<Vec<(String, u64, u64)>> = None;
        assert!(pool.stats_summary(&mut prev).is_none());
        assert!(pool.stats().is_empty());
    }
}
