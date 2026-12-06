//! Keepalive task (§7 spec): every interval, `keepalive_ping()` on each
//! upstream's EXISTING connection. Failing ping = connection marked dead
//! inside the upstream impl (dropped); next real query redials lazily.
//! Keepalive NEVER dials a fresh connection. Interval 0 → no task.

use std::sync::Arc;
use std::time::Duration;

use tokio::time::interval;

use crate::pool::Pool;

pub fn spawn(pool: Arc<Pool>, every: Duration) -> Option<tokio::task::JoinHandle<()>> {
    if every.is_zero() {
        return None;
    }
    Some(tokio::spawn(async move {
        let mut tick = interval(every);
        // First tick fires immediately in tokio; skip it — nothing to probe
        // until connections exist from real queries.
        tick.tick().await;
        let mut prev_summary: Option<Vec<(String, u64, u64)>> = None;
        loop {
            tick.tick().await;
            let failures = pool.keepalive_pass().await;
            if failures > 0 {
                crate::log!("mydns: keepalive failures: {failures} (marked dead, lazy redial)");
            }
            // Tahap 5: periodic counter summary, only on change.
            if let Some(line) = pool.stats_summary(&mut prev_summary) {
                crate::log!("{line}");
            }
        }
    }))
}
