pub mod bootstrap;
pub mod config;
pub mod dns_wire;
pub mod keepalive;
pub mod local_server;
pub mod pem;
pub mod pool;
pub mod pq;
pub mod upstream;

use std::net::SocketAddr;
use std::sync::Arc;

use config::Config;
use pool::Pool;

/// Optional log sink (UI hosts register one): every `log!` line is
/// also pushed here. Registration is one-shot for the process;
/// without a sink, logging is stderr-only (v1 behavior).
static LOG_SINK: std::sync::OnceLock<Arc<dyn Fn(String) + Send + Sync>> =
    std::sync::OnceLock::new();

/// Register the log sink. Only the first call takes effect.
pub fn set_log_sink(f: impl Fn(String) + Send + Sync + 'static) {
    let _ = LOG_SINK.set(Arc::new(f));
}

pub(crate) fn emit_log(line: String) {
    eprintln!("{line}");
    if let Some(sink) = LOG_SINK.get() {
        sink(line);
    }
}

// Core log line (UI design Tugas 2): format once, stderr always,
// sink additionally when registered. Replaces bare `eprintln!`.
macro_rules! log {
    ($($t:tt)*) => {
        crate::emit_log(format!($($t)*))
    };
}
pub(crate) use log;

#[derive(Debug)]
pub enum CoreError {
    /// Local bind failed (address in use, permission — port 53 needs admin/root).
    Bind(String),
    /// Pool bootstrap failures are per-entry (see pool.rs); this is total failure.
    Bootstrap(String),
}

impl std::fmt::Display for CoreError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CoreError::Bind(m) => write!(f, "bind: {m}"),
            CoreError::Bootstrap(m) => write!(f, "bootstrap: {m}"),
        }
    }
}
impl std::error::Error for CoreError {}

/// Start the core: build pool (bootstrap + one QUIC endpoint), bind local
/// UDP+TCP server, spawn keepalive loop (if interval > 0).
pub async fn start(config: Config) -> Result<CoreHandle, CoreError> {
    // bind_addr is Copy; read it before upstreams keepalive move out.
    let bind_addr = config.bind_addr;
    let keepalive_interval = config.keepalive_interval;
    let pool = Pool::build(
        config.upstreams,
        bootstrap::FALLBACK_DNS,
        keepalive_interval,
    )
    .await
    .map_err(|e| CoreError::Bootstrap(e.to_string()))?;
    let pool = Arc::new(pool);
    let server = local_server::LocalServer::bind(pool.clone(), bind_addr)
        .await
        .map_err(|e| CoreError::Bind(e.to_string()))?;
    let keepalive_task = keepalive::spawn(pool.clone(), keepalive_interval);
    Ok(CoreHandle {
        server: Some(server),
        keepalive_task,
        pool,
        bind_addr,
    })
}

pub struct CoreHandle {
    server: Option<local_server::LocalServer>,
    keepalive_task: Option<tokio::task::JoinHandle<()>>,
    pool: Arc<Pool>,
    bind_addr: SocketAddr,
}

impl CoreHandle {
    /// Actual UDP listen address (ephemeral port resolved when bind was :0).
    pub fn local_addr(&self) -> SocketAddr {
        self.server
            .as_ref()
            .map(|s| s.local_addr())
            .unwrap_or(self.bind_addr)
    }

    pub fn tcp_addr(&self) -> SocketAddr {
        self.server
            .as_ref()
            .map(|s| s.tcp_addr())
            .unwrap_or(self.bind_addr)
    }

    /// Per-upstream counters snapshot (attempts/successes/failures,
    /// unresolved/cooldown flags, negotiated PQ group) for UI hosts.
    pub fn pool_stats(&self) -> Vec<pool::EntryStats> {
        self.pool.stats()
    }

    /// Clone of the active `Pool` handle for cross-thread UI observers
    /// (such as the Android JNI stats poller) without owning `CoreHandle`.
    pub fn pool_handle(&self) -> Arc<Pool> {
        Arc::clone(&self.pool)
    }

    /// Stop server + keepalive. Upstream connections are dropped with the
    /// pool (no explicit close needed — dropping closes them).
    pub async fn shutdown(mut self) {
        if let Some(t) = self.keepalive_task.take() {
            t.abort();
        }
        if let Some(s) = self.server.take() {
            s.shutdown().await;
        }
    }
}
