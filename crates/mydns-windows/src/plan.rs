//! Pure start/stop ordering (§Review Focus #4). No I/O here — `main.rs`
//! executes the steps; tests assert the order without admin rights.
//!
//! Invariant: stop ALWAYS restores DNS, even if core shutdown failed.
//! Restore with an empty server list means "reset to automatic (DHCP)".

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Step {
    RecordCurrentDns {
        iface_index: u32,
    },
    SetDns {
        iface_index: u32,
        server: String,
    },
    StartCore,
    ShutdownCore,
    RestoreDns {
        iface_index: u32,
        servers: Vec<String>,
    },
}

/// Startup: record current DNS → point interface at localhost → start core.
/// (Order matters: never point at localhost before the core is about to run,
/// and never lose the old values.)
pub fn plan_start(iface_index: u32) -> Vec<Step> {
    vec![
        Step::RecordCurrentDns { iface_index },
        Step::SetDns {
            iface_index,
            server: "127.0.0.1".into(),
        },
        Step::StartCore,
    ]
}

/// Shutdown: core first, then restore — restore is unconditional,
/// including when shutdown "failed". (No flag needed: `shutdown()` is
/// infallible, and the restore step below always runs regardless.)
pub fn plan_stop(iface_index: u32, old_servers: &[String]) -> Vec<Step> {
    vec![
        Step::ShutdownCore,
        Step::RestoreDns {
            iface_index,
            servers: old_servers.to_vec(),
        },
    ]
}
