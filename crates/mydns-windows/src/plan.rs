//! Pure start/stop ordering (§Review Focus #4). No I/O here — `main.rs`
//! executes the steps; tests assert the order without admin rights.
//!
//! Invariant: stop ALWAYS restores DNS, even if core shutdown failed.
//! Restore with an empty server list means "reset to automatic (DHCP)".
//! When VPN mode is on, the tunnel is stopped after the core and before
//! the DNS restore. Both families are handled:
//! IPv4 servers are recorded, swapped to 127.0.0.1, and restored exactly
//! like IPv6 servers (::1); leaving IPv6 DNS untouched would let it
//! bypass the local core.

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Step {
    RecordCurrentDns {
        iface_index: u32,
    },
    /// Point one address family's DNS at the local core's loopback
    /// listener (`family` is "IPv4" or "IPv6").
    SetDns {
        iface_index: u32,
        family: &'static str,
        server: String,
    },
    StartCore,
    /// Bring up TUN + MASQUE (only when `masque.conf` is configured).
    StartTunnel,
    StopTunnel,
    ShutdownCore,
    /// Restore one family's DNS to the recorded servers (empty = reset
    /// to automatic/DHCP for that family).
    RestoreDns {
        iface_index: u32,
        family: &'static str,
        servers: Vec<String>,
    },
}

/// Startup: record current DNS → point interface at localhost → start
/// core → (optional) start the VPN tunnel.
/// (Order matters: never point at localhost before the core is about to run,
/// and never lose the old values. The tunnel starts last so a tunnel failure
/// rolls back a fully working DNS state.)
pub fn plan_start(iface_index: u32, tunnel: bool) -> Vec<Step> {
    let mut steps = vec![
        Step::RecordCurrentDns { iface_index },
        Step::SetDns {
            iface_index,
            family: "IPv4",
            server: "127.0.0.1".into(),
        },
        Step::SetDns {
            iface_index,
            family: "IPv6",
            server: "::1".into(),
        },
        Step::StartCore,
    ];
    if tunnel {
        steps.push(Step::StartTunnel);
    }
    steps
}

/// Shutdown: core first, then the tunnel, then restore — restore is
/// unconditional, including when shutdown "failed". (No flag needed:
/// `shutdown()` is infallible, and the restore step below always runs
/// regardless.)
pub fn plan_stop(iface_index: u32, old4: &[String], old6: &[String], tunnel: bool) -> Vec<Step> {
    let mut steps = vec![Step::ShutdownCore];
    if tunnel {
        steps.push(Step::StopTunnel);
    }
    steps.push(Step::RestoreDns {
        iface_index,
        family: "IPv4",
        servers: old4.to_vec(),
    });
    steps.push(Step::RestoreDns {
        iface_index,
        family: "IPv6",
        servers: old6.to_vec(),
    });
    steps
}
