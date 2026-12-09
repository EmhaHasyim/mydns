//! Self-check Task 7 (Step 1): start/stop step ordering is pure logic —
//! testable without admin. Stop MUST always restore (§Review Focus #4):
//! shutdown first, restore second, restore even if shutdown errors.

use mydns_windows::plan::{plan_start, plan_stop, Step};

#[test]
fn start_records_then_sets_then_starts_core() {
    let steps = plan_start(42, false);
    assert_eq!(
        steps,
        vec![
            Step::RecordCurrentDns { iface_index: 42 },
            Step::SetDns {
                iface_index: 42,
                family: "IPv4",
                server: "127.0.0.1".into()
            },
            Step::SetDns {
                iface_index: 42,
                family: "IPv6",
                server: "::1".into()
            },
            Step::StartCore,
        ]
    );
}

#[test]
fn vpn_mode_starts_tunnel_last_and_stops_it_before_restore() {
    let steps = plan_start(42, true);
    assert_eq!(steps.last(), Some(&Step::StartTunnel));
    assert_eq!(
        steps.iter().position(|s| *s == Step::StartCore),
        Some(steps.len() - 2),
        "tunnel comes after the core"
    );

    let stop = plan_stop(7, &["1.1.1.1".into()], &["2606:4700:4700::1111".into()], true);
    assert_eq!(
        stop,
        vec![
            Step::ShutdownCore,
            Step::StopTunnel,
            Step::RestoreDns {
                iface_index: 7,
                family: "IPv4",
                servers: vec!["1.1.1.1".into()]
            },
            Step::RestoreDns {
                iface_index: 7,
                family: "IPv6",
                servers: vec!["2606:4700:4700::1111".into()]
            },
        ]
    );
}

#[test]
fn stop_always_restores_even_after_core_failure() {
    let old = vec!["1.1.1.1".to_string(), "8.8.8.8".to_string()];
    let old6 = vec!["2606:4700:4700::1111".to_string()];
    let steps = plan_stop(7, &old, &old6, false);
    assert_eq!(
        steps,
        vec![
            Step::ShutdownCore,
            Step::RestoreDns {
                iface_index: 7,
                family: "IPv4",
                servers: old.clone()
            },
            Step::RestoreDns {
                iface_index: 7,
                family: "IPv6",
                servers: old6
            },
        ],
        "restore must be present regardless of shutdown outcome"
    );
    let steps_ok = plan_stop(7, &["1.1.1.1".into()], &["1.1.1.1".into()], false);
    assert_eq!(
        steps_ok[1],
        Step::RestoreDns {
            iface_index: 7,
            family: "IPv4",
            servers: vec!["1.1.1.1".into()]
        }
    );
}

#[test]
fn restore_with_no_old_servers_resets() {
    // Interface used DHCP/automatic DNS before: restore = reset.
    let steps = plan_stop(3, &[], &[], false);
    assert_eq!(
        steps,
        vec![
            Step::ShutdownCore,
            Step::RestoreDns {
                iface_index: 3,
                family: "IPv4",
                servers: vec![]
            },
            Step::RestoreDns {
                iface_index: 3,
                family: "IPv6",
                servers: vec![]
            },
        ]
    );
}
