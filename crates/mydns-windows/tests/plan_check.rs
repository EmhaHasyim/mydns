//! Self-check Task 7 (Step 1): start/stop step ordering is pure logic —
//! testable without admin. Stop MUST always restore (§Review Focus #4):
//! shutdown first, restore second, restore even if shutdown errors.

use mydns_windows::plan::{plan_start, plan_stop, Step};

#[test]
fn start_records_then_sets_then_starts_core() {
    let steps = plan_start(42);
    assert_eq!(
        steps,
        vec![
            Step::RecordCurrentDns { iface_index: 42 },
            Step::SetDns {
                iface_index: 42,
                server: "127.0.0.1".into()
            },
            Step::StartCore,
        ]
    );
}

#[test]
fn stop_always_restores_even_after_core_failure() {
    let old = vec!["1.1.1.1".to_string(), "8.8.8.8".to_string()];
    let steps = plan_stop(7, &old); // core shutdown failed
    assert_eq!(
        steps,
        vec![
            Step::ShutdownCore,
            Step::RestoreDns {
                iface_index: 7,
                servers: old
            },
        ],
        "restore must be present regardless of shutdown outcome"
    );
    let steps_ok = plan_stop(7, &["1.1.1.1".into()]);
    assert_eq!(
        steps_ok.last(),
        Some(&Step::RestoreDns {
            iface_index: 7,
            servers: vec!["1.1.1.1".into()]
        })
    );
}

#[test]
fn restore_with_no_old_servers_resets() {
    // Interface used DHCP/automatic DNS before: restore = reset.
    let steps = plan_stop(3, &[]);
    assert_eq!(
        steps,
        vec![
            Step::ShutdownCore,
            Step::RestoreDns {
                iface_index: 3,
                servers: vec![]
            },
        ]
    );
}
