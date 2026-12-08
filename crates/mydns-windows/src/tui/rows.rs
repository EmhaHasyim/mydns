//! Upstream table rows: stats joined by index, width-compact columns.

use mydns_core::pool::EntryStats;
use mydns_core::upstream::{Proto, UpstreamCfg};

pub(super) fn short_pq_label(pq: &str) -> &str {
    pq.strip_prefix("tls:").unwrap_or(pq)
}

pub(super) fn truncate_cell(s: &str, max_chars: usize) -> String {
    if max_chars == 0 {
        return String::new();
    }
    let count = s.chars().count();
    if count <= max_chars {
        return s.to_string();
    }
    if max_chars == 1 {
        return "…".to_string();
    }
    let mut out: String = s.chars().take(max_chars - 1).collect();
    out.push('…');
    out
}

/// One table row: config fields + stats joined BY INDEX into the
/// running pool (`EntryStats.label` has no `sni`/`path`).
pub struct UpstreamRow {
    pub idx: usize,
    pub proto: Proto,
    pub host: String,
    pub port: u16,
    pub sni: String,
    pub ok: u64,
    pub fail: u64,
    pub attempts: u64,
    pub state: char, // '●' healthy, '◐' cooldown, '✗' unresolved, '—' no stats
    pub pq: Option<String>,
}

pub fn upstream_rows(
    entries: &[UpstreamCfg],
    stats: &[EntryStats],
    running: bool,
) -> Vec<UpstreamRow> {
    entries
        .iter()
        .enumerate()
        .map(|(i, e)| {
            let s = if running { stats.get(i) } else { None };
            let state = match s {
                None => '—',
                Some(s) if s.unresolved => '✗',
                Some(s) if s.cooldown_active => '◐',
                Some(s) if s.attempts > 0 => '●',
                Some(_) => '—',
            };
            UpstreamRow {
                idx: i,
                proto: e.protocol,
                host: e.host.clone(),
                port: e.port,
                sni: e.sni.clone(),
                ok: s.map(|s| s.successes).unwrap_or(0),
                fail: s.map(|s| s.failures).unwrap_or(0),
                attempts: s.map(|s| s.attempts).unwrap_or(0),
                state,
                pq: s
                    .and_then(|s| s.pq_group.as_deref())
                    .map(|g| short_pq_label(g).to_string()),
            }
        })
        .collect()
}

struct TableCols {
    host_w: usize,
    sni_w: usize,
    ok_w: usize,
    fail_w: usize,
    show_sni_col: bool,
    show_fail_col: bool,
    show_rate: bool,
    show_pqc: bool,
    pqc_w: usize,
}

fn table_cols(width: usize, show_sni: bool) -> TableCols {
    let show_sni_col = width >= 60 && show_sni;
    if width < 60 {
        let inner = width.saturating_sub(2);
        let show_fail_col = inner >= 42;
        let host_w = if show_fail_col { 14 } else { 13 };
        TableCols {
            host_w,
            sni_w: 0,
            ok_w: 4,
            fail_w: 4,
            show_sni_col: false,
            show_fail_col,
            show_rate: false,
            show_pqc: false,
            pqc_w: 0,
        }
    } else if width < 72 {
        TableCols {
            host_w: if show_sni_col { 14 } else { 24 },
            sni_w: 14,
            ok_w: 4,
            fail_w: 4,
            show_sni_col,
            show_fail_col: true,
            show_rate: false,
            show_pqc: false,
            pqc_w: 0,
        }
    } else if width < 96 {
        let wide_enough = width >= 80;
        TableCols {
            host_w: if wide_enough {
                18
            } else if show_sni_col {
                15
            } else {
                24
            },
            sni_w: if wide_enough { 18 } else { 15 },
            ok_w: 5,
            fail_w: 5,
            show_sni_col,
            show_fail_col: true,
            show_rate: true,
            show_pqc: false,
            pqc_w: 0,
        }
    } else {
        let wide_enough = width >= 112;
        TableCols {
            host_w: if wide_enough { 24 } else { 18 },
            sni_w: if wide_enough { 22 } else { 17 },
            ok_w: 5,
            fail_w: 5,
            show_sni_col,
            show_fail_col: true,
            show_rate: true,
            show_pqc: true,
            pqc_w: 17,
        }
    }
}

pub fn format_upstream_header(width: usize, show_sni: bool) -> String {
    let c = table_cols(width, show_sni);
    let mut h = format!(
        "  {:<2} {:<4} {:<hw$} {:>5}",
        "#",
        "PROT",
        "HOST",
        "PORT",
        hw = c.host_w
    );
    if c.show_sni_col {
        h.push_str(&format!(" {:<sw$}", "SNI", sw = c.sni_w));
    }
    h.push_str(&format!(" {:>ow$}", "OK", ow = c.ok_w));
    if c.show_fail_col {
        h.push_str(&format!(" {:>fw$}", "FAIL", fw = c.fail_w));
    }
    if c.show_rate {
        h.push_str(" RATE");
    }
    if c.show_pqc {
        h.push_str(&format!(" {:<pw$}", "PQC", pw = c.pqc_w));
    }
    h.push_str(" ST");
    h
}

/// Format one upstream table row using explicit header `show_sni` flag so rows
/// without an SNI override align cleanly under SNI-enabled table headers.
pub fn format_upstream_row_with_sni(
    r: &UpstreamRow,
    width: usize,
    selected: bool,
    show_sni: bool,
) -> String {
    let c = table_cols(width, show_sni);
    let marker = if selected { ">" } else { " " };
    let host = truncate_cell(&r.host, c.host_w);
    let mut line = format!(
        "{} {:<2} {:<4} {:<hw$} {:>5}",
        marker,
        r.idx + 1,
        r.proto.code(),
        host,
        r.port,
        hw = c.host_w
    );
    if c.show_sni_col {
        let sni_cell = if r.sni != r.host {
            truncate_cell(&r.sni, c.sni_w)
        } else {
            "—".to_string()
        };
        line.push_str(&format!(" {:<sw$}", sni_cell, sw = c.sni_w));
    }
    line.push_str(&format!(" {:>ow$}", r.ok, ow = c.ok_w));
    if c.show_fail_col {
        line.push_str(&format!(" {:>fw$}", r.fail, fw = c.fail_w));
    }
    if c.show_rate {
        if r.attempts > 0 {
            let pct = (r.ok * 100) / r.attempts.max(1);
            line.push_str(&format!(" {:>3}%", pct));
        } else {
            line.push_str("    —");
        }
    }
    if c.show_pqc {
        let pq =
            r.pq.as_deref()
                .map(|p| truncate_cell(p, c.pqc_w))
                .unwrap_or_else(|| "—".to_string());
        line.push_str(&format!(" {:<pw$}", pq, pw = c.pqc_w));
    }
    line.push_str(&format!("  {}", r.state));
    line
}

#[cfg(test)]
mod tests {
    use super::*;

    fn stats(
        label: &str,
        ok: u64,
        fail: u64,
        att: u64,
        un: bool,
        cd: bool,
        pq: Option<&str>,
    ) -> EntryStats {
        EntryStats {
            label: label.into(),
            attempts: att,
            successes: ok,
            failures: fail,
            unresolved: un,
            cooldown_active: cd,
            pq_group: pq.map(str::to_string),
        }
    }

    fn cfg(proto: Proto, host: &str, port: u16, sni: &str) -> UpstreamCfg {
        let scheme = proto.scheme();
        let tail = if sni != host {
            format!("?sni={sni}")
        } else {
            String::new()
        };
        mydns_core::upstream::parse_dns_url(&format!("{scheme}://{host}:{port}{tail}"))
            .unwrap()
            .cfg
    }

    #[test]
    fn rows_join_by_index_not_label() {
        let entries = vec![
            cfg(Proto::Doh, "1.1.1.1", 443, "cloudflare-dns.com"),
            cfg(Proto::Doh, "1.1.1.1", 443, "one.one.one.one"),
        ];
        let stats = vec![
            stats(
                "Doh 1.1.1.1:443",
                9,
                0,
                9,
                false,
                false,
                Some("tls:X25519MLKEM768"),
            ),
            stats("Doh 1.1.1.1:443", 0, 4, 4, false, true, None),
        ];
        let rows = upstream_rows(&entries, &stats, true);
        assert_eq!(rows[0].ok, 9);
        assert_eq!(rows[0].state, '●');
        assert_eq!(rows[0].pq.as_deref(), Some("X25519MLKEM768"));
        assert_eq!(rows[1].fail, 4);
        assert_eq!(rows[1].state, '◐');
        assert!(rows[1].pq.is_none());
    }

    #[test]
    fn rows_stopped_and_extra() {
        let entries = vec![cfg(Proto::Doq, "doh.tiar.app", 784, "doh.tiar.app")];
        let rows = upstream_rows(&entries, &[], false);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].state, '—');
        assert_eq!(rows[0].ok, 0);
        let stats = vec![stats("Doq doh.tiar.app:784", 5, 0, 5, false, false, None)];
        let entries2 = vec![
            cfg(Proto::Doq, "doh.tiar.app", 784, "doh.tiar.app"),
            cfg(Proto::Doh, "doh.tiar.app", 443, "doh.tiar.app"),
        ];
        let rows2 = upstream_rows(&entries2, &stats, true);
        assert_eq!(rows2[1].state, '—');
        assert_eq!(rows2[1].attempts, 0);
    }

    #[test]
    fn row_format_columns_shrink() {
        let e = cfg(Proto::Doh, "9.9.9.9", 443, "quad9.net");
        let stats = vec![stats(
            "Doh 9.9.9.9:443",
            4,
            0,
            4,
            false,
            false,
            Some("tls:X25519MLKEM768"),
        )];
        let rows = upstream_rows(&[e], &stats, true);
        let wide = format_upstream_row_with_sni(&rows[0], 100, true, true);
        assert!(wide.starts_with('>'), "{wide}");
        assert!(wide.contains("quad9.net"), "{wide}");
        assert!(wide.contains("X25519MLKEM768"), "{wide}");
        assert!(wide.contains("100%"), "{wide}");
        let narrow = format_upstream_row_with_sni(&rows[0], 40, false, true);
        assert!(
            !narrow.contains("quad9.net"),
            "SNI must drop on narrow screens: {narrow}"
        );
        assert!(!narrow.contains("X25519MLKEM768"), "{narrow}");
        assert!(narrow.contains("9.9.9.9"), "{narrow}");
        assert!(narrow.contains("DOH"), "{narrow}");
    }

    #[test]
    fn table_rows_align_across_sni_and_fit_breakpoints() {
        let with_sni = cfg(Proto::Doh, "1.1.1.1", 443, "cloudflare-dns.com");
        let no_sni = cfg(Proto::Doq, "doh.tiar.app", 784, "doh.tiar.app");
        let st = vec![
            stats(
                "Doh 1.1.1.1:443",
                12,
                0,
                12,
                false,
                false,
                Some("tls:X25519MLKEM768"),
            ),
            stats("Doq doh.tiar.app:784", 0, 1, 1, false, true, None),
        ];
        let rows = upstream_rows(&[with_sni, no_sni], &st, true);
        for w in [60usize, 72, 80, 96, 120] {
            let inner = w - 2;
            let hdr = format_upstream_header(w, true);
            let r0 = format_upstream_row_with_sni(&rows[0], w, true, true);
            let r1 = format_upstream_row_with_sni(&rows[1], w, false, true);
            assert_eq!(
                hdr.chars().count(),
                r0.chars().count(),
                "header vs row0 width mismatch at w={w}: {hdr:?} vs {r0:?}"
            );
            assert_eq!(
                hdr.chars().count(),
                r1.chars().count(),
                "header vs row1 width mismatch at w={w}: {hdr:?} vs {r1:?}"
            );
            assert!(
                r0.chars().count() <= inner,
                "row overflows inner={inner} at w={w}: {r0:?}"
            );
            assert!(r1.contains('◐'), "row1 state glyph missing at w={w}");
        }
    }
}
