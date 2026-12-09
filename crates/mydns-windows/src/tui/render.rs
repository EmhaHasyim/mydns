//! Drawing: header band, upstream table, input box, log pane, footer.

use mydns_core::upstream::{Proto, UpstreamCfg};
use ratatui::layout::{Constraint, Direction, Layout};
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, BorderType, Borders, Paragraph, Wrap};

use super::input::{input_window, window_selection, InputMode};
use super::rows::{
    format_upstream_header, format_upstream_row_with_sni, short_pq_label, truncate_cell,
    upstream_rows,
};
use super::theme;
use super::{LogRing, UiState};

pub(super) fn header_lines(bind: &str, st: &UiState, width: usize) -> Vec<Line<'static>> {
    let iface_label = match st.iface {
        Some(i) => format!("iface {i}"),
        None => "ready".into(),
    };
    let meta = theme::muted();
    let bold = theme::base().add_modifier(Modifier::BOLD);
    let (word, style) = if st.starting {
        (
            " ◐ STARTING ",
            Style::default()
                .fg(theme::BG)
                .bg(theme::WARN)
                .add_modifier(Modifier::BOLD),
        )
    } else if st.running {
        (
            " ● PROTECTED ",
            Style::default()
                .fg(theme::BG)
                .bg(theme::ACCENT)
                .add_modifier(Modifier::BOLD),
        )
    } else if st.last_error.is_some() {
        (
            " ✗ FAILED ",
            Style::default()
                .fg(theme::BG)
                .bg(theme::ERROR)
                .add_modifier(Modifier::BOLD),
        )
    } else {
        (
            " ○ OFF ",
            Style::default()
                .fg(theme::MUTED)
                .bg(theme::PANEL)
                .add_modifier(Modifier::BOLD),
        )
    };
    let top = Line::from(vec![
        Span::styled(" ◈ ", Style::default().fg(theme::ACCENT).bg(theme::BG)),
        Span::styled("MyDns ", bold),
        Span::styled(
            " PQC-ONLY ",
            Style::default().fg(theme::ACCENT).bg(theme::PANEL),
        ),
        Span::styled("  ", theme::base()),
        Span::styled(word, style),
    ]);

    let mut sub_spans = vec![Span::styled(format!("   {bind} · {iface_label}"), meta)];
    if st.vpn_available {
        sub_spans.push(Span::styled(
            if st.vpn {
                "   ⛨ VPN"
            } else {
                "   ⛨ VPN off"
            },
            if st.vpn {
                Style::default().fg(theme::ACCENT).bg(theme::BG)
            } else {
                meta
            },
        ));
    }
    if st.running {
        let ok: u64 = st.stats.iter().map(|s| s.successes).sum();
        let fail: u64 = st.stats.iter().map(|s| s.failures).sum();
        sub_spans.push(Span::styled("   ", meta));
        sub_spans.push(Span::styled(
            format!("✓ {ok}"),
            Style::default().fg(theme::ACCENT).bg(theme::BG),
        ));
        let fail_color = if fail > 0 { theme::ERROR } else { theme::MUTED };
        sub_spans.push(Span::styled(
            format!("  ✗ {fail}"),
            Style::default().fg(fail_color).bg(theme::BG),
        ));
        if width >= 58 {
            if let Some(group) = st.stats.iter().find_map(|s| s.pq_group.as_deref()) {
                sub_spans.push(Span::styled(
                    format!("   ⚿ {}", short_pq_label(group)),
                    Style::default().fg(theme::ACCENT).bg(theme::BG),
                ));
            } else {
                sub_spans.push(Span::styled("   ⚿ awaiting handshake", meta));
            }
        }
    } else if let Some(err) = &st.last_error {
        let prefix_len = 6 + bind.chars().count() + iface_label.chars().count();
        let avail = width.saturating_sub(prefix_len + 18).max(16);
        let brief = truncate_cell(err, avail);
        sub_spans.push(Span::styled(
            format!("   ✗ {brief} (see Log)"),
            Style::default().fg(theme::ERROR).bg(theme::BG),
        ));
    } else if st.starting {
        sub_spans.push(Span::styled(
            "   connecting…",
            Style::default().fg(theme::WARN).bg(theme::BG),
        ));
    } else if width >= 70 {
        sub_spans.push(Span::styled(
            "   ⚿ Hybrid ML-KEM-768 · press [S] to start",
            meta,
        ));
    } else {
        sub_spans.push(Span::styled("   press [S] to start", meta));
    }
    vec![top, Line::from(sub_spans)]
}

pub(super) fn preview_line(input: &str, rows: &[UpstreamCfg], running: bool) -> Line<'static> {
    if input.trim().is_empty() {
        return Line::from(Span::styled(
            "enter DNS address — e.g. quic://doh.tiar.app · doh.tiar.app · tls://8.8.8.8?sni=dns.google",
            theme::muted_input(),
        ));
    }
    match mydns_core::upstream::parse_dns_url(input) {
        Ok(out) => {
            if rows
                .iter()
                .any(|r| mydns_core::upstream::same_upstream(r, &out.cfg))
            {
                return Line::from(Span::styled(
                    "✗ already configured (duplicate)",
                    Style::default().fg(theme::ERROR).bg(theme::INPUT_BG),
                ));
            }
            // Path shown only where it applies (Doh/Doh3); DoT/DoQ omit it.
            let mut text = if matches!(out.cfg.protocol, Proto::Doh | Proto::Doh3) {
                format!(
                    "✓ {} · {} · {} · SNI {}",
                    out.cfg.protocol.code(),
                    out.cfg.port,
                    out.cfg.path,
                    out.cfg.sni
                )
            } else {
                format!(
                    "✓ {} · {} · SNI {}",
                    out.cfg.protocol.code(),
                    out.cfg.port,
                    out.cfg.sni
                )
            };
            for w in &out.warnings {
                text.push_str(&format!("  ⚠ {w}"));
            }
            if running {
                text.push_str("  (saved — applies on next Start)");
            }
            Line::from(Span::styled(
                text,
                Style::default().fg(theme::ACCENT).bg(theme::INPUT_BG),
            ))
        }
        Err(e) => Line::from(Span::styled(
            format!("✗ {e}"),
            Style::default().fg(theme::ERROR).bg(theme::INPUT_BG),
        )),
    }
}

pub fn log_line_style(line: &str) -> Style {
    let l = line.to_ascii_lowercase();
    if l.contains("failed") || l.contains("restore failed") || l.contains("error") {
        Style::default().fg(theme::ERROR).bg(theme::PANEL)
    } else if l.contains("cooldown")
        || l.contains("unresolved")
        || l.contains("keepalive")
        || l.contains("saturated")
        || l.contains("dropping")
        || l.contains("timeout")
        || l.contains("warning")
    {
        Style::default().fg(theme::WARN).bg(theme::PANEL)
    } else if l.contains("negotiated tls:")
        || l.contains("core listening")
        || l.contains("dns restored")
    {
        Style::default().fg(theme::ACCENT).bg(theme::PANEL)
    } else {
        theme::panel()
    }
}

#[derive(Default)]
pub(super) struct ViewState {
    pub(super) input: Option<InputMode>,
    pub(super) selected: usize,
    pub(super) up_scroll: usize,
    pub(super) log_scroll: usize,
    /// One armed Delete keypress (index via `selected` at draw time).
    /// Any non-Delete key clears it in the event loop so a stray Del
    /// never removes a DNS server silently.
    pub(super) confirm_delete: bool,
}

pub(super) fn footer_text(
    width: usize,
    input_open: bool,
    pending: bool,
    has_err: bool,
    running: bool,
    confirm_delete: bool,
) -> &'static str {
    if input_open {
        // Fits 80 cols so [Esc] cancel stays visible; the long form
        // above is clipped to the terminal width by ratatui.
        return "[Enter] save  [Ctrl+V] paste  [Ctrl+A/U/W]  [Esc] cancel  [Ctrl+C] quit";
    }
    if confirm_delete {
        return "⚠ Press [Del] again to delete the selected DNS — any other key cancels";
    }
    if width < 72 {
        return if running {
            "[S] stop  [A] add  [Del] rm  [↑↓] sel  [Q] quit"
        } else {
            "[S] start  [A] add  [Del] rm  [↑↓] sel  [Q] quit"
        };
    }
    if width < 108 {
        return if pending {
            "Restart to apply · [S] stop/start  [A] add  [Del] rm  [↑↓] sel  [[/]] order  [Q] quit"
        } else if running {
            "[S] stop  [A] add  [Del] rm  [↑↓] select  [[/]] order  [PgUp/Dn] log  [Q] quit"
        } else {
            "[S] start  [A] add  [Del] rm  [↑↓] select  [[/]] order  [PgUp/Dn] log  [Q] quit"
        };
    }
    if pending {
        "List changed (applies on restart) · [S] stop   [A] add   [Del] remove   [↑↓] select   [[/]] priority   [PgUp/PgDn] log   [Q] quit"
    } else if has_err && !running {
        "[S] retry start   [Esc] dismiss error   [A] add   [Del] remove   [↑↓] select   [[/]] priority   [PgUp/PgDn] log   [Q] quit"
    } else if running {
        "[S] stop   [A] add   [Del] remove   [↑↓] select   [[/]] priority   [PgUp/PgDn] log   [Q] quit"
    } else {
        "[S] start   [A] add   [Del] remove   [↑↓] select   [[/]] priority   [PgUp/PgDn] log   [Q] quit"
    }
}

pub(super) fn draw(
    f: &mut ratatui::Frame,
    bind: &str,
    st: &UiState,
    ring: &LogRing,
    view: &mut ViewState,
) {
    let width = f.area().width as usize;
    let total_h = f.area().height;
    let selected = if st.rows.is_empty() {
        0
    } else {
        view.selected.min(st.rows.len() - 1)
    };
    let rows = upstream_rows(&st.rows, &st.stats, st.running && !st.pending_restart);

    let overhead = 2 + if view.input.is_some() { 5 } else { 0 } + 5 + 1;
    let max_up_h = total_h.saturating_sub(overhead).clamp(3, 12);
    let header_extra = usize::from(!rows.is_empty());
    let desired_up_h = ((rows.len() + header_extra).max(1) as u16 + 2).min(max_up_h);
    let mut constraints = vec![Constraint::Length(2), Constraint::Length(desired_up_h)];
    if view.input.is_some() {
        constraints.push(Constraint::Length(5));
    }
    constraints.push(Constraint::Min(3));
    constraints.push(Constraint::Length(1));
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints(constraints)
        .split(f.area());

    // Dark-only identity: paint the whole frame bg first.
    f.render_widget(Block::default().style(theme::base()), f.area());
    f.render_widget(Paragraph::new(header_lines(bind, st, width)), chunks[0]);

    let mut up_lines: Vec<Line> = Vec::new();
    let base_up_title = if rows.len() > chunks[1].height.saturating_sub(3).max(1) as usize {
        let visible_cap = chunks[1].height.saturating_sub(3).max(1) as usize;
        let max_scroll = rows.len().saturating_sub(visible_cap);
        let up_scroll = view.up_scroll.min(max_scroll);
        let start = up_scroll + 1;
        let end = (up_scroll + visible_cap).min(rows.len());
        format!(" ◈ Upstreams ({start}-{end}/{}) ", rows.len())
    } else {
        " ◈ Upstreams ".to_string()
    };
    let up_title_line = if st.pending_restart && st.running {
        Line::from(vec![
            Span::raw(base_up_title),
            Span::styled(
                "— pending restart ",
                Style::default().fg(theme::WARN).bg(theme::PANEL),
            ),
        ])
    } else {
        Line::from(base_up_title)
    };

    if rows.is_empty() {
        view.up_scroll = 0;
        up_lines.push(Line::from(Span::styled(
            "(no custom servers — next Start loads config.toml; press [A] to add)",
            theme::muted_panel(),
        )));
    } else {
        let show_sni = rows.iter().any(|r| r.sni != r.host);
        up_lines.push(Line::from(Span::styled(
            format_upstream_header(width, show_sni),
            theme::muted_panel(),
        )));
        // Visible data slots inside Upstreams box: total inner height minus 1 header row.
        let visible_cap = chunks[1].height.saturating_sub(3).max(1) as usize;
        if selected < view.up_scroll {
            view.up_scroll = selected;
        } else if selected >= view.up_scroll + visible_cap {
            view.up_scroll = selected + 1 - visible_cap;
        }
        let max_scroll = rows.len().saturating_sub(visible_cap);
        view.up_scroll = view.up_scroll.min(max_scroll);

        for r in rows.iter().skip(view.up_scroll).take(visible_cap) {
            let text = format_upstream_row_with_sni(r, width, r.idx == selected, show_sni);
            let is_sel = r.idx == selected;
            let row_bg = if is_sel {
                theme::INPUT_BG
            } else {
                theme::PANEL
            };
            let st_color = match r.state {
                '●' => theme::ACCENT,
                '◐' => theme::WARN,
                '✗' => theme::ERROR,
                _ => theme::MUTED,
            };
            let body_style = if is_sel {
                Style::default()
                    .fg(theme::ACCENT)
                    .bg(row_bg)
                    .add_modifier(Modifier::BOLD)
            } else if r.state == '✗' {
                Style::default().fg(theme::ERROR).bg(row_bg)
            } else if r.state == '◐' {
                Style::default().fg(theme::WARN).bg(row_bg)
            } else {
                Style::default().fg(theme::TEXT).bg(row_bg)
            };
            // Keep trailing state symbol colored distinctly while body reflects selection.
            let split_at = text
                .char_indices()
                .next_back()
                .map(|(i, _)| i)
                .unwrap_or(text.len());
            let (prefix, glyph) = text.split_at(split_at);
            up_lines.push(Line::from(vec![
                Span::styled(prefix.to_string(), body_style),
                Span::styled(
                    glyph.to_string(),
                    Style::default()
                        .fg(st_color)
                        .bg(row_bg)
                        .add_modifier(if is_sel {
                            Modifier::BOLD
                        } else {
                            Modifier::empty()
                        }),
                ),
            ]));
        }
    }

    let up = Paragraph::new(up_lines).style(theme::panel()).block(
        Block::default()
            .title(up_title_line)
            .borders(Borders::ALL)
            .border_type(BorderType::Rounded)
            .border_style(Style::default().fg(theme::PANEL_BORDER).bg(theme::PANEL)),
    );
    f.render_widget(up, chunks[1]);

    let mut ci = 2;
    if let Some(mode) = &view.input {
        let inner_w = chunks[ci].width.saturating_sub(2);
        let field_cols = inner_w.saturating_sub(4) as usize;
        let (vis_text, vis_cursor) = input_window(&mode.text, mode.cursor, field_cols);
        // Reversed selection highlight (Ctrl+A): selection is in the
        // full text; map it onto the visible window by char offset.
        let sel = window_selection(&vis_text, mode);
        let vis_chars: Vec<char> = vis_text.chars().collect();
        let mut spans = vec![Span::styled(
            "> ",
            Style::default().fg(theme::ACCENT).bg(theme::INPUT_BG),
        )];
        let push_span = |spans: &mut Vec<Span<'static>>, s: String, selected: bool| {
            let style = if selected {
                Style::default()
                    .fg(theme::BG)
                    .bg(theme::ACCENT)
                    .add_modifier(Modifier::REVERSED)
            } else {
                theme::input()
            };
            spans.push(Span::styled(s, style));
        };
        match sel {
            Some((s, e)) => {
                if s > 0 {
                    push_span(&mut spans, vis_chars[..s].iter().collect(), false);
                }
                push_span(&mut spans, vis_chars[s..e].iter().collect(), true);
                if e < vis_chars.len() {
                    push_span(&mut spans, vis_chars[e..].iter().collect(), false);
                }
            }
            None => push_span(&mut spans, vis_text.clone(), false),
        }
        spans.push(Span::styled(
            " ↵",
            Style::default().fg(theme::MUTED).bg(theme::INPUT_BG),
        ));
        let mut lines = vec![Line::from(spans)];
        if st.rows_broken {
            lines.push(Line::from(Span::styled(
                "✗ DNS list failed to load at startup — fix config/file, then restart",
                Style::default().fg(theme::ERROR).bg(theme::INPUT_BG),
            )));
        } else {
            match &mode.error {
                Some(e) => lines.push(Line::from(Span::styled(
                    format!("✗ {}", truncate_cell(e, inner_w.saturating_sub(3) as usize)),
                    Style::default().fg(theme::ERROR).bg(theme::INPUT_BG),
                ))),
                None => lines.push(preview_line(&mode.text, &st.rows, st.running)),
            }
        }
        let add = Paragraph::new(lines).style(theme::input()).block(
            Block::default()
                .title(" + Add DNS ")
                .borders(Borders::ALL)
                .border_type(BorderType::Rounded)
                .border_style(Style::default().fg(theme::ACCENT).bg(theme::INPUT_BG)),
        );
        f.render_widget(add, chunks[ci]);
        let cursor_x = (chunks[ci].x + 3 + vis_cursor as u16)
            .min(chunks[ci].x + 1 + inner_w.saturating_sub(1));
        f.set_cursor_position((cursor_x, chunks[ci].y + 1));
        ci += 1;
    }

    let inner_h = chunks[ci].height.saturating_sub(2).max(1) as usize;
    let (tail, log_title) = {
        let q = ring.lock().unwrap_or_else(|e| e.into_inner());
        let max_scroll = q.len().saturating_sub(inner_h);
        view.log_scroll = view.log_scroll.min(max_scroll);
        let end = q.len().saturating_sub(view.log_scroll);
        let start = end.saturating_sub(inner_h);
        let lines: Vec<Line> = q
            .iter()
            .skip(start)
            .take(end - start)
            .map(|l| Line::from(Span::styled(l.clone(), log_line_style(l))))
            .collect();
        let title = if view.log_scroll > 0 {
            format!(" >_ Log (scrolled +{} — [End] live) ", view.log_scroll)
        } else {
            " >_ Log ".to_string()
        };
        (lines, title)
    };
    let log = Paragraph::new(tail)
        .style(theme::panel())
        .block(
            Block::default()
                .title(log_title)
                .borders(Borders::ALL)
                .border_type(BorderType::Rounded)
                .border_style(Style::default().fg(theme::PANEL_BORDER).bg(theme::PANEL)),
        )
        .wrap(Wrap { trim: false });
    f.render_widget(log, chunks[ci]);

    let footer = footer_text(
        width,
        view.input.is_some(),
        st.pending_restart && st.running,
        st.last_error.is_some(),
        st.running,
        view.confirm_delete,
    );
    f.render_widget(
        Paragraph::new(Span::styled(footer, theme::muted())),
        chunks[ci + 1],
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tui::{new_log_ring, push_log};
    use mydns_core::upstream::{Proto, UpstreamCfg};
    use ratatui::Terminal;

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
    fn log_line_styles_distinguish_severity() {
        assert_eq!(
            log_line_style("12:00:00 mydns: upstream Dot failed: io").fg,
            Some(theme::ERROR)
        );
        assert_eq!(
            log_line_style("12:00:00 mydns: keepalive failures: 1").fg,
            Some(theme::WARN)
        );
        assert_eq!(
            log_line_style("12:00:00 mydns: upstream Doh negotiated tls:X25519MLKEM768").fg,
            Some(theme::ACCENT)
        );
    }

    #[test]
    fn draw_renders_error_header_and_compact_layout_without_panic() {
        use ratatui::backend::TestBackend;
        let backend = TestBackend::new(80, 20);
        let mut terminal = Terminal::new(backend).unwrap();
        let st = UiState {
            running: false,
            starting: false,
            iface: None,
            stats: Vec::new(),
            rows: vec![
                cfg(Proto::Doh, "1.1.1.1", 443, "cloudflare-dns.com"),
                cfg(Proto::Doq, "doh.tiar.app", 784, "doh.tiar.app"),
            ],
            pending_restart: false,
            rows_broken: false,
            last_error: Some("bind: Access is denied".into()),
            final_restore_error: None,
            vpn: false,
            vpn_available: false,
        };
        let ring = new_log_ring();
        push_log(
            &ring,
            "12:00:00 mydns: start failed: bind: Access is denied".into(),
        );
        let mut view = ViewState {
            input: Some(InputMode {
                text: "https://dns.adguard-dns.com/dns-query?sni=dns.adguard-dns.com".into(),
                cursor: 20,
                selection: None,
                error: None,
            }),
            ..Default::default()
        };
        terminal
            .draw(|f| draw(f, "127.0.0.1:53", &st, &ring, &mut view))
            .unwrap();
        let buf = terminal.backend().buffer();
        let screen: String = (0..20)
            .map(|y| (0..80).map(|x| buf[(x, y)].symbol()).collect::<String>())
            .collect::<Vec<_>>()
            .join("\n");
        assert!(screen.contains("FAILED"), "{screen}");
        assert!(screen.contains("ready"), "{screen}");
        assert!(screen.contains("1.1.1.1"), "{screen}");
        assert!(
            screen.contains("cloudflare-dns.com"),
            "80-col should fit SNI:\n{screen}"
        );
        assert!(
            screen.contains("[Esc] cancel"),
            "input footer clipped:\n{screen}"
        );
        // [Ctrl+C] quit is clipped at 80 cols (footer is one line);
        // require it only on a wide terminal to stay truthful.
        let wide = footer_text(120, true, false, false, false, false);
        assert!(wide.contains("[Ctrl+C] quit"), "{wide}");

        view.input = None;
        terminal
            .draw(|f| draw(f, "127.0.0.1:53", &st, &ring, &mut view))
            .unwrap();
        let buf2 = terminal.backend().buffer();
        let screen2: String = (0..20)
            .map(|y| (0..80).map(|x| buf2[(x, y)].symbol()).collect::<String>())
            .collect::<Vec<_>>()
            .join("\n");
        assert!(
            screen2.contains("[Q] quit"),
            "footer quit clipped:\n{screen2}"
        );
    }
}
