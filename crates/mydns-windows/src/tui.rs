//! ratatui TUI (control + observe): fullscreen layout, event loop.
//! Core start/stop lives in main.rs (core thread); this module only
//! renders shared state and turns keys into commands. Config edits
//! are out of scope (TOML stays the source of truth).

use std::collections::VecDeque;
use std::io::{stdout, IsTerminal};
use std::sync::{mpsc, Arc, Mutex};
use std::time::Duration;

use crossterm::event::{self, Event, KeyCode, KeyEventKind, KeyModifiers};
use crossterm::terminal::{
    disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen,
};
use crossterm::{ExecutableCommand, QueueableCommand};
use mydns_core::pool::EntryStats;
use mydns_core::upstream::{Proto, UpstreamCfg};
use ratatui::backend::CrosstermBackend;
use ratatui::layout::{Constraint, Direction, Layout};
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Paragraph, Wrap};
use ratatui::Terminal;

/// Commands from the UI event loop to the core thread.
pub enum Cmd {
    Start,
    Stop,
    Quit,
    Add(UpstreamCfg),
    Remove(usize),
}

/// Shared UI snapshot, written by the core thread.
#[derive(Default)]
pub struct UiState {
    pub running: bool,
    /// Ordered start sequence is in flight (load config -> set DNS
    /// -> start core). Rendered ◐ STARTING; S is ignored until it
    /// settles (running flips true, or start fails back to STOPPED).
    pub starting: bool,
    pub iface: Option<u32>,
    pub stats: Vec<EntryStats>,
    /// Effective DNS list (file `mydns-dns.txt` if it exists, else
    /// TOML `[[upstreams]]` serialized). Always rendered, running
    /// or not; stats join onto it by index while running.
    pub rows: Vec<UpstreamCfg>,
    /// Effective list changed since the running pool started →
    /// panel/footer say it applies at the next Start, and stats
    /// are NOT joined onto changed rows.
    pub pending_restart: bool,
    /// Initial effective-list load failed; rows are empty because
    /// of the error, not because the list is empty. Add/Remove
    /// refuse to persist in this state (seeding would truncate).
    pub rows_broken: bool,
    /// Set when a Stop/Quit restore failed; main reports it after the
    /// terminal is restored and exits nonzero (never silent).
    pub final_restore_error: Option<String>,
}

pub type SharedUi = Arc<Mutex<UiState>>;

/// Local event-loop mode (not shared): text input for Add DNS.
struct InputMode {
    text: String,
    error: Option<String>,
}

/// Shared MyDns visual identity — dark only, identical tokens on
/// Android (`android/app/src/main/res/values/colors.xml`).
/// Background/panel/input are painted explicitly so a light
/// terminal still renders dark.
mod theme {
    use ratatui::style::{Color, Style};

    pub const BG: Color = Color::Rgb(11, 15, 14); // #0B0F0E
    pub const PANEL: Color = Color::Rgb(18, 24, 21); // #121815
    pub const PANEL_BORDER: Color = Color::Rgb(34, 49, 43); // #22312B
    pub const INPUT_BG: Color = Color::Rgb(14, 21, 18); // #0E1512
    pub const TEXT: Color = Color::Rgb(232, 240, 236); // #E8F0EC
    pub const MUTED: Color = Color::Rgb(138, 163, 154); // #8AA39A
    pub const ACCENT: Color = Color::Rgb(50, 214, 165); // #32D6A5
    pub const WARN: Color = Color::Rgb(232, 184, 75); // #E8B84B
    pub const ERROR: Color = Color::Rgb(242, 109, 109); // #F26D6D

    pub fn base() -> Style {
        Style::default().fg(TEXT).bg(BG)
    }
    pub fn panel() -> Style {
        Style::default().fg(TEXT).bg(PANEL)
    }
    pub fn input() -> Style {
        Style::default().fg(TEXT).bg(INPUT_BG)
    }
    pub fn muted() -> Style {
        Style::default().fg(MUTED).bg(BG)
    }
    pub fn muted_panel() -> Style {
        Style::default().fg(MUTED).bg(PANEL)
    }
}

fn header_line(bind: &str, st: &UiState) -> Line<'static> {
    let iface = st
        .iface
        .map(|i| i.to_string())
        .unwrap_or_else(|| "?".into());
    let meta = theme::muted();
    let bold = theme::base().add_modifier(Modifier::BOLD);
    let (word, style) = if st.starting {
        (
            "◐ STARTING",
            theme::base().fg(theme::WARN).add_modifier(Modifier::BOLD),
        )
    } else if st.running {
        (
            "● RUNNING",
            theme::base().fg(theme::ACCENT).add_modifier(Modifier::BOLD),
        )
    } else {
        (
            "■ STOPPED",
            theme::base().fg(theme::ERROR).add_modifier(Modifier::BOLD),
        )
    };
    let mut spans = vec![
        Span::styled(" MyDns ", bold),
        Span::styled(word, style),
        Span::styled(format!("  {bind}  iface {iface}   "), meta),
    ];
    if st.running {
        let ok: u64 = st.stats.iter().map(|s| s.successes).sum();
        let fail: u64 = st.stats.iter().map(|s| s.failures).sum();
        spans.push(Span::styled(
            format!("↑ {ok}  ↓ {fail}"),
            Style::default().fg(theme::ACCENT).bg(theme::BG),
        ));
    }
    Line::from(spans)
}

fn preview_line(input: &str, rows: &[UpstreamCfg], running: bool) -> Line<'static> {
    if input.trim().is_empty() {
        return Line::from(Span::styled(
            "ketik alamat DNS — contoh: quic://doh.tiar.app · doh.tiar.app · tls://8.8.8.8?sni=dns.google",
            theme::muted_panel(),
        ));
    }
    match mydns_core::upstream::parse_dns_url(input) {
        Ok(out) => {
            if rows
                .iter()
                .any(|r| mydns_core::upstream::same_upstream(r, &out.cfg))
            {
                return Line::from(Span::styled(
                    "✗ sudah ada (duplicate)",
                    Style::default().fg(theme::ERROR).bg(theme::INPUT_BG),
                ));
            }
            // Path shown only where it applies (Doh/Doh3): for
            // Dot/Doq the canonical form omits it, so printing
            // the default /dns-query would mislead.
            let mut text = if matches!(
                out.cfg.protocol,
                mydns_core::upstream::Proto::Doh | mydns_core::upstream::Proto::Doh3
            ) {
                format!(
                    "✓ {} · {} · {} · SNI {}",
                    proto_label(out.cfg.protocol),
                    out.cfg.port,
                    out.cfg.path,
                    out.cfg.sni
                )
            } else {
                format!(
                    "✓ {} · {} · SNI {}",
                    proto_label(out.cfg.protocol),
                    out.cfg.port,
                    out.cfg.sni
                )
            };
            for w in &out.warnings {
                text.push_str(&format!("  ⚠ {w}"));
            }
            if running {
                text.push_str("  tersimpan — berlaku saat Start berikutnya");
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

fn log_line_style(line: &str) -> Style {
    let l = line.to_ascii_lowercase();
    if l.contains("failed") || l.contains("restore failed") || l.contains("error") {
        Style::default().fg(theme::ERROR).bg(theme::PANEL)
    } else {
        theme::panel()
    }
}

/// Ring buffer of recent log lines (core sink + shell events).
pub type LogRing = Arc<Mutex<VecDeque<String>>>;

const LOG_CAP: usize = 200;

pub fn new_log_ring() -> LogRing {
    Arc::new(Mutex::new(VecDeque::new()))
}

pub fn push_log(ring: &LogRing, line: String) {
    let mut q = ring.lock().unwrap_or_else(|e| e.into_inner());
    q.push_back(line);
    while q.len() > LOG_CAP {
        q.pop_front();
    }
}

/// One table row: config fields + stats joined BY INDEX into the
/// running pool (spec builder-check #2 — EntryStats.label has no
/// sni/path, so label-string joining is not enough). Rows beyond
/// the running pool (edited since Start) show zeroes and state '—'.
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
            }
        })
        .collect()
}

fn proto_label(p: Proto) -> &'static str {
    match p {
        Proto::Doh => "DOH",
        Proto::Dot => "DOT",
        Proto::Doq => "DOQ",
        Proto::Doh3 => "DOH3",
    }
}

/// One table line. Columns shrink with terminal width: SNI (only
/// when it differs from host) drops first, then the success rate —
/// never cut a word in half. `selected` marks the row with `>`.
pub fn format_upstream_row(r: &UpstreamRow, width: usize, selected: bool) -> String {
    let marker = if selected { ">" } else { " " };
    let mut line = format!(
        "{} {:<2} {:<4} {:<24} {:<5}",
        marker,
        r.idx + 1,
        proto_label(r.proto),
        r.host,
        r.port
    );
    if width >= 60 && r.sni != r.host {
        line.push_str(&format!(" {:<24}", r.sni));
    }
    line.push_str(&format!(" ok={:<6} fail={:<6}", r.ok, r.fail));
    if width >= 72 && r.attempts > 0 {
        let pct = (r.ok * 100) / r.attempts.max(1);
        line.push_str(&format!(" {:>3}%", pct));
    }
    line.push_str(&format!(" {}", r.state));
    line
}

/// Pure mapping stats -> display lines (unit-tested below).
pub fn upstream_lines(stats: &[EntryStats]) -> Vec<String> {
    if stats.is_empty() {
        return vec!["(not running - press S to start)".into()];
    }
    stats
        .iter()
        .map(|s| {
            let mut line = format!(
                "{:<28} ok={:<6} fail={:<6} attempts={:<6}",
                s.label, s.successes, s.failures, s.attempts
            );
            if s.unresolved {
                line.push_str(" UNRESOLVED");
            }
            if s.cooldown_active {
                line.push_str(" COOLDOWN");
            }
            line
        })
        .collect()
}

fn draw(
    f: &mut ratatui::Frame,
    bind: &str,
    st: &UiState,
    ring: &LogRing,
    input: &Option<InputMode>,
    selected: usize,
) {
    let width = f.area().width as usize;
    // Reclamp: after deleting the last selected row, `selected`
    // can equal len — highlight the new last row instead of none.
    let selected = if st.rows.is_empty() {
        0
    } else {
        selected.min(st.rows.len() - 1)
    };
    let rows = upstream_rows(&st.rows, &st.stats, st.running && !st.pending_restart);
    let mut up_lines: Vec<Line> = Vec::new();
    if rows.is_empty() {
        up_lines.push(Line::from(Span::styled(
            "(tidak ada upstream — [A] tambah DNS, atau isi [[upstreams]] di config.toml)",
            theme::muted_panel(),
        )));
    } else {
        for r in &rows {
            let text = format_upstream_row(r, width, r.idx == selected);
            let style = if r.idx == selected {
                Style::default().fg(theme::ACCENT).bg(theme::PANEL)
            } else if r.state == '✗' {
                Style::default().fg(theme::ERROR).bg(theme::PANEL)
            } else if r.state == '◐' {
                Style::default().fg(theme::WARN).bg(theme::PANEL)
            } else {
                theme::panel()
            };
            up_lines.push(Line::from(Span::styled(text, style)));
        }
    }
    let up_title = if st.pending_restart {
        " Upstreams — berlaku saat restart "
    } else {
        " Upstreams "
    };
    let mut constraints = vec![
        Constraint::Length(1),
        Constraint::Length((up_lines.len() as u16 + 2).min(12)),
    ];
    if input.is_some() {
        constraints.push(Constraint::Length(5));
    }
    constraints.push(Constraint::Min(3));
    constraints.push(Constraint::Length(1));
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints(constraints)
        .split(f.area());

    // Dark-only identity: paint the whole frame bg first.
    f.render_widget(
        ratatui::widgets::Block::default().style(theme::base()),
        f.area(),
    );
    f.render_widget(Paragraph::new(header_line(bind, st)), chunks[0]);

    let up = Paragraph::new(up_lines).style(theme::panel()).block(
        Block::default()
            .title(up_title)
            .borders(Borders::ALL)
            .border_style(Style::default().fg(theme::PANEL_BORDER).bg(theme::PANEL)),
    );
    f.render_widget(up, chunks[1]);

    let mut ci = 2;
    if let Some(mode) = input {
        let mut lines = vec![Line::from(vec![
            Span::styled("> ", Style::default().fg(theme::ACCENT).bg(theme::INPUT_BG)),
            Span::styled(mode.text.clone(), theme::input()),
            Span::styled(" ↵", Style::default().fg(theme::MUTED).bg(theme::INPUT_BG)),
        ])];
        match &mode.error {
            Some(e) => lines.push(Line::from(Span::styled(
                format!("✗ {e}"),
                Style::default().fg(theme::ERROR).bg(theme::INPUT_BG),
            ))),
            None => lines.push(preview_line(&mode.text, &st.rows, st.running)),
        }
        let add = Paragraph::new(lines)
            .style(theme::input())
            .block(
                Block::default()
                    .title(" Add DNS ")
                    .borders(Borders::ALL)
                    .border_style(Style::default().fg(theme::ACCENT).bg(theme::INPUT_BG)),
            )
            .wrap(Wrap { trim: false });
        f.render_widget(add, chunks[ci]);
        // Text starts after border + "> " = x+3; chars().count()
        // is not display width for wide chars — clamp inside panel.
        let inner_w = chunks[ci].width.saturating_sub(2);
        let cursor_x = (chunks[ci].x + 3 + mode.text.chars().count() as u16)
            .min(chunks[ci].x + 1 + inner_w.saturating_sub(1));
        f.set_cursor_position((cursor_x, chunks[ci].y + 1));
        ci += 1;
    }

    let inner_h = chunks[ci].height.saturating_sub(2) as usize;
    let tail: Vec<Line> = {
        let q = ring.lock().unwrap_or_else(|e| e.into_inner());
        let skip = q.len().saturating_sub(inner_h.max(1));
        q.iter()
            .skip(skip)
            .map(|l| Line::from(Span::styled(l.clone(), log_line_style(l))))
            .collect()
    };
    let log = Paragraph::new(tail)
        .style(theme::panel())
        .block(
            Block::default()
                .title(" Log ")
                .borders(Borders::ALL)
                .border_style(Style::default().fg(theme::PANEL_BORDER).bg(theme::PANEL)),
        )
        .wrap(Wrap { trim: false });
    f.render_widget(log, chunks[ci]);

    let footer = if input.is_some() {
        "[Enter] simpan   [Esc] batal"
    } else if st.pending_restart && st.running {
        "daftar berubah — berlaku saat restart · [S] start/stop   [A] add DNS   [Del] remove   [↑↓] select   [Q] quit"
    } else {
        "[S] start/stop   [A] add DNS   [Del] remove   [↑↓] select   [Q] quit"
    };
    f.render_widget(
        Paragraph::new(Span::styled(footer, theme::muted())),
        chunks[ci + 1],
    );
}

/// Restore-on-drop so a panic (or early `?`) never leaves the
/// terminal in raw/alternate mode.
struct TermGuard;
impl Drop for TermGuard {
    fn drop(&mut self) {
        let mut so = stdout();
        let _ = so.execute(LeaveAlternateScreen);
        let _ = so.queue(crossterm::cursor::Show);
        let _ = std::io::Write::flush(&mut so);
        let _ = disable_raw_mode();
    }
}

/// Enter alternate screen, run the event loop until Q/Ctrl-C (or an
/// event-stream error, e.g. stdin is not a console), restore terminal.
pub fn run(bind: String, tx: mpsc::Sender<Cmd>, ui: SharedUi, ring: LogRing) -> Result<(), String> {
    if !std::io::stdin().is_terminal() || !std::io::stdout().is_terminal() {
        return Err("needs a console terminal (stdin/stdout TTY)".into());
    }
    enable_raw_mode().map_err(|e| format!("enable raw mode: {e}"))?;
    stdout()
        .execute(EnterAlternateScreen)
        .map_err(|e| format!("enter alternate screen: {e}"))?;
    let _guard = TermGuard;

    let backend = CrosstermBackend::new(stdout());
    let mut terminal = Terminal::new(backend).map_err(|e| format!("create terminal: {e}"))?;

    let mut input: Option<InputMode> = None;
    let mut selected: usize = 0;
    loop {
        {
            let st = ui.lock().unwrap_or_else(|e| e.into_inner());
            terminal
                .draw(|f| draw(f, &bind, &st, &ring, &input, selected))
                .map_err(|e| format!("draw: {e}"))?;
        }
        match event::poll(Duration::from_millis(250)) {
            Ok(true) => match event::read() {
                Ok(Event::Key(k)) if k.kind == KeyEventKind::Press => {
                    let ctrl_c =
                        k.code == KeyCode::Char('c') && k.modifiers.contains(KeyModifiers::CONTROL);
                    if let Some(mode) = &mut input {
                        match k.code {
                            KeyCode::Esc => input = None,
                            KeyCode::Enter => {
                                let text = mode.text.clone();
                                match mydns_core::upstream::parse_dns_url(&text) {
                                    Ok(out) => {
                                        let dup = {
                                            let st = ui.lock().unwrap_or_else(|e| e.into_inner());
                                            st.rows.iter().any(|r| {
                                                mydns_core::upstream::same_upstream(r, &out.cfg)
                                            })
                                        };
                                        if dup {
                                            mode.error = Some("sudah ada (duplicate)".into());
                                        } else {
                                            let _ = tx.send(Cmd::Add(out.cfg));
                                            input = None;
                                        }
                                    }
                                    Err(e) => mode.error = Some(e),
                                }
                            }
                            KeyCode::Backspace => {
                                mode.text.pop();
                                mode.error = None;
                            }
                            KeyCode::Char(c) if !ctrl_c => {
                                mode.text.push(c);
                                mode.error = None;
                            }
                            _ if ctrl_c => {
                                let _ = tx.send(Cmd::Quit);
                                break;
                            }
                            _ => {}
                        }
                        continue;
                    }
                    match k.code {
                        KeyCode::Char('s') | KeyCode::Char('S') => {
                            let (running, starting) = {
                                let st = ui.lock().unwrap_or_else(|e| e.into_inner());
                                (st.running, st.starting)
                            };
                            if !starting {
                                let _ = tx.send(if running { Cmd::Stop } else { Cmd::Start });
                            }
                        }
                        KeyCode::Char('a') | KeyCode::Char('A') => {
                            input = Some(InputMode {
                                text: String::new(),
                                error: None,
                            });
                        }
                        KeyCode::Delete => {
                            let n = ui.lock().unwrap_or_else(|e| e.into_inner()).rows.len();
                            if n > 0 {
                                let _ = tx.send(Cmd::Remove(selected.min(n - 1)));
                            }
                        }
                        KeyCode::Up => selected = selected.saturating_sub(1),
                        KeyCode::Down => {
                            let n = ui.lock().unwrap_or_else(|e| e.into_inner()).rows.len();
                            if n > 0 {
                                selected = (selected + 1).min(n - 1);
                            }
                        }
                        _ if ctrl_c => {
                            let _ = tx.send(Cmd::Quit);
                            break;
                        }
                        KeyCode::Char('q') | KeyCode::Char('Q') => {
                            let _ = tx.send(Cmd::Quit);
                            break;
                        }
                        _ => {}
                    }
                }
                Ok(_) => {}
                Err(_) => break,
            },
            Ok(false) => {}
            Err(_) => break, // no console input (pipe/CI): quit cleanly
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn stats(label: &str, ok: u64, fail: u64, att: u64, un: bool, cd: bool) -> EntryStats {
        EntryStats {
            label: label.into(),
            attempts: att,
            successes: ok,
            failures: fail,
            unresolved: un,
            cooldown_active: cd,
        }
    }

    #[test]
    fn lines_running_with_cooldown() {
        let v = vec![
            stats("Doh 1.1.1.1:443", 12, 0, 12, false, false),
            stats("Dot 8.8.8.8:853", 3, 1, 4, false, true),
        ];
        let lines = upstream_lines(&v);
        assert_eq!(lines.len(), 2);
        assert!(lines[0].contains("Doh 1.1.1.1:443"), "{lines:?}");
        assert!(lines[0].contains("ok=12"), "{lines:?}");
        assert!(lines[0].contains("fail=0"), "{lines:?}");
        assert!(!lines[0].contains("COOLDOWN"), "{lines:?}");
        assert!(lines[1].contains("COOLDOWN"), "{lines:?}");
    }

    #[test]
    fn lines_stopped_empty() {
        let lines = upstream_lines(&[]);
        assert_eq!(lines.len(), 1);
        assert!(lines[0].contains("not running"), "{lines:?}");
    }

    fn cfg(proto: Proto, host: &str, port: u16, sni: &str) -> UpstreamCfg {
        let scheme = match proto {
            Proto::Doh => "https",
            Proto::Dot => "tls",
            Proto::Doq => "quic",
            Proto::Doh3 => "h3",
        };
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
        // Two entries whose pool labels are identical shape-wise
        // (both DoH 1.1.1.1:443): stats must stick to their INDEX.
        let entries = vec![
            cfg(Proto::Doh, "1.1.1.1", 443, "cloudflare-dns.com"),
            cfg(Proto::Doh, "1.1.1.1", 443, "one.one.one.one"),
        ];
        let stats = vec![
            stats("Doh 1.1.1.1:443", 9, 0, 9, false, false),
            stats("Doh 1.1.1.1:443", 0, 4, 4, false, true),
        ];
        let rows = upstream_rows(&entries, &stats, true);
        assert_eq!(rows[0].ok, 9);
        assert_eq!(rows[0].state, '●');
        assert_eq!(rows[1].fail, 4);
        assert_eq!(rows[1].state, '◐');
    }

    #[test]
    fn rows_stopped_and_extra() {
        let entries = vec![cfg(Proto::Doq, "doh.tiar.app", 784, "doh.tiar.app")];
        let rows = upstream_rows(&entries, &[], false);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].state, '—');
        assert_eq!(rows[0].ok, 0);
        // Running but a row beyond the pool stats (edited since Start):
        let stats = vec![stats("Doq doh.tiar.app:784", 5, 0, 5, false, false)];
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
        let rows = upstream_rows(&[e], &[], false);
        let wide = format_upstream_row(&rows[0], 100, true);
        assert!(wide.starts_with('>'), "{wide}");
        assert!(wide.contains("quad9.net"), "{wide}");
        let narrow = format_upstream_row(&rows[0], 40, false);
        assert!(
            !narrow.contains("quad9.net"),
            "SNI harus dibuang di layar sempit: {narrow}"
        );
        assert!(narrow.contains("9.9.9.9"), "{narrow}");
        assert!(narrow.contains("DOH"), "{narrow}");
    }
}
