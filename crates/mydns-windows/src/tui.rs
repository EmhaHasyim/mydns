//! ratatui TUI (control + observe): fullscreen layout, event loop.
//! Core start/stop lives in main.rs (core thread); this module only
//! renders shared state and turns keys into commands. Config edits
//! stay in `mydns-dns.txt` (`config.toml` is never rewritten).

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
use ratatui::widgets::{Block, BorderType, Borders, Paragraph, Wrap};
use ratatui::Terminal;

/// Commands from the UI event loop to the core thread.
pub enum Cmd {
    Start,
    Stop,
    Quit,
    Add(UpstreamCfg),
    Remove(usize),
    MoveUp(usize),
    MoveDown(usize),
}

/// Shared UI snapshot, written by the core thread.
#[derive(Default)]
pub struct UiState {
    pub running: bool,
    /// Ordered start sequence is in flight (load config -> set DNS
    /// -> start core). Rendered ◐ STARTING; S is ignored until it settles.
    pub starting: bool,
    pub iface: Option<u32>,
    pub stats: Vec<EntryStats>,
    /// Effective DNS list (file `mydns-dns.txt` if it exists, else
    /// TOML `[[upstreams]]` serialized). Always rendered; stats join
    /// onto it by index while running and not pending_restart.
    pub rows: Vec<UpstreamCfg>,
    /// Effective list changed since the running pool started ->
    /// applies on the next Start, and stats are NOT joined onto changed rows.
    pub pending_restart: bool,
    /// Initial effective-list load failed; Add/Remove/Reorder refuse to
    /// persist in this state so seeding cannot truncate the user's file.
    pub rows_broken: bool,
    /// Last startup/action error surfaced directly in the header band
    /// so scrolled logs cannot hide a failure; cleared on next Start/Stop
    /// or dismissed via Esc.
    pub last_error: Option<String>,
    /// Set when Stop/Quit DNS restore failed; main exits nonzero after quit.
    pub final_restore_error: Option<String>,
}

pub type SharedUi = Arc<Mutex<UiState>>;

/// Local event-loop mode (not shared): text input with cursor for Add DNS.
pub struct InputMode {
    pub text: String,
    pub cursor: usize,
    /// Half-open char range [start, end) for select-all/replace; `None`
    /// = no selection (plain caret). Selected text renders reversed.
    pub selection: Option<(usize, usize)>,
    pub error: Option<String>,
}

impl Default for InputMode {
    fn default() -> Self {
        Self::new()
    }
}

impl InputMode {
    pub fn new() -> Self {
        Self {
            text: String::new(),
            cursor: 0,
            selection: None,
            error: None,
        }
    }

    fn byte_index(&self) -> usize {
        self.text
            .char_indices()
            .nth(self.cursor)
            .map(|(i, _)| i)
            .unwrap_or(self.text.len())
    }

    /// Drop the selection by deleting the selected range (Ctrl+A then edit key).
    fn delete_selection(&mut self) -> bool {
        let Some((start, end)) = self.selection else {
            return false;
        };
        self.selection = None;
        if start >= end {
            return false;
        }
        let start_idx = self.text.char_indices().nth(start).map(|(i, _)| i).unwrap_or(self.text.len());
        let end_idx = self.text.char_indices().nth(end).map(|(i, _)| i).unwrap_or(self.text.len());
        self.text.replace_range(start_idx..end_idx, "");
        self.cursor = start;
        self.error = None;
        true
    }

    pub fn insert(&mut self, c: char) {
        if self.delete_selection() {
            // fall through: insert at collapsed cursor without re-clearing
        }
        let idx = self.byte_index();
        self.text.insert(idx, c);
        self.cursor += 1;
        self.error = None;
    }

    /// Insert a whole string (clipboard paste) at the cursor.
    /// Whitespace/control chars are dropped: a pasted line break must
    /// not act as Enter, and a URL has no spaces.
    pub fn insert_str(&mut self, s: &str) {
        self.delete_selection();
        let clean: String = s
            .chars()
            .filter(|c| !c.is_control() && !c.is_whitespace())
            .collect();
        if clean.is_empty() {
            return;
        }
        let idx = self.byte_index();
        self.text.insert_str(idx, &clean);
        self.cursor += clean.chars().count();
        self.error = None;
    }

    pub fn backspace(&mut self) {
        if self.delete_selection() {
            return;
        }
        if self.cursor == 0 {
            return;
        }
        self.cursor -= 1;
        let idx = self.byte_index();
        self.text.remove(idx);
        self.error = None;
    }

    pub fn delete_forward(&mut self) {
        if self.delete_selection() {
            return;
        }
        let len = self.text.chars().count();
        if self.cursor >= len {
            return;
        }
        let idx = self.byte_index();
        self.text.remove(idx);
        self.error = None;
    }

    pub fn move_left(&mut self) {
        if self.selection.is_some() {
            let (start, _) = self.selection.take().unwrap();
            self.cursor = start;
            return;
        }
        self.cursor = self.cursor.saturating_sub(1);
    }

    pub fn move_right(&mut self) {
        if let Some((_, end)) = self.selection.take() {
            self.cursor = end;
            return;
        }
        let len = self.text.chars().count();
        self.cursor = (self.cursor + 1).min(len);
    }

    pub fn home(&mut self) {
        self.selection = None;
        self.cursor = 0;
    }

    pub fn end(&mut self) {
        self.selection = None;
        self.cursor = self.text.chars().count();
    }

    /// Select the whole line (Ctrl+A); caret sits at `end`.
    pub fn select_all(&mut self) {
        let len = self.text.chars().count();
        self.cursor = len;
        self.selection = if len == 0 { None } else { Some((0, len)) };
    }

    /// Clear the whole line (Ctrl+U).
    pub fn clear_line(&mut self) {
        self.text.clear();
        self.cursor = 0;
        self.selection = None;
        self.error = None;
    }

    /// Delete back to the previous word boundary (Ctrl+W).
    /// ponytail: separators eat into the word from the left only —
    /// `doh.tiar.app` -> `doh.tiar.` -> `doh.tiar` (two presses).
    pub fn delete_word_back(&mut self) {
        if self.delete_selection() {
            return;
        }
        if self.cursor == 0 {
            return;
        }
        let is_sep = |c: char| !c.is_alphanumeric();
        let chars: Vec<char> = self.text.chars().collect();
        let mut i = self.cursor;
        while i > 0 && is_sep(chars[i - 1]) {
            i -= 1;
        }
        while i > 0 && !is_sep(chars[i - 1]) {
            i -= 1;
        }
        let start_idx = self.text.char_indices().nth(i).map(|(x, _)| x).unwrap_or(self.text.len());
        let end_idx = self.byte_index();
        self.text.replace_range(start_idx..end_idx, "");
        self.cursor = i;
        self.error = None;
    }
}

#[cfg(windows)]
fn clipboard_text() -> Option<String> {
    // crossterm 0.28 on Windows never emits Event::Paste (bracketed paste
    // is unix-only), and Ctrl+V arrives as Char('v')+CONTROL which the
    // input handler would insert literally. Read CF_UNICODETEXT directly
    // instead of adding a clipboard crate.
    #[link(name = "user32")]
    unsafe extern "system" {
        fn OpenClipboard(hwnd: *mut std::ffi::c_void) -> i32;
        fn CloseClipboard() -> i32;
        fn GetClipboardData(format: u32) -> *mut std::ffi::c_void;
        fn IsClipboardFormatAvailable(format: u32) -> i32;
    }
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GlobalLock(data: *mut std::ffi::c_void) -> *mut u16;
        fn GlobalUnlock(data: *mut std::ffi::c_void) -> i32;
    }
    const CF_UNICODETEXT: u32 = 13;
    unsafe {
        if OpenClipboard(std::ptr::null_mut()) == 0 {
            return None;
        }
        // Open once; the block below always falls through to the single
        // CloseClipboard, so the clipboard can never leak open.
        let text = (|| {
            if IsClipboardFormatAvailable(CF_UNICODETEXT) == 0 {
                return None;
            }
            let handle = GetClipboardData(CF_UNICODETEXT);
            if handle.is_null() {
                return None;
            }
            let ptr = GlobalLock(handle);
            if ptr.is_null() {
                return None;
            }
            let mut len = 0usize;
            while *ptr.add(len) != 0 {
                len += 1;
            }
            let units = std::slice::from_raw_parts(ptr, len);
            let text = String::from_utf16_lossy(units);
            GlobalUnlock(handle);
            Some(text)
        })();
        CloseClipboard();
        text
    }
}

#[cfg(not(windows))]
fn clipboard_text() -> Option<String> {
    None
}

/// Shared MyDns visual identity — dark only, identical tokens on
/// Android (`android/app/src/main/res/values/colors.xml`).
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
    pub fn muted_input() -> Style {
        Style::default().fg(MUTED).bg(INPUT_BG)
    }
}

fn short_pq_label(pq: &str) -> &str {
    pq.strip_prefix("tls:").unwrap_or(pq)
}

fn truncate_cell(s: &str, max_chars: usize) -> String {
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

fn header_lines(bind: &str, st: &UiState, width: usize) -> Vec<Line<'static>> {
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

fn preview_line(input: &str, rows: &[UpstreamCfg], running: bool) -> Line<'static> {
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

fn proto_label(p: Proto) -> &'static str {
    match p {
        Proto::Doh => "DOH",
        Proto::Dot => "DOT",
        Proto::Doq => "DOQ",
        Proto::Doh3 => "DOH3",
    }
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
        proto_label(r.proto),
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

/// One table line. Columns shrink cleanly with terminal width: PQC drops
/// below 96, success rate drops below 72, SNI drops below 60 (and is
/// omitted when identical to host) — never cuts a token awkwardly.
pub fn format_upstream_row(r: &UpstreamRow, width: usize, selected: bool) -> String {
    format_upstream_row_with_sni(r, width, selected, r.sni != r.host)
}

/// Pure mapping stats -> display lines (legacy summary helper kept tested).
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

#[derive(Default)]
struct ViewState {
    input: Option<InputMode>,
    selected: usize,
    up_scroll: usize,
    log_scroll: usize,
    /// One armed Delete keypress (index via `selected` at draw time).
    /// Any non-Delete key clears it in the event loop so a stray Del
    /// never removes a DNS server silently.
    confirm_delete: bool,
}

fn input_window(text: &str, cursor: usize, max_cols: usize) -> (String, usize) {
    let chars: Vec<char> = text.chars().collect();
    let max_cols = max_cols.max(8);
    if chars.len() <= max_cols {
        return (text.to_string(), cursor.min(chars.len()));
    }
    let start = cursor.saturating_sub(max_cols.saturating_sub(2));
    let start = start.min(chars.len().saturating_sub(max_cols));
    let end = (start + max_cols).min(chars.len());
    let mut slice: String = chars[start..end].iter().collect();
    if start > 0 && !slice.is_empty() {
        let mut s: Vec<char> = slice.chars().collect();
        s[0] = '‹';
        slice = s.into_iter().collect();
    }
    if end < chars.len() && !slice.is_empty() {
        let mut s: Vec<char> = slice.chars().collect();
        let last = s.len() - 1;
        s[last] = '›';
        slice = s.into_iter().collect();
    }
    (slice, cursor.saturating_sub(start))
}

fn footer_text(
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

/// Map the full-text selection onto the visible input window.
/// `input_window` scrolls around the caret (which sits at selection
/// `end` after Ctrl+A), so derive the window start the same way and
/// intersect — no duplicate scrolling logic.
fn window_selection(vis_text: &str, mode: &InputMode) -> Option<(usize, usize)> {
    let (start, end) = mode.selection?;
    let chars: Vec<char> = mode.text.chars().collect();
    let max_cols = vis_text.chars().count().max(8);
    let win_start = if chars.len() <= max_cols {
        0
    } else {
        mode.cursor
            .saturating_sub(max_cols.saturating_sub(2))
            .min(chars.len().saturating_sub(max_cols))
    };
    let win_end = (win_start + max_cols).min(chars.len());
    let lo = start.max(win_start);
    let hi = end.min(win_end);
    if lo >= hi {
        return None;
    }
    // vis_text replaces edge chars with ‹/› (same width), so offsets hold.
    Some((lo - win_start, hi - win_start))
}

fn draw(f: &mut ratatui::Frame, bind: &str, st: &UiState, ring: &LogRing, view: &mut ViewState) {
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

/// Enter alternate screen, run the event loop until Q/Ctrl-C, restore terminal.
pub fn run(bind: String, tx: mpsc::Sender<Cmd>, ui: SharedUi, ring: LogRing) -> Result<(), String> {
    if !std::io::stdin().is_terminal() || !std::io::stdout().is_terminal() {
        return Err("needs a console terminal (stdin/stdout TTY)".into());
    }
    enable_raw_mode().map_err(|e| format!("enable raw mode: {e}"))?;
    stdout()
        .execute(EnterAlternateScreen)
        .map_err(|e| format!("enter alternate screen: {e}"))?;
    let _ = stdout().execute(crossterm::terminal::SetTitle("MyDns — PQC Encrypted DNS"));
    let _guard = TermGuard;

    let backend = CrosstermBackend::new(stdout());
    let mut terminal = Terminal::new(backend).map_err(|e| format!("create terminal: {e}"))?;

    let mut view = ViewState::default();
    loop {
        {
            let st = ui.lock().unwrap_or_else(|e| e.into_inner());
            terminal
                .draw(|f| draw(f, &bind, &st, &ring, &mut view))
                .map_err(|e| format!("draw: {e}"))?;
        }
        match event::poll(Duration::from_millis(250)) {
            Ok(true) => match event::read() {
                Ok(Event::Key(k)) if k.kind == KeyEventKind::Press => {
                    let ctrl_c =
                        k.code == KeyCode::Char('c') && k.modifiers.contains(KeyModifiers::CONTROL);
                    let ctrl_v =
                        k.code == KeyCode::Char('v') && k.modifiers.contains(KeyModifiers::CONTROL);
                    let ctrl_a =
                        k.code == KeyCode::Char('a') && k.modifiers.contains(KeyModifiers::CONTROL);
                    let ctrl_u =
                        k.code == KeyCode::Char('u') && k.modifiers.contains(KeyModifiers::CONTROL);
                    let ctrl_w =
                        k.code == KeyCode::Char('w') && k.modifiers.contains(KeyModifiers::CONTROL);
                    // Any non-Delete key disarms a pending delete confirm.
                    if k.code != KeyCode::Delete {
                        view.confirm_delete = false;
                    }
                    if let Some(mode) = &mut view.input {
                        match k.code {
                            KeyCode::Esc => view.input = None,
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
                                            mode.error =
                                                Some("already configured (duplicate)".into());
                                        } else {
                                            let _ = tx.send(Cmd::Add(out.cfg));
                                            view.input = None;
                                        }
                                    }
                                    Err(e) => mode.error = Some(e),
                                }
                            }
                            KeyCode::Backspace => mode.backspace(),
                            KeyCode::Delete => mode.delete_forward(),
                            KeyCode::Left => mode.move_left(),
                            KeyCode::Right => mode.move_right(),
                            KeyCode::Home => mode.home(),
                            KeyCode::End => mode.end(),
                            KeyCode::Char(c) if !ctrl_c && !ctrl_v && !ctrl_a && !ctrl_u && !ctrl_w => {
                                mode.insert(c)
                            }
                            _ if ctrl_a => mode.select_all(),
                            _ if ctrl_u => mode.clear_line(),
                            _ if ctrl_w => mode.delete_word_back(),
                            _ if ctrl_v => {
                                if let Some(text) = clipboard_text() {
                                    mode.insert_str(&text);
                                }
                            }
                            _ if ctrl_c => {
                                let _ = tx.send(Cmd::Quit);
                                break;
                            }
                            _ => {}
                        }
                        continue;
                    }
                    let shift = k.modifiers.contains(KeyModifiers::SHIFT);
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
                            view.input = Some(InputMode::new());
                        }
                        KeyCode::Delete => {
                            let n = ui.lock().unwrap_or_else(|e| e.into_inner()).rows.len();
                            if n > 0 {
                                if view.confirm_delete {
                                    view.confirm_delete = false;
                                    let _ = tx.send(Cmd::Remove(view.selected.min(n - 1)));
                                } else {
                                    view.confirm_delete = true;
                                }
                            }
                        }
                        KeyCode::Char('[') => {
                            let n = ui.lock().unwrap_or_else(|e| e.into_inner()).rows.len();
                            let idx = view.selected.min(n.saturating_sub(1));
                            if idx > 0 {
                                let _ = tx.send(Cmd::MoveUp(idx));
                                view.selected = idx - 1;
                            }
                        }
                        KeyCode::Char(']') => {
                            let n = ui.lock().unwrap_or_else(|e| e.into_inner()).rows.len();
                            if n > 0 && view.selected + 1 < n {
                                let _ = tx.send(Cmd::MoveDown(view.selected));
                                view.selected += 1;
                            }
                        }
                        KeyCode::Up if shift => {
                            let n = ui.lock().unwrap_or_else(|e| e.into_inner()).rows.len();
                            let idx = view.selected.min(n.saturating_sub(1));
                            if idx > 0 {
                                let _ = tx.send(Cmd::MoveUp(idx));
                                view.selected = idx - 1;
                            }
                        }
                        KeyCode::Down if shift => {
                            let n = ui.lock().unwrap_or_else(|e| e.into_inner()).rows.len();
                            if n > 0 && view.selected + 1 < n {
                                let _ = tx.send(Cmd::MoveDown(view.selected));
                                view.selected += 1;
                            }
                        }
                        KeyCode::Up => view.selected = view.selected.saturating_sub(1),
                        KeyCode::Down => {
                            let n = ui.lock().unwrap_or_else(|e| e.into_inner()).rows.len();
                            if n > 0 {
                                view.selected = (view.selected + 1).min(n - 1);
                            }
                        }
                        KeyCode::PageUp => view.log_scroll = view.log_scroll.saturating_add(5),
                        KeyCode::PageDown => view.log_scroll = view.log_scroll.saturating_sub(5),
                        KeyCode::End => view.log_scroll = 0,
                        KeyCode::Esc => {
                            ui.lock().unwrap_or_else(|e| e.into_inner()).last_error = None;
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

    #[test]
    fn lines_running_with_cooldown() {
        let v = vec![
            stats("Doh 1.1.1.1:443", 12, 0, 12, false, false, None),
            stats("Dot 8.8.8.8:853", 3, 1, 4, false, true, None),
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
        let wide = format_upstream_row(&rows[0], 100, true);
        assert!(wide.starts_with('>'), "{wide}");
        assert!(wide.contains("quad9.net"), "{wide}");
        assert!(wide.contains("X25519MLKEM768"), "{wide}");
        assert!(wide.contains("100%"), "{wide}");
        let narrow = format_upstream_row(&rows[0], 40, false);
        assert!(
            !narrow.contains("quad9.net"),
            "SNI must drop on narrow screens: {narrow}"
        );
        assert!(!narrow.contains("X25519MLKEM768"), "{narrow}");
        assert!(narrow.contains("9.9.9.9"), "{narrow}");
        assert!(narrow.contains("DOH"), "{narrow}");
    }

    #[test]
    fn input_mode_cursor_edits_mid_string() {
        let mut m = InputMode::new();
        for c in "doh.app".chars() {
            m.insert(c);
        }
        m.move_left();
        m.move_left();
        m.move_left();
        m.move_left(); // before ".app"
        for c in ".tiar".chars() {
            m.insert(c);
        }
        assert_eq!(m.text, "doh.tiar.app");
        m.home();
        m.delete_forward();
        m.insert('d');
        assert_eq!(m.text, "doh.tiar.app");
        m.end();
        m.backspace();
        assert_eq!(m.text, "doh.tiar.ap");
    }

    #[test]
    fn input_mode_paste_inserts_and_cleans() {
        let mut m = InputMode::new();
        m.insert_str("doh.tiar.app");
        assert_eq!(m.text, "doh.tiar.app");
        assert_eq!(m.cursor, 12);
        // Mid-string paste lands at the cursor.
        m.home();
        m.insert_str("https://");
        assert_eq!(m.text, "https://doh.tiar.app");
        // Newlines/spaces from the clipboard must not act as Enter or
        // leak into the URL.
        let mut m = InputMode::new();
        m.insert_str(" doh.tiar.app\r\n");
        assert_eq!(m.text, "doh.tiar.app");
        // Whitespace-only paste is a no-op (error stays untouched).
        m.error = Some("x".into());
        m.insert_str(" \n\t");
        assert_eq!(m.error.as_deref(), Some("x"));
    }

    #[test]
    fn input_mode_select_all_replace_and_clear() {
        let mut m = InputMode::new();
        m.insert_str("doh.tiar.app");
        m.select_all();
        assert_eq!(m.selection, Some((0, 12)));
        assert_eq!(m.cursor, 12);
        // Typing replaces the whole selection.
        m.insert('x');
        assert_eq!(m.text, "x");
        assert_eq!(m.selection, None);
        // Paste replaces too.
        m.select_all();
        m.insert_str("tls://8.8.8.8");
        assert_eq!(m.text, "tls://8.8.8.8");
        // Backspace on a selection deletes only the selection.
        m.select_all();
        m.backspace();
        assert_eq!(m.text, "");
        // Left collapses to selection start, Right to end.
        m.insert_str("abcde");
        m.select_all();
        m.move_left();
        assert_eq!(m.cursor, 0);
        m.select_all();
        m.move_right();
        assert_eq!(m.cursor, 5);
        // select_all on empty text is a no-op selection.
        let mut e = InputMode::new();
        e.select_all();
        assert_eq!(e.selection, None);
        // Ctrl+U clears everything.
        m.clear_line();
        assert_eq!(m.text, "");
        assert_eq!(m.cursor, 0);
    }

    #[test]
    fn input_mode_delete_word_back() {
        let mut m = InputMode::new();
        m.insert_str("quic://doh.tiar.app");
        m.delete_word_back(); // deletes `app` only; trailing `.` stays
        assert_eq!(m.text, "quic://doh.tiar.");
        m.delete_word_back(); // `.` + `tiar`
        assert_eq!(m.text, "quic://doh.");
        m.delete_word_back(); // `.` + `doh`
        assert_eq!(m.text, "quic://");
        m.delete_word_back(); // `://` eaten with `quic` in one press
        assert_eq!(m.text, "");
        // Empty / at-start is a no-op.
        m.delete_word_back();
        assert_eq!(m.text, "");
        m.insert_str("quic://");
        m.home();
        m.delete_word_back();
        assert_eq!(m.text, "quic://");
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

    #[test]
    fn input_window_scrolls_long_urls_with_cursor() {
        let long = "https://dns.adguard-dns.com/dns-query?sni=dns.adguard-dns.com";
        let (vis, cur) = input_window(long, long.chars().count(), 24);
        assert_eq!(vis.chars().count(), 24);
        assert!(vis.starts_with('‹'));
        assert_eq!(cur, 24);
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
