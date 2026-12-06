//! ratatui TUI (control + observe): fullscreen layout, event loop.
//! Core start/stop lives in main.rs (core thread); this module only
//! renders shared state and turns keys into commands. Config edits
//! are out of scope (TOML stays the source of truth).

use std::collections::VecDeque;
use std::io::{IsTerminal, stdout};
use std::sync::{mpsc, Arc, Mutex};
use std::time::Duration;

use crossterm::event::{self, Event, KeyCode, KeyEventKind, KeyModifiers};
use crossterm::terminal::{
    disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen,
};
use crossterm::{ExecutableCommand, QueueableCommand};
use mydns_core::pool::EntryStats;
use ratatui::backend::CrosstermBackend;
use ratatui::layout::{Constraint, Direction, Layout};
use ratatui::widgets::{Block, Borders, Paragraph};
use ratatui::Terminal;

/// Commands from the UI event loop to the core thread.
pub enum Cmd {
    Start,
    Stop,
    Quit,
}

/// Shared UI snapshot, written by the core thread.
#[derive(Default)]
pub struct UiState {
    pub running: bool,
    pub iface: Option<u32>,
    pub stats: Vec<EntryStats>,
    /// Set when a Stop/Quit restore failed; main reports it after the
    /// terminal is restored and exits nonzero (never silent).
    pub final_restore_error: Option<String>,
}

pub type SharedUi = Arc<Mutex<UiState>>;

/// Ring buffer of recent log lines (core sink + shell events).
pub type LogRing = Arc<Mutex<VecDeque<String>>>;

const LOG_CAP: usize = 200;

pub fn new_log_ring() -> LogRing {
    Arc::new(Mutex::new(VecDeque::new()))
}

pub fn push_log(ring: &LogRing, line: String) {
    let mut q = ring.lock().unwrap();
    q.push_back(line);
    while q.len() > LOG_CAP {
        q.pop_front();
    }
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

fn draw(f: &mut ratatui::Frame, bind: &str, st: &UiState, ring: &LogRing) {
    let up_lines = upstream_lines(&st.stats);
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(1),
            Constraint::Length(up_lines.len() as u16 + 2),
            Constraint::Min(3),
            Constraint::Length(1),
        ])
        .split(f.area());

    let iface = st.iface.map(|i| i.to_string()).unwrap_or_else(|| "?".into());
    let state = if st.running { "RUNNING" } else { "STOPPED" };
    f.render_widget(
        Paragraph::new(format!("MyDns | {bind} | iface {iface} | {state}")),
        chunks[0],
    );

    let up = Paragraph::new(up_lines.join("\n"))
        .block(Block::default().title("Upstreams").borders(Borders::ALL));
    f.render_widget(up, chunks[1]);

    let inner_h = chunks[2].height.saturating_sub(2) as usize;
    let tail: Vec<String> = {
        let q = ring.lock().unwrap();
        let skip = q.len().saturating_sub(inner_h.max(1));
        q.iter().skip(skip).cloned().collect()
    };
    let log = Paragraph::new(tail.join("\n"))
        .block(Block::default().title("Log").borders(Borders::ALL));
    f.render_widget(log, chunks[2]);

    f.render_widget(Paragraph::new("[S] start/stop   [Q] quit"), chunks[3]);
}

/// Restore-on-drop so a panic (or early `?`) never leaves the
/// terminal in raw/alternate mode.
struct TermGuard;
impl Drop for TermGuard {
    fn drop(&mut self) {
        let mut so = stdout();
        let _ = so.execute(LeaveAlternateScreen);
        let _ = so.queue(crossterm::cursor::Show); let _ = std::io::Write::flush(&mut so);
        let _ = disable_raw_mode();
    }
}

/// Enter alternate screen, run the event loop until Q/Ctrl-C (or an
/// event-stream error, e.g. stdin is not a console), restore terminal.
pub fn run(
    bind: String,
    tx: mpsc::Sender<Cmd>,
    ui: SharedUi,
    ring: LogRing,
) -> Result<(), String> {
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

    loop {
        {
            let st = ui.lock().unwrap();
            terminal
                .draw(|f| draw(f, &bind, &st, &ring))
                .map_err(|e| format!("draw: {e}"))?;
        }
        match event::poll(Duration::from_millis(250)) {
            Ok(true) => match event::read() {
                Ok(Event::Key(k)) if k.kind == KeyEventKind::Press => {
                    let ctrl_c = k.code == KeyCode::Char('c')
                        && k.modifiers.contains(KeyModifiers::CONTROL);
                    match k.code {
                        KeyCode::Char('s') | KeyCode::Char('S') => {
                            let running = ui.lock().unwrap().running;
                            let _ = tx.send(if running {
                                Cmd::Stop
                            } else {
                                Cmd::Start
                            });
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
}
