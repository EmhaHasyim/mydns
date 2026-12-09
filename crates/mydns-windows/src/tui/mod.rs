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
use mydns_core::upstream::UpstreamCfg;
use ratatui::backend::CrosstermBackend;
use ratatui::Terminal;

pub mod input;
pub mod render;
pub mod rows;
pub mod theme;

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
    /// VPN tunnel currently up (TUN + MASQUE).
    pub vpn: bool,
    /// `masque.conf` was found: Start will bring the VPN up too.
    pub vpn_available: bool,
}

pub type SharedUi = Arc<Mutex<UiState>>;

pub fn lock_ui(ui: &SharedUi) -> std::sync::MutexGuard<'_, UiState> {
    ui.lock().unwrap_or_else(|e| e.into_inner())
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

pub use input::InputMode;
pub use render::log_line_style;
pub use rows::{format_upstream_header, format_upstream_row_with_sni, upstream_rows, UpstreamRow};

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

fn move_selected(ui: &SharedUi, tx: &mpsc::Sender<Cmd>, selected: &mut usize, up: bool) {
    let n = lock_ui(ui).rows.len();
    if n == 0 {
        return;
    }
    let idx = (*selected).min(n - 1);
    if up && idx > 0 {
        let _ = tx.send(Cmd::MoveUp(idx));
        *selected = idx - 1;
    } else if !up && idx + 1 < n {
        let _ = tx.send(Cmd::MoveDown(idx));
        *selected = idx + 1;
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

    let mut view = render::ViewState::default();
    loop {
        {
            let st = lock_ui(&ui);
            terminal
                .draw(|f| render::draw(f, &bind, &st, &ring, &mut view))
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
                                            let st = lock_ui(&ui);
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
                            KeyCode::Char(c)
                                if !ctrl_c && !ctrl_v && !ctrl_a && !ctrl_u && !ctrl_w =>
                            {
                                mode.insert(c)
                            }
                            _ if ctrl_a => mode.select_all(),
                            _ if ctrl_u => mode.clear_line(),
                            _ if ctrl_w => mode.delete_word_back(),
                            _ if ctrl_v => {
                                if let Some(text) = input::clipboard_text() {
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
                                let st = lock_ui(&ui);
                                (st.running, st.starting)
                            };
                            if !starting {
                                let _ = tx.send(if running { Cmd::Stop } else { Cmd::Start });
                            }
                        }
                        KeyCode::Char('a') | KeyCode::Char('A') => {
                            view.input = Some(crate::tui::input::InputMode::new());
                        }
                        KeyCode::Delete => {
                            let n = lock_ui(&ui).rows.len();
                            if n > 0 {
                                if view.confirm_delete {
                                    view.confirm_delete = false;
                                    let _ = tx.send(Cmd::Remove(view.selected.min(n - 1)));
                                } else {
                                    view.confirm_delete = true;
                                }
                            }
                        }
                        KeyCode::Char('[') => move_selected(&ui, &tx, &mut view.selected, true),
                        KeyCode::Char(']') => move_selected(&ui, &tx, &mut view.selected, false),
                        KeyCode::Up if shift => move_selected(&ui, &tx, &mut view.selected, true),
                        KeyCode::Down if shift => {
                            move_selected(&ui, &tx, &mut view.selected, false)
                        }
                        KeyCode::Up => view.selected = view.selected.saturating_sub(1),
                        KeyCode::Down => {
                            let n = lock_ui(&ui).rows.len();
                            if n > 0 {
                                view.selected = (view.selected + 1).min(n - 1);
                            }
                        }
                        KeyCode::PageUp => view.log_scroll = view.log_scroll.saturating_add(5),
                        KeyCode::PageDown => view.log_scroll = view.log_scroll.saturating_sub(5),
                        KeyCode::End => view.log_scroll = 0,
                        KeyCode::Esc => {
                            lock_ui(&ui).last_error = None;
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
