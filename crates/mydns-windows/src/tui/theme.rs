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
