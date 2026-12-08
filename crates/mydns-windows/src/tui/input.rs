//! Text input for Add DNS: cursor/selection editing, clipboard paste,
//! and the visible-window mapping used by `render::draw`.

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
        let start_idx = self
            .text
            .char_indices()
            .nth(start)
            .map(|(i, _)| i)
            .unwrap_or(self.text.len());
        let end_idx = self
            .text
            .char_indices()
            .nth(end)
            .map(|(i, _)| i)
            .unwrap_or(self.text.len());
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
        let start_idx = self
            .text
            .char_indices()
            .nth(i)
            .map(|(x, _)| x)
            .unwrap_or(self.text.len());
        let end_idx = self.byte_index();
        self.text.replace_range(start_idx..end_idx, "");
        self.cursor = i;
        self.error = None;
    }
}

#[cfg(windows)]
pub(super) fn clipboard_text() -> Option<String> {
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
pub(super) fn clipboard_text() -> Option<String> {
    None
}

pub(super) fn input_window(text: &str, cursor: usize, max_cols: usize) -> (String, usize) {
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

/// Map the full-text selection onto the visible input window.
/// `input_window` scrolls around the caret (which sits at selection
/// `end` after Ctrl+A), so derive the window start the same way and
/// intersect — no duplicate scrolling logic.
pub(super) fn window_selection(vis_text: &str, mode: &InputMode) -> Option<(usize, usize)> {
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

#[cfg(test)]
mod tests {
    use super::*;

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
    fn input_window_scrolls_long_urls_with_cursor() {
        let long = "https://dns.adguard-dns.com/dns-query?sni=dns.adguard-dns.com";
        let (vis, cur) = input_window(long, long.chars().count(), 24);
        assert_eq!(vis.chars().count(), 24);
        assert!(vis.starts_with('‹'));
        assert_eq!(cur, 24);
    }
}
