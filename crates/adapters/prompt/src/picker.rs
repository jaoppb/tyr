//! The item picker of `item get` and `item totp` (`cli-surface.md` section 6.1): a menu on the
//! controlling terminal, moved with the arrows.
//!
//! The rows are PRIVATE (`TM-LEAK-2`). They are written to the terminal only, never to stdout or
//! stderr, with every control character as `?`, and the menu is erased when it closes.

use std::fs::File;
use std::io::{self, Read, Write};

use rustix::termios::{
    LocalModes, OptionalActions, SpecialCodeIndex, Termios, tcgetattr, tcgetwinsize, tcsetattr,
};
use tyr_identity::PromptError;

use crate::Terminal;

/// The most rows shown at once; the others are reached by scrolling.
const WINDOW: usize = 10;
const DEFAULT_COLUMNS: usize = 80;
const DEFAULT_LINES: usize = 24;

const ESC: u8 = 0x1b;
const CTRL_C: u8 = 0x03;
const CTRL_BACKSLASH: u8 = 0x1c;

/// Hide the cursor and do not wrap, so that one row is one line whatever its width.
const ENTER: &str = "\x1b[?25l\x1b[?7l";
const LEAVE: &str = "\x1b[?7h\x1b[?25h";

enum Key {
    Up,
    Down,
    Choose,
    Cancel,
    Other,
}

/// Erases the menu and restores the terminal on every path out.
struct Menu<'a> {
    terminal: &'a File,
    saved: Termios,
    /// The lines on the screen.
    drawn: usize,
}

impl Menu<'_> {
    fn draw(&mut self, rows: &[String], current: usize, top: usize) -> io::Result<()> {
        let (lines, columns) = size(self.terminal);
        let height = window(lines);
        let mut text = self.erase_sequence();
        let header = format!(
            "Select an item (arrows, Enter; Esc cancels) [{}/{}]",
            current + 1,
            rows.len()
        );
        push_line(&mut text, "", &header, columns);
        for (index, row) in rows.iter().enumerate().skip(top).take(height) {
            let marker = if index == current { "> " } else { "  " };
            push_line(&mut text, marker, row, columns);
        }
        self.drawn = 1 + rows.len().min(height);
        self.terminal.write_all(text.as_bytes())?;
        self.terminal.flush()
    }

    fn erase_sequence(&self) -> String {
        if self.drawn == 0 {
            String::new()
        } else {
            format!("\x1b[{}A\r\x1b[J", self.drawn)
        }
    }
}

impl Drop for Menu<'_> {
    fn drop(&mut self) {
        let text = format!("{}{LEAVE}", self.erase_sequence());
        // Nothing more can be done when the terminal itself is gone.
        // arch-lint: allow(no-silent-result-drop)
        (&*self.terminal).write_all(text.as_bytes()).ok();
        // arch-lint: allow(no-silent-result-drop)
        tcsetattr(self.terminal, OptionalActions::Drain, &self.saved).ok();
    }
}

fn push_line(text: &mut String, marker: &str, row: &str, columns: usize) {
    text.push_str(marker);
    let room = columns.saturating_sub(marker.len() + 1);
    text.extend(
        row.chars()
            .map(|c| if c.is_control() { '?' } else { c })
            .take(room),
    );
    text.push_str("\r\n");
}

/// The lines and columns of the terminal.
fn size(terminal: &File) -> (usize, usize) {
    // A terminal that does not say, or says zero, has the classic size.
    // arch-lint: allow(no-silent-result-drop)
    let size = tcgetwinsize(terminal).ok();
    let or = |value: Option<u16>, default: usize| match value {
        Some(value) if value > 0 => usize::from(value),
        _ => default,
    };
    (
        or(size.map(|s| s.ws_row), DEFAULT_LINES),
        or(size.map(|s| s.ws_col), DEFAULT_COLUMNS),
    )
}

/// The rows that fit under the header on a terminal of `lines` lines.
fn window(lines: usize) -> usize {
    lines.saturating_sub(2).clamp(1, WINDOW)
}

/// One byte, or none when nothing came within the terminal's timeout.
fn byte(mut terminal: &File) -> Result<Option<u8>, PromptError> {
    let mut byte = [0_u8; 1];
    loop {
        match terminal.read(&mut byte) {
            Ok(0) => return Ok(None),
            Ok(_) => return Ok(Some(byte[0])),
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            // Including `EIO`: the terminal hung up.
            Err(_) => return Err(PromptError::Unavailable),
        }
    }
}

/// What follows an `ESC`: nothing (the key itself), or the sequence of another key.
fn escape(terminal: &File, raw: &Termios) -> Result<Key, PromptError> {
    let mut timed = raw.clone();
    timed.special_codes[SpecialCodeIndex::VMIN] = 0;
    timed.special_codes[SpecialCodeIndex::VTIME] = 1;
    tcsetattr(terminal, OptionalActions::Now, &timed).map_err(|_| PromptError::Failed)?;
    let key = match byte(terminal)? {
        None => Key::Cancel,
        Some(b'[' | b'O') => loop {
            match byte(terminal)? {
                Some(b'A') => break Key::Up,
                Some(b'B') => break Key::Down,
                // A parameter of a longer sequence.
                Some(0x20..=0x3f) => {}
                _ => break Key::Other,
            }
        },
        Some(_) => Key::Other,
    };
    tcsetattr(terminal, OptionalActions::Now, raw).map_err(|_| PromptError::Failed)?;
    Ok(key)
}

fn key(terminal: &File, raw: &Termios) -> Result<Key, PromptError> {
    // With `VMIN` 1 a read of nothing is a hang-up.
    Ok(match byte(terminal)?.ok_or(PromptError::Unavailable)? {
        ESC => escape(terminal, raw)?,
        b'\r' | b'\n' => Key::Choose,
        b'k' => Key::Up,
        b'j' => Key::Down,
        b'q' | CTRL_C | CTRL_BACKSLASH => Key::Cancel,
        _ => Key::Other,
    })
}

impl Terminal {
    /// Show `rows` and return the index of the one the person chooses. Up and Down (or `k` and
    /// `j`) move, Enter chooses, Esc, `q`, Ctrl-C and Ctrl-\ cancel. Input typed before the
    /// menu appeared is discarded, so that it cannot choose.
    ///
    /// # Errors
    ///
    /// [`PromptError::Cancelled`]; [`PromptError::Unavailable`] when the terminal cannot be
    /// opened or hangs up; [`PromptError::Failed`] for no rows or a failing terminal.
    pub fn pick(&self, rows: &[String]) -> Result<usize, PromptError> {
        if rows.is_empty() {
            return Err(PromptError::Failed);
        }
        let mut terminal = self.open().map_err(|_| PromptError::Unavailable)?;
        let saved = tcgetattr(&terminal).map_err(|_| PromptError::Unavailable)?;
        let mut raw = saved.clone();
        // Signals off: a typed Ctrl-C is read as data, so the terminal is always restored.
        raw.local_modes
            .remove(LocalModes::ICANON | LocalModes::ECHO | LocalModes::ISIG | LocalModes::IEXTEN);
        raw.special_codes[SpecialCodeIndex::VMIN] = 1;
        raw.special_codes[SpecialCodeIndex::VTIME] = 0;
        terminal
            .write_all(ENTER.as_bytes())
            .map_err(|_| PromptError::Unavailable)?;
        let mut menu = Menu {
            terminal: &terminal,
            saved,
            drawn: 0,
        };
        tcsetattr(&terminal, OptionalActions::Flush, &raw).map_err(|_| PromptError::Failed)?;
        let (mut current, mut top) = (0, 0);
        loop {
            menu.draw(rows, current, top)
                .map_err(|_| PromptError::Unavailable)?;
            match key(&terminal, &raw)? {
                Key::Up => current = current.saturating_sub(1),
                Key::Down => current = (current + 1).min(rows.len() - 1),
                Key::Choose => return Ok(current),
                Key::Cancel => return Err(PromptError::Cancelled),
                Key::Other => {}
            }
            let height = window(size(&terminal).0);
            top = top.clamp(current.saturating_sub(height - 1), current);
        }
    }
}
