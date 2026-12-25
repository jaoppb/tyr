//! The controlling terminal: prompt text on the terminal, echo off, one attempt.

use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::PathBuf;

use crate::{Code, Password};
use crate::{CredentialPrompt, PromptError};
use crate::{ItemSecretError, ItemSecretInput, Typed};
use rustix::io::Errno;
use rustix::termios::{
    LocalModes, OptionalActions, QueueSelector, SpecialCodeIndex, Termios, tcflush, tcgetattr,
    tcsetattr,
};

use crate::line::{Line, item_secret_error};

/// The controlling terminal, opened afresh for each prompt.
#[derive(Debug, Clone)]
pub struct Terminal {
    path: PathBuf,
    profile: String,
}

impl Default for Terminal {
    fn default() -> Self {
        Self::new()
    }
}

const CTRL_C: u8 = 0x03;
const CTRL_BACKSLASH: u8 = 0x1c;
const CTRL_Z: u8 = 0x1a;

/// Restores the saved terminal settings on every path out of a prompt.
struct Restore<'a> {
    terminal: &'a File,
    saved: Termios,
}

impl Drop for Restore<'_> {
    fn drop(&mut self) {
        // Nothing more can be done when the terminal itself is gone.
        // arch-lint: allow(no-silent-result-drop)
        tcsetattr(self.terminal, OptionalActions::Drain, &self.saved).ok();
    }
}

impl Terminal {
    /// The process's controlling terminal, `/dev/tty`.
    #[must_use]
    pub fn new() -> Self {
        Self::at("/dev/tty")
    }

    /// A terminal at `path`; tests use a pseudo-terminal.
    #[must_use]
    pub fn at(path: impl Into<PathBuf>) -> Self {
        Self {
            path: path.into(),
            profile: crate::DEFAULT_PROFILE.to_owned(),
        }
    }

    /// Name `profile` in the prompts for the credentials of the account.
    #[must_use]
    pub fn of_profile(mut self, profile: &str) -> Self {
        profile.clone_into(&mut self.profile);
        self
    }

    /// Whether the terminal can be opened: whether a prompt is possible.
    #[must_use]
    pub fn can_open(&self) -> bool {
        self.open().is_ok()
    }

    /// Tell the person, on the terminal, that the master password was wrong before it is asked
    /// again. Best effort: a terminal that is gone fails the next prompt anyway.
    pub fn note_wrong_password(&self) {
        if let Ok(mut terminal) = self.open() {
            // arch-lint: allow(no-silent-result-drop)
            terminal.write_all(b"Wrong master password.\n").ok();
        }
    }

    pub(crate) fn open(&self) -> io::Result<File> {
        OpenOptions::new().read(true).write(true).open(&self.path)
    }

    /// Write `text`, then read one line with the terminal's own line editing. `echo` keeps what
    /// is typed visible (the email); signals stay off, so a typed Ctrl-C or Ctrl-\ is read as
    /// data and cancels (`cli-surface.md` section 5).
    fn ask(&self, text: &str, echo: bool) -> Result<Line, PromptError> {
        let mut terminal = self.open().map_err(|_| PromptError::Unavailable)?;
        let saved = tcgetattr(&terminal).map_err(|_| PromptError::Unavailable)?;
        terminal
            .write_all(text.as_bytes())
            .and_then(|()| terminal.flush())
            .map_err(|_| PromptError::Unavailable)?;
        let mut raw = saved.clone();
        raw.local_modes.remove(LocalModes::ISIG);
        if !echo {
            raw.local_modes.remove(LocalModes::ECHO);
        }
        // Canonical mode stays, so line editing is the terminal's. A typed Ctrl-C or Ctrl-\ also
        // ends the line, so it cancels at once instead of waiting for Enter.
        raw.special_codes[SpecialCodeIndex::VEOL] = CTRL_C;
        raw.special_codes[SpecialCodeIndex::VEOL2] = CTRL_BACKSLASH;
        tcsetattr(&terminal, OptionalActions::Drain, &raw).map_err(|_| PromptError::Failed)?;
        let restore = Restore {
            terminal: &terminal,
            saved,
        };
        let result = read_line(&terminal);
        if result.is_err() {
            // Typed-ahead bytes of an abandoned line must not reach the shell.
            // arch-lint: allow(no-silent-result-drop)
            tcflush(&terminal, QueueSelector::IFlush).ok();
        }
        drop(restore);
        if !echo {
            // The newline of Enter was not echoed.
            // arch-lint: allow(no-silent-result-drop)
            (&terminal).write_all(b"\n").ok();
        }
        result
    }
}

fn read_line(mut terminal: &File) -> Result<Line, PromptError> {
    let mut line = Line::new();
    let mut byte = [0_u8; 1];
    loop {
        match terminal.read(&mut byte) {
            Ok(0) if line.is_empty() => return Err(PromptError::Unavailable),
            Ok(0) => return Ok(line),
            Ok(_) => match byte[0] {
                b'\n' => return Ok(line),
                CTRL_C | CTRL_BACKSLASH => return Err(PromptError::Cancelled),
                CTRL_Z => {}
                other => line.push(other)?,
            },
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            // The terminal hung up: nobody is there to ask.
            Err(error) if error.raw_os_error() == Some(Errno::IO.raw_os_error()) => {
                return Err(PromptError::Unavailable);
            }
            Err(_) => return Err(PromptError::Failed),
        }
    }
}

impl CredentialPrompt for Terminal {
    fn email(&mut self) -> Result<String, PromptError> {
        self.ask("Email: ", true)?.into_email()
    }

    fn master_password(&mut self) -> Result<Password, PromptError> {
        let text = format!("Master password ({}): ", self.profile);
        self.ask(&text, false).map(Line::into_password)
    }

    fn totp_code(&mut self) -> Result<Code, PromptError> {
        let text = format!("Two-factor code ({}): ", self.profile);
        self.ask(&text, false)?.into_code()
    }
}

impl ItemSecretInput for Terminal {
    fn password(&mut self) -> Result<Typed, ItemSecretError> {
        self.ask("Password: ", false)
            .map(Line::into_typed)
            .map_err(item_secret_error)
    }

    fn totp_secret(&mut self) -> Result<Typed, ItemSecretError> {
        self.ask("TOTP secret: ", false)
            .map(Line::into_typed)
            .map_err(item_secret_error)
    }

    fn notes(&mut self) -> Result<Typed, ItemSecretError> {
        self.ask("Notes: ", false)
            .map(Line::into_typed)
            .map_err(item_secret_error)
    }
}
