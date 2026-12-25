//! The configured pinentry program (`pinentry-protocol.md`): checked before every start, started
//! with the program and its arguments as `argv` and the environment unchanged, and spoken to over
//! its pipes. The only place `tyr` starts a child process (`TM-LEAK-5`, `TM-ACTOR-8`).

mod assuan;
mod check;

use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use crate::{Code, Password};
use crate::{CredentialPrompt, PromptError};
use crate::{ItemSecretError, ItemSecretInput, Typed};

use crate::line::{Line, item_secret_error};
use assuan::Dialogue;
pub use assuan::{Options, Question};

/// How long a child that was said `BYE` may take to leave before it is killed.
const EXIT_GRACE: Duration = Duration::from_secs(2);

/// Kills and waits for the child on every path out, so none is left behind.
struct Guard(Child);

impl Guard {
    /// Wait up to `grace` for the child to exit by itself.
    fn leave(&mut self, grace: Duration) {
        let start = Instant::now();
        while start.elapsed() < grace {
            if !matches!(self.0.try_wait(), Ok(None)) {
                return;
            }
            std::thread::sleep(Duration::from_millis(2));
        }
    }
}

impl Drop for Guard {
    fn drop(&mut self) {
        // The child may have exited already; either way it is reaped here.
        // arch-lint: allow(no-silent-result-drop)
        self.0.kill().ok();
        // arch-lint: allow(no-silent-result-drop)
        self.0.wait().ok();
    }
}

/// A pinentry program, asked one question per process.
#[derive(Debug, Clone)]
pub struct Pinentry {
    program: PathBuf,
    args: Vec<String>,
    options: Options,
    error: Option<String>,
    profile: String,
}

impl Pinentry {
    /// A pinentry at the absolute path `program` with the fixed `args`. `options` carry the
    /// terminal and the locale of the caller, sent as `OPTION` lines.
    #[must_use]
    pub fn new(program: PathBuf, args: Vec<String>, options: Options) -> Self {
        Self {
            program,
            args,
            options,
            error: None,
            profile: crate::DEFAULT_PROFILE.to_owned(),
        }
    }

    /// Name `profile` in the questions for the credentials of the account.
    #[must_use]
    pub fn of_profile(mut self, profile: &str) -> Self {
        profile.clone_into(&mut self.profile);
        self
    }

    /// The `OPTION` values the environment gives: `TERM`, and the locale in the order of
    /// `LC_ALL`, the category, `LANG`. `terminal` is the terminal name when one can be opened.
    #[must_use]
    pub fn options_from_env(terminal: Option<&str>) -> Options {
        // Unset, or not Unicode: no value.
        // arch-lint: allow(no-silent-result-drop)
        let var = |name: &str| std::env::var(name).ok().filter(|v| !v.is_empty());
        let locale = |category: &str| {
            var("LC_ALL")
                .or_else(|| var(category))
                .or_else(|| var("LANG"))
        };
        Options {
            ttyname: terminal.map(str::to_owned),
            ttytype: var("TERM"),
            lc_ctype: locale("LC_CTYPE"),
            lc_messages: locale("LC_MESSAGES"),
        }
    }

    /// Ask again after a wrong master password: the next dialog carries `Wrong master password
    /// (attempt N of TOTAL)`.
    pub fn retry(&mut self, attempt: u32, total: u32) {
        self.error = Some(format!(
            "Wrong master password (attempt {attempt} of {total})"
        ));
    }

    fn ask(&mut self, question: Question) -> Result<Line, PromptError> {
        // Only the master password carries a retry note, and only once.
        let error = match question {
            Question::MasterPassword => self.error.take(),
            Question::TotpCode
            | Question::ItemPassword
            | Question::ItemTotp
            | Question::ItemNotes => None,
        };
        let program = check::resolve(&self.program)?;
        let mut child = Command::new(&program)
            .args(&self.args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .map(Guard)
            .map_err(|error| {
                tracing::debug!(kind = ?error.kind(), "cannot start the pinentry program");
                PromptError::PinentryFailed
            })?;
        let (Some(stdin), Some(stdout)) = (child.0.stdin.take(), child.0.stdout.take()) else {
            return Err(PromptError::PinentryFailed);
        };
        let result = Dialogue::new(stdout, stdin)
            .of_profile(&self.profile)
            .ask(question, &self.options, error.as_deref())
            .inspect_err(|error| tracing::debug!(%error, "the pinentry dialogue failed"));
        // The pipes are closed with the dialogue. After an answer the child is given a moment to
        // leave on its own (`BYE`); the guard kills and reaps it on every path.
        if result.is_ok() {
            child.leave(EXIT_GRACE);
        }
        drop(child);
        result
    }
}

impl CredentialPrompt for Pinentry {
    /// The email is never asked through pinentry.
    fn email(&mut self) -> Result<String, PromptError> {
        Err(PromptError::Unavailable)
    }

    fn master_password(&mut self) -> Result<Password, PromptError> {
        self.ask(Question::MasterPassword).map(Line::into_password)
    }

    fn totp_code(&mut self) -> Result<Code, PromptError> {
        self.ask(Question::TotpCode)?.into_code()
    }
}

impl ItemSecretInput for Pinentry {
    fn password(&mut self) -> Result<Typed, ItemSecretError> {
        self.ask(Question::ItemPassword)
            .map(Line::into_typed)
            .map_err(item_secret_error)
    }

    fn totp_secret(&mut self) -> Result<Typed, ItemSecretError> {
        self.ask(Question::ItemTotp)
            .map(Line::into_typed)
            .map_err(item_secret_error)
    }

    fn notes(&mut self) -> Result<Typed, ItemSecretError> {
        self.ask(Question::ItemNotes)
            .map(Line::into_typed)
            .map_err(item_secret_error)
    }
}
