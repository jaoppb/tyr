//! Where the credentials come from, shared by `auth login` and `vault unlock`.

use std::io::IsTerminal;

use tyr_identity::{CredentialPrompt, PromptError};
use tyr_identity_domain::{MasterPassword, TotpCode};
use tyr_prompt::{Fd0, NoPrompt, Pinentry, Stdin, Terminal};
use tyr_vault::{ItemSecretError, ItemSecretInput};
use tyr_vault_domain::Plaintext;

use crate::globals::{Globals, prompt_possible};
use crate::preflight::UnlockPrompt;

/// The attempts at the master password at unlock (`cli-surface.md` section 5).
const UNLOCK_ATTEMPTS: u32 = 3;

/// Where the credentials come from, chosen once (`cli-surface.md` section 5).
pub enum Prompter {
    Stdin(Stdin<Fd0>),
    /// The terminal; `retry` is whether a wrong password is asked again.
    Terminal {
        terminal: Terminal,
        retry: bool,
    },
    /// The configured pinentry for the secrets; the terminal, when there is one, for the email.
    Pinentry {
        pinentry: Pinentry,
        terminal: Terminal,
    },
    None(NoPrompt),
}

impl Prompter {
    pub fn choose(globals: Globals, password_stdin: bool) -> Self {
        if password_stdin {
            return Self::Stdin(Stdin::fd0());
        }
        let terminal = Terminal::new();
        let can_open = terminal.can_open();
        if !prompt_possible(globals.no_prompt, globals.pinentry.is_some(), can_open) {
            return Self::None(NoPrompt);
        }
        if let Some(settings) = globals.pinentry {
            let name = can_open.then_some("/dev/tty");
            return Self::Pinentry {
                pinentry: Pinentry::new(
                    settings.program.clone(),
                    settings.args.clone(),
                    Pinentry::options_from_env(name),
                ),
                terminal,
            };
        }
        // A pipe on stdin means a script: one attempt, as in `v0.1.0`.
        let retry = std::io::stdin().is_terminal();
        Self::Terminal { terminal, retry }
    }

    /// Whether a prompt can be shown: not when the input is [`NoPrompt`].
    pub const fn can_prompt(&self) -> bool {
        !matches!(self, Self::None(_))
    }
}

impl UnlockPrompt for Prompter {
    fn attempts(&self) -> u32 {
        match self {
            Self::Pinentry { .. } | Self::Terminal { retry: true, .. } => UNLOCK_ATTEMPTS,
            Self::Stdin(_) | Self::Terminal { .. } | Self::None(_) => 1,
        }
    }

    fn wrong_password(&mut self, attempt: u32, total: u32) {
        match self {
            Self::Pinentry { pinentry, .. } => pinentry.retry(attempt, total),
            Self::Terminal { terminal, .. } => terminal.note_wrong_password(),
            Self::Stdin(_) | Self::None(_) => {}
        }
    }
}

impl CredentialPrompt for Prompter {
    fn email(&mut self) -> Result<String, PromptError> {
        match self {
            Self::Stdin(prompt) => prompt.email(),
            Self::Terminal { terminal, .. } | Self::Pinentry { terminal, .. } => terminal.email(),
            Self::None(prompt) => prompt.email(),
        }
    }

    fn master_password(&mut self) -> Result<MasterPassword, PromptError> {
        match self {
            Self::Stdin(prompt) => prompt.master_password(),
            Self::Terminal { terminal, .. } => terminal.master_password(),
            Self::Pinentry { pinentry, .. } => pinentry.master_password(),
            Self::None(prompt) => prompt.master_password(),
        }
    }

    fn totp_code(&mut self) -> Result<TotpCode, PromptError> {
        match self {
            Self::Stdin(prompt) => prompt.totp_code(),
            Self::Terminal { terminal, .. } => terminal.totp_code(),
            Self::Pinentry { pinentry, .. } => pinentry.totp_code(),
            Self::None(prompt) => prompt.totp_code(),
        }
    }
}

impl ItemSecretInput for Prompter {
    fn password(&mut self) -> Result<Plaintext, ItemSecretError> {
        match self {
            Self::Stdin(prompt) => prompt.password(),
            Self::Terminal { terminal, .. } => terminal.password(),
            Self::Pinentry { pinentry, .. } => pinentry.password(),
            Self::None(prompt) => prompt.password(),
        }
    }

    fn totp_secret(&mut self) -> Result<Plaintext, ItemSecretError> {
        match self {
            Self::Stdin(prompt) => prompt.totp_secret(),
            Self::Terminal { terminal, .. } => terminal.totp_secret(),
            Self::Pinentry { pinentry, .. } => pinentry.totp_secret(),
            Self::None(prompt) => prompt.totp_secret(),
        }
    }

    fn notes(&mut self) -> Result<Plaintext, ItemSecretError> {
        match self {
            Self::Stdin(prompt) => prompt.notes(),
            Self::Terminal { terminal, .. } => terminal.notes(),
            Self::Pinentry { pinentry, .. } => pinentry.notes(),
            Self::None(prompt) => prompt.notes(),
        }
    }
}
