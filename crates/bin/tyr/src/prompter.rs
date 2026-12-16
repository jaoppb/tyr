//! Where the credentials come from, shared by `auth login` and `vault unlock`.

use tyr_identity::{CredentialPrompt, PromptError};
use tyr_identity_domain::{MasterPassword, TotpCode};
use tyr_prompt::{Fd0, NoPrompt, Stdin, Terminal};

use crate::globals::{Globals, prompt_possible};

/// Where the credentials come from, chosen once (`cli-surface.md` section 5).
pub enum Prompter {
    Stdin(Stdin<Fd0>),
    Terminal(Terminal),
    None(NoPrompt),
}

impl Prompter {
    pub fn choose(globals: Globals, password_stdin: bool) -> Self {
        if password_stdin {
            return Self::Stdin(Stdin::fd0());
        }
        let terminal = Terminal::new();
        if prompt_possible(globals.no_prompt, terminal.can_open()) {
            Self::Terminal(terminal)
        } else {
            Self::None(NoPrompt)
        }
    }
}

impl Prompter {
    /// Whether a prompt can be shown: not when the input is [`NoPrompt`].
    pub const fn can_prompt(&self) -> bool {
        !matches!(self, Self::None(_))
    }
}

impl CredentialPrompt for Prompter {
    fn email(&mut self) -> Result<String, PromptError> {
        match self {
            Self::Stdin(prompt) => prompt.email(),
            Self::Terminal(prompt) => prompt.email(),
            Self::None(prompt) => prompt.email(),
        }
    }

    fn master_password(&mut self) -> Result<MasterPassword, PromptError> {
        match self {
            Self::Stdin(prompt) => prompt.master_password(),
            Self::Terminal(prompt) => prompt.master_password(),
            Self::None(prompt) => prompt.master_password(),
        }
    }

    fn totp_code(&mut self) -> Result<TotpCode, PromptError> {
        match self {
            Self::Stdin(prompt) => prompt.totp_code(),
            Self::Terminal(prompt) => prompt.totp_code(),
            Self::None(prompt) => prompt.totp_code(),
        }
    }
}
