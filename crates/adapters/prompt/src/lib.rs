//! Asking for credentials and for the secrets of an item: the configured pinentry, the terminal,
//! standard input and nothing (`cli-surface.md` section 5).
//!
//! Prompt text goes to the terminal, never to stdout or stderr, so `tyr item get x --field
//! password | cmd` can still prompt. Secrets are read into zeroizing buffers of fixed capacity
//! that never reallocate (`TM-MEM-12`); no flag and no environment variable carries one
//! (`TM-LEAK-4`). The only child process is the configured pinentry, in the `pinentry` module
//! (`TM-LEAK-5`, `TM-ACTOR-8`). No error carries what was typed.

mod api;
mod line;
mod picker;
mod pinentry;
mod stdin;
mod terminal;

pub use api::{
    Code, CredentialPrompt, ItemSecretError, ItemSecretInput, Password, PromptError, Typed,
};
pub use pinentry::{Options as PinentryOptions, Pinentry};
pub use stdin::{Fd0, NoPrompt, Stdin};
pub use terminal::Terminal;

/// The profile the prompts name when none is given.
const DEFAULT_PROFILE: &str = "default";

/// The longest line accepted, in bytes. A longer one is [`PromptError::TooLong`].
pub const MAX_LINE: usize = 1024;

/// The most bytes of notes read from standard input: the largest plaintext whose type 2
/// cipherstring fits the server's 10,000 characters (`bitwarden-contracts.md` section 21.2).
pub const MAX_NOTES: usize = 7439;
