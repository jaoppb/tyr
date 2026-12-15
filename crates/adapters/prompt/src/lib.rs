//! Asking for credentials: the terminal, standard input and nothing (`cli-surface.md` section 5).
//!
//! Prompt text goes to the terminal, never to stdout or stderr, so `tyr item get x --field
//! password | cmd` can still prompt. Secrets are read into zeroizing buffers of fixed capacity
//! that never reallocate (`TM-MEM-12`); no flag and no environment variable carries one
//! (`TM-LEAK-4`), and no child process is started (`TM-LEAK-5`). No error carries what was typed.

mod line;
mod stdin;
mod terminal;

pub use stdin::{Fd0, NoPrompt, Stdin};
pub use terminal::Terminal;

/// The longest line accepted, in bytes. A longer one is [`tyr_identity::PromptError::TooLong`].
pub const MAX_LINE: usize = 1024;
