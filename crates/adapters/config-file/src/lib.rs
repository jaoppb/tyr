//! `tyr-config-file`: the configuration file as both binaries need it (`cli-surface.md` section
//! 13, `crate-layout.md` section 4).
//!
//! [`agent`] is the `agent` table and the one call that reads the file for `tyr-agent`. [`file`]
//! is the path rule, the checked read and the parsed document, for `tyr-config`. The agent-side
//! sources use the first only (the `agent-table-only` rule of `arch-lint.toml`): the `cli` and
//! `pinentry` keys, which name a program, never reach the process that holds the user key.

pub mod agent;
pub mod file;
