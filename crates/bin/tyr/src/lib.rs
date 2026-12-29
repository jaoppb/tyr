//! `tyr-cli`: the CLI foundation behind the `tyr` binary.
//!
//! The binary only wires this library together: the global flags, the one error type with its
//! exit codes, the usage-error mapping, the check order of the commands and the logging setup.

pub mod agent;
pub mod auth;
pub mod cli;
pub mod completion;
pub mod config;
pub mod error;
pub mod folder;
pub mod globals;
pub mod item;
pub mod item_create;
pub mod item_delete;
pub mod item_edit;
pub mod item_input;
pub mod item_repair;
pub mod list;
pub mod lock;
pub mod logging;
pub mod man;
pub mod model;
pub mod output;
pub mod panic;
pub mod password;
pub mod preflight;
mod prompter;
pub mod status;
pub mod style;
pub mod usage;
pub mod vault;
mod writes;
