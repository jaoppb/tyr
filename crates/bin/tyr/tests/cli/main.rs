//! Integration tests of the `tyr` binary and of the error contract.
//!
//! One test target, one module per area; a later issue adds one file and one `mod` line. The
//! shared helpers are in [`harness`]. A `--json` contract test runs the real binary (or, for an
//! error code no command can reach yet, the same report function the binary calls) and checks
//! the output with [`harness::assert_valid`] against a `$defs` entry of
//! `docs/architecture/cli-output.schema.json`.

mod agent;
mod auth_login;
mod auth_logout;
mod auth_status;
mod concurrency;
mod config;
mod errors;
mod folder_create;
mod folder_list;
mod folder_rename_delete;
mod generate;
mod globals;
mod hardening;
mod harness;
mod item_blob;
mod item_create;
mod item_delete;
mod item_edit;
mod item_get;
mod item_list;
mod item_repair;
mod item_totp;
mod item_uri;
mod leak;
mod no_agent;
mod password_generate;
#[cfg(target_os = "linux")]
mod picker;
mod pinentry;
mod preflight;
mod profiles;
mod state_errors;
#[cfg(target_os = "linux")]
mod terminal;
mod vault_lock;
mod vault_status;
mod vault_sync;
mod vault_unlock;
