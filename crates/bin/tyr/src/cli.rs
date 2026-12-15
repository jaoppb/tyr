//! The command line: clap's definition and the dispatch to the commands.

use std::ffi::OsString;
use std::io::{IsTerminal, Write};

use clap::{Args, CommandFactory, FromArgMatches, Parser, Subcommand};

use crate::auth::{auth_logout, auth_status};
use crate::error::{CliError, report};
use crate::globals::{Globals, color_enabled};
use crate::status::vault_status;
use crate::usage;

/// An unofficial Bitwarden CLI.
#[derive(Debug, Parser)]
#[command(name = "tyr", version)]
struct Cli {
    /// Print one JSON document on stdout, or one JSON error document on stderr.
    #[arg(long, global = true)]
    json: bool,
    /// Never prompt. Accepted now, used by commands that prompt.
    #[arg(long, global = true)]
    no_prompt: bool,
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// The account and its session.
    Auth(AuthArgs),
    /// Lock state and agent status.
    Vault(VaultArgs),
}

#[derive(Debug, Args)]
struct AuthArgs {
    #[command(subcommand)]
    command: AuthCommand,
}

#[derive(Debug, Subcommand)]
enum AuthCommand {
    /// Lock, then delete the session; the account is kept.
    Logout,
    /// Show whether an account is logged in.
    Status,
}

#[derive(Debug, Args)]
struct VaultArgs {
    #[command(subcommand)]
    command: VaultCommand,
}

#[derive(Debug, Subcommand)]
enum VaultCommand {
    /// Report whether the agent is reachable and locked.
    Status,
}

/// Run `tyr` with `args` (the first is the program name), writing on `stdout` and `stderr`.
/// `json` is the pre-scanned `--json` ([`crate::globals::scan_json`]). Returns the exit code.
pub fn run(
    args: impl IntoIterator<Item = OsString>,
    json: bool,
    stdout: &mut impl Write,
    stderr: &mut impl Write,
) -> u8 {
    let matches = match Cli::command().try_get_matches_from(args) {
        Ok(matches) => matches,
        Err(error) if usage::is_display(error.kind()) => {
            // Help and version are plain text on stdout, exit 0.
            // arch-lint: allow(no-silent-result-drop)
            write!(stdout, "{error}").ok();
            return 0;
        }
        Err(error) => return report(&usage::from_kind(error.kind()), json, stderr),
    };
    let cli = match Cli::from_arg_matches(&matches) {
        Ok(cli) => cli,
        Err(error) => return report(&usage::from_kind(error.kind()), json, stderr),
    };
    let globals = Globals {
        json: cli.json,
        no_prompt: cli.no_prompt,
        color: color_enabled(
            std::io::stdout().is_terminal(),
            std::env::var_os("NO_COLOR").as_deref(),
        ),
    };
    let result: Result<(), CliError> = match cli.command {
        Command::Auth(AuthArgs {
            command: AuthCommand::Logout,
        }) => auth_logout(globals, stdout, stderr),
        Command::Auth(AuthArgs {
            command: AuthCommand::Status,
        }) => auth_status(globals, stdout),
        Command::Vault(VaultArgs {
            command: VaultCommand::Status,
        }) => vault_status(globals, stdout, stderr),
    };
    match result {
        Ok(()) => 0,
        Err(error) => report(&error, globals.json, stderr),
    }
}
