//! The command line: clap's definition and the dispatch to the commands.

use std::ffi::OsString;
use std::io::{IsTerminal, Write};
use std::path::PathBuf;

use clap::{Args, CommandFactory, FromArgMatches, Parser, Subcommand};

use crate::auth::{LoginOptions, auth_login, auth_logout, auth_status};
use crate::error::{CliError, report};
use crate::globals::{Globals, color_enabled};
use crate::list::{ItemListOptions, folder_list, item_list};
use crate::lock::{vault_lock, vault_unlock};
use crate::status::vault_status;
use crate::usage;
use crate::vault::vault_sync;

/// An unofficial Bitwarden CLI.
#[derive(Debug, Parser)]
#[command(name = "tyr", version)]
struct Cli {
    /// Print one JSON document on stdout, or one JSON error document on stderr.
    #[arg(long, global = true)]
    json: bool,
    /// Never prompt: a read command on a locked vault fails instead of asking for the master password.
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
    /// The login items of the cache.
    Item(ItemArgs),
    /// The folders of the cache.
    Folder(FolderArgs),
}

#[derive(Debug, Args)]
struct ItemArgs {
    #[command(subcommand)]
    command: ItemCommand,
}

#[derive(Debug, Subcommand)]
enum ItemCommand {
    /// List the login items: ID, name, username and folder.
    List(ItemListArgs),
}

#[derive(Args)]
struct ItemListArgs {
    /// Keep the items in the folder with this ID or name (case-insensitive).
    #[arg(long, value_name = "NAME or ID")]
    folder: Option<String>,
    /// Keep the items with this name (case-insensitive).
    #[arg(long, value_name = "NAME")]
    name: Option<String>,
}

// The values are PRIVATE (`TM-LEAK-2`): `Debug` prints none.
impl std::fmt::Debug for ItemListArgs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ItemListArgs(..)")
    }
}

#[derive(Debug, Args)]
struct FolderArgs {
    #[command(subcommand)]
    command: FolderCommand,
}

#[derive(Debug, Subcommand)]
enum FolderCommand {
    /// List the folders: ID and name.
    List,
}

#[derive(Debug, Args)]
struct AuthArgs {
    #[command(subcommand)]
    command: AuthCommand,
}

#[derive(Debug, Subcommand)]
enum AuthCommand {
    /// Log in and unlock.
    Login(LoginArgs),
    /// Lock, then delete the session; the account is kept.
    Logout,
    /// Show whether an account is logged in.
    Status,
}

#[derive(Args)]
struct LoginArgs {
    /// The server, `https://...` (`http://` only for localhost). Required on the first login.
    #[arg(long, value_name = "URL")]
    server: Option<String>,
    /// The account's email address. Asked for when it is not stored and not given.
    #[arg(long, value_name = "ADDR")]
    email: Option<String>,
    /// A PEM file of extra certificates to trust, for a server behind a private CA.
    #[arg(long, value_name = "PATH")]
    ca_file: Option<PathBuf>,
    /// Read the master password from line 1 of stdin and the two-factor code from line 2.
    #[arg(long)]
    password_stdin: bool,
}

// The email is PRIVATE (`TM-LEAK-2`): its `Debug` prints no content.
impl std::fmt::Debug for LoginArgs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("LoginArgs(..)")
    }
}

#[derive(Debug, Args)]
struct VaultArgs {
    #[command(subcommand)]
    command: VaultCommand,
}

#[derive(Debug, Subcommand)]
enum VaultCommand {
    /// Report whether the agent is reachable and locked, and the time of the last sync.
    Status,
    /// Ask for the master password and unlock the vault in the agent.
    Unlock(UnlockArgs),
    /// Lock the vault: the agent drops the key.
    Lock,
    /// Fetch the vault from the server into the local cache.
    Sync,
}

#[derive(Debug, Args)]
struct UnlockArgs {
    /// Read the master password from line 1 of stdin.
    #[arg(long)]
    password_stdin: bool,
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
            command: AuthCommand::Login(args),
        }) => auth_login(
            globals,
            LoginOptions {
                server: args.server,
                email: args.email,
                ca_file: args.ca_file,
                password_stdin: args.password_stdin,
            },
            stdout,
            stderr,
        ),
        Command::Auth(AuthArgs {
            command: AuthCommand::Logout,
        }) => auth_logout(globals, stdout, stderr),
        Command::Auth(AuthArgs {
            command: AuthCommand::Status,
        }) => auth_status(globals, stdout),
        Command::Vault(VaultArgs {
            command: VaultCommand::Status,
        }) => vault_status(globals, stdout, stderr),
        Command::Vault(VaultArgs {
            command: VaultCommand::Unlock(args),
        }) => vault_unlock(globals, args.password_stdin, stdout, stderr),
        Command::Vault(VaultArgs {
            command: VaultCommand::Lock,
        }) => vault_lock(globals, stdout, stderr),
        Command::Vault(VaultArgs {
            command: VaultCommand::Sync,
        }) => vault_sync(globals, stdout, stderr),
        Command::Item(ItemArgs {
            command: ItemCommand::List(args),
        }) => item_list(
            globals,
            ItemListOptions {
                folder: args.folder,
                name: args.name,
            },
            stdout,
            stderr,
        ),
        Command::Folder(FolderArgs {
            command: FolderCommand::List,
        }) => folder_list(globals, stdout, stderr),
    };
    match result {
        Ok(()) => 0,
        Err(error) => report(&error, globals.json, stderr),
    }
}
