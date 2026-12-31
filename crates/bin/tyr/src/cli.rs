//! The command line: clap's definition and the dispatch to the commands.

use std::ffi::OsString;
use std::io::{IsTerminal, Write};
use std::path::PathBuf;

use clap::{Args, CommandFactory, FromArgMatches, Parser, Subcommand, ValueEnum};
use tyr_agent_client::FieldName as Field;
use tyr_ipc::ProfileName;

use crate::model::DefaultMatch;
use crate::writes;

use crate::agent::{self, Verb};
use crate::auth::{LoginOptions, auth_list, auth_login, auth_logout, auth_status};
use crate::completion::{Shell, completion_generate};
use crate::config::{config_get, config_list, config_path, config_set, config_unset};
use crate::error::{CliError, report_color};
use crate::folder::{folder_create, folder_delete, folder_rename};
use crate::globals::{Colors, Globals, Picker, select_profile};
use crate::item::{Ending, ItemTarget, item_get, item_totp_command};
use crate::item_create::item_create;
use crate::item_delete::{item_delete, item_restore};
use crate::item_edit::item_edit;
use crate::item_input::{
    EditFlags, Flags, from_document, from_edit_document, from_edit_flags, from_flags, read_document,
};
use crate::item_repair::{RepairTarget, item_repair};
use crate::list::{ItemListOptions, folder_list, item_list};
use crate::lock::{other_logins, vault_lock, vault_unlock};
use crate::man::man_generate;
use crate::output::NewlineFlag;
use crate::password::{Mode, password_generate};
use crate::status::vault_status;
use crate::style;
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
    /// Use this profile instead of `TYR_PROFILE` or the default one.
    #[arg(long, global = true, value_name = "NAME")]
    profile: Option<String>,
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
    /// The configuration file.
    Config(ConfigArgs),
    /// Generate a password or a passphrase.
    Password(PasswordArgs),
    /// The completion script of a shell.
    Completion(CompletionArgs),
    /// The man pages.
    Man(ManArgs),
    /// The running agent and its service units.
    Agent(AgentArgs),
}

#[derive(Debug, Args)]
struct AgentArgs {
    #[command(subcommand)]
    command: AgentCommand,
}

#[derive(Debug, Subcommand)]
enum AgentCommand {
    /// Start the agent, through the service manager when its unit is installed.
    Start,
    /// Stop the agent, however it was started.
    Stop,
    /// Stop the agent, then start it.
    Restart,
    /// Whether the agent runs, its version and its units.
    Status,
    /// Write the service units for this user, enable and start them.
    Install(ForceArgs),
    /// Stop, disable and remove the service units.
    Uninstall(ForceArgs),
}

#[derive(Debug, Args)]
struct ForceArgs {
    /// Replace or remove a unit file that was edited.
    #[arg(long)]
    force: bool,
}

/// The command tree of `tyr`, the source of the completion scripts and the man pages.
#[must_use]
pub fn command() -> clap::Command {
    Cli::command()
}

#[derive(Debug, Args)]
struct CompletionArgs {
    #[command(subcommand)]
    command: CompletionCommand,
}

#[derive(Debug, Subcommand)]
enum CompletionCommand {
    /// Print the completion script of one shell.
    Generate(CompletionGenerateArgs),
}

#[derive(Debug, Args)]
struct CompletionGenerateArgs {
    /// The shell the script is for.
    #[arg(value_enum, value_name = "SHELL")]
    shell: Shell,
}

#[derive(Debug, Args)]
struct ManArgs {
    #[command(subcommand)]
    command: ManCommand,
}

#[derive(Debug, Subcommand)]
enum ManCommand {
    /// Write one man page per command into a directory.
    Generate(ManGenerateArgs),
}

#[derive(Args)]
struct ManGenerateArgs {
    /// The directory, created when missing.
    #[arg(value_name = "DIR", value_hint = clap::ValueHint::DirPath)]
    directory: PathBuf,
}

// A path is PRIVATE (`TM-LEAK-2`): `Debug` prints none.
impl std::fmt::Debug for ManGenerateArgs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ManGenerateArgs(..)")
    }
}

#[derive(Debug, Args)]
struct PasswordArgs {
    #[command(subcommand)]
    command: PasswordCommand,
}

#[derive(Debug, Subcommand)]
enum PasswordCommand {
    /// Print one generated password, or one passphrase with --passphrase.
    Generate(PasswordGenerateArgs),
}

#[derive(Args)]
#[allow(clippy::struct_excessive_bools)]
struct PasswordGenerateArgs {
    /// The number of characters, at most 128 (default 20).
    #[arg(long, value_name = "N", conflicts_with = "passphrase", default_value_t = tyr_generator::DEFAULT_LENGTH)]
    length: usize,
    /// No lower-case letters.
    #[arg(long, conflicts_with = "passphrase")]
    no_lowercase: bool,
    /// No upper-case letters.
    #[arg(long, conflicts_with = "passphrase")]
    no_uppercase: bool,
    /// No digits.
    #[arg(long, conflicts_with = "passphrase")]
    no_digits: bool,
    /// No symbols (!@#$%^&*).
    #[arg(long, conflicts_with = "passphrase")]
    no_symbols: bool,
    /// Generate a passphrase of words instead of a password.
    #[arg(long)]
    passphrase: bool,
    /// The number of words, 3 to 20 (default 6).
    #[arg(long, value_name = "N", requires = "passphrase", default_value_t = tyr_generator::DEFAULT_WORDS)]
    words: usize,
    /// Put between the words (default -; may be empty).
    #[arg(
        long,
        value_name = "TEXT",
        requires = "passphrase",
        default_value = "-"
    )]
    separator: String,
    /// Upper-case the first letter of each word.
    #[arg(long, requires = "passphrase")]
    capitalize: bool,
    /// Append one random digit to one randomly chosen word.
    #[arg(long, requires = "passphrase")]
    include_digit: bool,
    /// End the value with a newline even when stdout is not a terminal.
    #[arg(long)]
    newline: bool,
    /// Never end the value with a newline.
    #[arg(long)]
    no_newline: bool,
}

// The options reveal nothing, but keep `Debug` short and uniform with the other arguments.
impl std::fmt::Debug for PasswordGenerateArgs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PasswordGenerateArgs(..)")
    }
}

#[derive(Debug, Args)]
struct ConfigArgs {
    #[command(subcommand)]
    command: ConfigCommand,
}

#[derive(Debug, Subcommand)]
enum ConfigCommand {
    /// List every key with its effective value and its source.
    List,
    /// Print the effective value of one key.
    Get(ConfigKeyArgs),
    /// Write one key to the configuration file.
    Set(ConfigSetArgs),
    /// Remove one key from the configuration file.
    Unset(ConfigKeyArgs),
    /// Print the path of the configuration file.
    Path,
}

#[derive(Args)]
struct ConfigKeyArgs {
    /// The key, for example `cli.log_level`.
    #[arg(value_name = "KEY")]
    key: String,
}

#[derive(Args)]
struct ConfigSetArgs {
    /// The key, for example `cli.log_level`.
    #[arg(value_name = "KEY")]
    key: String,
    /// The value; one or more for an array key. Put `--` before a value that starts with a dash.
    #[arg(value_name = "VALUE", required = true, num_args = 1..)]
    values: Vec<String>,
}

// The values are PRIVATE (`TM-LEAK-2`): `Debug` prints none.
impl std::fmt::Debug for ConfigKeyArgs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ConfigKeyArgs(..)")
    }
}

impl std::fmt::Debug for ConfigSetArgs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ConfigSetArgs(..)")
    }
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
    /// Show one item, or one value of it with --field.
    Get(ItemGetArgs),
    /// Print the item's current TOTP code.
    Totp(ItemTotpArgs),
    /// Create a login item.
    Create(ItemCreateArgs),
    /// Change fields of a login item.
    Edit(ItemEditArgs),
    /// Move a login item to the trash, or delete it for good with --permanent.
    Delete(ItemDeleteArgs),
    /// Move an item out of the trash.
    Restore(ItemRestoreArgs),
    /// Fix what an earlier version of tyr wrote wrong: every item, or the ones the values keep.
    Repair(ItemRepairArgs),
}

#[derive(Args)]
struct ItemDeleteArgs {
    /// The item: its ID, a URL that one of its URIs matches, or its exact name (case-insensitive).
    #[arg(value_name = "ITEM")]
    item: String,
    /// Keep the items whose username is this (case-insensitive).
    #[arg(long, value_name = "NAME")]
    username: Option<String>,
    /// Keep the items in the folder with this ID or name (case-insensitive).
    #[arg(long, value_name = "NAME or ID")]
    folder: Option<String>,
    /// Keep the items with a URI that matches this URL.
    #[arg(long, value_name = "URL")]
    uri: Option<String>,
    /// Delete for good, without the trash. Takes an ID or a name, never a URL.
    #[arg(long)]
    permanent: bool,
}

// The values are PRIVATE (`TM-LEAK-2`): `Debug` prints none.
impl std::fmt::Debug for ItemDeleteArgs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ItemDeleteArgs(..)")
    }
}

#[derive(Args)]
struct ItemRestoreArgs {
    /// The item's ID, as `tyr item list --trash` shows it.
    #[arg(value_name = "ID")]
    id: String,
}

// What was typed may be a name (`TM-LEAK-2`): `Debug` prints none.
impl std::fmt::Debug for ItemRestoreArgs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ItemRestoreArgs(..)")
    }
}

/// The values are PRIVATE (`TM-LEAK-2`): `Debug` prints none. No flag takes a secret's value: the
/// secrets come from a prompt, from stdin or from the `--stdin-json` document.
#[derive(Args)]
#[allow(clippy::struct_excessive_bools)] // one switch per flag
struct ItemCreateArgs {
    /// The item's name (required unless --stdin-json).
    #[arg(long, value_name = "NAME", required_unless_present = "stdin_json")]
    name: Option<String>,
    /// The item's username.
    #[arg(long, value_name = "NAME")]
    username: Option<String>,
    /// A URI of the item; repeat the flag for several.
    #[arg(long = "uri", value_name = "URL")]
    uris: Vec<String>,
    /// Put the item in the folder with this ID or name (case-insensitive).
    #[arg(long, value_name = "NAME or ID")]
    folder: Option<String>,
    /// Ask for the password.
    #[arg(long, group = "password_source")]
    password: bool,
    /// Read the password from a line of stdin (password, TOTP secret, notes, in that order).
    #[arg(long, group = "password_source")]
    password_stdin: bool,
    /// Make a password with the defaults of `tyr password generate`; it is not printed.
    #[arg(long, group = "password_source")]
    generate: bool,
    /// Ask for the TOTP secret.
    #[arg(long, group = "totp_source")]
    totp: bool,
    /// Read the TOTP secret from a line of stdin.
    #[arg(long, group = "totp_source")]
    totp_stdin: bool,
    /// Ask for the notes (one line).
    #[arg(long, group = "notes_source")]
    notes: bool,
    /// Read the notes from stdin: everything after the other lines, up to end of input.
    #[arg(long, group = "notes_source")]
    notes_stdin: bool,
    /// Read the whole item as one JSON document from stdin (see cli-input.schema.json).
    #[arg(
        long,
        conflicts_with_all = [
            "name", "username", "uris", "folder", "password", "password_stdin", "generate",
            "totp", "totp_stdin", "notes", "notes_stdin"
        ]
    )]
    stdin_json: bool,
}

impl std::fmt::Debug for ItemCreateArgs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ItemCreateArgs(..)")
    }
}

/// The values are PRIVATE (`TM-LEAK-2`): `Debug` prints none. No flag takes a secret's value.
#[derive(Args)]
#[allow(clippy::struct_excessive_bools)] // one switch per flag
struct ItemEditArgs {
    /// The item: its ID, a URL that one of its URIs matches, or its exact name (case-insensitive).
    #[arg(value_name = "ITEM")]
    item: String,
    /// Narrow the selection to this username.
    #[arg(long, value_name = "NAME")]
    username: Option<String>,
    /// Narrow the selection to this folder (ID or name).
    #[arg(long, value_name = "NAME or ID")]
    folder: Option<String>,
    /// Narrow the selection to items with a URI that matches this URL.
    #[arg(long, value_name = "URL")]
    uri: Option<String>,
    /// Rename the item.
    #[arg(long, value_name = "NAME")]
    set_name: Option<String>,
    /// Set the username.
    #[arg(long, value_name = "NAME", conflicts_with = "clear_username")]
    set_username: Option<String>,
    /// Move the item to the folder with this ID or name (case-insensitive).
    #[arg(long, value_name = "NAME or ID", conflicts_with = "clear_folder")]
    set_folder: Option<String>,
    /// Add a URI; repeat the flag for several.
    #[arg(long = "add-uri", value_name = "URL")]
    add_uris: Vec<String>,
    /// Remove the username.
    #[arg(long)]
    clear_username: bool,
    /// Remove the password.
    #[arg(long, conflicts_with = "password_source")]
    clear_password: bool,
    /// Remove the TOTP secret.
    #[arg(long, conflicts_with = "totp_source")]
    clear_totp: bool,
    /// Remove the notes.
    #[arg(long, conflicts_with = "notes_source")]
    clear_notes: bool,
    /// Take the item out of its folder.
    #[arg(long)]
    clear_folder: bool,
    /// Remove every URI; with --add-uri, replace them.
    #[arg(long)]
    clear_uris: bool,
    /// Ask for the new password.
    #[arg(long, group = "password_source")]
    password: bool,
    /// Read the password from a line of stdin (password, TOTP secret, notes, in that order).
    #[arg(long, group = "password_source")]
    password_stdin: bool,
    /// Make a password with the defaults of `tyr password generate`; it is not printed.
    #[arg(long, group = "password_source")]
    generate: bool,
    /// Ask for the TOTP secret.
    #[arg(long, group = "totp_source")]
    totp: bool,
    /// Read the TOTP secret from a line of stdin.
    #[arg(long, group = "totp_source")]
    totp_stdin: bool,
    /// Ask for the notes (one line).
    #[arg(long, group = "notes_source")]
    notes: bool,
    /// Read the notes from stdin: everything after the other lines, up to end of input.
    #[arg(long, group = "notes_source")]
    notes_stdin: bool,
    /// Read the whole edit as one JSON document from stdin (see cli-input.schema.json).
    #[arg(
        long,
        conflicts_with_all = [
            "set_name", "set_username", "set_folder", "add_uris", "clear_username",
            "clear_password", "clear_totp", "clear_notes", "clear_folder", "clear_uris",
            "password", "password_stdin", "generate", "totp", "totp_stdin", "notes",
            "notes_stdin"
        ]
    )]
    stdin_json: bool,
}

impl std::fmt::Debug for ItemEditArgs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ItemEditArgs(..)")
    }
}

/// The values are PRIVATE (`TM-LEAK-2`): `Debug` prints none.
#[derive(Args)]
struct ItemRepairArgs {
    /// Repair only this item: its ID, a URL that one of its URIs matches, or its exact name.
    #[arg(value_name = "ITEM")]
    item: Option<String>,
    /// Repair only the items with this username.
    #[arg(long, value_name = "NAME")]
    username: Option<String>,
    /// Repair only the items in this folder (ID or name).
    #[arg(long, value_name = "NAME or ID")]
    folder: Option<String>,
    /// Repair only the items with a URI that matches this URL.
    #[arg(long, value_name = "URL")]
    uri: Option<String>,
    /// Make every kind of repair (the default).
    #[arg(long, conflicts_with = "uri_checksums")]
    all: bool,
    /// Add the missing URI checksums, without which official Bitwarden clients hide the URIs.
    #[arg(long)]
    uri_checksums: bool,
    /// Report what would be repaired and send nothing.
    #[arg(long)]
    dry_run: bool,
}

impl std::fmt::Debug for ItemRepairArgs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ItemRepairArgs(..)")
    }
}

#[derive(Args)]
struct ItemListArgs {
    /// Keep the items in the folder with this ID or name (case-insensitive).
    #[arg(long, value_name = "NAME or ID")]
    folder: Option<String>,
    /// Keep the items with this name (case-insensitive).
    #[arg(long, value_name = "NAME")]
    name: Option<String>,
    /// Keep the items with a URI that matches this URL.
    #[arg(long, value_name = "URL")]
    uri: Option<String>,
    /// List the trashed items instead of the others.
    #[arg(long)]
    trash: bool,
}

// The values are PRIVATE (`TM-LEAK-2`): `Debug` prints none.
impl std::fmt::Debug for ItemListArgs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ItemListArgs(..)")
    }
}

/// The values `item get --field` can print. The TOTP secret is not one of them.
#[derive(Debug, Clone, Copy, ValueEnum)]
enum FieldArg {
    Id,
    Name,
    Username,
    Password,
    Uri,
    Notes,
    Folder,
}

impl From<FieldArg> for Field {
    fn from(field: FieldArg) -> Self {
        match field {
            FieldArg::Id => Self::Id,
            FieldArg::Name => Self::Name,
            FieldArg::Username => Self::Username,
            FieldArg::Password => Self::Password,
            FieldArg::Uri => Self::Uri,
            FieldArg::Notes => Self::Notes,
            FieldArg::Folder => Self::Folder,
        }
    }
}

#[derive(Args)]
struct ItemGetArgs {
    /// The item: its ID, a URL that one of its URIs matches, or its exact name (case-insensitive).
    #[arg(value_name = "ITEM")]
    item: String,
    /// Print only this value, without a label.
    #[arg(long, value_enum, value_name = "FIELD")]
    field: Option<FieldArg>,
    /// Keep the items whose username is this (case-insensitive).
    #[arg(long, value_name = "NAME")]
    username: Option<String>,
    /// Keep the items in the folder with this ID or name (case-insensitive).
    #[arg(long, value_name = "NAME or ID")]
    folder: Option<String>,
    /// Keep the items with a URI that matches this URL.
    #[arg(long, value_name = "URL")]
    uri: Option<String>,
    /// End a single value with a newline even when stdout is not a terminal.
    #[arg(long)]
    newline: bool,
    /// Never end a single value with a newline.
    #[arg(long)]
    no_newline: bool,
}

// The values are PRIVATE (`TM-LEAK-2`): `Debug` prints none.
impl std::fmt::Debug for ItemGetArgs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ItemGetArgs(..)")
    }
}

#[derive(Args)]
struct ItemTotpArgs {
    /// The item: its ID, a URL that one of its URIs matches, or its exact name (case-insensitive).
    #[arg(value_name = "ITEM")]
    item: String,
    /// Keep the items whose username is this (case-insensitive).
    #[arg(long, value_name = "NAME")]
    username: Option<String>,
    /// Keep the items in the folder with this ID or name (case-insensitive).
    #[arg(long, value_name = "NAME or ID")]
    folder: Option<String>,
    /// Keep the items with a URI that matches this URL.
    #[arg(long, value_name = "URL")]
    uri: Option<String>,
    /// End the code with a newline even when stdout is not a terminal.
    #[arg(long)]
    newline: bool,
    /// Never end the code with a newline.
    #[arg(long)]
    no_newline: bool,
}

// The values are PRIVATE (`TM-LEAK-2`): `Debug` prints none.
impl std::fmt::Debug for ItemTotpArgs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ItemTotpArgs(..)")
    }
}

/// The newline flags as one value, or the usage error of their combination.
fn newline_flag(newline: bool, no_newline: bool, json: bool) -> Result<NewlineFlag, CliError> {
    match (newline, no_newline) {
        (true, true) => Err(usage::newline_conflict()),
        (_, _) if json && (newline || no_newline) => Err(usage::newline_with_json()),
        (true, false) => Ok(NewlineFlag::Always),
        (false, true) => Ok(NewlineFlag::Never),
        (false, false) => Ok(NewlineFlag::Default),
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
    /// Create a folder.
    Create(FolderCreateArgs),
    /// Rename a folder.
    Rename(FolderRenameArgs),
    /// Delete a folder; its items stay, without a folder.
    Delete(FolderDeleteArgs),
}

/// The selector and the new name are PRIVATE: `Debug` prints none.
#[derive(Args)]
struct FolderRenameArgs {
    /// The folder: an ID or an exact name.
    #[arg(value_name = "FOLDER")]
    folder: String,
    /// The new name.
    #[arg(value_name = "NEW-NAME")]
    new_name: String,
}

impl std::fmt::Debug for FolderRenameArgs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("FolderRenameArgs(..)")
    }
}

/// The selector is PRIVATE: `Debug` prints none.
#[derive(Args)]
struct FolderDeleteArgs {
    /// The folder: an ID or an exact name.
    #[arg(value_name = "FOLDER")]
    folder: String,
}

impl std::fmt::Debug for FolderDeleteArgs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("FolderDeleteArgs(..)")
    }
}

/// The name is PRIVATE: `Debug` prints none.
#[derive(Args)]
struct FolderCreateArgs {
    /// The folder's name.
    #[arg(value_name = "NAME")]
    name: String,
}

impl std::fmt::Debug for FolderCreateArgs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("FolderCreateArgs(..)")
    }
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
    Logout(AllArgs),
    /// Show whether an account is logged in.
    Status,
    /// List the profiles the agent knows.
    List,
}

#[derive(Debug, Args)]
struct AllArgs {
    /// Every profile; excludes --profile.
    #[arg(long)]
    all: bool,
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
    #[arg(long, value_name = "PATH", value_hint = clap::ValueHint::FilePath)]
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
    /// Report the lock state, the idle timeout, the last sync and the background state.
    Status,
    /// Ask for the master password and unlock the vault in the agent.
    Unlock(UnlockArgs),
    /// Lock the vault: the agent drops the key.
    Lock(AllArgs),
    /// Fetch the vault from the server into the local cache.
    Sync,
}

#[derive(Debug, Args)]
struct UnlockArgs {
    /// Read the master password from line 1 of stdin.
    #[arg(long)]
    password_stdin: bool,
}

fn run_vault(
    command: VaultCommand,
    globals: Globals,
    stdout: &mut impl Write,
    stderr: &mut impl Write,
) -> Result<(), CliError> {
    match command {
        VaultCommand::Status => vault_status(globals, stdout, stderr),
        VaultCommand::Unlock(args) => vault_unlock(globals, args.password_stdin, stdout, stderr),
        VaultCommand::Lock(args) => vault_lock(globals, args.all, stdout, stderr),
        VaultCommand::Sync => vault_sync(globals, stdout, stderr),
    }
}

fn run_config(
    command: ConfigCommand,
    globals: Globals,
    stdout: &mut impl Write,
    stderr: &mut impl Write,
) -> Result<(), CliError> {
    match command {
        ConfigCommand::List => config_list(globals, stdout, stderr),
        ConfigCommand::Get(args) => config_get(globals, &args.key, stdout, stderr),
        ConfigCommand::Set(args) => config_set(globals, &args.key, &args.values, stdout, stderr),
        ConfigCommand::Unset(args) => config_unset(globals, &args.key, stdout, stderr),
        ConfigCommand::Path => config_path(globals, stdout),
    }
}

fn run_password_generate(
    args: PasswordGenerateArgs,
    globals: Globals,
    stdout_is_terminal: bool,
    stdout: &mut impl Write,
) -> Result<(), CliError> {
    let flag = newline_flag(args.newline, args.no_newline, globals.json)?;
    let ending = Ending {
        flag,
        stdout_is_terminal,
    };
    if args.passphrase {
        let options = tyr_generator::PassphraseOptions {
            words: args.words,
            separator: args.separator,
            capitalize: args.capitalize,
            include_digit: args.include_digit,
        };
        password_generate(globals, &Mode::Passphrase(options), ending, stdout)
    } else {
        let options = tyr_generator::PasswordOptions {
            length: args.length,
            lowercase: !args.no_lowercase,
            uppercase: !args.no_uppercase,
            digits: !args.no_digits,
            symbols: !args.no_symbols,
        };
        password_generate(globals, &Mode::Password(options), ending, stdout)
    }
}

fn run_item_get(
    args: ItemGetArgs,
    globals: Globals,
    stdout_is_terminal: bool,
    stdout: &mut impl Write,
    stderr: &mut impl Write,
) -> Result<(), CliError> {
    if args.field.is_some() && globals.json {
        return Err(usage::field_with_json());
    }
    let flag = newline_flag(args.newline, args.no_newline, globals.json)?;
    if args.field.is_none() && flag != NewlineFlag::Default {
        return Err(usage::newline_without_field());
    }
    item_get(
        globals,
        &ItemTarget {
            item: args.item,
            username: args.username,
            folder: args.folder,
            uri: args.uri,
            default_match: globals.default_match,
        },
        args.field.map(Field::from),
        Ending {
            flag,
            stdout_is_terminal,
        },
        stdout,
        stderr,
    )
}

fn run_item_totp(
    args: ItemTotpArgs,
    globals: Globals,
    stdout_is_terminal: bool,
    stdout: &mut impl Write,
    stderr: &mut impl Write,
) -> Result<(), CliError> {
    let flag = newline_flag(args.newline, args.no_newline, globals.json)?;
    item_totp_command(
        globals,
        &ItemTarget {
            item: args.item,
            username: args.username,
            folder: args.folder,
            uri: args.uri,
            default_match: globals.default_match,
        },
        Ending {
            flag,
            stdout_is_terminal,
        },
        stdout,
        stderr,
    )
}

const fn verb_of(command: &AgentCommand) -> Verb {
    match command {
        AgentCommand::Start => Verb::Start,
        AgentCommand::Stop => Verb::Stop,
        AgentCommand::Restart => Verb::Restart,
        AgentCommand::Status => Verb::Status,
        AgentCommand::Install(args) => Verb::Install { force: args.force },
        AgentCommand::Uninstall(args) => Verb::Uninstall { force: args.force },
    }
}

/// Load the configuration file for `command`, and keep the pinentry it names in `globals`.
/// `vault lock` and every `config` verb do their own load, or none; the generators read nothing.
fn load_configuration(
    command: &Command,
    globals: &mut Globals,
    stderr: &mut impl Write,
) -> Result<(), CliError> {
    let loads_configuration = !matches!(
        command,
        Command::Vault(VaultArgs {
            command: VaultCommand::Lock(_)
        }) | Command::Config(_)
            | Command::Password(_)
            | Command::Completion(_)
            | Command::Man(_)
            | Command::Agent(_)
    );
    if loads_configuration {
        let loaded = crate::config::load(globals.json, globals.colors.err, stderr)?;
        // Kept for the life of the process: the one place the file is read for the prompts.
        globals.pinentry = crate::config::pinentry_settings(&loaded)
            .map(|settings| &*Box::leak(Box::new(settings)));
        globals.default_match = crate::config::default_match(&loaded, globals.profile_name());
        globals.picker = crate::config::picker(&loaded, globals.profile_name());
    }
    Ok(())
}

/// The profile the command acts on, or the usage error of its selection. `--all` excludes
/// `--profile`; a command that reaches every profile, or none, does not read `TYR_PROFILE`.
fn selection(cli: &Cli) -> Result<Option<ProfileName>, CliError> {
    let all = acts_on_all(cli);
    if all && cli.profile.is_some() {
        return Err(usage::from_kind(clap::error::ErrorKind::ArgumentConflict));
    }
    select_profile(
        cli.profile.as_deref(),
        std::env::var_os(tyr_ipc::PROFILE_VARIABLE).as_deref(),
        uses_selection(cli),
    )
}

/// Whether the command has `--all`.
const fn acts_on_all(cli: &Cli) -> bool {
    matches!(
        &cli.command,
        Command::Auth(AuthArgs {
            command: AuthCommand::Logout(AllArgs { all: true }),
        }) | Command::Vault(VaultArgs {
            command: VaultCommand::Lock(AllArgs { all: true }),
        })
    )
}

/// Whether the command acts on one profile, so the selection applies to it.
const fn uses_selection(cli: &Cli) -> bool {
    !acts_on_all(cli)
        && !matches!(
            &cli.command,
            Command::Password(_)
                | Command::Completion(_)
                | Command::Man(_)
                | Command::Agent(_)
                | Command::Auth(AuthArgs {
                    command: AuthCommand::List,
                })
                | Command::Config(ConfigArgs {
                    command: ConfigCommand::Set(_) | ConfigCommand::Unset(_) | ConfigCommand::Path,
                })
        )
}

/// Help and version are plain text on stdout, exit 0; painted only when stdout is.
fn write_display(error: &clap::Error, color: bool, stdout: &mut impl Write) {
    let text = error.render();
    let shown = if color {
        text.ansi().to_string()
    } else {
        text.to_string()
    };
    // Nothing more can be done when stdout itself is closed.
    // arch-lint: allow(no-silent-result-drop)
    write!(stdout, "{shown}").ok();
}

/// Run `tyr` with `args` (the first is the program name), writing on `stdout` and `stderr`.
/// `json` is the pre-scanned `--json` ([`crate::globals::scan_json`]). Returns the exit code.
pub fn run(
    args: impl IntoIterator<Item = OsString>,
    json: bool,
    stdout: &mut impl Write,
    stderr: &mut impl Write,
) -> u8 {
    run_with(args, json, Colors::detect(), stdout, stderr)
}

/// Run `item create`: the flags are checked first (usage), then the agent, then, with
/// `--stdin-json`, the document.
fn run_item_create(
    args: ItemCreateArgs,
    globals: Globals,
    stdout: &mut impl Write,
    stderr: &mut impl Write,
) -> Result<(), CliError> {
    let (agent, input) = if args.stdin_json {
        let agent = writes::agent(globals, stderr)?;
        let document = read_document(tyr_prompt::Fd0)?;
        (agent, from_document(&document)?)
    } else {
        let input = from_flags(Flags {
            name: args.name,
            username: args.username,
            uris: args.uris,
            folder: args.folder,
            password: args.password,
            password_stdin: args.password_stdin,
            generate: args.generate,
            totp: args.totp,
            totp_stdin: args.totp_stdin,
            notes: args.notes,
            notes_stdin: args.notes_stdin,
        })?;
        (writes::agent(globals, stderr)?, input)
    };
    item_create(agent, globals, input, stdout, stderr)
}

/// Run `item edit`, in the order of [`run_item_create`].
fn run_item_edit(
    args: ItemEditArgs,
    globals: Globals,
    stdout: &mut impl Write,
    stderr: &mut impl Write,
) -> Result<(), CliError> {
    let target = ItemTarget {
        item: args.item,
        username: args.username,
        folder: args.folder,
        uri: args.uri,
        default_match: globals.default_match,
    };
    let (agent, input) = if args.stdin_json {
        let agent = writes::agent(globals, stderr)?;
        let document = read_document(tyr_prompt::Fd0)?;
        (agent, from_edit_document(&document)?)
    } else {
        let input = from_edit_flags(EditFlags {
            set_name: args.set_name,
            set_username: args.set_username,
            set_folder: args.set_folder,
            add_uris: args.add_uris,
            clear_username: args.clear_username,
            clear_password: args.clear_password,
            clear_totp: args.clear_totp,
            clear_notes: args.clear_notes,
            clear_folder: args.clear_folder,
            clear_uris: args.clear_uris,
            password: args.password,
            password_stdin: args.password_stdin,
            generate: args.generate,
            totp: args.totp,
            totp_stdin: args.totp_stdin,
            notes: args.notes,
            notes_stdin: args.notes_stdin,
        })?;
        (writes::agent(globals, stderr)?, input)
    };
    item_edit(agent, globals, &target, input, stdout, stderr)
}

/// Run one of the `item` commands.
fn run_item(
    command: ItemCommand,
    globals: Globals,
    stdout_is_terminal: bool,
    stdout: &mut impl Write,
    stderr: &mut impl Write,
) -> Result<(), CliError> {
    match command {
        ItemCommand::List(args) => item_list(
            globals,
            ItemListOptions {
                folder: args.folder,
                name: args.name,
                uri: args.uri,
                trash: args.trash,
                default_match: globals.default_match,
            },
            stdout,
            stderr,
        ),
        ItemCommand::Get(args) => run_item_get(args, globals, stdout_is_terminal, stdout, stderr),
        ItemCommand::Totp(args) => run_item_totp(args, globals, stdout_is_terminal, stdout, stderr),
        ItemCommand::Create(args) => run_item_create(args, globals, stdout, stderr),
        ItemCommand::Edit(args) => run_item_edit(args, globals, stdout, stderr),
        ItemCommand::Delete(args) => item_delete(
            globals,
            &ItemTarget {
                item: args.item,
                username: args.username,
                folder: args.folder,
                uri: args.uri,
                default_match: globals.default_match,
            },
            args.permanent,
            stdout,
            stderr,
        ),
        ItemCommand::Restore(args) => item_restore(globals, &args.id, stdout, stderr),
        // There is one kind of repair, so `--all` and `--uri-checksums` choose the same.
        ItemCommand::Repair(args) => item_repair(
            globals,
            &RepairTarget {
                item: args.item,
                username: args.username,
                folder: args.folder,
                uri: args.uri,
                default_match: globals.default_match,
            },
            args.dry_run,
            stdout,
            stderr,
        ),
    }
}

/// Run one of the `folder` commands.
fn run_folder(
    command: FolderCommand,
    globals: Globals,
    stdout: &mut impl Write,
    stderr: &mut impl Write,
) -> Result<(), CliError> {
    match command {
        FolderCommand::List => folder_list(globals, stdout, stderr),
        FolderCommand::Create(args) => folder_create(globals, &args.name, stdout, stderr),
        FolderCommand::Rename(args) => {
            folder_rename(globals, &args.folder, &args.new_name, stdout, stderr)
        }
        FolderCommand::Delete(args) => folder_delete(globals, &args.folder, stdout, stderr),
    }
}

/// [`run`] with the colour decision of each stream given: what the tests drive without a
/// terminal. `--json` turns both off whatever `colors` says.
pub fn run_with(
    args: impl IntoIterator<Item = OsString>,
    json: bool,
    colors: Colors,
    stdout: &mut impl Write,
    stderr: &mut impl Write,
) -> u8 {
    let colors = if json { Colors::NONE } else { colors };
    let matches = match Cli::command()
        .styles(style::clap_styles())
        .try_get_matches_from(args)
    {
        Ok(matches) => matches,
        Err(error) if usage::is_display(error.kind()) => {
            write_display(&error, colors.out, stdout);
            return 0;
        }
        Err(error) => {
            return report_color(&usage::from_kind(error.kind()), json, colors.err, stderr);
        }
    };
    let cli = match Cli::from_arg_matches(&matches) {
        Ok(cli) => cli,
        Err(error) => {
            return report_color(&usage::from_kind(error.kind()), json, colors.err, stderr);
        }
    };
    let mut globals = Globals {
        json: cli.json,
        no_prompt: cli.no_prompt,
        colors,
        pinentry: None,
        default_match: DefaultMatch::default(),
        picker: Picker::Off,
        profile: None,
    };
    // Usage first: the selection (`cli-surface.md` section 14).
    // Whether the command acts on one profile, selected or `default`.
    let one_profile = uses_selection(&cli);
    let selected = match selection(&cli) {
        Ok(selected) => selected,
        Err(error) => return report_color(&error, cli.json, globals.colors.err, stderr),
    };
    // Kept for the life of the process, as the prompts' settings are.
    globals.profile = selected.map(|name| &*Box::leak(Box::new(name)));
    let stdout_is_terminal = std::io::stdout().is_terminal();
    // Usage is checked; now the configuration (`cli-surface.md` section 13.4).
    if let Err(error) = load_configuration(&cli.command, &mut globals, stderr) {
        let error = error.for_profile(globals.selected());
        return report_color(&error, cli.json, globals.colors.err, stderr);
    }
    let result: Result<(), CliError> = match cli.command {
        Command::Password(PasswordArgs {
            command: PasswordCommand::Generate(args),
        }) => run_password_generate(args, globals, stdout_is_terminal, stdout),
        Command::Completion(CompletionArgs {
            command: CompletionCommand::Generate(args),
        }) => completion_generate(globals, args.shell, stdout),
        Command::Man(ManArgs {
            command: ManCommand::Generate(args),
        }) => man_generate(globals, &args.directory, stdout),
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
            command: AuthCommand::Logout(args),
        }) => auth_logout(globals, args.all, stdout, stderr),
        Command::Auth(AuthArgs {
            command: AuthCommand::List,
        }) => auth_list(globals, stdout, stderr),
        Command::Auth(AuthArgs {
            command: AuthCommand::Status,
        }) => auth_status(globals, stdout, stderr),
        Command::Vault(VaultArgs { command }) => run_vault(command, globals, stdout, stderr),
        Command::Item(ItemArgs { command }) => {
            run_item(command, globals, stdout_is_terminal, stdout, stderr)
        }
        Command::Folder(FolderArgs { command }) => run_folder(command, globals, stdout, stderr),
        Command::Config(ConfigArgs { command }) => run_config(command, globals, stdout, stderr),
        Command::Agent(AgentArgs { command }) => {
            match agent::run(verb_of(&command), globals, stdout, stderr) {
                // `status` of a stopped agent has an exit code and no error.
                Ok(code) => return code,
                Err(error) => Err(error),
            }
        }
    };
    match result {
        Ok(()) => 0,
        Err(mut error) => {
            if one_profile && globals.profile_name() == "default" && error.is_not_logged_in() {
                error = error.with_other_logins(&other_logins());
            }
            let error = error.for_profile(globals.selected());
            report_color(&error, globals.json, globals.colors.err, stderr)
        }
    }
}
