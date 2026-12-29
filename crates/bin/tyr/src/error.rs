//! The one error type of `tyr`: its `code` strings, exit codes and the stderr formats.
//!
//! No public constructor takes a free-form runtime string (`TM-LEAK-1`, `TM-LEAK-3`): messages
//! are static, except the count and IDs of an ambiguous match and the names `tyr` itself defines
//! in usage messages.
//!
//! ```compile_fail
//! // A `CliError` cannot be built from a free-form string.
//! let secret = String::from("hunter2");
//! let _ = tyr_cli::error::CliError::usage(secret);
//! ```

use std::fmt;
use std::io::Write;

use serde::Serialize;
use tyr_agent_client::{ConnectError, Refusal, RequestError};
use tyr_prompt::{ItemSecretError, PromptError};

use crate::globals::name_profile;
use crate::style::{ERROR, paint};

/// The `code` strings of `cli-surface.md` section 8, in the order of the schema enum.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
    /// An unexpected failure.
    Internal,
    /// The agent does not support the account's key derivation.
    Unsupported,
    /// Bad flags or arguments.
    Usage,
    /// A login was requested while logged in.
    AlreadyLoggedIn,
    /// The command needs an account.
    NotLoggedIn,
    /// The vault is locked and no prompt is possible.
    VaultLocked,
    /// The master password was wrong.
    WrongPassword,
    /// The two-factor code was rejected.
    WrongTotpCode,
    /// The account needs a second factor other than TOTP.
    UnsupportedTwoFactor,
    /// The server requires a newer client than this `tyr`.
    ClientVersionRefused,
    /// The refresh token was rejected.
    SessionExpired,
    /// The server cannot be reached.
    ServerUnreachable,
    /// The sync failed.
    SyncFailed,
    /// No item matches.
    NoMatch,
    /// More than one item matches.
    AmbiguousMatch,
    /// Input is needed but no prompt is possible.
    PromptRequired,
    /// The agent does not answer.
    AgentUnavailable,
    /// The agent speaks another protocol version.
    AgentVersionMismatch,
    /// The item has no such field.
    FieldAbsent,
    /// The server is limiting sign-in attempts.
    RateLimited,
    /// The user cancelled at a prompt (Ctrl-C).
    Cancelled,
    /// The vault was never synced: there is no cache.
    NotSynced,
    /// The item's TOTP secret is in a format `tyr` does not support.
    TotpUnsupported,
    /// The configuration file or its directory is unsafe, or the file cannot be rewritten.
    ConfigUnsafe,
    /// The configuration file is not valid, or its location is not usable.
    ConfigInvalid,
    /// The configured pinentry program or its directory is unsafe.
    PinentryUnsafe,
    /// The configured pinentry program could not be used.
    PinentryFailed,
    /// Another command holds the state lock.
    StateBusy,
    /// A write refused before any request: the item belongs to an organization.
    OrganizationItem,
    /// A write refused before any request: the item is not a login.
    NotALogin,
    /// A write refused before any request: the item's format cannot be read.
    UnreadableFormat,
    /// An edit refused before any request: the item's format is read but not written.
    ReadOnlyFormat,
    /// A write refused before any request: the item is in the trash.
    ItemTrashed,
    /// A write refused before any request: the item is not in the trash.
    ItemNotTrashed,
    /// An edit refused before any request: a value in an encryption format `tyr` does not write.
    UnsupportedEncryption,
    /// A write that `tyr` refuses before any request: a folder with that name exists.
    FolderExists,
    /// The server answered a write with a JSON `400` or `422`: not applied.
    WriteRejected,
    /// A write was sent and got no usable answer: it may have been applied.
    OutcomeUnknown,
    /// The state directory or a file in it fails the ownership and mode rules.
    StateUnsafe,
    /// The state cannot be read: corrupt, of another version, or no usable directory.
    StateUnreadable,
}

impl ErrorCode {
    /// Every code, in the order of the schema enum.
    pub const ALL: [Self; 40] = [
        Self::Internal,
        Self::Unsupported,
        Self::Usage,
        Self::AlreadyLoggedIn,
        Self::NotLoggedIn,
        Self::VaultLocked,
        Self::WrongPassword,
        Self::WrongTotpCode,
        Self::UnsupportedTwoFactor,
        Self::SessionExpired,
        Self::ServerUnreachable,
        Self::SyncFailed,
        Self::NoMatch,
        Self::AmbiguousMatch,
        Self::PromptRequired,
        Self::AgentUnavailable,
        Self::AgentVersionMismatch,
        Self::FieldAbsent,
        Self::RateLimited,
        Self::Cancelled,
        Self::NotSynced,
        Self::TotpUnsupported,
        Self::ConfigUnsafe,
        Self::ConfigInvalid,
        Self::PinentryUnsafe,
        Self::PinentryFailed,
        Self::StateBusy,
        Self::OrganizationItem,
        Self::NotALogin,
        Self::UnreadableFormat,
        Self::ReadOnlyFormat,
        Self::ItemTrashed,
        Self::ItemNotTrashed,
        Self::UnsupportedEncryption,
        Self::FolderExists,
        Self::WriteRejected,
        Self::OutcomeUnknown,
        Self::ClientVersionRefused,
        Self::StateUnsafe,
        Self::StateUnreadable,
    ];

    /// The exit code of `cli-surface.md` section 8; the only place that table exists in code.
    #[must_use]
    pub const fn exit_code(self) -> u8 {
        match self {
            Self::Internal | Self::Unsupported | Self::ClientVersionRefused => 1,
            Self::Usage | Self::AlreadyLoggedIn => 2,
            Self::NotLoggedIn => 3,
            Self::VaultLocked => 4,
            Self::WrongPassword | Self::WrongTotpCode | Self::UnsupportedTwoFactor => 5,
            Self::SessionExpired => 6,
            Self::ServerUnreachable | Self::RateLimited | Self::SyncFailed => 7,
            Self::NoMatch => 8,
            Self::AmbiguousMatch => 9,
            Self::PromptRequired => 10,
            Self::AgentUnavailable => 11,
            Self::AgentVersionMismatch => 12,
            Self::FieldAbsent => 13,
            Self::NotSynced => 14,
            Self::TotpUnsupported => 15,
            Self::ConfigUnsafe | Self::ConfigInvalid => 16,
            Self::PinentryUnsafe | Self::PinentryFailed => 17,
            Self::StateBusy => 18,
            Self::OrganizationItem
            | Self::NotALogin
            | Self::UnreadableFormat
            | Self::ReadOnlyFormat
            | Self::ItemTrashed
            | Self::ItemNotTrashed
            | Self::UnsupportedEncryption
            | Self::FolderExists => 19,
            Self::WriteRejected => 20,
            Self::OutcomeUnknown => 21,
            Self::StateUnsafe | Self::StateUnreadable => 22,
            Self::Cancelled => 130,
        }
    }
}

/// An item ID in the schema's `uuid` form: lower-case, 8-4-4-4-12 hexadecimal digits. Item IDs
/// are PUBLIC, so they may appear in messages.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ItemId(String);

/// The text is not a lower-case UUID.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("not a lower-case UUID")]
pub struct InvalidItemId;

impl ItemId {
    /// Validate `text` against the schema's `uuid` pattern.
    ///
    /// # Errors
    ///
    /// Returns [`InvalidItemId`] when `text` is not a lower-case UUID.
    pub fn parse(text: &str) -> Result<Self, InvalidItemId> {
        let groups: Vec<&str> = text.split('-').collect();
        let well_formed = groups.len() == 5
            && groups.iter().zip([8, 4, 4, 4, 12]).all(|(group, len)| {
                group.len() == len
                    && group
                        .bytes()
                        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            });
        if well_formed {
            Ok(Self(text.to_owned()))
        } else {
            Err(InvalidItemId)
        }
    }

    /// The ID text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

const FOLDER_AMBIGUOUS_TAIL: &str = "Use the ID.";
const AMBIGUOUS_TAIL: &str = "Narrow with --username, --folder or --uri, or run: tyr item list --name <NAME> or tyr item list --uri <URL>";

/// The message of an ambiguous match, of `folders` or of items, in `subject` when it is named.
fn ambiguity(candidates: &[ItemId], folders: bool, subject: Option<&str>) -> String {
    let (noun, tail) = if folders {
        ("folders", FOLDER_AMBIGUOUS_TAIL)
    } else {
        ("items", AMBIGUOUS_TAIL)
    };
    let place = subject.map_or_else(String::new, |subject| format!(" in {subject}"));
    format!("{} {noun} match{place}. {tail}", candidates.len())
}

/// A failure of a `tyr` command: a [`ErrorCode`], its one-line message and, for an ambiguous
/// match, the candidate IDs.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{message}")]
pub struct CliError {
    code: ErrorCode,
    message: String,
    candidates: Vec<ItemId>,
    /// Whether the candidates are folders: only the wording of the ambiguity changes.
    folders: bool,
    /// The sentence that names a profile at its `{}`; `None` when the error is not about one.
    named: Option<&'static str>,
    /// The profile the message names.
    profile: Option<String>,
}

macro_rules! fixed {
    ($($(#[$doc:meta])* $name:ident => $code:ident, $message:literal $(/ $named:literal)?;)*) => {
        impl CliError {
            $(
                $(#[$doc])*
                #[must_use]
                pub fn $name() -> Self {
                    Self {
                        $(named: Some($named),)?
                        ..Self::fixed(ErrorCode::$code, $message)
                    }
                }
            )*
        }
    };
}

impl CliError {
    /// A unit file that was edited, or that `tyr` did not write. `name` is one `tyr` defines.
    #[must_use]
    pub fn unit_edited(name: &str) -> Self {
        let message = match name {
            "tyr-agent.service" => {
                "tyr-agent.service was edited or not written by tyr. Use --force to replace it."
            }
            "tyr-agent.socket" => {
                "tyr-agent.socket was edited or not written by tyr. Use --force to replace it."
            }
            _ => "the property list was edited or not written by tyr. Use --force to replace it.",
        };
        Self::fixed(ErrorCode::Usage, message)
    }
}

fixed! {
    /// An unexpected failure; the cause is never part of the message.
    internal => Internal, "internal error. Run tyr-agent and tyr again, then report a bug if it repeats.";
    /// The agent does not support the account's key derivation.
    unsupported => Unsupported, "the agent does not support this account's key derivation. Update tyr-agent and tyr."
        / "the agent does not support the key derivation of {}. Update tyr-agent and tyr.";
    /// The server requires a newer client than this `tyr`.
    client_version_refused => ClientVersionRefused, "the server requires a newer client than this tyr. Update tyr, then run: tyr auth login"
        / "the server of {} requires a newer client than this tyr. Update tyr, then run: tyr auth login";
    /// A login was requested while logged in.
    already_logged_in => AlreadyLoggedIn, "already logged in. Run: tyr auth logout"
        / "{} is already logged in. Run: tyr auth logout";
    /// The command needs an account.
    not_logged_in => NotLoggedIn, "not logged in. Run: tyr auth login --server <URL> --email <ADDR>"
        / "{} is not logged in. Run: tyr auth login --server <URL> --email <ADDR>";
    /// The vault is locked and no prompt is possible.
    vault_locked => VaultLocked, "the vault is locked and no prompt is possible. Run: tyr vault unlock"
        / "the vault of {} is locked and no prompt is possible. Run: tyr vault unlock";
    /// The master password was wrong.
    wrong_password => WrongPassword, "wrong master password. Run the command again."
        / "wrong master password for {}. Run the command again.";
    /// The two-factor code was rejected.
    wrong_totp_code => WrongTotpCode, "the two-factor code was rejected. Run: tyr auth login"
        / "the two-factor code for {} was rejected. Run: tyr auth login";
    /// The account needs a second factor other than TOTP.
    unsupported_two_factor => UnsupportedTwoFactor, "only TOTP two-factor is supported. Use a TOTP method, then run: tyr auth login"
        / "only TOTP two-factor is supported and {} asks for another. Use a TOTP method, then run: tyr auth login";
    /// The refresh token was rejected.
    session_expired => SessionExpired, "the session expired. Run: tyr auth login"
        / "the session of {} expired. Run: tyr auth login";
    /// The server cannot be reached.
    server_unreachable => ServerUnreachable, "cannot reach the server. Check the network, then run: tyr vault sync"
        / "cannot reach the server of {}. Check the network, then run: tyr vault sync";
    /// The sync failed.
    sync_failed => SyncFailed, "the sync failed; the previous cache is kept. Run: tyr vault sync"
        / "the sync of {} failed; the previous cache is kept. Run: tyr vault sync";
    /// No item matches.
    no_match => NoMatch, "no item matches. Run: tyr item list"
        / "no item matches in {}. Run: tyr item list";
    /// Input is needed but no prompt is possible.
    prompt_required => PromptRequired, "a prompt is needed but not possible. Use --password-stdin or run from a terminal.";
    /// The agent does not answer.
    agent_unavailable => AgentUnavailable, "the agent is not running. Start it with: tyr agent start";
    /// The agent speaks another protocol version.
    agent_version_mismatch => AgentVersionMismatch, "the agent speaks another protocol version. Stop it, then run: tyr agent start";
    /// The agent was upgraded while it ran: a worker of another build (section 8).
    agent_upgraded => AgentVersionMismatch, "the agent was upgraded while it was running. Run: tyr agent restart"
        / "the agent was upgraded while it was running and cannot serve {}. Run: tyr agent restart";
    /// `tyr agent start` started an agent, or tried to, and none answers.
    agent_did_not_start => AgentUnavailable, "the agent did not answer. Run tyr-agent in a terminal to see why.";
    /// An agent answers and has no `stop`.
    agent_cannot_stop => AgentVersionMismatch, "this agent cannot be stopped from here. Stop it by hand, then run: tyr agent start";
    /// The agent answers still, after it was asked to stop.
    agent_still_running => Internal, "the agent did not stop. Stop it by hand.";
    /// No `tyr-agent` beside `tyr`.
    agent_missing => Internal, "cannot run tyr-agent. Install it in the same directory as tyr.";
    /// The `tyr-agent` beside `tyr` fails the check of a program.
    agent_unsafe => Internal, "tyr-agent or its directory has unsafe ownership or permissions. Fix them.";
    /// The socket directory is unsafe.
    socket_location_unsafe => Internal, "the socket directory is unsafe or cannot be created. Run: tyr vault status";
    /// The service manager failed, or a file of an agent command could not be written.
    manager_failed => Internal, "the command failed. Run tyr agent status, and see the log of the service manager.";
    /// Units need a service manager and a home directory.
    no_service_manager => Unsupported, "there is no service manager to install units for. Start the agent with: tyr agent start";
    /// The agent is in the Nix store and no profile links it.
    agent_in_nix_store => Unsupported, "tyr-agent is under /nix/store and no profile links it. Install tyr with nix profile, or write the unit by hand.";
    /// A path cannot be written into a unit file.
    unit_value => Unsupported, "a path cannot be written into a unit file.";
    /// `install` and `uninstall` with `TYR_AGENT_SOCK` set.
    socket_override_set => Usage, "TYR_AGENT_SOCK is set. Unset it to install or uninstall the units.";
    /// No folder matches the selector.
    no_folder_match => NoMatch, "no folder matches. Run: tyr folder list"
        / "no folder matches in {}. Run: tyr folder list";
    /// The item has no such field.
    field_absent => FieldAbsent, "the item has no such field. Run: tyr item get <item>"
        / "the item in {} has no such field. Run: tyr item get <item>";
    /// The server is limiting sign-in attempts.
    rate_limited => RateLimited, "the server is limiting sign-in attempts. Wait a minute, then run: tyr auth login"
        / "the server of {} is limiting sign-in attempts. Wait a minute, then run: tyr auth login";
    /// The server is limiting requests while syncing.
    sync_rate_limited => RateLimited, "the server is limiting requests. Wait a minute, then run: tyr vault sync"
        / "the server of {} is limiting requests. Wait a minute, then run: tyr vault sync";
    /// The user cancelled at a prompt.
    cancelled => Cancelled, "cancelled.";
    /// The vault was never synced: there is no cache.
    not_synced => NotSynced, "the vault has not been synced. Run: tyr vault sync"
        / "the vault of {} has not been synced. Run: tyr vault sync";
    /// A vault nothing of which could be decrypted with the key the agent holds.
    undecryptable => Internal, "the vault could not be decrypted with the key the agent holds. Run: tyr vault lock, then tyr vault unlock"
        / "the vault of {} could not be decrypted with the key the agent holds. Run: tyr vault lock, then tyr vault unlock";
    /// The item's TOTP secret is in a format `tyr` does not support.
    totp_unsupported => TotpUnsupported, "the item's TOTP secret is in a format tyr does not support."
        / "the item's TOTP secret in {} is in a format tyr does not support.";
    /// The agent refused the TOTP secret of a write.
    totp_unsupported_write => TotpUnsupported, "the TOTP secret is in a format tyr does not support."
        / "the TOTP secret for {} is in a format tyr does not support.";
    /// The notes are over the limit.
    notes_too_long => Usage, "the notes are too long: at most 7439 bytes.";
    /// A secret or a field is empty.
    empty_value => Usage, "a value must not be empty. Run: tyr item create --help";
    /// A secret is not text.
    not_text => Usage, "a value is not valid UTF-8. Run: tyr item create --help";
    /// The `--stdin-json` document is over the limit.
    document_too_large => Usage, "the --stdin-json document is over 64 KiB. Run: tyr item create --help";
    /// The `--stdin-json` document is not what `cli-input.schema.json` describes.
    document_invalid => Usage, "the --stdin-json document is not valid. See cli-input.schema.json. Run: tyr item create --help";
    /// A field of a document is too long.
    value_too_long => Usage, "a value is too long.";
    /// A field of the chosen item could not be decrypted.
    item_undecryptable => Internal, "the item could not be decrypted. Run: tyr vault sync"
        / "the item in {} could not be decrypted. Run: tyr vault sync";
    /// A line typed or piped is longer than the limit.
    input_too_long => Usage, "the input line is too long.";
    /// `--server` is not an accepted URL.
    server_url_invalid => Usage, "--server must be an https URL (http is accepted for localhost only). Run: tyr auth login --help";
    /// `--email` is not an email address.
    email_invalid => Usage, "--email must be an email address. Run: tyr auth login --help";
    /// `--ca-file` is not a usable PEM file.
    ca_file_invalid => Usage, "--ca-file must be a PEM file with at least one certificate. Run: tyr auth login --help";
    /// A first login has no server.
    server_required => Usage, "--server is required on the first login. Run: tyr auth login --help";
    /// The server cannot be reached while logging in.
    login_unreachable => ServerUnreachable, "cannot reach the server. Check the network and --server, then run: tyr auth login"
        / "cannot reach the server of {}. Check the network and --server, then run: tyr auth login";
    /// The first sync of `auth login` failed; the login is kept.
    first_sync_failed => SyncFailed, "logged in, but the first sync failed. Run: tyr vault sync"
        / "logged in to {}, but the first sync failed. Run: tyr vault sync";
    /// The server limited the first sync of `auth login`; the login is kept.
    first_sync_rate_limited => RateLimited, "logged in, but the first sync failed. Run: tyr vault sync"
        / "logged in to {}, but the first sync failed. Run: tyr vault sync";
    /// The first sync of `auth login` could not reach the server; the login is kept.
    first_sync_unreachable => ServerUnreachable, "logged in, but the first sync failed. Run: tyr vault sync"
        / "logged in to {}, but the first sync failed. Run: tyr vault sync";
    /// The server's certificate was not accepted.
    certificate_rejected => ServerUnreachable, "the server's certificate was not accepted. For a private CA run: tyr auth login --ca-file <PATH>"
        / "the certificate of the server of {} was not accepted. For a private CA run: tyr auth login --ca-file <PATH>";
    /// The server's answer is not one `tyr` understands.
    answer_not_understood => ServerUnreachable, "the server answered something tyr does not understand. Check --server, then run: tyr auth login"
        / "the server of {} answered something tyr does not understand. Check --server, then run: tyr auth login";
    /// The state directory or a file in it fails the ownership and mode rules (`TM-DISK-5`,
    /// `TM-DISK-7`).
    state_unsafe => StateUnsafe, "the tyr state directory or a file in it has unsafe ownership or permissions. Fix them, or remove the directory and log in again."
        / "the tyr state for {} has unsafe ownership or permissions. Fix them, or remove the state directory and log in again.";
    /// The process could not disable its core dumps (`TM-MEM-11`).
    core_dumps_on => Internal, "cannot disable core dumps";
    /// `man generate` cannot create the directory or write a page.
    man_unwritable => Internal, "cannot write the man pages. Check the directory and its permissions.";
    /// The state is corrupt, of another version, or has no usable directory.
    state_unreadable => StateUnreadable, "the tyr state is unreadable. Remove the state directory and log in again."
        / "the tyr state for {} is unreadable. Remove the state directory and log in again.";
    /// The configuration file or its directory fails `TM-DISK-10`.
    config_unsafe => ConfigUnsafe, "the configuration file or its directory has unsafe ownership or permissions. Fix them. Its path: tyr config path";
    /// The configuration file is not valid, or no location is usable.
    config_invalid => ConfigInvalid, "the configuration file is not valid. Fix it. Its path: tyr config path";
    /// The pinentry program or its directory fails `TM-ACTOR-8`.
    pinentry_unsafe => PinentryUnsafe, "the pinentry program or its directory has unsafe ownership or permissions. Fix them, or choose another: tyr config set pinentry.program <PATH>";
    /// The pinentry program could not be used.
    pinentry_failed => PinentryFailed, "the pinentry program could not be used. Check it: tyr config get pinentry.program";
    /// A ninth profile.
    too_many_profiles => Usage, "this agent already holds 8 profiles. Log in under an existing one.";
    /// Another command holds the state lock past the bound; nothing changed.
    state_busy => StateBusy, "the agent is busy with another sync or change of this vault. Run the command again."
        / "the agent is busy with another sync or change of the vault of {}. Run the command again.";
    /// The ID is not in the cache: the item may be new on the server.
    no_match_unsynced => NoMatch, "no item matches. Run: tyr item list. If the item is new, run: tyr vault sync"
        / "no item matches in {}. Run: tyr item list. If the item is new, run: tyr vault sync";
    /// A write on an organization item.
    organization_item => OrganizationItem, "the item belongs to an organization and tyr does not change those. Use another client."
        / "the item in {} belongs to an organization and tyr does not change those. Use another client.";
    /// A write on an item that is not a login.
    not_a_login => NotALogin, "the item is not a login and tyr changes logins only. Use another client."
        / "the item in {} is not a login and tyr changes logins only. Use another client.";
    /// A write on an item stored in a format `tyr` cannot read.
    unreadable_format => UnreadableFormat, "the item is stored in a format tyr cannot read yet and tyr changes only what it can read. Use another client."
        / "the item in {} is stored in a format tyr cannot read yet and tyr changes only what it can read. Use another client.";
    /// An edit of an item stored in a format `tyr` reads and does not write.
    read_only_format => ReadOnlyFormat, "the item is stored in a format tyr reads but does not write yet. Use another client to change it."
        / "the item in {} is stored in a format tyr reads but does not write yet. Use another client to change it.";
    /// A write that wants the item out of the trash.
    item_trashed => ItemTrashed, "the item is in the trash. Run: tyr item restore <ID>, or delete it for good with: tyr item delete <ID> --permanent"
        / "the item in {} is in the trash. Run: tyr item restore <ID>, or delete it for good with: tyr item delete <ID> --permanent";
    /// A write that wants the item in the trash.
    item_not_trashed => ItemNotTrashed, "the item is not in the trash. Run: tyr item delete <ID>"
        / "the item in {} is not in the trash. Run: tyr item delete <ID>";
    /// An edit of an item with a value in an encryption format `tyr` does not write.
    unsupported_encryption => UnsupportedEncryption, "the item holds a value in an encryption format tyr does not support. Use another client."
        / "the item in {} holds a value in an encryption format tyr does not support. Use another client.";
    /// A cached folder already has the name.
    folder_exists => FolderExists, "a folder with that name already exists. Choose another name."
        / "a folder with that name already exists in {}. Choose another name.";
    /// The server rejected a write; the ordinary sync that followed succeeded.
    write_rejected_synced => WriteRejected, "the server rejected the change; the vault was synced. Check the item, then run the command again."
        / "the server of {} rejected the change; the vault was synced. Check the item, then run the command again.";
    /// The server rejected a write; the ordinary sync that followed failed too.
    write_rejected => WriteRejected, "the server rejected the change. Run: tyr vault sync, then run the command again."
        / "the server of {} rejected the change. Run: tyr vault sync, then run the command again.";
    /// A write that may have been applied.
    outcome_unknown => OutcomeUnknown, "no answer from the server; the change may have been applied. Run: tyr vault sync, and check before running the command again."
        / "no answer from the server of {}; the change may have been applied. Run: tyr vault sync, and check before running the command again.";
    /// The server limited a write; nothing was applied.
    write_rate_limited => RateLimited, "the server is limiting requests; nothing was changed. Wait a minute, then run the command again."
        / "the server of {} is limiting requests; nothing was changed. Wait a minute, then run the command again.";
    /// A write could not reach the server; nothing was applied.
    write_unreachable => ServerUnreachable, "cannot reach the server; nothing was changed. Check the network, then run the command again."
        / "cannot reach the server of {}; nothing was changed. Check the network, then run the command again.";
    /// The account or session changed while a prompt was open.
    account_changed => NotLoggedIn, "the account changed while the prompt was open. Run: tyr auth login"
        / "the account of {} changed while the prompt was open. Run: tyr auth login";
    /// `config set` or `config unset` cannot rewrite the file.
    config_unmanaged => ConfigUnsafe, "the configuration file is managed outside tyr and was not changed. Edit it where it is managed.";
    /// An `internal` the agent answered.
    agent_internal => Internal, "internal error. Run tyr-agent and tyr again, then report a bug if it repeats."
        / "internal error for {}. Run tyr-agent and tyr again, then report a bug if it repeats.";
}

impl CliError {
    fn fixed(code: ErrorCode, message: &'static str) -> Self {
        Self {
            code,
            message: message.to_owned(),
            candidates: Vec::new(),
            folders: false,
            named: None,
            profile: None,
        }
    }

    /// A usage error with a fixed message (see [`crate::usage`]).
    #[must_use]
    pub fn usage_default() -> Self {
        Self::fixed(ErrorCode::Usage, "invalid usage. Run: tyr --help")
    }

    /// A usage error. Crate-private: the message may only be built by [`crate::usage`] from
    /// fixed sentences and names `tyr` defines, never from what the user typed.
    pub(crate) const fn usage(message: String) -> Self {
        Self {
            code: ErrorCode::Usage,
            message,
            candidates: Vec::new(),
            folders: false,
            named: None,
            profile: None,
        }
    }

    /// More than one item matches. Takes the first two candidates and the rest, so fewer than
    /// two is not representable.
    #[must_use]
    pub fn ambiguous_match(first: ItemId, second: ItemId, rest: Vec<ItemId>) -> Self {
        let mut candidates = vec![first, second];
        candidates.extend(rest);
        Self {
            code: ErrorCode::AmbiguousMatch,
            message: ambiguity(&candidates, false, None),
            candidates,
            folders: false,
            named: None,
            profile: None,
        }
    }

    /// More than one folder matches (`cli-surface.md` section 3.18): the folder IDs.
    #[must_use]
    pub fn ambiguous_folders(first: ItemId, second: ItemId, rest: Vec<ItemId>) -> Self {
        let mut candidates = vec![first, second];
        candidates.extend(rest);
        Self {
            code: ErrorCode::AmbiguousMatch,
            message: ambiguity(&candidates, true, None),
            candidates,
            folders: true,
            named: None,
            profile: None,
        }
    }

    /// The error as told for the selected profile (`cli-surface.md` section 14): an error about
    /// an account names it in its sentence, and every `Run:` hint repeats it
    /// ([`name_profile`]). With no selector nothing changes.
    #[must_use]
    pub fn for_profile(mut self, selected: Option<&str>) -> Self {
        let Some(name) = selected else {
            return self;
        };
        let subject = format!("the profile {name}");
        if self.code == ErrorCode::AmbiguousMatch {
            self.message = ambiguity(&self.candidates, self.folders, Some(&subject));
            self.profile = Some(name.to_owned());
        } else if let Some(sentence) = self.named {
            self.message = sentence.replace("{}", &subject);
            self.profile = Some(name.to_owned());
        }
        self.message = name_profile(self.message, selected);
        self
    }

    /// A `not_logged_in` of `default` while `others` are logged in: say so and list them
    /// (`cli-surface.md` section 14). Any other error, or an empty list, is returned unchanged.
    #[must_use]
    pub fn with_other_logins(self, others: &[String]) -> Self {
        if others.is_empty() || self != Self::not_logged_in() {
            return self;
        }
        Self {
            message: format!(
                "the profile default is not logged in; logged in: {}. Select one with --profile <NAME>, or run: tyr auth login --server <URL> --email <ADDR>",
                others.join(", ")
            ),
            named: None,
            profile: Some("default".to_owned()),
            ..self
        }
    }

    /// Whether this is the plain `not_logged_in`, before any naming.
    #[must_use]
    pub fn is_not_logged_in(&self) -> bool {
        *self == Self::not_logged_in()
    }

    /// The profile the message names.
    #[must_use]
    pub fn profile(&self) -> Option<&str> {
        self.profile.as_deref()
    }

    /// The `code` string.
    #[must_use]
    pub const fn code(&self) -> ErrorCode {
        self.code
    }

    /// The exit code.
    #[must_use]
    pub const fn exit_code(&self) -> u8 {
        self.code.exit_code()
    }

    /// The candidate IDs; empty unless the code is `ambiguous_match`.
    #[must_use]
    pub fn candidates(&self) -> &[ItemId] {
        &self.candidates
    }

    /// The message of the JSON document: one line, no `tyr:` prefix, no candidate IDs.
    #[must_use]
    pub fn message(&self) -> &str {
        &self.message
    }

    /// The human stderr line, with the `tyr:` prefix. An ambiguous match lists the IDs.
    #[must_use]
    pub fn human_line(&self) -> String {
        if self.code == ErrorCode::AmbiguousMatch {
            let ids = self
                .candidates
                .iter()
                .map(ItemId::as_str)
                .collect::<Vec<_>>()
                .join(", ");
            // The message is "<count> <noun> match[ in <profile>]. <tail>": the IDs go before the
            // first full stop, which neither a count nor a profile name holds.
            if let Some((head, tail)) = self.message.split_once(". ") {
                return format!("tyr: {head}: {ids}. {tail}");
            }
        }
        format!("tyr: {}", self.message)
    }

    /// The error document: one line, `{"error": {...}}`.
    #[must_use]
    pub fn json_line(&self) -> String {
        #[derive(Serialize)]
        struct Body<'a> {
            code: ErrorCode,
            message: &'a str,
            exit_code: u8,
            #[serde(skip_serializing_if = "<[&str]>::is_empty")]
            candidates: Vec<&'a str>,
            #[serde(skip_serializing_if = "Option::is_none")]
            profile: Option<&'a str>,
        }
        #[derive(Serialize)]
        struct Document<'a> {
            error: Body<'a>,
        }
        let document = Document {
            error: Body {
                code: self.code,
                message: &self.message,
                exit_code: self.exit_code(),
                candidates: self.candidates.iter().map(ItemId::as_str).collect(),
                profile: self.profile(),
            },
        };
        // A struct of strings and integers always serializes.
        // arch-lint: allow(no-silent-result-drop)
        serde_json::to_string(&document).unwrap_or_default()
    }
}

/// Write `error` on `stderr` (one JSON document under `--json`, one `tyr:` line otherwise) and
/// return the exit code. stdout is never written on an error (`TM-LEAK-6`).
pub fn report(error: &CliError, json: bool, stderr: &mut impl Write) -> u8 {
    report_color(error, json, false, stderr)
}

/// [`report`], with the `tyr:` prefix of the human line painted when `color`. The JSON document
/// is never painted.
pub fn report_color(error: &CliError, json: bool, color: bool, stderr: &mut impl Write) -> u8 {
    let line = if json {
        error.json_line()
    } else {
        let human = error.human_line();
        match (color, human.strip_prefix("tyr:")) {
            (true, Some(rest)) => format!("{}{rest}", paint(true, ERROR, "tyr:")),
            _ => human,
        }
    };
    // Nothing more can be done when stderr itself is closed.
    // arch-lint: allow(no-silent-result-drop)
    writeln!(stderr, "{line}").ok();
    error.exit_code()
}

/// Map a failure to connect to the agent to an error. The cause is never forwarded
/// (`TM-LEAK-3`).
#[must_use]
pub fn from_connect_error(error: &ConnectError) -> CliError {
    match error {
        ConnectError::Unavailable(_) => CliError::agent_unavailable(),
        ConnectError::VersionMismatch { .. } => CliError::agent_version_mismatch(),
        ConnectError::Protocol(_) => CliError::internal(),
    }
}

/// Which request an answer is for, where one code of the agent means two things
/// (`ipc-contract.md` section 7).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Answering {
    /// Any request without a case of its own.
    Request,
    /// `sign-in`, its check included.
    SignIn,
    /// `unlock`.
    Unlock,
    /// `sync`.
    Sync,
    /// The first sync of a `sign-in`: the login is kept.
    FirstSync,
}

/// Map a failed request on a connected agent to an error. The cause and the agent's message are
/// never forwarded (`TM-LEAK-3`).
#[must_use]
pub fn from_request_error(error: &RequestError) -> CliError {
    from_request_in(Answering::Request, error)
}

/// [`from_request_error`] for the answer of `answering`.
#[must_use]
pub fn from_request_in(answering: Answering, error: &RequestError) -> CliError {
    match error {
        RequestError::Timeout | RequestError::Closed => CliError::agent_unavailable(),
        RequestError::Agent { code, detail, .. } => {
            from_agent_error(answering, *code, detail.as_deref())
        }
        RequestError::Protocol(_) | RequestError::Oversized => CliError::internal(),
        RequestError::Unconfirmed => CliError::outcome_unknown(),
    }
}

/// Map a failure to read the configuration to an error. The cause is never forwarded
/// (`TM-LEAK-2`).
#[must_use]
pub fn from_config_error(error: tyr_config::ConfigError) -> CliError {
    match error {
        tyr_config::ConfigError::Unsafe => CliError::config_unsafe(),
        tyr_config::ConfigError::Invalid => CliError::config_invalid(),
        // A write only: reading reports such a file as invalid.
        tyr_config::ConfigError::RetryOrder(min) => crate::usage::retry_order(min),
        tyr_config::ConfigError::TooManyProfiles => crate::usage::too_many_profile_tables(),
        tyr_config::ConfigError::Io => CliError::internal(),
    }
}

/// Map a failure to rewrite the configuration to an error: an unsafe file is "managed outside
/// tyr". The cause is never forwarded (`TM-LEAK-2`).
#[must_use]
pub fn from_config_write_error(error: tyr_config::ConfigError) -> CliError {
    match error {
        tyr_config::ConfigError::Unsafe => CliError::config_unmanaged(),
        other => from_config_error(other),
    }
}

/// Map a failure to get an item secret. What was typed is never forwarded. `notes` is whether
/// the secret was the notes, which have a limit of their own.
#[must_use]
pub fn from_item_secret_error(error: ItemSecretError, notes: bool) -> CliError {
    match error {
        ItemSecretError::Unavailable => CliError::prompt_required(),
        ItemSecretError::Cancelled => CliError::cancelled(),
        ItemSecretError::TooLong if notes => CliError::notes_too_long(),
        ItemSecretError::TooLong => CliError::input_too_long(),
        ItemSecretError::Failed => CliError::internal(),
        ItemSecretError::PinentryUnsafe => CliError::pinentry_unsafe(),
        ItemSecretError::PinentryFailed => CliError::pinentry_failed(),
    }
}

/// Map a failure to ask for a value to an error. What was typed is never forwarded.
#[must_use]
pub fn from_prompt_error(error: PromptError) -> CliError {
    match error {
        PromptError::Unavailable => CliError::prompt_required(),
        PromptError::Cancelled => CliError::cancelled(),
        PromptError::TooLong => CliError::input_too_long(),
        PromptError::Failed => CliError::internal(),
        PromptError::PinentryUnsafe => CliError::pinentry_unsafe(),
        PromptError::PinentryFailed => CliError::pinentry_failed(),
    }
}

/// Map an error code and detail answered by the agent to an error: the identity, but for the rows
/// of `ipc-contract.md` section 7. The agent's own message is never forwarded (`TM-LEAK-3`).
#[must_use]
pub fn from_agent_error(
    answering: Answering,
    code: tyr_ipc::ErrorCode,
    detail: Option<&str>,
) -> CliError {
    use tyr_ipc::ErrorCode as Code;
    match code {
        Code::AgentVersionMismatch => CliError::agent_upgraded(),
        Code::Locked => CliError::vault_locked(),
        Code::WrongPassword => CliError::wrong_password(),
        // A key derivation the agent does not support, or a request it does not implement.
        Code::Unsupported => match answering {
            Answering::SignIn | Answering::Unlock => CliError::unsupported(),
            Answering::Request | Answering::Sync | Answering::FirstSync => {
                CliError::agent_version_mismatch()
            }
        },
        Code::Internal if detail == Some("undecryptable") => CliError::undecryptable(),
        Code::Internal if detail == Some("item_undecryptable") => CliError::item_undecryptable(),
        // A selection with several matches carries its IDs, which the read reads itself.
        Code::InvalidRequest | Code::TooLarge | Code::Internal | Code::AmbiguousMatch => {
            CliError::agent_internal()
        }
        Code::NotSynced => CliError::not_synced(),
        Code::NoMatch if detail == Some("id_not_cached") => CliError::no_match_unsynced(),
        Code::NoMatch => CliError::no_match(),
        Code::FieldAbsent => CliError::field_absent(),
        Code::TotpUnsupported => CliError::totp_unsupported(),
        Code::Usage => usage_of(detail),
        Code::NotLoggedIn if detail == Some("account_changed") => CliError::account_changed(),
        Code::NotLoggedIn => CliError::not_logged_in(),
        Code::AlreadyLoggedIn => CliError::already_logged_in(),
        Code::WrongTotpCode => CliError::wrong_totp_code(),
        Code::UnsupportedTwoFactor => CliError::unsupported_two_factor(),
        Code::ClientVersionRefused => CliError::client_version_refused(),
        Code::SessionExpired => CliError::session_expired(),
        Code::ServerUnreachable => unreachable_of(answering, detail),
        Code::RateLimited => match answering {
            Answering::FirstSync => CliError::first_sync_rate_limited(),
            Answering::Sync => CliError::sync_rate_limited(),
            Answering::Request | Answering::SignIn | Answering::Unlock => CliError::rate_limited(),
        },
        Code::SyncFailed if answering == Answering::FirstSync => CliError::first_sync_failed(),
        Code::SyncFailed => CliError::sync_failed(),
        Code::StateBusy => CliError::state_busy(),
        Code::StateUnsafe => CliError::state_unsafe(),
        Code::StateUnreadable => CliError::state_unreadable(),
        Code::WriteRejected => CliError::write_rejected(),
        Code::OutcomeUnknown => CliError::outcome_unknown(),
        Code::OrganizationItem => CliError::organization_item(),
        Code::NotALogin => CliError::not_a_login(),
        Code::UnreadableFormat => CliError::unreadable_format(),
        Code::ReadOnlyFormat => CliError::read_only_format(),
        Code::ItemTrashed => CliError::item_trashed(),
        Code::ItemNotTrashed => CliError::item_not_trashed(),
        Code::UnsupportedEncryption => CliError::unsupported_encryption(),
        Code::FolderExists => CliError::folder_exists(),
    }
}

fn usage_of(detail: Option<&str>) -> CliError {
    match detail {
        Some("server_required") => CliError::server_required(),
        Some("server_invalid") => CliError::server_url_invalid(),
        Some("email_required" | "email_invalid") => CliError::email_invalid(),
        Some("ca_file_invalid") => CliError::ca_file_invalid(),
        Some("too_many_profiles") => CliError::too_many_profiles(),
        _ => CliError::usage_default(),
    }
}

fn unreachable_of(answering: Answering, detail: Option<&str>) -> CliError {
    match (answering, detail) {
        (Answering::FirstSync, _) => CliError::first_sync_unreachable(),
        (_, Some("certificate")) => CliError::certificate_rejected(),
        (Answering::SignIn, Some("not_understood")) => CliError::answer_not_understood(),
        (Answering::SignIn, _) => CliError::login_unreachable(),
        _ => CliError::server_unreachable(),
    }
}

impl fmt::Display for ItemId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// The candidates of an `ambiguous_match` answer, of items or of folders.
pub(crate) fn ambiguous(candidates: &[String], folders: bool) -> CliError {
    let ids: Result<Vec<ItemId>, _> = candidates.iter().map(|id| ItemId::parse(id)).collect();
    // An ID that is not one is an answer outside the contract.
    // arch-lint: allow(no-silent-result-drop)
    let mut ids = ids.ok().unwrap_or_default().into_iter();
    match (ids.next(), ids.next()) {
        (Some(first), Some(second)) if folders => {
            CliError::ambiguous_folders(first, second, ids.collect())
        }
        (Some(first), Some(second)) => CliError::ambiguous_match(first, second, ids.collect()),
        _ => CliError::internal(),
    }
}

/// Map a refused check or write (`cli-surface.md` section 8). `synced` and `detail` only pick
/// the message of a code. The agent's message is never forwarded (`TM-LEAK-3`).
#[must_use]
pub fn from_write_error(error: &RequestError) -> CliError {
    use tyr_ipc::ErrorCode as Code;
    let RequestError::Agent {
        code,
        detail,
        refusal,
        ..
    } = error
    else {
        return from_request_error(error);
    };
    let detail = detail.as_deref();
    let none = Refusal::default();
    // A refusal with no further field says nothing more.
    // arch-lint: allow(no-silent-result-drop)
    let refusal = refusal.as_deref().unwrap_or(&none);
    let folder = detail == Some("folder");
    match code {
        Code::WriteRejected if refusal.synced == Some(true) => CliError::write_rejected_synced(),
        Code::NoMatch if folder => CliError::no_folder_match(),
        Code::AmbiguousMatch => ambiguous(&refusal.candidates, folder),
        Code::ServerUnreachable if detail == Some("certificate") => {
            CliError::certificate_rejected()
        }
        Code::ServerUnreachable => CliError::write_unreachable(),
        Code::RateLimited => CliError::write_rate_limited(),
        Code::TotpUnsupported => CliError::totp_unsupported_write(),
        Code::Usage if detail == Some("empty") => CliError::empty_value(),
        Code::Usage if detail == Some("no_edit") => crate::item_input::nothing_to_edit(),
        Code::Usage if detail == Some("permanent_by_url") => crate::usage::permanent_by_url(),
        _ => from_agent_error(Answering::Request, *code, detail),
    }
}
