//! Responses of the protocol, version 2 (`ipc-contract.md` sections 4, 6 and 7).

use std::fmt;
use std::io::{self, Write};

use serde::de::IgnoredAny;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::framing::{LineBuffer, LineTooLong};
use crate::message::Id;
use crate::read::{
    FolderListOk, FolderListWire, ItemGetOk, ItemListOk, ItemListWire, ItemTotpOk, SelectionWire,
    Skipped, write_folder_list, write_item_get, write_item_list, write_item_totp,
};
use crate::write::{CheckOk, WriteOk};

/// Stable error codes (`ipc-contract.md` section 7).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
    /// The agent is locked.
    Locked,
    /// The master password was wrong.
    WrongPassword,
    /// The request was malformed.
    InvalidRequest,
    /// The request type is not implemented.
    Unsupported,
    /// The request line, or the answer to it, exceeded the size bound.
    TooLarge,
    /// An unexpected failure in the agent.
    Internal,
    /// A field the model refuses, or a missing server or email.
    Usage,
    /// There is no session, or the account changed.
    NotLoggedIn,
    /// A session exists already.
    AlreadyLoggedIn,
    /// The server rejected the second-factor code.
    WrongTotpCode,
    /// The account needs a second factor other than TOTP.
    UnsupportedTwoFactor,
    /// The server requires a newer client.
    ClientVersionRefused,
    /// The server rejected the session.
    SessionExpired,
    /// The server could not be reached or understood.
    ServerUnreachable,
    /// The server is limiting requests.
    RateLimited,
    /// The sync failed.
    SyncFailed,
    /// Another command holds the state.
    StateBusy,
    /// The local state has unsafe ownership or permissions.
    StateUnsafe,
    /// The local state cannot be read.
    StateUnreadable,
    /// There is no cache.
    NotSynced,
    /// No item matches.
    NoMatch,
    /// More than one item matches.
    AmbiguousMatch,
    /// The item has no such field.
    FieldAbsent,
    /// The TOTP secret is in a form that is not supported.
    TotpUnsupported,
    /// The server answered a write with a rejection: not applied.
    WriteRejected,
    /// A write was sent and its outcome is not known.
    OutcomeUnknown,
    /// The item belongs to an organization.
    OrganizationItem,
    /// The item is not a login.
    NotALogin,
    /// The item is stored in a format that cannot be read.
    UnreadableFormat,
    /// The item is stored in a format that is read and not written.
    ReadOnlyFormat,
    /// The item is in the trash.
    ItemTrashed,
    /// The item is not in the trash.
    ItemNotTrashed,
    /// The item holds a value in an unsupported encryption format.
    UnsupportedEncryption,
    /// A folder has that name already.
    FolderExists,
    /// The worker of the profile is of another build than the supervisor, which was upgraded
    /// while it ran (`ipc-contract.md` section 11.3).
    AgentVersionMismatch,
}

impl ErrorCode {
    /// The name on the wire, for a line of a log.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Locked => "locked",
            Self::WrongPassword => "wrong_password",
            Self::InvalidRequest => "invalid_request",
            Self::Unsupported => "unsupported",
            Self::TooLarge => "too_large",
            Self::Internal => "internal",
            Self::Usage => "usage",
            Self::NotLoggedIn => "not_logged_in",
            Self::AlreadyLoggedIn => "already_logged_in",
            Self::WrongTotpCode => "wrong_totp_code",
            Self::UnsupportedTwoFactor => "unsupported_two_factor",
            Self::ClientVersionRefused => "client_version_refused",
            Self::SessionExpired => "session_expired",
            Self::ServerUnreachable => "server_unreachable",
            Self::RateLimited => "rate_limited",
            Self::SyncFailed => "sync_failed",
            Self::StateBusy => "state_busy",
            Self::StateUnsafe => "state_unsafe",
            Self::StateUnreadable => "state_unreadable",
            Self::NotSynced => "not_synced",
            Self::NoMatch => "no_match",
            Self::AmbiguousMatch => "ambiguous_match",
            Self::FieldAbsent => "field_absent",
            Self::TotpUnsupported => "totp_unsupported",
            Self::WriteRejected => "write_rejected",
            Self::OutcomeUnknown => "outcome_unknown",
            Self::OrganizationItem => "organization_item",
            Self::NotALogin => "not_a_login",
            Self::UnreadableFormat => "unreadable_format",
            Self::ReadOnlyFormat => "read_only_format",
            Self::ItemTrashed => "item_trashed",
            Self::ItemNotTrashed => "item_not_trashed",
            Self::UnsupportedEncryption => "unsupported_encryption",
            Self::FolderExists => "folder_exists",
            Self::AgentVersionMismatch => "agent_version_mismatch",
        }
    }
}

/// The `error` object of a response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ErrorBody {
    /// The stable error code.
    pub code: ErrorCode,
    /// A human-readable message.
    pub message: String,
    /// A stable string from a closed list per code (`ipc-contract.md` section 7).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    /// On `locked`: the account stamp the unlock needs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stamp: Option<Box<str>>,
    /// On `ambiguous_match`: the IDs, in the order of `item list`.
    #[serde(default, skip_serializing_if = "no_candidates")]
    pub candidates: Box<[String]>,
    /// On an error of a selection: what was left out.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub skipped: Option<Skipped>,
    /// On `write_rejected`: whether the sync that followed succeeded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub synced: Option<bool>,
}

#[allow(clippy::borrowed_box, reason = "serde calls it with the field's type")]
fn no_candidates(candidates: &Box<[String]>) -> bool {
    candidates.is_empty()
}

impl ErrorBody {
    /// An error with no other field.
    #[must_use]
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            detail: None,
            stamp: None,
            candidates: Box::default(),
            skipped: None,
            synced: None,
        }
    }
}

/// The `ok` payload of `hello`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HelloOk {
    /// The protocol version the agent speaks.
    pub protocol: u32,
    /// The agent build identifier.
    pub build: String,
    /// The request types the agent implements.
    pub capabilities: Vec<String>,
}

/// The lock state reported by `status`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LockState {
    /// The agent does not hold the user key.
    Locked,
    /// The agent holds the user key.
    Unlocked,
}

/// The `ok` payload of `status`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatusOk {
    /// Whether the profile has a session.
    pub logged_in: bool,
    /// The account stamp, `None` with no session.
    pub stamp: Option<String>,
    /// Whether the agent is locked.
    pub state: LockState,
    /// The idle timeout in seconds.
    pub idle_timeout_secs: u64,
    /// The `synced_at` of the cache, RFC 3339 UTC.
    pub last_sync: Option<String>,
    /// The periodic sync.
    pub background_sync: BackgroundSync,
    /// The notification channel.
    pub notifications: NotificationState,
}

/// The state of the periodic sync.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BackgroundState {
    /// The timer runs.
    On,
    /// The timer is off, or there is no session.
    Off,
    /// The session was rejected.
    Stopped,
}

/// The last failed background run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncFailure {
    /// When it ended, RFC 3339 UTC.
    pub at: String,
    /// What a command would have been answered.
    pub kind: ErrorCode,
}

/// The periodic sync, as `status` reports it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackgroundSync {
    /// Whether it runs.
    pub state: BackgroundState,
    /// The end of the last successful run.
    pub last_success: Option<String>,
    /// The last failed run.
    pub last_failure: Option<SyncFailure>,
}

/// The state of the notification channel.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NotificationState {
    /// Switched off, or there is no session.
    Off,
    /// Being connected.
    Connecting,
    /// Connected.
    Connected,
    /// The last attempt failed.
    Unavailable,
}

/// The `ok` payload of `account`. The server and the email are PRIVATE: `Debug` shows neither.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountOk {
    /// Whether the profile has a session.
    pub logged_in: bool,
    /// The server, kept across a sign-out.
    pub server: Option<String>,
    /// The email, kept across a sign-out.
    pub email: Option<String>,
    /// The account stamp.
    pub stamp: Option<String>,
}

impl fmt::Debug for AccountOk {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AccountOk")
            .field("logged_in", &self.logged_in)
            .finish_non_exhaustive()
    }
}

/// The `ok` payload of `sync`, and the first sync of a `sign-in`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncOk {
    /// The items the read view holds.
    pub items: u64,
    /// The folders.
    pub folders: u64,
    /// When the cache was written, RFC 3339 UTC.
    pub synced_at: String,
    /// The entries that could not be held.
    pub skipped: u64,
    /// The ciphers kept in a format that cannot be read.
    pub unreadable: u64,
}

/// The `ok` payload of `sign-in` with a password. A check answers `{}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum SignInOk {
    /// The server wants a TOTP code; nothing was written.
    TwoFactorRequired,
    /// Signed in.
    SignedIn {
        /// The new account stamp.
        stamp: String,
        /// The first sync, or `None` when it failed.
        sync: Option<SyncOk>,
        /// Why the first sync failed.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        sync_error: Option<Box<ErrorBody>>,
    },
}

/// The `ok` payload of `sign-out` with `all`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedOutOk {
    /// The profiles that were signed out.
    pub signed_out: u64,
}

/// One profile of the `profiles` answer. The server and the email are PRIVATE: `Debug` shows
/// neither. With `error` set the other fields are `null`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProfileRow {
    /// The name, which is PUBLIC.
    pub profile: String,
    /// Whether it has a session.
    pub logged_in: Option<bool>,
    /// The server, kept across a sign-out.
    pub server: Option<String>,
    /// The email, kept across a sign-out.
    pub email: Option<String>,
    /// Whether it holds its key.
    pub state: Option<LockState>,
    /// The failure its sync is in now; `None` with none, when logged out or when not reported.
    pub sync_failure: Option<SyncFailure>,
    /// Whether its session was rejected; `None` when logged out or when not reported.
    pub sync_stopped: Option<bool>,
    /// Its notification channel; `None` when logged out or when not reported.
    pub notifications: Option<NotificationState>,
    /// Why its state cannot be read: `state_unsafe` or `state_unreadable`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<ErrorCode>,
}

impl fmt::Debug for ProfileRow {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProfileRow")
            .field("profile", &self.profile)
            .finish_non_exhaustive()
    }
}

/// The `ok` payload of `profiles`. There are at most eight rows, so one line holds them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProfilesOk {
    /// Always `true`: the only line.
    #[serde(rename = "final")]
    pub last: bool,
    /// Every profile, ordered by name.
    pub profiles: Vec<ProfileRow>,
}

/// The `ok` payload of a response.
pub enum Payload {
    /// `{}`: `unlock` and `lock`.
    Empty,
    /// The answer of `sign-out` with `all`.
    SignedOut(SignedOutOk),
    /// The `profiles` answer.
    Profiles(ProfilesOk),
    /// The `hello` answer.
    Hello(HelloOk),
    /// The `status` answer.
    Status(StatusOk),
    /// The `account` answer.
    Account(AccountOk),
    /// The `sign-in` answer.
    SignIn(Box<SignInOk>),
    /// The `sync` answer.
    Sync(SyncOk),
    /// One line of an `item-list` answer.
    ItemList(ItemListOk),
    /// One line of a `folder-list` answer.
    FolderList(FolderListOk),
    /// One line of an `item-get` answer.
    ItemGet(ItemGetOk),
    /// One line of an `item-totp` answer.
    ItemTotp(ItemTotpOk),
    /// The answer of the check of a write.
    Check(CheckOk),
    /// The answer of a write.
    Write(WriteOk),
}

impl fmt::Debug for Payload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Empty => "Empty",
            Self::SignedOut(_) => "SignedOut",
            Self::Profiles(_) => "Profiles",
            Self::Hello(_) => "Hello",
            Self::Status(_) => "Status",
            Self::Account(_) => "Account",
            Self::SignIn(_) => "SignIn",
            Self::Sync(_) => "Sync",
            Self::ItemList(_) => "ItemList",
            Self::FolderList(_) => "FolderList",
            Self::ItemGet(_) => "ItemGet",
            Self::ItemTotp(_) => "ItemTotp",
            Self::Check(_) => "Check",
            Self::Write(_) => "Write",
        })
    }
}

/// Success or failure of one request.
#[derive(Debug)]
pub enum Outcome {
    /// The request succeeded with this payload.
    Ok(Payload),
    /// The request failed.
    Error(ErrorBody),
}

/// A response line. `id` is `None` (`null` on the wire) when the request's `id` was unreadable.
#[derive(Debug)]
pub struct Response {
    /// The id of the request answered.
    pub id: Option<Id>,
    /// The result.
    pub outcome: Outcome,
}

impl Response {
    /// A success carrying `payload`.
    #[must_use]
    pub const fn ok(id: Option<Id>, payload: Payload) -> Self {
        Self {
            id,
            outcome: Outcome::Ok(payload),
        }
    }

    /// A failure with a human message that never carries secret material.
    #[must_use]
    pub fn error(id: Option<Id>, code: ErrorCode, message: &str) -> Self {
        Self {
            id,
            outcome: Outcome::Error(ErrorBody {
                code,
                message: message.to_owned(),
                detail: None,
                stamp: None,
                candidates: Box::default(),
                skipped: None,
                synced: None,
            }),
        }
    }
}

fn json<W: Write, T: Serialize + ?Sized>(writer: &mut W, value: &T) -> io::Result<()> {
    serde_json::to_writer(writer, value).map_err(io::Error::from)
}

fn write_payload(line: &mut LineBuffer, payload: &Payload) -> io::Result<()> {
    match payload {
        Payload::Empty => line.write_all(b"{}"),
        Payload::SignedOut(answer) => json(line, answer),
        Payload::Profiles(answer) => json(line, answer),
        Payload::Hello(hello) => json(line, hello),
        Payload::Status(status) => json(line, status),
        Payload::Account(account) => json(line, account),
        Payload::SignIn(sign_in) => json(line, sign_in),
        Payload::Sync(sync) => json(line, sync),
        Payload::ItemList(answer) => write_item_list(line, answer),
        Payload::FolderList(answer) => write_folder_list(line, answer),
        Payload::ItemGet(answer) => write_item_get(line, answer),
        Payload::ItemTotp(answer) => write_item_totp(line, answer),
        Payload::Check(answer) => json(line, answer),
        Payload::Write(answer) => json(line, answer),
    }
}

/// Encode a response as one line, newline included. The line never passes the 1 MiB limit.
///
/// # Errors
///
/// [`LineTooLong`] when the encoded answer would pass the limit; the caller answers `too_large`
/// instead (`ipc-contract.md` section 6.6).
pub fn encode_response(response: &Response) -> Result<LineBuffer, LineTooLong> {
    let mut line = LineBuffer::new();
    let result = (|| {
        line.write_all(b"{\"id\":")?;
        json(&mut line, &response.id)?;
        match &response.outcome {
            Outcome::Ok(payload) => {
                line.write_all(b",\"ok\":")?;
                write_payload(&mut line, payload)?;
            }
            Outcome::Error(body) => {
                line.write_all(b",\"error\":")?;
                json(&mut line, body)?;
            }
        }
        line.write_all(b"}")
    })();
    result.map_err(|_| LineTooLong)?;
    line.finish()?;
    Ok(line)
}

/// A response line that does not follow the contract.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[error("the response is not a valid protocol response")]
pub struct MalformedResponse;

/// Which payload the client expects in an `ok` answer: the one of the request it sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Expect {
    /// `{}`.
    Empty,
    /// The answer of `sign-out` with `all`.
    SignedOut,
    /// The `profiles` answer.
    Profiles,
    /// The `hello` answer.
    Hello,
    /// The `status` answer.
    Status,
    /// The `account` answer.
    Account,
    /// The `sign-in` answer of a sign-in (a check is [`Expect::Empty`]).
    SignIn,
    /// The `sync` answer.
    Sync,
    /// A line of an `item-list` answer.
    ItemList,
    /// A line of a `folder-list` answer.
    FolderList,
    /// A line of an `item-get` answer.
    ItemGet,
    /// A line of an `item-totp` answer.
    ItemTotp,
    /// The answer of the check of a write.
    Check,
    /// The answer of a write.
    Write,
}

#[derive(Deserialize)]
struct Head {
    id: Option<Id>,
    ok: Option<IgnoredAny>,
    error: Option<ErrorBody>,
}

#[derive(Deserialize)]
struct EmptyOk {}

#[derive(Deserialize)]
struct Ok<T> {
    ok: T,
}

fn payload<'a, T: Deserialize<'a>>(line: &'a [u8]) -> Result<T, MalformedResponse> {
    serde_json::from_slice::<Ok<T>>(line)
        .map(|wrapper| wrapper.ok)
        .map_err(|_| MalformedResponse)
}

/// Parse one response line (without its newline). `expect` names the payload of an `ok` answer;
/// an `error` answer is read whatever the request was.
///
/// # Errors
///
/// Returns [`MalformedResponse`] when the line is not a valid response of the expected shape.
pub fn decode_response(line: &[u8], expect: Expect) -> Result<Response, MalformedResponse> {
    let head: Head = serde_json::from_slice(line).map_err(|_| MalformedResponse)?;
    let outcome = match (head.ok, head.error) {
        (None, Some(body)) => Outcome::Error(body),
        (Some(_), None) => Outcome::Ok(match expect {
            Expect::Empty => {
                payload::<EmptyOk>(line)?;
                Payload::Empty
            }
            Expect::SignedOut => Payload::SignedOut(payload(line)?),
            Expect::Profiles => Payload::Profiles(payload(line)?),
            Expect::Hello => Payload::Hello(payload(line)?),
            Expect::Status => Payload::Status(payload(line)?),
            Expect::Account => Payload::Account(payload(line)?),
            Expect::SignIn => Payload::SignIn(Box::new(payload(line)?)),
            Expect::Sync => Payload::Sync(payload(line)?),
            Expect::ItemList => Payload::ItemList(payload::<ItemListWire<'_>>(line)?.decode()?),
            Expect::FolderList => {
                Payload::FolderList(payload::<FolderListWire<'_>>(line)?.decode()?)
            }
            Expect::ItemGet => Payload::ItemGet(payload::<SelectionWire<'_>>(line)?.decode_get()?),
            Expect::ItemTotp => {
                Payload::ItemTotp(payload::<SelectionWire<'_>>(line)?.decode_totp()?)
            }
            Expect::Check => Payload::Check(payload(line)?),
            Expect::Write => Payload::Write(payload(line)?),
        }),
        _ => return Err(MalformedResponse),
    };
    Ok(Response {
        id: head.id,
        outcome,
    })
}

#[derive(Deserialize)]
struct End {
    ok: Option<EndOfOk>,
    error: Option<IgnoredAny>,
}

#[derive(Deserialize)]
struct EndOfOk {
    #[serde(rename = "final")]
    last: Option<bool>,
}

/// Whether an answer line (without its newline) ends its answer.
///
/// An `error` does, and an `ok` whose `final` is absent or `true` (`ipc-contract.md` section 4.1).
/// No other field is read, so what a chunk holds is not decoded.
///
/// # Errors
///
/// [`MalformedResponse`] when the line is not a JSON object with one of `ok` and `error`.
pub fn ends_answer(line: &[u8]) -> Result<bool, MalformedResponse> {
    let end: End = serde_json::from_slice(line).map_err(|_| MalformedResponse)?;
    match (end.ok, end.error) {
        (None, Some(_)) => Ok(true),
        (Some(ok), None) => Ok(ok.last != Some(false)),
        _ => Err(MalformedResponse),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::write::CacheState;

    fn text(line: &LineBuffer) -> &str {
        std::str::from_utf8(line.as_bytes()).unwrap().trim_end()
    }

    fn hello() -> HelloOk {
        HelloOk {
            protocol: 2,
            build: "0.1.0".into(),
            capabilities: vec![],
        }
    }

    #[test]
    fn hello_response_matches_the_contract_example() {
        let response = Response::ok(Some(Id::Int(1)), Payload::Hello(hello()));
        let line = encode_response(&response).unwrap();
        assert_eq!(
            text(&line),
            r#"{"id":1,"ok":{"protocol":2,"build":"0.1.0","capabilities":[]}}"#
        );
        let decoded = decode_response(line.as_bytes().trim_ascii_end(), Expect::Hello).unwrap();
        let Outcome::Ok(Payload::Hello(back)) = decoded.outcome else {
            panic!("not a hello")
        };
        assert_eq!(back, hello());
    }

    #[test]
    fn status_response_round_trips() {
        let status = StatusOk {
            logged_in: false,
            stamp: None,
            state: LockState::Locked,
            idle_timeout_secs: 900,
            last_sync: None,
            background_sync: BackgroundSync {
                state: BackgroundState::Off,
                last_success: None,
                last_failure: None,
            },
            notifications: NotificationState::Off,
        };
        let line = encode_response(&Response::ok(
            Some(Id::Int(2)),
            Payload::Status(status.clone()),
        ))
        .unwrap();
        assert_eq!(
            text(&line),
            concat!(
                r#"{"id":2,"ok":{"logged_in":false,"stamp":null,"state":"locked","#,
                r#""idle_timeout_secs":900,"last_sync":null,"#,
                r#""background_sync":{"state":"off","last_success":null,"last_failure":null},"#,
                r#""notifications":"off"}}"#
            )
        );
        let decoded = decode_response(line.as_bytes().trim_ascii_end(), Expect::Status).unwrap();
        let Outcome::Ok(Payload::Status(back)) = decoded.outcome else {
            panic!("not a status")
        };
        assert_eq!(back, status);
    }

    #[test]
    fn empty_answers_round_trip() {
        let line = encode_response(&Response::ok(Some(Id::Int(3)), Payload::Empty)).unwrap();
        assert_eq!(text(&line), r#"{"id":3,"ok":{}}"#);
        let decoded = decode_response(line.as_bytes().trim_ascii_end(), Expect::Empty).unwrap();
        assert!(matches!(decoded.outcome, Outcome::Ok(Payload::Empty)));
    }

    #[test]
    fn error_response_has_a_null_id_when_unreadable() {
        let line =
            encode_response(&Response::error(None, ErrorCode::TooLarge, "too long")).unwrap();
        assert_eq!(
            text(&line),
            r#"{"id":null,"error":{"code":"too_large","message":"too long"}}"#
        );
        let decoded = decode_response(line.as_bytes().trim_ascii_end(), Expect::Hello).unwrap();
        assert_eq!(decoded.id, None);
        assert!(matches!(decoded.outcome, Outcome::Error(_)));
    }

    fn round_trip(payload: Payload, expect: Expect) -> (String, Payload) {
        let line = encode_response(&Response::ok(Some(Id::Int(1)), payload)).unwrap();
        let decoded = decode_response(line.as_bytes().trim_ascii_end(), expect).unwrap();
        let Outcome::Ok(back) = decoded.outcome else {
            panic!("an error")
        };
        (text(&line).to_owned(), back)
    }

    #[test]
    fn the_account_requests_answers_round_trip() {
        let account = AccountOk {
            logged_in: true,
            server: Some("https://vault.example.test".to_owned()),
            email: Some("user@example.test".to_owned()),
            stamp: Some("c3RhbXA".to_owned()),
        };
        let (_, back) = round_trip(Payload::Account(account.clone()), Expect::Account);
        assert!(matches!(back, Payload::Account(a) if a == account));
        assert!(!format!("{account:?}").contains("example"));

        let sync = SyncOk {
            items: 3,
            folders: 1,
            synced_at: "2026-01-15T10:30:00Z".to_owned(),
            skipped: 0,
            unreadable: 0,
        };
        let (_, back) = round_trip(Payload::Sync(sync.clone()), Expect::Sync);
        assert!(matches!(back, Payload::Sync(s) if s == sync));

        let (line, back) = round_trip(
            Payload::SignIn(Box::new(SignInOk::TwoFactorRequired)),
            Expect::SignIn,
        );
        assert!(line.contains(r#""outcome":"two_factor_required""#));
        assert!(matches!(back, Payload::SignIn(s) if *s == SignInOk::TwoFactorRequired));

        let failed = SignInOk::SignedIn {
            stamp: "c3RhbXA".to_owned(),
            sync: None,
            sync_error: Some(Box::new(ErrorBody {
                code: ErrorCode::ServerUnreachable,
                message: "m".to_owned(),
                detail: Some("network".to_owned()),
                stamp: None,
                candidates: Box::default(),
                skipped: None,
                synced: None,
            })),
        };
        let (line, back) = round_trip(Payload::SignIn(Box::new(failed.clone())), Expect::SignIn);
        assert!(line.contains(r#""sync":null"#));
        assert!(line.contains(r#""detail":"network""#));
        assert!(matches!(back, Payload::SignIn(s) if *s == failed));
    }

    #[test]
    fn a_profile_row_without_the_health_fields_reports_none() {
        let line = br#"{"id":4,"ok":{"final":true,"profiles":[{"profile":"default","logged_in":true,"server":null,"email":null,"state":"locked"}]}}"#;
        let response = decode_response(line, Expect::Profiles).unwrap();
        let Outcome::Ok(Payload::Profiles(answer)) = response.outcome else {
            panic!("not the list");
        };
        let row = &answer.profiles[0];
        assert_eq!(row.sync_failure, None);
        assert_eq!(row.sync_stopped, None);
        assert_eq!(row.notifications, None);
    }

    #[test]
    fn an_answer_over_the_limit_is_refused() {
        let ok = CheckOk {
            stamp: "s".repeat(crate::MAX_LINE_BYTES),
            id: None,
            skipped: None,
        };
        let response = Response::ok(Some(Id::Int(1)), Payload::Check(ok));
        assert_eq!(encode_response(&response).err(), Some(LineTooLong));
    }

    #[test]
    fn malformed_responses_are_rejected() {
        let cases: [(&[u8], Expect); 8] = [
            (b"{}", Expect::Empty),
            (b"nope", Expect::Empty),
            (
                br#"{"id":1,"ok":{},"error":{"code":"internal","message":"m"}}"#,
                Expect::Empty,
            ),
            (br#"{"id":1,"ok":{"protocol":"x"}}"#, Expect::Hello),
            (br#"{"id":1,"ok":{}}"#, Expect::Sync),
            (br#"{"id":1,"ok":{"id":null}}"#, Expect::Write),
            (br#"{"id":1,"ok":{"id":"x"}}"#, Expect::Check),
            (
                br#"{"id":1,"error":{"code":"bogus","message":"m"}}"#,
                Expect::Empty,
            ),
        ];
        for (line, expect) in cases {
            assert!(
                decode_response(line, expect).is_err(),
                "{}",
                String::from_utf8_lossy(line)
            );
        }
    }

    #[test]
    fn a_write_answer_and_a_rejection_round_trip() {
        let written = WriteOk {
            id: None,
            changed: Some(false),
            permanent: None,
            unverified_uris: 0,
            repair: None,
            cache: CacheState::Stale,
        };
        let response = Response::ok(Some(Id::Int(1)), Payload::Write(written.clone()));
        let line = encode_response(&response).unwrap();
        assert_eq!(
            text(&line),
            r#"{"id":1,"ok":{"id":null,"changed":false,"cache":"stale"}}"#
        );
        let decoded = decode_response(line.as_bytes().trim_ascii_end(), Expect::Write).unwrap();
        assert!(matches!(decoded.outcome, Outcome::Ok(Payload::Write(back)) if back == written));
        let rejected = ErrorBody {
            synced: Some(true),
            ..ErrorBody::new(ErrorCode::WriteRejected, "m")
        };
        let line = encode_response(&Response {
            id: Some(Id::Int(1)),
            outcome: Outcome::Error(rejected),
        })
        .unwrap();
        assert_eq!(
            text(&line),
            r#"{"id":1,"error":{"code":"write_rejected","message":"m","synced":true}}"#
        );
    }

    #[test]
    fn an_answer_ends_with_an_error_or_an_ok_that_is_not_a_chunk_before_it() {
        let cases: [(&str, Result<bool, MalformedResponse>); 8] = [
            (
                r#"{"id":1,"error":{"code":"internal","message":"m"}}"#,
                Ok(true),
            ),
            (r#"{"id":1,"ok":{}}"#, Ok(true)),
            (r#"{"id":1,"ok":{"final":true,"items":[]}}"#, Ok(true)),
            (r#"{"id":1,"ok":{"final":false,"items":[]}}"#, Ok(false)),
            (r#"{"id":1}"#, Err(MalformedResponse)),
            (r#"{"id":1,"ok":{},"error":{}}"#, Err(MalformedResponse)),
            (r#"{"id":1,"ok":{"final":1}}"#, Err(MalformedResponse)),
            ("not json", Err(MalformedResponse)),
        ];
        for (line, expected) in cases {
            assert_eq!(ends_answer(line.as_bytes()), expected, "{line}");
        }
    }

    #[test]
    fn the_code_of_another_build_crosses_the_socket_under_its_name() {
        let line =
            encode_response(&Response::error(None, ErrorCode::AgentVersionMismatch, "m")).unwrap();
        assert!(text(&line).contains(r#""code":"agent_version_mismatch""#));
        assert_eq!(
            ErrorCode::AgentVersionMismatch.as_str(),
            "agent_version_mismatch"
        );
        let response = decode_response(text(&line).trim_end().as_bytes(), Expect::Empty).unwrap();
        assert!(matches!(
            response.outcome,
            Outcome::Error(body) if body.code == ErrorCode::AgentVersionMismatch
        ));
    }
}
