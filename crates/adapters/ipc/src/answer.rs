//! Responses of the protocol, version 2 (`ipc-contract.md` sections 4, 6 and 7).

use std::fmt;
use std::io::{self, Write};

use serde::de::IgnoredAny;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::framing::{LineBuffer, LineTooLong};
use crate::message::{Id, counted, decode_secret};
use crate::read::{
    FolderListOk, FolderListWire, ItemGetOk, ItemListOk, ItemListWire, ItemTotpOk, SelectionWire,
    Skipped, write_folder_list, write_item_get, write_item_list, write_item_totp,
};
use crate::secret::{SecretBytes, SecretText};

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

/// One result of a `decrypt` answer.
pub enum ItemAnswer {
    /// The decrypted bytes.
    Value(SecretBytes),
    /// The cipherstring was refused.
    Error(ErrorBody),
}

impl fmt::Debug for ItemAnswer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Value(_) => f.write_str("Value"),
            Self::Error(body) => f.debug_tuple("Error").field(&body.code).finish(),
        }
    }
}

/// The results of one group, in request order.
pub struct GroupAnswer {
    /// One result per cipherstring.
    pub results: Vec<ItemAnswer>,
}

/// The `ok` payload of `decrypt`.
pub struct DecryptOk {
    /// One entry per request group.
    pub groups: Vec<GroupAnswer>,
}

/// The `ok` payload of `totp`. The code is SECRET: it zeroizes on drop and is never printed.
pub struct TotpOk {
    /// The current code.
    pub code: SecretText,
    /// The step in seconds.
    pub period: u32,
    /// Seconds until the code changes, from `period` down to 1.
    pub remaining_secs: u32,
}

/// The answer for one item of `match-uri`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct MatchAnswer {
    /// Whether one of the item's URIs matches the target.
    pub matched: bool,
    /// The URIs that could not be decrypted, and so were not checked.
    pub unchecked: u64,
}

/// The `ok` payload of `match-uri`: one answer per request group, in order.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MatchUriOk {
    /// The answers.
    pub groups: Vec<MatchAnswer>,
}

/// One URI of an opened blob.
pub struct BlobUri {
    /// The URI. PRIVATE.
    pub uri: SecretBytes,
    /// The match rule as stored.
    pub rule: Option<i64>,
}

/// An opened blob. The values are PRIVATE or SECRET: no `Debug`. It never has the TOTP secret.
pub struct BlobContent {
    /// The name.
    pub name: SecretBytes,
    /// The username.
    pub username: Option<SecretBytes>,
    /// Whether it stores a password.
    pub has_password: bool,
    /// Whether it stores a TOTP secret.
    pub has_totp: bool,
    /// The password, when asked and stored.
    pub password: Option<SecretBytes>,
    /// The URIs, when asked.
    pub uris: Option<Vec<BlobUri>>,
    /// The notes, when asked and stored.
    pub notes: Option<SecretBytes>,
}

/// One result of an `open-blob` answer.
pub enum BlobAnswer {
    /// The content.
    Content(Box<BlobContent>),
    /// The blob was not opened.
    Error(ErrorBody),
}

impl fmt::Debug for BlobAnswer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Content(_) => f.write_str("Content"),
            Self::Error(body) => f.debug_tuple("Error").field(&body.code).finish(),
        }
    }
}

/// The `ok` payload of `open-blob`: one answer per request item, in order.
pub struct OpenBlobOk {
    /// The answers.
    pub items: Vec<BlobAnswer>,
}

/// One result of an `encrypt` answer.
#[derive(Clone, PartialEq, Eq)]
pub enum CipherAnswer {
    /// The type 2 cipherstring of the value.
    Cipher(String),
    /// The cipherstring of a value that came with `same_as`, and whether the two are equal.
    Compared {
        /// The type 2 cipherstring of the value.
        cipher: String,
        /// Whether the plaintext of `same_as` equals the value.
        same: bool,
    },
    /// The value was not encrypted.
    Error(ErrorBody),
}

impl fmt::Debug for CipherAnswer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Cipher(_) => f.write_str("Cipher"),
            Self::Compared { .. } => f.write_str("Compared"),
            Self::Error(body) => f.debug_tuple("Error").field(&body.code).finish(),
        }
    }
}

/// The answer for one group of `encrypt`. `Debug` shows counts only: cipherstrings are SECRET
/// (`TM-LEAK-1`).
#[derive(Clone, PartialEq, Eq)]
pub struct EncryptGroupAnswer {
    /// The new item key wrapped under the user key; present only when the agent made one.
    pub item_key: Option<String>,
    /// One result per value, in request order.
    pub results: Vec<CipherAnswer>,
}

impl fmt::Debug for EncryptGroupAnswer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EncryptGroupAnswer")
            .field("has_item_key", &self.item_key.is_some())
            .field("results", &self.results.len())
            .finish()
    }
}

/// The `ok` payload of `encrypt`: one entry per request group, in order.
#[derive(Clone, PartialEq, Eq)]
pub struct EncryptOk {
    /// The groups.
    pub groups: Vec<EncryptGroupAnswer>,
}

impl fmt::Debug for EncryptOk {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EncryptOk")
            .field("groups", &self.groups.len())
            .finish()
    }
}

/// The `ok` payload of a response.
pub enum Payload {
    /// `{}`: `unlock` and `lock`.
    Empty,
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
    /// The `decrypt` answer.
    Decrypt(DecryptOk),
    /// The `totp` answer.
    Totp(TotpOk),
    /// The `match-uri` answer.
    MatchUri(MatchUriOk),
    /// The `open-blob` answer.
    OpenBlob(OpenBlobOk),
    /// The `encrypt` answer.
    Encrypt(EncryptOk),
}

impl fmt::Debug for Payload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Empty => "Empty",
            Self::Hello(_) => "Hello",
            Self::Status(_) => "Status",
            Self::Account(_) => "Account",
            Self::SignIn(_) => "SignIn",
            Self::Sync(_) => "Sync",
            Self::ItemList(_) => "ItemList",
            Self::FolderList(_) => "FolderList",
            Self::ItemGet(_) => "ItemGet",
            Self::ItemTotp(_) => "ItemTotp",
            Self::Decrypt(_) => "Decrypt",
            Self::Totp(_) => "Totp",
            Self::MatchUri(_) => "MatchUri",
            Self::OpenBlob(_) => "OpenBlob",
            Self::Encrypt(_) => "Encrypt",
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
            }),
        }
    }
}

fn json<W: Write, T: Serialize + ?Sized>(writer: &mut W, value: &T) -> io::Result<()> {
    serde_json::to_writer(writer, value).map_err(io::Error::from)
}

fn write_encrypt_result<W: Write>(writer: &mut W, result: &CipherAnswer) -> io::Result<()> {
    match result {
        CipherAnswer::Cipher(cipher) => {
            writer.write_all(b"{\"cipher\":")?;
            json(writer, cipher)?;
        }
        CipherAnswer::Compared { cipher, same } => {
            writer.write_all(b"{\"cipher\":")?;
            json(writer, cipher)?;
            writer.write_all(b",\"same\":")?;
            json(writer, same)?;
        }
        CipherAnswer::Error(body) => {
            writer.write_all(b"{\"error\":")?;
            json(writer, body)?;
        }
    }
    writer.write_all(b"}")
}

fn write_encrypt_ok<W: Write>(writer: &mut W, answer: &EncryptOk) -> io::Result<()> {
    writer.write_all(b"{\"groups\":[")?;
    for (index, group) in answer.groups.iter().enumerate() {
        if index > 0 {
            writer.write_all(b",")?;
        }
        writer.write_all(b"{")?;
        if let Some(key) = &group.item_key {
            writer.write_all(b"\"item_key\":")?;
            json(writer, key)?;
            writer.write_all(b",")?;
        }
        writer.write_all(b"\"results\":[")?;
        for (position, result) in group.results.iter().enumerate() {
            if position > 0 {
                writer.write_all(b",")?;
            }
            write_encrypt_result(writer, result)?;
        }
        writer.write_all(b"]}")?;
    }
    writer.write_all(b"]}")
}

fn push_string(line: &mut LineBuffer, key: &str, value: &SecretBytes) -> io::Result<()> {
    write!(line, "\"{key}\":\"")?;
    line.push_base64(value.expose_bytes())
        .map_err(|_| io::Error::from(io::ErrorKind::OutOfMemory))?;
    line.write_all(b"\"")
}

fn write_blob_content(line: &mut LineBuffer, content: &BlobContent) -> io::Result<()> {
    line.write_all(b"{")?;
    push_string(line, "name", &content.name)?;
    if let Some(username) = &content.username {
        line.write_all(b",")?;
        push_string(line, "username", username)?;
    }
    write!(
        line,
        ",\"has_password\":{},\"has_totp\":{}",
        content.has_password, content.has_totp
    )?;
    if let Some(password) = &content.password {
        line.write_all(b",")?;
        push_string(line, "password", password)?;
    }
    if let Some(uris) = &content.uris {
        line.write_all(b",\"uris\":[")?;
        for (index, uri) in uris.iter().enumerate() {
            if index > 0 {
                line.write_all(b",")?;
            }
            line.write_all(b"{")?;
            push_string(line, "uri", &uri.uri)?;
            line.write_all(b",\"match\":")?;
            json(line, &uri.rule)?;
            line.write_all(b"}")?;
        }
        line.write_all(b"]")?;
    }
    if let Some(notes) = &content.notes {
        line.write_all(b",")?;
        push_string(line, "notes", notes)?;
    }
    line.write_all(b"}")
}

fn write_open_blob_ok(line: &mut LineBuffer, answer: &OpenBlobOk) -> io::Result<()> {
    line.write_all(b"{\"items\":[")?;
    for (index, item) in answer.items.iter().enumerate() {
        if index > 0 {
            line.write_all(b",")?;
        }
        match item {
            BlobAnswer::Content(content) => write_blob_content(line, content)?,
            BlobAnswer::Error(body) => {
                line.write_all(b"{\"error\":")?;
                json(line, body)?;
                line.write_all(b"}")?;
            }
        }
    }
    line.write_all(b"]}")
}

fn write_payload(line: &mut LineBuffer, payload: &Payload) -> io::Result<()> {
    match payload {
        Payload::Empty => line.write_all(b"{}"),
        Payload::Hello(hello) => json(line, hello),
        Payload::Status(status) => json(line, status),
        Payload::Account(account) => json(line, account),
        Payload::SignIn(sign_in) => json(line, sign_in),
        Payload::Sync(sync) => json(line, sync),
        Payload::ItemList(answer) => write_item_list(line, answer),
        Payload::FolderList(answer) => write_folder_list(line, answer),
        Payload::ItemGet(answer) => write_item_get(line, answer),
        Payload::ItemTotp(answer) => write_item_totp(line, answer),
        Payload::MatchUri(answer) => json(line, answer),
        Payload::OpenBlob(answer) => write_open_blob_ok(line, answer),
        Payload::Encrypt(answer) => write_encrypt_ok(line, answer),
        Payload::Totp(totp) => {
            // The code is digits or characters of the Steam alphabet: no JSON escaping needed.
            line.write_all(b"{\"code\":\"")?;
            line.write_all(totp.code.expose_str().as_bytes())?;
            write!(
                line,
                "\",\"period\":{},\"remaining_secs\":{}}}",
                totp.period, totp.remaining_secs
            )
        }
        Payload::Decrypt(decrypt) => {
            line.write_all(b"{\"groups\":[")?;
            for (index, group) in decrypt.groups.iter().enumerate() {
                if index > 0 {
                    line.write_all(b",")?;
                }
                line.write_all(b"{\"results\":[")?;
                for (position, result) in group.results.iter().enumerate() {
                    if position > 0 {
                        line.write_all(b",")?;
                    }
                    match result {
                        ItemAnswer::Value(value) => {
                            line.write_all(b"{\"value\":\"")?;
                            line.push_base64(value.expose_bytes())
                                .map_err(|_| io::Error::from(io::ErrorKind::OutOfMemory))?;
                            line.write_all(b"\"}")?;
                        }
                        ItemAnswer::Error(body) => {
                            line.write_all(b"{\"error\":")?;
                            json(line, body)?;
                            line.write_all(b"}")?;
                        }
                    }
                }
                line.write_all(b"]}")?;
            }
            line.write_all(b"]}")
        }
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

/// The value of an `encrypt` group, as far as the size of its answer goes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EncryptItemShape {
    /// The plaintext length in bytes.
    pub plaintext_len: usize,
    /// Whether the value is marked as a TOTP secret (it may be refused instead of encrypted).
    pub totp: bool,
    /// Whether the value comes with `same_as`, so that its result says `same`.
    pub compared: bool,
}

/// A group of an `encrypt` request, as far as the size of its answer goes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EncryptGroupShape {
    /// Whether the group asks for a new item key, returned wrapped.
    pub new_item_key: bool,
    /// The values.
    pub items: Vec<EncryptItemShape>,
}

/// The fixed message of a refused TOTP secret.
const UNSUPPORTED_TOTP_MESSAGE: &str = "unsupported TOTP secret";

/// Length of a type 2 cipherstring of a ciphertext of `ciphertext_len` bytes: `2.`, the 16-byte
/// IV, the ciphertext and the 32-byte MAC, each in padded base64.
const fn cipherstring_len(ciphertext_len: usize) -> usize {
    2 + 24 + 1 + ciphertext_len.div_ceil(3) * 4 + 1 + 44
}

/// The exact length of the `ok` line the agent writes for an `encrypt` request of this shape.
///
/// Newline included, when every value is encrypted. A TOTP value counts as the larger of its
/// cipherstring and its refusal. The length follows from the plaintext lengths alone: the
/// ciphertext is `16 * (n / 16 + 1)` bytes and a wrapped item key has 80.
#[must_use]
pub fn encrypt_answer_len(id: &Id, groups: &[EncryptGroupShape]) -> usize {
    let placeholder = |len: usize| "x".repeat(len);
    let refusal = CipherAnswer::Error(ErrorBody {
        code: ErrorCode::Unsupported,
        detail: None,
        message: UNSUPPORTED_TOTP_MESSAGE.to_owned(),
        stamp: None,
        candidates: Box::default(),
        skipped: None,
    });
    let refusal_len = counted(|counter| write_encrypt_result(counter, &refusal));
    let answer = EncryptOk {
        groups: groups
            .iter()
            .map(|group| EncryptGroupAnswer {
                item_key: group
                    .new_item_key
                    .then(|| placeholder(cipherstring_len(80))),
                results: group
                    .items
                    .iter()
                    .map(|item| {
                        let len = cipherstring_len((item.plaintext_len / 16 + 1) * 16);
                        // `{"cipher":"` and `"}` are 13 bytes around the cipherstring, and
                        // `,"same":false` (the longer of the two) 13 more.
                        let cipher = placeholder(len);
                        let (sealed, sealed_len) = if item.compared {
                            (
                                CipherAnswer::Compared {
                                    cipher,
                                    same: false,
                                },
                                len + 26,
                            )
                        } else {
                            (CipherAnswer::Cipher(cipher), len + 13)
                        };
                        if item.totp && refusal_len > sealed_len {
                            refusal.clone()
                        } else {
                            sealed
                        }
                    })
                    .collect(),
            })
            .collect(),
    };
    counted(|counter| {
        counter.write_all(b"{\"id\":")?;
        json(counter, id)?;
        counter.write_all(b",\"ok\":")?;
        write_encrypt_ok(counter, &answer)?;
        counter.write_all(b"}\n")
    })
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
    /// The `decrypt` answer.
    Decrypt,
    /// The `totp` answer.
    Totp,
    /// The `match-uri` answer.
    MatchUri,
    /// The `open-blob` answer.
    OpenBlob,
    /// The `encrypt` answer.
    Encrypt,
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

#[derive(Deserialize)]
struct TotpWire<'a> {
    #[serde(borrow)]
    code: &'a str,
    period: u32,
    remaining_secs: u32,
}

#[derive(Deserialize)]
struct ItemWire<'a> {
    #[serde(borrow)]
    value: Option<&'a str>,
    error: Option<ErrorBody>,
}

#[derive(Deserialize)]
struct GroupWire<'a> {
    #[serde(borrow)]
    results: Vec<ItemWire<'a>>,
}

#[derive(Deserialize)]
struct DecryptWire<'a> {
    #[serde(borrow)]
    groups: Vec<GroupWire<'a>>,
}

#[derive(Deserialize)]
struct CipherWire {
    cipher: Option<String>,
    same: Option<bool>,
    error: Option<ErrorBody>,
}

#[derive(Deserialize)]
struct EncryptGroupWire {
    item_key: Option<String>,
    results: Vec<CipherWire>,
}

#[derive(Deserialize)]
struct EncryptOkWire {
    groups: Vec<EncryptGroupWire>,
}

fn decode_encrypt(wire: EncryptOkWire) -> Result<EncryptOk, MalformedResponse> {
    let mut groups = Vec::with_capacity(wire.groups.len());
    for group in wire.groups {
        let mut results = Vec::with_capacity(group.results.len());
        for result in group.results {
            results.push(match (result.cipher, result.same, result.error) {
                (Some(cipher), None, None) => CipherAnswer::Cipher(cipher),
                (Some(cipher), Some(same), None) => CipherAnswer::Compared { cipher, same },
                (None, None, Some(error)) => CipherAnswer::Error(error),
                _ => return Err(MalformedResponse),
            });
        }
        groups.push(EncryptGroupAnswer {
            item_key: group.item_key,
            results,
        });
    }
    Ok(EncryptOk { groups })
}

fn payload<'a, T: Deserialize<'a>>(line: &'a [u8]) -> Result<T, MalformedResponse> {
    serde_json::from_slice::<Ok<T>>(line)
        .map(|wrapper| wrapper.ok)
        .map_err(|_| MalformedResponse)
}

fn decode_decrypt(wire: DecryptWire<'_>) -> Result<DecryptOk, MalformedResponse> {
    let mut groups = Vec::with_capacity(wire.groups.len());
    for group in wire.groups {
        let mut results = Vec::with_capacity(group.results.len());
        for item in group.results {
            results.push(match (item.value, item.error) {
                (Some(value), None) => {
                    ItemAnswer::Value(decode_secret(value).ok_or(MalformedResponse)?)
                }
                (None, Some(error)) => ItemAnswer::Error(error),
                _ => return Err(MalformedResponse),
            });
        }
        groups.push(GroupAnswer { results });
    }
    Ok(DecryptOk { groups })
}

#[derive(Deserialize)]
struct BlobUriWire<'a> {
    #[serde(borrow)]
    uri: &'a str,
    #[serde(rename = "match")]
    rule: Option<i64>,
}

#[derive(Deserialize)]
struct BlobAnswerWire<'a> {
    #[serde(borrow)]
    name: Option<&'a str>,
    #[serde(borrow)]
    username: Option<&'a str>,
    has_password: Option<bool>,
    has_totp: Option<bool>,
    #[serde(borrow)]
    password: Option<&'a str>,
    #[serde(borrow)]
    uris: Option<Vec<BlobUriWire<'a>>>,
    #[serde(borrow)]
    notes: Option<&'a str>,
    error: Option<ErrorBody>,
}

#[derive(Deserialize)]
struct OpenBlobWire<'a> {
    #[serde(borrow)]
    items: Vec<BlobAnswerWire<'a>>,
}

fn secret_text(text: &str) -> Result<SecretBytes, MalformedResponse> {
    decode_secret(text).ok_or(MalformedResponse)
}

fn decode_blob_content(wire: BlobAnswerWire<'_>) -> Result<BlobAnswer, MalformedResponse> {
    if let Some(error) = wire.error {
        return if wire.name.is_none() {
            Ok(BlobAnswer::Error(error))
        } else {
            Err(MalformedResponse)
        };
    }
    let (Some(name), Some(has_password), Some(has_totp)) =
        (wire.name, wire.has_password, wire.has_totp)
    else {
        return Err(MalformedResponse);
    };
    let uris = wire
        .uris
        .map(|uris| {
            uris.into_iter()
                .map(|uri| {
                    Ok(BlobUri {
                        uri: secret_text(uri.uri)?,
                        rule: uri.rule,
                    })
                })
                .collect::<Result<_, _>>()
        })
        .transpose()?;
    Ok(BlobAnswer::Content(Box::new(BlobContent {
        name: secret_text(name)?,
        username: wire.username.map(secret_text).transpose()?,
        has_password,
        has_totp,
        password: wire.password.map(secret_text).transpose()?,
        uris,
        notes: wire.notes.map(secret_text).transpose()?,
    })))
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
            Expect::Decrypt => Payload::Decrypt(decode_decrypt(payload(line)?)?),
            Expect::MatchUri => Payload::MatchUri(payload(line)?),
            Expect::OpenBlob => {
                let wire: OpenBlobWire<'_> = payload(line)?;
                Payload::OpenBlob(OpenBlobOk {
                    items: wire
                        .items
                        .into_iter()
                        .map(decode_blob_content)
                        .collect::<Result<_, _>>()?,
                })
            }
            Expect::Encrypt => Payload::Encrypt(decode_encrypt(payload(line)?)?),
            Expect::Totp => {
                let wire: TotpWire<'_> = payload(line)?;
                // A step is at least a second and the remainder runs from the step down to 1.
                if wire.code.is_empty()
                    || wire.period == 0
                    || wire.remaining_secs == 0
                    || wire.remaining_secs > wire.period
                {
                    return Err(MalformedResponse);
                }
                Payload::Totp(TotpOk {
                    code: SecretText::new(wire.code.to_owned()),
                    period: wire.period,
                    remaining_secs: wire.remaining_secs,
                })
            }
        }),
        _ => return Err(MalformedResponse),
    };
    Ok(Response {
        id: head.id,
        outcome,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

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
    fn the_decrypt_answer_matches_the_contract_example() {
        let answer = DecryptOk {
            groups: vec![GroupAnswer {
                results: vec![
                    ItemAnswer::Value(SecretBytes::new(b"example".to_vec())),
                    ItemAnswer::Error(ErrorBody {
                        code: ErrorCode::InvalidRequest,
                        detail: None,
                        message: "malformed cipherstring".into(),
                        stamp: None,
                        candidates: Box::default(),
                        skipped: None,
                    }),
                ],
            }],
        };
        let line =
            encode_response(&Response::ok(Some(Id::Int(6)), Payload::Decrypt(answer))).unwrap();
        assert_eq!(
            text(&line),
            r#"{"id":6,"ok":{"groups":[{"results":[{"value":"ZXhhbXBsZQ=="},{"error":{"code":"invalid_request","message":"malformed cipherstring"}}]}]}}"#
        );
        let decoded = decode_response(line.as_bytes().trim_ascii_end(), Expect::Decrypt).unwrap();
        let Outcome::Ok(Payload::Decrypt(back)) = decoded.outcome else {
            panic!("not a decrypt answer")
        };
        let results = &back.groups[0].results;
        assert!(matches!(&results[0], ItemAnswer::Value(v) if v.expose_bytes() == b"example"));
        assert!(matches!(&results[1], ItemAnswer::Error(e) if e.code == ErrorCode::InvalidRequest));
    }

    #[test]
    fn the_totp_answer_matches_the_contract_example() {
        let answer = TotpOk {
            code: SecretText::new("123456".into()),
            period: 30,
            remaining_secs: 17,
        };
        let line = encode_response(&Response::ok(Some(Id::Int(7)), Payload::Totp(answer))).unwrap();
        assert_eq!(
            text(&line),
            r#"{"id":7,"ok":{"code":"123456","period":30,"remaining_secs":17}}"#
        );
        let decoded = decode_response(line.as_bytes().trim_ascii_end(), Expect::Totp).unwrap();
        let Outcome::Ok(Payload::Totp(back)) = decoded.outcome else {
            panic!("not a totp answer")
        };
        assert_eq!(back.code.expose_str(), "123456");
        assert_eq!((back.period, back.remaining_secs), (30, 17));
    }

    #[test]
    fn the_debug_of_a_totp_answer_shows_no_code() {
        let answer = TotpOk {
            code: SecretText::new("123456".into()),
            period: 30,
            remaining_secs: 17,
        };
        let response = Response::ok(Some(Id::Int(7)), Payload::Totp(answer));
        let shown = format!("{response:?}");
        assert!(!shown.contains("123456"), "{shown}");
        assert!(shown.contains("Totp"));
    }

    #[test]
    fn a_totp_answer_out_of_shape_is_malformed() {
        for line in [
            &br#"{"id":1,"ok":{"code":"1","period":0,"remaining_secs":1}}"#[..],
            br#"{"id":1,"ok":{"code":"1","period":30,"remaining_secs":0}}"#,
            br#"{"id":1,"ok":{"code":"1","period":30,"remaining_secs":31}}"#,
            br#"{"id":1,"ok":{"code":"","period":30,"remaining_secs":1}}"#,
            br#"{"id":1,"ok":{"code":1,"period":30,"remaining_secs":1}}"#,
            br#"{"id":1,"ok":{"period":30,"remaining_secs":1}}"#,
            br#"{"id":1,"ok":{"code":"1","period":-1,"remaining_secs":1}}"#,
        ] {
            assert!(
                decode_response(line, Expect::Totp).is_err(),
                "{}",
                String::from_utf8_lossy(line)
            );
        }
    }

    #[test]
    fn an_empty_decrypt_answer_round_trips() {
        let answer = DecryptOk { groups: vec![] };
        let line =
            encode_response(&Response::ok(Some(Id::Int(6)), Payload::Decrypt(answer))).unwrap();
        assert_eq!(text(&line), r#"{"id":6,"ok":{"groups":[]}}"#);
    }

    #[test]
    fn an_answer_over_the_limit_is_refused() {
        let value = SecretBytes::new(vec![0; crate::MAX_LINE_BYTES]);
        let answer = DecryptOk {
            groups: vec![GroupAnswer {
                results: vec![ItemAnswer::Value(value)],
            }],
        };
        let response = Response::ok(Some(Id::Int(1)), Payload::Decrypt(answer));
        assert_eq!(encode_response(&response).err(), Some(LineTooLong));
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
            (
                br#"{"id":1,"ok":{"groups":[{"results":[{"value":"!!"}]}]}}"#,
                Expect::Decrypt,
            ),
            (
                br#"{"id":1,"ok":{"groups":[{"results":[{}]}]}}"#,
                Expect::Decrypt,
            ),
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
    fn the_match_uri_answer_matches_the_contract_example() {
        let answer = MatchUriOk {
            groups: vec![MatchAnswer {
                matched: true,
                unchecked: 0,
            }],
        };
        let line = encode_response(&Response::ok(
            Some(Id::Int(8)),
            Payload::MatchUri(answer.clone()),
        ))
        .unwrap();
        assert_eq!(
            text(&line),
            r#"{"id":8,"ok":{"groups":[{"matched":true,"unchecked":0}]}}"#
        );
        let decoded = decode_response(line.as_bytes().trim_ascii_end(), Expect::MatchUri).unwrap();
        let Outcome::Ok(Payload::MatchUri(back)) = decoded.outcome else {
            panic!("not a match-uri answer")
        };
        assert_eq!(back, answer);
        for bad in [
            &br#"{"id":8,"ok":{}}"#[..],
            br#"{"id":8,"ok":{"groups":[{"matched":1,"unchecked":0}]}}"#,
            br#"{"id":8,"ok":{"groups":[{"matched":true}]}}"#,
            br#"{"id":8,"ok":{"groups":[{"matched":true,"unchecked":-1}]}}"#,
        ] {
            assert!(decode_response(bad, Expect::MatchUri).is_err());
        }
    }

    fn content(name: Vec<u8>) -> BlobContent {
        BlobContent {
            name: SecretBytes::new(name),
            username: None,
            has_password: true,
            has_totp: false,
            password: Some(SecretBytes::new(b"pw".to_vec())),
            uris: Some(vec![BlobUri {
                uri: SecretBytes::new(b"u".to_vec()),
                rule: Some(3),
            }]),
            notes: None,
        }
    }

    fn open_blob(items: Vec<BlobAnswer>) -> Response {
        Response::ok(Some(Id::Int(9)), Payload::OpenBlob(OpenBlobOk { items }))
    }

    #[test]
    fn the_open_blob_answer_round_trips_and_is_bounded() {
        let response = open_blob(vec![
            BlobAnswer::Content(Box::new(content(b"n".to_vec()))),
            BlobAnswer::Error(ErrorBody {
                code: ErrorCode::Unsupported,
                detail: None,
                message: "unsupported blob".into(),
                stamp: None,
                candidates: Box::default(),
                skipped: None,
            }),
        ]);
        let line = encode_response(&response).unwrap();
        assert_eq!(
            text(&line),
            r#"{"id":9,"ok":{"items":[{"name":"bg==","has_password":true,"has_totp":false,"password":"cHc=","uris":[{"uri":"dQ==","match":3}]},{"error":{"code":"unsupported","message":"unsupported blob"}}]}}"#
        );
        let decoded = decode_response(line.as_bytes().trim_ascii_end(), Expect::OpenBlob).unwrap();
        let Outcome::Ok(Payload::OpenBlob(back)) = decoded.outcome else {
            panic!("not an open-blob answer")
        };
        let BlobAnswer::Content(first) = &back.items[0] else {
            panic!("content")
        };
        assert_eq!(first.name.expose_bytes(), b"n");
        assert_eq!(first.uris.as_ref().unwrap()[0].rule, Some(3));
        assert!(matches!(back.items[1], BlobAnswer::Error(_)));

        let huge = open_blob(vec![BlobAnswer::Content(Box::new(content(vec![
            0;
            crate::MAX_LINE_BYTES
        ])))]);
        assert_eq!(encode_response(&huge).err(), Some(LineTooLong));
        for bad in [
            &br#"{"id":9,"ok":{"items":[{}]}}"#[..],
            br#"{"id":9,"ok":{"items":[{"name":"bg==","has_password":true}]}}"#,
            br#"{"id":9,"ok":{"items":[{"name":"!","has_password":true,"has_totp":true}]}}"#,
        ] {
            assert!(decode_response(bad, Expect::OpenBlob).is_err());
        }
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
            })),
        };
        let (line, back) = round_trip(Payload::SignIn(Box::new(failed.clone())), Expect::SignIn);
        assert!(line.contains(r#""sync":null"#));
        assert!(line.contains(r#""detail":"network""#));
        assert!(matches!(back, Payload::SignIn(s) if *s == failed));
    }
}
