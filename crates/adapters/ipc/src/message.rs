//! Requests of the protocol, version 1 (`ipc-contract.md` sections 4 to 7).
//!
//! No line that carries a secret passes through `serde_json::Value`, an untagged enum or a
//! flattened struct: the secret fields are borrowed from the line, decoded into the zeroizing
//! types of this crate, and encoded straight into a [`LineBuffer`] (`TM-MEM-12`, `TM-SOCK-7`).

use std::fmt;
use std::io::{self, Write};

use base64ct::{Base64, Encoding};
use serde::de::IgnoredAny;
use serde::ser::SerializeMap;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use thiserror::Error;
use zeroize::Zeroizing;

use crate::framing::{LineBuffer, LineTooLong};
use crate::secret::SecretBytes;

/// The protocol version this crate speaks.
pub const PROTOCOL_VERSION: u32 = 1;

/// The `id` of a request: a string or an integer chosen by the CLI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum Id {
    /// An integer id.
    Int(i64),
    /// A string id.
    Str(String),
}

/// A well-formed request line.
pub struct Request {
    /// The request id, echoed in the response.
    pub id: Id,
    /// The request type.
    pub kind: RequestKind,
    /// The profile the request names, `None` for the default one. Never on `hello`.
    pub profile: Option<String>,
}

impl fmt::Debug for Request {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Request")
            .field("id", &self.id)
            .field("type", &self.kind.type_name())
            .finish_non_exhaustive()
    }
}

/// The `type` of a request.
pub enum RequestKind {
    /// The handshake.
    Hello {
        /// The protocol version the client speaks.
        protocol: i64,
    },
    /// The lock state query.
    Status,
    /// Unlock with the master password.
    Unlock(Unlock),
    /// Drop the keys.
    Lock {
        /// Every profile's key (`ipc-contract.md` section 6.10).
        all: bool,
    },
    /// What `auth status` prints.
    Account,
    /// Sign in, or only check that a sign-in would be accepted.
    SignIn(Box<SignIn>),
    /// Sign out.
    SignOut {
        /// Every signed-in profile (`ipc-contract.md` section 6.8).
        all: bool,
    },
    /// Sync the vault.
    Sync,
    /// The master password hash.
    PasswordHash(PasswordHash),
    /// Decrypt a batch of cipherstrings.
    Decrypt(Decrypt),
    /// The current code of an item's TOTP secret.
    Totp(Totp),
    /// Which items have a URI that matches a URL.
    MatchUri(MatchUri),
    /// Open blob ciphers.
    OpenBlob(OpenBlob),
    /// Encrypt a batch of plaintext values.
    Encrypt(Encrypt),
    /// Any other `type` string: well formed, answered by the agent according to what it implements.
    Other(String),
}

impl RequestKind {
    /// The `type` string of the request.
    #[must_use]
    pub fn type_name(&self) -> &str {
        match self {
            Self::Hello { .. } => "hello",
            Self::Status => "status",
            Self::Unlock(_) => "unlock",
            Self::Lock { .. } => "lock",
            Self::Account => "account",
            Self::SignIn(_) => "sign-in",
            Self::SignOut { .. } => "sign-out",
            Self::Sync => "sync",
            Self::PasswordHash(_) => "password-hash",
            Self::Decrypt(_) => "decrypt",
            Self::Totp(_) => "totp",
            Self::MatchUri(_) => "match-uri",
            Self::OpenBlob(_) => "open-blob",
            Self::Encrypt(_) => "encrypt",
            Self::Other(name) => name,
        }
    }
}

impl fmt::Debug for RequestKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Hello { protocol } => {
                f.debug_struct("Hello").field("protocol", protocol).finish()
            }
            Self::Status => f.write_str("Status"),
            Self::Unlock(_) => f.write_str("Unlock"),
            Self::Lock { all } => f.debug_struct("Lock").field("all", all).finish(),
            Self::Account => f.write_str("Account"),
            Self::SignIn(_) => f.write_str("SignIn"),
            Self::SignOut { all } => f.debug_struct("SignOut").field("all", all).finish(),
            Self::Sync => f.write_str("Sync"),
            Self::PasswordHash(_) => f.write_str("PasswordHash"),
            Self::Decrypt(_) => f.write_str("Decrypt"),
            Self::Totp(_) => f.write_str("Totp"),
            Self::MatchUri(_) => f.write_str("MatchUri"),
            Self::OpenBlob(_) => f.write_str("OpenBlob"),
            Self::Encrypt(_) => f.write_str("Encrypt"),
            Self::Other(name) => f.debug_tuple("Other").field(name).finish(),
        }
    }
}

/// The KDF of an `unlock` or `password-hash` request, as received: the numbers are not yet
/// checked against the bounds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KdfSpec {
    /// `pbkdf2`.
    Pbkdf2 {
        /// Iterations.
        iterations: u32,
    },
    /// `argon2id`.
    Argon2id {
        /// Iterations.
        iterations: u32,
        /// Memory in MiB.
        memory_mib: u32,
        /// Parallelism.
        parallelism: u32,
    },
    /// A `kind` the agent does not know; it answers `unsupported`.
    Other,
}

/// The `unlock` request.
pub struct Unlock {
    /// The master password bytes.
    pub password: SecretBytes,
    /// The KDF.
    pub kdf: KdfSpec,
    /// The account email.
    pub email: String,
    /// The protected user key, a cipherstring.
    pub protected_key: String,
}

/// The `sign-in` request (`ipc-contract.md` section 6.7). The server, the email and the path are
/// PRIVATE, the password and the code SECRET: no `Debug`.
pub struct SignIn {
    /// The server as typed on the command line.
    pub server: Option<String>,
    /// The email as typed.
    pub email: Option<String>,
    /// The CA file path, made absolute by the CLI.
    pub ca_file: Option<String>,
    /// The master password; present unless `check`.
    pub password: Option<SecretBytes>,
    /// The code of the second factor.
    pub totp_code: Option<SecretBytes>,
    /// Only check what needs no password.
    pub check: bool,
}

/// The `password-hash` request.
pub struct PasswordHash {
    /// The master password bytes.
    pub password: SecretBytes,
    /// The KDF.
    pub kdf: KdfSpec,
    /// The account email.
    pub email: String,
}

/// The two strings of a blob cipher's `data` that the agent opens (`bitwarden-contracts.md`
/// section 22.6). `Debug` shows neither.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SealedBlob {
    /// The wrapped content-encryption key.
    pub wrapped_cek: String,
    /// The envelope, standard base64.
    pub envelope: String,
}

impl fmt::Debug for SealedBlob {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SealedBlob(..)")
    }
}

/// Where the secret of a `totp` request is.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum TotpSource {
    /// The TOTP cipherstring of a cipher of the field format.
    Secret(String),
    /// A blob cipher.
    Blob(SealedBlob),
}

/// The `totp` request: the item's TOTP cipherstring (or blob) and its wrapped item key. `Debug`
/// shows neither (cipherstring bodies are SECRET, `threat-model.md` section 7).
#[derive(Clone, PartialEq, Eq)]
pub struct Totp {
    /// The wrapped item key; `None` means the user key.
    pub item_key: Option<String>,
    /// The secret.
    pub source: TotpSource,
}

impl fmt::Debug for Totp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Totp")
            .field("has_item_key", &self.item_key.is_some())
            .finish_non_exhaustive()
    }
}

/// One URI of a `match-uri` group: the cipherstring and its rule number as the server sent it.
#[derive(Clone, PartialEq, Eq, Serialize)]
pub struct MatchEntry {
    /// The URI cipherstring.
    pub uri: String,
    /// The rule number; `None` is `null` (the default rule).
    #[serde(rename = "match")]
    pub rule: Option<i64>,
}

/// One item of a `match-uri` request: its wrapped key and its URIs.
#[derive(Clone, PartialEq, Eq)]
pub struct MatchGroup {
    /// The wrapped item key; `None` means the user key.
    pub item_key: Option<String>,
    /// The URIs; empty, and not sent, for a blob.
    pub uris: Vec<MatchEntry>,
    /// A blob cipher instead of `uris`.
    pub blob: Option<SealedBlob>,
}

/// A group on the wire has `uris` or `blob`, never both.
impl Serialize for MatchGroup {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut map = serializer.serialize_map(None)?;
        if let Some(item_key) = &self.item_key {
            map.serialize_entry("item_key", item_key)?;
        }
        match &self.blob {
            Some(blob) => map.serialize_entry("blob", blob)?,
            None => map.serialize_entry("uris", &self.uris)?,
        }
        map.end()
    }
}

impl fmt::Debug for MatchEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MatchEntry")
            .field("rule", &self.rule)
            .finish_non_exhaustive()
    }
}

impl fmt::Debug for MatchGroup {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MatchGroup")
            .field("uris", &self.uris.len())
            .finish_non_exhaustive()
    }
}

/// The `match-uri` request (`ipc-contract.md` section 6.8). `Debug` shows counts only: the target
/// is PRIVATE.
#[derive(Clone, PartialEq, Eq)]
pub struct MatchUri {
    /// The URL to match, plain text.
    pub target: String,
    /// The rule of a URI with no rule: 0, 1, 2, 3 or 5.
    pub default_match: u8,
    /// One entry per item.
    pub groups: Vec<MatchGroup>,
}

impl fmt::Debug for MatchUri {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MatchUri")
            .field("groups", &self.groups.len())
            .finish_non_exhaustive()
    }
}

/// One blob of an `open-blob` request: its key, the strings and the optional parts wanted.
/// `Debug` shows the flags only.
#[derive(Clone, PartialEq, Eq, Serialize)]
pub struct BlobItem {
    /// The wrapped item key; `None` means the user key.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub item_key: Option<String>,
    /// The blob.
    pub blob: SealedBlob,
    /// Return the password.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub password: bool,
    /// Return the URIs.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub uris: bool,
    /// Return the notes.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub notes: bool,
}

impl fmt::Debug for BlobItem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BlobItem")
            .field("password", &self.password)
            .field("uris", &self.uris)
            .field("notes", &self.notes)
            .finish_non_exhaustive()
    }
}

/// The `open-blob` request (`ipc-contract.md` section 6.10).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenBlob {
    /// The blobs.
    pub items: Vec<BlobItem>,
}

/// The `decrypt` request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Decrypt {
    /// The batch.
    pub groups: Vec<DecryptGroup>,
}

/// One group of a `decrypt` request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecryptGroup {
    /// The wrapped item key; `None` means the user key.
    pub item_key: Option<String>,
    /// The cipherstrings.
    pub items: Vec<String>,
}

/// One value of an `encrypt` group: the plaintext bytes and whether they are a TOTP secret.
pub struct EncryptItem {
    /// The plaintext bytes.
    pub value: SecretBytes,
    /// `kind: "totp"`: parse the value as a TOTP secret before it is encrypted.
    pub totp: bool,
    /// `same_as`: a cipherstring to compare the value with (`encrypt-compare`).
    pub same_as: Option<String>,
}

/// One group of an `encrypt` request.
pub struct EncryptGroup {
    /// The wrapped item key; `None` means the user key (unless `new_item_key`).
    pub item_key: Option<String>,
    /// Make a fresh item key and return it wrapped.
    pub new_item_key: bool,
    /// The values.
    pub items: Vec<EncryptItem>,
}

/// The `encrypt` request (`ipc-contract.md` section 6.9). It holds plaintext, so it has no
/// `Clone`, `Debug` or `Display` (`TM-MEM-8`).
pub struct Encrypt {
    /// The batch.
    pub groups: Vec<EncryptGroup>,
}

/// A value of an `encrypt` request, borrowed for encoding.
#[derive(Clone, Copy)]
pub struct EncryptItemRef<'a> {
    /// The plaintext bytes.
    pub value: &'a [u8],
    /// Whether the value is a TOTP secret.
    pub totp: bool,
    /// A cipherstring to compare the value with; SECRET.
    pub same_as: Option<&'a str>,
}

/// A group of an `encrypt` request, borrowed for encoding.
pub struct EncryptGroupRef<'a> {
    /// The wrapped item key, when one is supplied.
    pub item_key: Option<&'a str>,
    /// Make a fresh item key.
    pub new_item_key: bool,
    /// The values.
    pub items: Vec<EncryptItemRef<'a>>,
}

/// A line that is not a valid request. Answered with `invalid_request`.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("{message}")]
pub struct InvalidRequest {
    /// The request `id` when it could be read.
    pub id: Option<Id>,
    /// Why the line was rejected.
    pub message: &'static str,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum IdField {
    Int(i64),
    Str(String),
    Other(IgnoredAny),
}

#[derive(Deserialize)]
#[serde(untagged)]
enum TypeField {
    Str(String),
    Other(IgnoredAny),
}

#[derive(Deserialize)]
struct Envelope {
    id: Option<IdField>,
    #[serde(rename = "type")]
    kind: Option<TypeField>,
    protocol: Option<Value>,
    profile: Option<Value>,
    all: Option<Value>,
}

#[derive(Deserialize)]
struct KdfWire {
    kind: String,
    params: Option<ParamsWire>,
}

#[derive(Deserialize)]
struct ParamsWire {
    iterations: Option<u32>,
    memory_mib: Option<u32>,
    parallelism: Option<u32>,
}

impl KdfWire {
    fn into_spec(self) -> Option<KdfSpec> {
        let params = self.params;
        let number = |pick: fn(&ParamsWire) -> Option<u32>| params.as_ref().and_then(pick);
        match self.kind.as_str() {
            "pbkdf2" => Some(KdfSpec::Pbkdf2 {
                iterations: number(|p| p.iterations)?,
            }),
            "argon2id" => Some(KdfSpec::Argon2id {
                iterations: number(|p| p.iterations)?,
                memory_mib: number(|p| p.memory_mib)?,
                parallelism: number(|p| p.parallelism)?,
            }),
            _ => Some(KdfSpec::Other),
        }
    }
}

#[derive(Deserialize)]
struct UnlockWire<'a> {
    #[serde(borrow)]
    password: &'a str,
    kdf: KdfWire,
    email: String,
    protected_key: String,
}

#[derive(Deserialize)]
struct PasswordHashWire<'a> {
    #[serde(borrow)]
    password: &'a str,
    kdf: KdfWire,
    email: String,
}

#[derive(Deserialize)]
struct SignInWire<'a> {
    server: Option<String>,
    email: Option<String>,
    ca_file: Option<String>,
    #[serde(borrow)]
    password: Option<&'a str>,
    #[serde(borrow)]
    totp_code: Option<&'a str>,
    check: Option<bool>,
}

#[derive(Deserialize)]
struct GroupWire {
    item_key: Option<String>,
    items: Vec<String>,
}

#[derive(Deserialize)]
struct TotpWire {
    item_key: Option<String>,
    secret: Option<String>,
    blob: Option<SealedBlob>,
}

#[derive(Deserialize)]
struct BlobItemWire {
    item_key: Option<String>,
    blob: SealedBlob,
    #[serde(default, deserialize_with = "strict_bool")]
    password: bool,
    #[serde(default, deserialize_with = "strict_bool")]
    uris: bool,
    #[serde(default, deserialize_with = "strict_bool")]
    notes: bool,
}

#[derive(Deserialize)]
struct OpenBlobWire {
    items: Vec<BlobItemWire>,
}

#[derive(Deserialize)]
struct MatchEntryWire {
    uri: String,
    #[serde(default, rename = "match")]
    rule: Option<i64>,
}

#[derive(Deserialize)]
struct MatchGroupWire {
    #[serde(default)]
    item_key: Option<String>,
    uris: Option<Vec<MatchEntryWire>>,
    blob: Option<SealedBlob>,
}

#[derive(Deserialize)]
struct MatchUriWire {
    target: String,
    default_match: i64,
    groups: Vec<MatchGroupWire>,
}

#[derive(Deserialize)]
struct DecryptWire {
    groups: Vec<GroupWire>,
}

/// `new_item_key`: absent or a JSON boolean; `null` and any other type are refused.
fn strict_bool<'de, D: serde::Deserializer<'de>>(deserializer: D) -> Result<bool, D::Error> {
    bool::deserialize(deserializer)
}

/// `kind`: absent or the string `"totp"`; `null` and any other value are refused.
fn totp_kind<'de, D: serde::Deserializer<'de>>(deserializer: D) -> Result<bool, D::Error> {
    let kind = <&str>::deserialize(deserializer)?;
    if kind == "totp" {
        Ok(true)
    } else {
        Err(serde::de::Error::custom("unknown kind"))
    }
}

/// `same_as`: absent or a string; `null` and any other type are refused.
fn some_string<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<String>, D::Error> {
    String::deserialize(deserializer).map(Some)
}

#[derive(Deserialize)]
struct EncryptItemWire<'a> {
    #[serde(borrow)]
    value: &'a str,
    #[serde(default, deserialize_with = "totp_kind")]
    kind: bool,
    #[serde(default, deserialize_with = "some_string")]
    same_as: Option<String>,
}

#[derive(Deserialize)]
struct EncryptGroupWire<'a> {
    #[serde(default)]
    item_key: Option<String>,
    #[serde(default, deserialize_with = "strict_bool")]
    new_item_key: bool,
    #[serde(borrow)]
    items: Vec<EncryptItemWire<'a>>,
}

#[derive(Deserialize)]
struct EncryptWire<'a> {
    #[serde(borrow)]
    groups: Vec<EncryptGroupWire<'a>>,
}

const BAD_FIELDS: &str = "a field is missing, has the wrong type, or is not valid base64";

/// Decode standard padded base64 into a zeroizing buffer of exact size. `None` when the text is
/// not valid base64.
pub fn decode_secret(text: &str) -> Option<SecretBytes> {
    if !text.len().is_multiple_of(4) {
        return None;
    }
    let mut buffer = Zeroizing::new(vec![0_u8; text.len() / 4 * 3]);
    let Ok(decoded) = Base64::decode(text, &mut buffer) else {
        return None;
    };
    let length = decoded.len();
    buffer.truncate(length);
    Some(SecretBytes::from_zeroizing(buffer))
}

/// Read a `match-uri` request: the default rule must be 0 to 3 or 5, and no field may be of
/// another type.
fn parse_match_uri(line: &[u8], id: &Id) -> Result<MatchUri, InvalidRequest> {
    let bad = |id: &Id| InvalidRequest {
        id: Some(id.clone()),
        message: BAD_FIELDS,
    };
    let wire: MatchUriWire = serde_json::from_slice(line).map_err(|_| bad(id))?;
    // A default that is not a `u8` is as invalid as one outside 0 to 3 and 5: one error below.
    // arch-lint: allow(no-silent-result-drop)
    let number = u8::try_from(wire.default_match).ok();
    let default_match = number
        .filter(|number| matches!(number, 0..=3 | 5))
        .ok_or_else(|| bad(id))?;
    let groups = wire
        .groups
        .into_iter()
        .map(|group| {
            // A group has its URIs or its blob, never both and never neither.
            if group.uris.is_some() == group.blob.is_some() {
                return Err(bad(id));
            }
            Ok(MatchGroup {
                item_key: group.item_key,
                uris: group
                    .uris
                    .into_iter()
                    .flatten()
                    .map(|entry| MatchEntry {
                        uri: entry.uri,
                        rule: entry.rule,
                    })
                    .collect(),
                blob: group.blob,
            })
        })
        .collect::<Result<_, _>>()?;
    Ok(MatchUri {
        target: wire.target,
        default_match,
        groups,
    })
}

/// Read an `encrypt` request. Every value is decoded straight into a zeroizing buffer.
fn parse_encrypt(line: &[u8], id: &Id) -> Result<Encrypt, InvalidRequest> {
    let bad = || InvalidRequest {
        id: Some(id.clone()),
        message: BAD_FIELDS,
    };
    let wire: EncryptWire<'_> = serde_json::from_slice(line).map_err(|_| bad())?;
    let mut groups = Vec::with_capacity(wire.groups.len());
    for group in wire.groups {
        if group.new_item_key && group.item_key.is_some() {
            return Err(bad());
        }
        // A fresh key cannot have encrypted the old value.
        if group.new_item_key && group.items.iter().any(|item| item.same_as.is_some()) {
            return Err(bad());
        }
        let mut items = Vec::with_capacity(group.items.len());
        for item in group.items {
            items.push(EncryptItem {
                value: decode_secret(item.value).ok_or_else(bad)?,
                totp: item.kind,
                same_as: item.same_as,
            });
        }
        groups.push(EncryptGroup {
            item_key: group.item_key,
            new_item_key: group.new_item_key,
            items,
        });
    }
    Ok(Encrypt { groups })
}

/// Whether `name` is a profile name: 1 to 32 characters of `a-z`, `0-9`, `-` and `_`, starting with
/// a letter or a digit (`ipc-contract.md` section 6.1).
fn is_profile_name(name: &str) -> bool {
    let lead = |byte: u8| byte.is_ascii_lowercase() || byte.is_ascii_digit();
    name.len() <= 32
        && name.bytes().next().is_some_and(lead)
        && name
            .bytes()
            .all(|byte| lead(byte) || byte == b'-' || byte == b'_')
}

fn parse_unlock(line: &[u8], id: &Id) -> Result<Unlock, InvalidRequest> {
    let bad = || InvalidRequest {
        id: Some(id.clone()),
        message: BAD_FIELDS,
    };
    let wire: UnlockWire<'_> = serde_json::from_slice(line).map_err(|_| bad())?;
    Ok(Unlock {
        password: decode_secret(wire.password).ok_or_else(bad)?,
        kdf: wire.kdf.into_spec().ok_or_else(bad)?,
        email: wire.email,
        protected_key: wire.protected_key,
    })
}

fn parse_password_hash(line: &[u8], id: &Id) -> Result<PasswordHash, InvalidRequest> {
    let bad = || InvalidRequest {
        id: Some(id.clone()),
        message: BAD_FIELDS,
    };
    let wire: PasswordHashWire<'_> = serde_json::from_slice(line).map_err(|_| bad())?;
    Ok(PasswordHash {
        password: decode_secret(wire.password).ok_or_else(bad)?,
        kdf: wire.kdf.into_spec().ok_or_else(bad)?,
        email: wire.email,
    })
}

/// The profile the request names: absent or `null` is the default. `hello` has none.
fn parse_profile(
    kind: &str,
    profile: Option<Value>,
    id: &Id,
) -> Result<Option<String>, InvalidRequest> {
    match (kind, profile) {
        ("hello", _) | (_, None) => Ok(None),
        (_, Some(Value::String(name))) if is_profile_name(&name) => Ok(Some(name)),
        (_, Some(_)) => Err(InvalidRequest {
            id: Some(id.clone()),
            message: BAD_FIELDS,
        }),
    }
}

/// Read `lock` or `sign-out`: an optional boolean `all`, which a `profile` excludes.
fn parse_all(
    kind: &str,
    all: Option<&Value>,
    profile: Option<&str>,
    id: &Id,
) -> Result<RequestKind, InvalidRequest> {
    let all = match all {
        None => false,
        Some(Value::Bool(all)) if !(*all && profile.is_some()) => *all,
        Some(_) => {
            return Err(InvalidRequest {
                id: Some(id.clone()),
                message: BAD_FIELDS,
            });
        }
    };
    Ok(if kind == "lock" {
        RequestKind::Lock { all }
    } else {
        RequestKind::SignOut { all }
    })
}

/// Read a `sign-in` request. A check carries no secret; anything else carries the password.
fn parse_sign_in(line: &[u8], id: &Id) -> Result<SignIn, InvalidRequest> {
    let bad = || InvalidRequest {
        id: Some(id.clone()),
        message: BAD_FIELDS,
    };
    let wire: SignInWire<'_> = serde_json::from_slice(line).map_err(|_| bad())?;
    let secret = |text: Option<&str>| {
        text.map(|text| decode_secret(text).ok_or_else(bad))
            .transpose()
    };
    let check = wire.check == Some(true);
    let password = secret(wire.password)?;
    let totp_code = secret(wire.totp_code)?;
    if check && (password.is_some() || totp_code.is_some()) {
        return Err(bad());
    }
    if !check && password.is_none() {
        return Err(bad());
    }
    Ok(SignIn {
        server: wire.server,
        email: wire.email,
        ca_file: wire.ca_file,
        password,
        totp_code,
        check,
    })
}

/// Parse one request line (without its newline). Unknown fields are ignored.
///
/// # Errors
///
/// Returns [`InvalidRequest`] when the line is not a valid request.
pub fn parse_request(line: &[u8]) -> Result<Request, InvalidRequest> {
    let invalid = |id: Option<Id>, message| InvalidRequest { id, message };
    let Ok(envelope) = serde_json::from_slice::<Envelope>(line) else {
        return Err(invalid(None, "the line is not a JSON object"));
    };
    let id = match envelope.id {
        Some(IdField::Int(n)) => Some(Id::Int(n)),
        Some(IdField::Str(s)) => Some(Id::Str(s)),
        Some(IdField::Other(_)) | None => None,
    }
    .ok_or_else(|| {
        invalid(
            None,
            "`id` is missing or is neither a string nor an integer",
        )
    })?;
    let Some(TypeField::Str(kind)) = envelope.kind else {
        return Err(invalid(Some(id), "`type` is missing or is not a string"));
    };
    let bad = |id: &Id| invalid(Some(id.clone()), BAD_FIELDS);
    let profile = parse_profile(&kind, envelope.profile, &id)?;
    let kind = match kind.as_str() {
        "hello" => match envelope.protocol.as_ref().and_then(Value::as_i64) {
            Some(protocol) => RequestKind::Hello { protocol },
            None => {
                return Err(invalid(
                    Some(id),
                    "`protocol` is missing or is not an integer",
                ));
            }
        },
        "status" => RequestKind::Status,
        "account" => RequestKind::Account,
        "sync" => RequestKind::Sync,
        "lock" | "sign-out" => parse_all(&kind, envelope.all.as_ref(), profile.as_deref(), &id)?,
        "sign-in" => RequestKind::SignIn(Box::new(parse_sign_in(line, &id)?)),
        "unlock" => RequestKind::Unlock(parse_unlock(line, &id)?),
        "password-hash" => RequestKind::PasswordHash(parse_password_hash(line, &id)?),
        "decrypt" => {
            let wire: DecryptWire = serde_json::from_slice(line).map_err(|_| bad(&id))?;
            RequestKind::Decrypt(Decrypt {
                groups: wire
                    .groups
                    .into_iter()
                    .map(|group| DecryptGroup {
                        item_key: group.item_key,
                        items: group.items,
                    })
                    .collect(),
            })
        }
        "totp" => {
            let wire: TotpWire = serde_json::from_slice(line).map_err(|_| bad(&id))?;
            let source = match (wire.secret, wire.blob) {
                (Some(secret), None) => TotpSource::Secret(secret),
                (None, Some(blob)) => TotpSource::Blob(blob),
                _ => return Err(bad(&id)),
            };
            RequestKind::Totp(Totp {
                item_key: wire.item_key,
                source,
            })
        }
        "open-blob" => {
            let wire: OpenBlobWire = serde_json::from_slice(line).map_err(|_| bad(&id))?;
            RequestKind::OpenBlob(OpenBlob {
                items: wire
                    .items
                    .into_iter()
                    .map(|item| BlobItem {
                        item_key: item.item_key,
                        blob: item.blob,
                        password: item.password,
                        uris: item.uris,
                        notes: item.notes,
                    })
                    .collect(),
            })
        }
        "match-uri" => RequestKind::MatchUri(parse_match_uri(line, &id)?),
        "encrypt" => RequestKind::Encrypt(parse_encrypt(line, &id)?),
        other => RequestKind::Other(other.to_owned()),
    };
    Ok(Request { id, kind, profile })
}

fn json<W: Write, T: Serialize + ?Sized>(writer: &mut W, value: &T) -> io::Result<()> {
    serde_json::to_writer(writer, value).map_err(io::Error::from)
}

fn finish(result: io::Result<()>, mut line: LineBuffer) -> Result<LineBuffer, LineTooLong> {
    result.map_err(|_| LineTooLong)?;
    line.finish()?;
    Ok(line)
}

fn write_kdf<W: Write>(writer: &mut W, kdf: KdfSpec) -> io::Result<()> {
    match kdf {
        KdfSpec::Pbkdf2 { iterations } => {
            write!(
                writer,
                r#"{{"kind":"pbkdf2","params":{{"iterations":{iterations}}}}}"#
            )
        }
        KdfSpec::Argon2id {
            iterations,
            memory_mib,
            parallelism,
        } => write!(
            writer,
            r#"{{"kind":"argon2id","params":{{"iterations":{iterations},"memory_mib":{memory_mib},"parallelism":{parallelism}}}}}"#
        ),
        KdfSpec::Other => writer.write_all(br#"{"kind":"unknown","params":{}}"#),
    }
}

/// Encode a request as one line, newline included.
///
/// # Errors
///
/// [`LineTooLong`] when the line would pass the limit.
pub fn encode_request(request: &Request) -> Result<LineBuffer, LineTooLong> {
    match &request.kind {
        RequestKind::Unlock(unlock) => encode_unlock(
            &request.id,
            &unlock.password,
            unlock.kdf,
            &unlock.email,
            &unlock.protected_key,
        ),
        RequestKind::PasswordHash(hash) => {
            encode_password_hash(&request.id, &hash.password, hash.kdf, &hash.email)
        }
        RequestKind::SignIn(sign_in) => encode_sign_in(&request.id, sign_in.as_ref()),
        RequestKind::Decrypt(decrypt) => encode_decrypt(&request.id, &decrypt.groups),
        RequestKind::Totp(totp) => encode_totp(&request.id, totp.item_key.as_deref(), &totp.source),
        RequestKind::OpenBlob(open) => encode_open_blob(&request.id, &open.items),
        RequestKind::MatchUri(request_body) => encode_match_uri(
            &request.id,
            &request_body.target,
            request_body.default_match,
            &request_body.groups,
        ),
        RequestKind::Encrypt(encrypt) => {
            let groups: Vec<EncryptGroupRef<'_>> = encrypt
                .groups
                .iter()
                .map(|group| EncryptGroupRef {
                    item_key: group.item_key.as_deref(),
                    new_item_key: group.new_item_key,
                    items: group
                        .items
                        .iter()
                        .map(|item| EncryptItemRef {
                            value: item.value.expose_bytes(),
                            totp: item.totp,
                            same_as: item.same_as.as_deref(),
                        })
                        .collect(),
                })
                .collect();
            encode_encrypt(&request.id, &groups)
        }
        kind => {
            let mut line = LineBuffer::new();
            let result = (|| {
                line.write_all(b"{\"id\":")?;
                json(&mut line, &request.id)?;
                line.write_all(b",\"type\":")?;
                json(&mut line, kind.type_name())?;
                if let RequestKind::Hello { protocol } = kind {
                    write!(line, ",\"protocol\":{protocol}")?;
                }
                if matches!(
                    kind,
                    RequestKind::Lock { all: true } | RequestKind::SignOut { all: true }
                ) {
                    line.write_all(b",\"all\":true")?;
                }
                if let Some(profile) = &request.profile {
                    line.write_all(b",\"profile\":")?;
                    json(&mut line, profile)?;
                }
                line.write_all(b"}")
            })();
            finish(result, line)
        }
    }
}

/// A place the `encrypt` request is written to: the real line, or a counter that only measures
/// it. One code path writes both, so a measured length is the encoded length.
trait Sink: Write {
    /// Write the standard padded base64 of `data`.
    fn base64(&mut self, data: &[u8]) -> io::Result<()>;
}

impl Sink for LineBuffer {
    fn base64(&mut self, data: &[u8]) -> io::Result<()> {
        self.push_base64(data)
            .map_err(|_| io::Error::from(io::ErrorKind::OutOfMemory))
    }
}

impl Sink for Counter {
    fn base64(&mut self, data: &[u8]) -> io::Result<()> {
        self.0 += data.len().div_ceil(3) * 4;
        Ok(())
    }
}

const ENCRYPT_TAIL: &[u8] = b"]}\n";

fn write_encrypt_head<W: Write>(writer: &mut W, id: &Id) -> io::Result<()> {
    writer.write_all(b"{\"id\":")?;
    json(writer, id)?;
    writer.write_all(b",\"type\":\"encrypt\",\"groups\":[")
}

fn write_encrypt_groups<W: Sink>(writer: &mut W, groups: &[EncryptGroupRef<'_>]) -> io::Result<()> {
    for (index, group) in groups.iter().enumerate() {
        if index > 0 {
            writer.write_all(b",")?;
        }
        writer.write_all(b"{")?;
        if let Some(key) = group.item_key {
            writer.write_all(b"\"item_key\":")?;
            json(writer, key)?;
            writer.write_all(b",")?;
        }
        if group.new_item_key {
            writer.write_all(b"\"new_item_key\":true,")?;
        }
        writer.write_all(b"\"items\":[")?;
        for (position, item) in group.items.iter().enumerate() {
            if position > 0 {
                writer.write_all(b",")?;
            }
            writer.write_all(b"{\"value\":\"")?;
            writer.base64(item.value)?;
            writer.write_all(b"\"")?;
            if item.totp {
                writer.write_all(b",\"kind\":\"totp\"")?;
            }
            if let Some(same_as) = item.same_as {
                writer.write_all(b",\"same_as\":")?;
                json(writer, same_as)?;
            }
            writer.write_all(b"}")?;
        }
        writer.write_all(GROUP_TAIL)?;
    }
    Ok(())
}

/// Encode an `encrypt` request straight from the plaintext bytes into a zeroizing line. An absent
/// item key and a false `new_item_key` are omitted.
///
/// # Errors
///
/// [`LineTooLong`] when the line would pass the limit.
pub fn encode_encrypt(id: &Id, groups: &[EncryptGroupRef<'_>]) -> Result<LineBuffer, LineTooLong> {
    let mut line = LineBuffer::new();
    let result = (|| {
        write_encrypt_head(&mut line, id)?;
        write_encrypt_groups(&mut line, groups)?;
        line.write_all(&ENCRYPT_TAIL[..ENCRYPT_TAIL.len() - 1])
    })();
    finish(result, line)
}

/// The exact length in bytes of the line [`encode_encrypt`] writes, newline included, whether or
/// not it passes the limit.
#[must_use]
pub fn encrypt_request_len(id: &Id, groups: &[EncryptGroupRef<'_>]) -> usize {
    let mut counter = Counter(0);
    // The counter never fails; serialising an id or a string cannot either.
    // arch-lint: allow(no-silent-result-drop)
    let _ = write_encrypt_head(&mut counter, id)
        .and_then(|()| write_encrypt_groups(&mut counter, groups));
    counter.0 + ENCRYPT_TAIL.len()
}

/// Encode a `totp` request. An absent item key is omitted from the line.
///
/// # Errors
///
/// [`LineTooLong`] when the line would pass the limit.
pub fn encode_totp(
    id: &Id,
    item_key: Option<&str>,
    source: &TotpSource,
) -> Result<LineBuffer, LineTooLong> {
    let mut line = LineBuffer::new();
    let result = (|| {
        line.write_all(b"{\"id\":")?;
        json(&mut line, id)?;
        line.write_all(b",\"type\":\"totp\"")?;
        if let Some(item_key) = item_key {
            line.write_all(b",\"item_key\":")?;
            json(&mut line, item_key)?;
        }
        match source {
            TotpSource::Secret(secret) => {
                line.write_all(b",\"secret\":")?;
                json(&mut line, secret)?;
            }
            TotpSource::Blob(blob) => {
                line.write_all(b",\"blob\":")?;
                json(&mut line, blob)?;
            }
        }
        line.write_all(b"}")
    })();
    finish(result, line)
}

fn write_open_blob_head<W: Write>(writer: &mut W, id: &Id) -> io::Result<()> {
    writer.write_all(b"{\"id\":")?;
    json(writer, id)?;
    writer.write_all(b",\"type\":\"open-blob\",\"items\":[")
}

const OPEN_BLOB_TAIL: &[u8] = b"]}\n";

/// Encode an `open-blob` request. An absent item key and a false flag are omitted.
///
/// # Errors
///
/// [`LineTooLong`] when the line would pass the limit.
pub fn encode_open_blob(id: &Id, items: &[BlobItem]) -> Result<LineBuffer, LineTooLong> {
    let mut line = LineBuffer::new();
    let result = (|| {
        write_open_blob_head(&mut line, id)?;
        for (index, item) in items.iter().enumerate() {
            if index > 0 {
                line.write_all(b",")?;
            }
            json(&mut line, item)?;
        }
        line.write_all(&OPEN_BLOB_TAIL[..OPEN_BLOB_TAIL.len() - 1])
    })();
    finish(result, line)
}

/// Bytes of an `open-blob` request line outside its items.
#[must_use]
pub fn open_blob_overhead_len(id: &Id) -> usize {
    counted(|counter| write_open_blob_head(counter, id)) + OPEN_BLOB_TAIL.len()
}

/// Bytes of one item of an `open-blob` request.
#[must_use]
pub fn blob_item_len(item: &BlobItem) -> usize {
    counted(|counter| json(counter, item))
}

fn write_match_head<W: Write>(
    writer: &mut W,
    id: &Id,
    target: &str,
    default_match: u8,
) -> io::Result<()> {
    writer.write_all(b"{\"id\":")?;
    json(writer, id)?;
    writer.write_all(b",\"type\":\"match-uri\",\"target\":")?;
    json(writer, target)?;
    write!(writer, ",\"default_match\":{default_match},\"groups\":[")
}

const MATCH_TAIL: &[u8] = b"]}\n";

/// Encode a `match-uri` request. An absent item key is omitted from the line.
///
/// # Errors
///
/// [`LineTooLong`] when the line would pass the limit.
pub fn encode_match_uri(
    id: &Id,
    target: &str,
    default_match: u8,
    groups: &[MatchGroup],
) -> Result<LineBuffer, LineTooLong> {
    let mut line = LineBuffer::new();
    let result = (|| {
        write_match_head(&mut line, id, target, default_match)?;
        for (index, group) in groups.iter().enumerate() {
            if index > 0 {
                line.write_all(b",")?;
            }
            json(&mut line, group)?;
        }
        line.write_all(&MATCH_TAIL[..MATCH_TAIL.len() - 1])
    })();
    finish(result, line)
}

/// Encode a `sign-in` request, borrowing the secrets.
///
/// # Errors
///
/// [`LineTooLong`] when the line would pass the limit.
pub fn encode_sign_in(id: &Id, sign_in: &SignIn) -> Result<LineBuffer, LineTooLong> {
    let mut line = LineBuffer::new();
    let result = (|| {
        line.write_all(b"{\"id\":")?;
        json(&mut line, id)?;
        line.write_all(b",\"type\":\"sign-in\"")?;
        for (name, value) in [
            ("server", &sign_in.server),
            ("email", &sign_in.email),
            ("ca_file", &sign_in.ca_file),
        ] {
            write!(line, ",\"{name}\":")?;
            json(&mut line, value)?;
        }
        for (name, secret) in [
            ("password", &sign_in.password),
            ("totp_code", &sign_in.totp_code),
        ] {
            if let Some(secret) = secret {
                write!(line, ",\"{name}\":\"")?;
                line.push_base64(secret.expose_bytes())
                    .map_err(|_| io::Error::from(io::ErrorKind::OutOfMemory))?;
                line.write_all(b"\"")?;
            }
        }
        if sign_in.check {
            line.write_all(b",\"check\":true")?;
        }
        line.write_all(b"}")
    })();
    finish(result, line)
}

/// Encode an `unlock` request, borrowing the password.
///
/// # Errors
///
/// [`LineTooLong`] when the line would pass the limit.
pub fn encode_unlock(
    id: &Id,
    password: &SecretBytes,
    kdf: KdfSpec,
    email: &str,
    protected_key: &str,
) -> Result<LineBuffer, LineTooLong> {
    let mut line = LineBuffer::new();
    let result = (|| {
        line.write_all(b"{\"id\":")?;
        json(&mut line, id)?;
        line.write_all(b",\"type\":\"unlock\",\"password\":\"")?;
        line.push_base64(password.expose_bytes())
            .map_err(|_| io::Error::from(io::ErrorKind::OutOfMemory))?;
        line.write_all(b"\",\"kdf\":")?;
        write_kdf(&mut line, kdf)?;
        line.write_all(b",\"email\":")?;
        json(&mut line, email)?;
        line.write_all(b",\"protected_key\":")?;
        json(&mut line, protected_key)?;
        line.write_all(b"}")
    })();
    finish(result, line)
}

/// Encode a `password-hash` request, borrowing the password.
///
/// # Errors
///
/// [`LineTooLong`] when the line would pass the limit.
pub fn encode_password_hash(
    id: &Id,
    password: &SecretBytes,
    kdf: KdfSpec,
    email: &str,
) -> Result<LineBuffer, LineTooLong> {
    let mut line = LineBuffer::new();
    let result = (|| {
        line.write_all(b"{\"id\":")?;
        json(&mut line, id)?;
        line.write_all(b",\"type\":\"password-hash\",\"password\":\"")?;
        line.push_base64(password.expose_bytes())
            .map_err(|_| io::Error::from(io::ErrorKind::OutOfMemory))?;
        line.write_all(b"\",\"kdf\":")?;
        write_kdf(&mut line, kdf)?;
        line.write_all(b",\"email\":")?;
        json(&mut line, email)?;
        line.write_all(b"}")
    })();
    finish(result, line)
}

fn write_decrypt_head<W: Write>(writer: &mut W, id: &Id) -> io::Result<()> {
    writer.write_all(b"{\"id\":")?;
    json(writer, id)?;
    writer.write_all(b",\"type\":\"decrypt\",\"groups\":[")
}

const DECRYPT_TAIL: &[u8] = b"]}\n";

fn write_group_head<W: Write>(writer: &mut W, item_key: Option<&str>) -> io::Result<()> {
    writer.write_all(b"{")?;
    if let Some(key) = item_key {
        writer.write_all(b"\"item_key\":")?;
        json(writer, key)?;
        writer.write_all(b",")?;
    }
    writer.write_all(b"\"items\":[")
}

const GROUP_TAIL: &[u8] = b"]}";

/// Encode a `decrypt` request. An absent item key is omitted from the line.
///
/// # Errors
///
/// [`LineTooLong`] when the line would pass the limit.
pub fn encode_decrypt(id: &Id, groups: &[DecryptGroup]) -> Result<LineBuffer, LineTooLong> {
    let mut line = LineBuffer::new();
    let result = (|| {
        write_decrypt_head(&mut line, id)?;
        for (index, group) in groups.iter().enumerate() {
            if index > 0 {
                line.write_all(b",")?;
            }
            write_group_head(&mut line, group.item_key.as_deref())?;
            for (position, item) in group.items.iter().enumerate() {
                if position > 0 {
                    line.write_all(b",")?;
                }
                json(&mut line, item)?;
            }
            line.write_all(GROUP_TAIL)?;
        }
        line.write_all(&DECRYPT_TAIL[..DECRYPT_TAIL.len() - 1])
    })();
    finish(result, line)
}

pub struct Counter(pub usize);

impl Write for Counter {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.0 += data.len();
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

pub fn counted(write: impl FnOnce(&mut Counter) -> io::Result<()>) -> usize {
    let mut counter = Counter(0);
    // The counter never fails; serialising a string or an id cannot either.
    // arch-lint: allow(no-silent-result-drop)
    let _ = write(&mut counter);
    counter.0
}

/// Bytes of a `decrypt` request line outside its groups: the head, the tail and the newline.
/// Groups are separated by one comma each.
#[must_use]
pub fn decrypt_overhead_len(id: &Id) -> usize {
    counted(|counter| write_decrypt_head(counter, id)) + DECRYPT_TAIL.len()
}

/// Bytes of a `match-uri` request line outside its groups: the head with the target, the tail and
/// the newline. Groups are separated by one comma each.
#[must_use]
pub fn match_overhead_len(id: &Id, target: &str, default_match: u8) -> usize {
    counted(|counter| write_match_head(counter, id, target, default_match)) + MATCH_TAIL.len()
}

/// Bytes of one group of a `match-uri` request.
#[must_use]
pub fn match_group_len(group: &MatchGroup) -> usize {
    counted(|counter| json(counter, group))
}

/// Bytes of a group with no items: its frame, including the item key when there is one.
#[must_use]
pub fn group_frame_len(item_key: Option<&str>) -> usize {
    counted(|counter| write_group_head(counter, item_key)) + GROUP_TAIL.len()
}

/// Bytes of one item inside a group: the quoted cipherstring. Items are separated by one comma.
#[must_use]
pub fn item_len(item: &str) -> usize {
    counted(|counter| json(counter, item))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn secret(text: &str) -> TotpSource {
        TotpSource::Secret(text.to_owned())
    }

    fn text(line: &LineBuffer) -> &str {
        std::str::from_utf8(line.as_bytes()).unwrap().trim_end()
    }

    fn password(text: &str) -> SecretBytes {
        SecretBytes::new(text.as_bytes().to_vec())
    }

    #[test]
    fn hello_request_matches_the_contract_example() {
        let request = parse_request(br#"{"id": 1, "type": "hello", "protocol": 1}"#).unwrap();
        assert_eq!(request.id, Id::Int(1));
        assert!(matches!(request.kind, RequestKind::Hello { protocol: 1 }));
        assert_eq!(
            text(&encode_request(&request).unwrap()),
            r#"{"id":1,"type":"hello","protocol":1}"#
        );
    }

    #[test]
    fn status_and_lock_requests() {
        let request = parse_request(br#"{"id": "a-1", "type": "status", "extra": [1]}"#).unwrap();
        assert_eq!(request.id, Id::Str("a-1".into()));
        assert!(matches!(request.kind, RequestKind::Status));
        let lock = parse_request(br#"{"id": 4, "type": "lock", "account": "x"}"#).unwrap();
        assert!(matches!(lock.kind, RequestKind::Lock { all: false }));
        assert_eq!(
            text(&encode_request(&lock).unwrap()),
            r#"{"id":4,"type":"lock"}"#
        );
    }

    #[test]
    fn unknown_types_are_well_formed() {
        let request = parse_request(br#"{"id": 3, "type": "profiles", "x": "y"}"#).unwrap();
        assert!(matches!(request.kind, RequestKind::Other(ref name) if name == "profiles"));
    }

    #[test]
    fn unlock_matches_the_contract_example_and_round_trips() {
        let line = br#"{"id": 3, "type": "unlock", "password": "ZXhhbXBsZS1wYXNzd29yZA==",
 "kdf": {"kind": "pbkdf2", "params": {"iterations": 600000}},
 "email": "user@example.com", "protected_key": "2.a|b|c", "account": "ignored"}"#;
        let request = parse_request(line).unwrap();
        let RequestKind::Unlock(unlock) = &request.kind else {
            panic!("not unlock")
        };
        assert_eq!(unlock.password.expose_bytes(), b"example-password");
        assert_eq!(
            unlock.kdf,
            KdfSpec::Pbkdf2 {
                iterations: 600_000
            }
        );
        assert_eq!(unlock.email, "user@example.com");
        assert_eq!(unlock.protected_key, "2.a|b|c");
        let encoded = encode_request(&request).unwrap();
        assert_eq!(
            text(&encoded),
            r#"{"id":3,"type":"unlock","password":"ZXhhbXBsZS1wYXNzd29yZA==","kdf":{"kind":"pbkdf2","params":{"iterations":600000}},"email":"user@example.com","protected_key":"2.a|b|c"}"#
        );
        let again = parse_request(encoded.as_bytes().trim_ascii_end()).unwrap();
        assert!(matches!(again.kind, RequestKind::Unlock(_)));
    }

    #[test]
    fn password_hash_with_argon2id_round_trips() {
        let encoded = encode_password_hash(
            &Id::Int(5),
            &password("example-password"),
            KdfSpec::Argon2id {
                iterations: 3,
                memory_mib: 64,
                parallelism: 4,
            },
            "user@example.com",
        )
        .unwrap();
        let request = parse_request(encoded.as_bytes().trim_ascii_end()).unwrap();
        let RequestKind::PasswordHash(hash) = request.kind else {
            panic!("not password-hash")
        };
        assert_eq!(hash.password.expose_bytes(), b"example-password");
        assert_eq!(
            hash.kdf,
            KdfSpec::Argon2id {
                iterations: 3,
                memory_mib: 64,
                parallelism: 4
            }
        );
    }

    #[test]
    fn an_unknown_kdf_kind_is_kept_for_the_server_to_refuse() {
        let line =
            br#"{"id":1,"type":"password-hash","password":"","kdf":{"kind":"scrypt"},"email":"a"}"#;
        let request = parse_request(line).unwrap();
        let RequestKind::PasswordHash(hash) = request.kind else {
            panic!("not password-hash")
        };
        assert_eq!(hash.kdf, KdfSpec::Other);
        assert_eq!(hash.password.expose_bytes(), b"");
    }

    #[test]
    fn secret_field_errors_are_invalid_requests_with_the_id() {
        let cases: [&[u8]; 12] = [
            br#"{"id":9,"type":"unlock","kdf":{"kind":"pbkdf2","params":{"iterations":5000}},"email":"a","protected_key":"k"}"#,
            br#"{"id":9,"type":"unlock","password":5,"kdf":{"kind":"pbkdf2","params":{"iterations":5000}},"email":"a","protected_key":"k"}"#,
            br#"{"id":9,"type":"unlock","password":"not base64!","kdf":{"kind":"pbkdf2","params":{"iterations":5000}},"email":"a","protected_key":"k"}"#,
            br#"{"id":9,"type":"unlock","password":"YQ","kdf":{"kind":"pbkdf2","params":{"iterations":5000}},"email":"a","protected_key":"k"}"#,
            br#"{"id":9,"type":"unlock","password":"YQ==","kdf":{"kind":"pbkdf2","params":{"iterations":5000.5}},"email":"a","protected_key":"k"}"#,
            br#"{"id":9,"type":"unlock","password":"YQ==","kdf":{"kind":"pbkdf2","params":{"iterations":5000000000}},"email":"a","protected_key":"k"}"#,
            br#"{"id":9,"type":"unlock","password":"YQ==","kdf":{"kind":"pbkdf2","params":{"iterations":-1}},"email":"a","protected_key":"k"}"#,
            br#"{"id":9,"type":"unlock","password":"YQ==","kdf":{"kind":"pbkdf2"},"email":"a","protected_key":"k"}"#,
            br#"{"id":9,"type":"unlock","password":"YQ==","kdf":{"kind":"argon2id","params":{"iterations":3}},"email":"a","protected_key":"k"}"#,
            br#"{"id":9,"type":"unlock","password":"YQ==","kdf":{"kind":"pbkdf2","params":{"iterations":5000}},"email":5,"protected_key":"k"}"#,
            br#"{"id":9,"type":"unlock","password":"YQ\/=","kdf":{"kind":"pbkdf2","params":{"iterations":5000}},"email":"a","protected_key":"k"}"#,
            br#"{"id":9,"type":"decrypt","groups":[{"items":[1]}]}"#,
        ];
        for line in cases {
            let error = parse_request(line)
                .err()
                .unwrap_or_else(|| panic!("valid: {}", String::from_utf8_lossy(line)));
            assert_eq!(
                error.id,
                Some(Id::Int(9)),
                "{}",
                String::from_utf8_lossy(line)
            );
        }
    }

    #[test]
    fn decrypt_round_trips_and_omits_an_absent_item_key() {
        let groups = vec![
            DecryptGroup {
                item_key: None,
                items: vec!["2.a|b|c".into(), "x".into()],
            },
            DecryptGroup {
                item_key: Some("2.k|k|k".into()),
                items: vec![],
            },
        ];
        let encoded = encode_decrypt(&Id::Int(6), &groups).unwrap();
        assert_eq!(
            text(&encoded),
            r#"{"id":6,"type":"decrypt","groups":[{"items":["2.a|b|c","x"]},{"item_key":"2.k|k|k","items":[]}]}"#
        );
        let request = parse_request(encoded.as_bytes().trim_ascii_end()).unwrap();
        let RequestKind::Decrypt(decrypt) = request.kind else {
            panic!("not decrypt")
        };
        assert_eq!(decrypt.groups, groups);
    }

    #[test]
    fn decrypt_accepts_a_null_item_key_and_empty_batches() {
        let line = br#"{"id":6,"type":"decrypt","groups":[{"item_key":null,"items":[]}]}"#;
        let RequestKind::Decrypt(decrypt) = parse_request(line).unwrap().kind else {
            panic!("not decrypt")
        };
        assert_eq!(decrypt.groups[0].item_key, None);
        let RequestKind::Decrypt(empty) =
            parse_request(br#"{"id":6,"type":"decrypt","groups":[]}"#)
                .unwrap()
                .kind
        else {
            panic!("not decrypt")
        };
        assert_eq!(empty.groups.len(), 0);
    }

    #[test]
    fn the_size_helpers_match_the_encoder() {
        let id = Id::Str("an-id".into());
        let groups = vec![
            DecryptGroup {
                item_key: Some("2.k\"|k|k".into()),
                items: vec!["2.a|b|c".into(), "é\n".into(), "z".into()],
            },
            DecryptGroup {
                item_key: None,
                items: vec!["q".into()],
            },
        ];
        let mut expected = decrypt_overhead_len(&id) + groups.len() - 1;
        for group in &groups {
            expected += group_frame_len(group.item_key.as_deref());
            expected += group.items.iter().map(|item| item_len(item)).sum::<usize>();
            expected += group.items.len() - 1;
        }
        assert_eq!(encode_decrypt(&id, &groups).unwrap().len(), expected);
    }

    #[test]
    fn a_request_over_the_limit_is_refused_by_the_encoder() {
        let big = "a".repeat(crate::MAX_LINE_BYTES);
        let groups = vec![DecryptGroup {
            item_key: None,
            items: vec![big],
        }];
        assert_eq!(
            encode_decrypt(&Id::Int(1), &groups).err(),
            Some(LineTooLong)
        );
    }

    #[test]
    fn invalid_lines_are_reported_with_the_id_when_readable() {
        let cases: [(&[u8], Option<Id>); 7] = [
            (b"not json", None),
            (b"[1, 2]", None),
            (br#"{"type": "status"}"#, None),
            (br#"{"id": 1.5, "type": "status"}"#, None),
            (br#"{"id": 7}"#, Some(Id::Int(7))),
            (br#"{"id": 7, "type": 5}"#, Some(Id::Int(7))),
            (
                br#"{"id": 7, "type": "hello", "protocol": "1"}"#,
                Some(Id::Int(7)),
            ),
        ];
        for (line, id) in cases {
            assert_eq!(
                parse_request(line).unwrap_err().id,
                id,
                "{}",
                String::from_utf8_lossy(line)
            );
        }
    }

    #[test]
    fn totp_round_trips_and_omits_an_absent_item_key() {
        let line = encode_totp(&Id::Int(7), None, &secret("2.a|b|c")).unwrap();
        assert_eq!(
            std::str::from_utf8(line.as_bytes()).unwrap(),
            "{\"id\":7,\"type\":\"totp\",\"secret\":\"2.a|b|c\"}\n"
        );
        let with_key = encode_totp(&Id::Int(7), Some("2.k|k|k"), &secret("2.a|b|c")).unwrap();
        let request = parse_request(with_key.as_bytes().trim_ascii_end()).unwrap();
        let RequestKind::Totp(totp) = request.kind else {
            panic!("not totp")
        };
        assert_eq!(totp.item_key.as_deref(), Some("2.k|k|k"));
        assert_eq!(totp.source, secret("2.a|b|c"));
        let request = parse_request(line.as_bytes().trim_ascii_end()).unwrap();
        let RequestKind::Totp(totp) = request.kind else {
            panic!("not totp")
        };
        assert_eq!(totp.item_key, None);
        // The generic encoder gives the same line.
        let again = encode_request(&Request {
            profile: None,
            id: Id::Int(7),
            kind: RequestKind::Totp(totp),
        })
        .unwrap();
        assert_eq!(again.as_bytes(), line.as_bytes());
    }

    #[test]
    fn totp_accepts_a_null_item_key_and_the_contract_example() {
        let line = br#"{"id": 7, "type": "totp", "item_key": null, "secret": "2.example-iv|example-ciphertext|example-mac"}"#;
        let RequestKind::Totp(totp) = parse_request(line).unwrap().kind else {
            panic!("not totp")
        };
        assert_eq!(totp.item_key, None);
        assert_eq!(
            totp.source,
            secret("2.example-iv|example-ciphertext|example-mac")
        );
    }

    #[test]
    fn totp_without_a_string_secret_is_invalid_with_the_id() {
        for line in [
            &br#"{"id":7,"type":"totp"}"#[..],
            br#"{"id":7,"type":"totp","item_key":null}"#,
            br#"{"id":7,"type":"totp","secret":null}"#,
            br#"{"id":7,"type":"totp","secret":5}"#,
            br#"{"id":7,"type":"totp","secret":["2.a|b|c"]}"#,
            br#"{"id":7,"type":"totp","item_key":5,"secret":"2.a|b|c"}"#,
        ] {
            let invalid = parse_request(line).expect_err("invalid");
            assert_eq!(
                invalid.id,
                Some(Id::Int(7)),
                "{}",
                String::from_utf8_lossy(line)
            );
        }
    }

    #[test]
    fn the_debug_of_a_totp_request_shows_no_cipherstring() {
        let request = Request {
            profile: None,
            id: Id::Int(1),
            kind: RequestKind::Totp(Totp {
                item_key: Some("2.item-key-body|x|y".into()),
                source: secret("2.secret-body|x|y"),
            }),
        };
        let shown = format!("{request:?} {:?}", request.kind);
        assert!(!shown.contains("body"), "{shown}");
        let totp = Totp {
            item_key: None,
            source: secret("2.secret-body|x|y"),
        };
        assert!(!format!("{totp:?}").contains("body"));
    }

    #[test]
    fn debug_never_prints_a_secret() {
        let line = br#"{"id":1,"type":"unlock","password":"c2VjcmV0","kdf":{"kind":"pbkdf2","params":{"iterations":5000}},"email":"a","protected_key":"k"}"#;
        let request = parse_request(line).unwrap();
        let shown = format!("{request:?} {:?}", request.kind);
        assert!(
            !shown.contains("secret") && !shown.contains("c2VjcmV0"),
            "{shown}"
        );
    }

    #[test]
    fn match_uri_round_trips_and_the_sizes_add_up() {
        let groups = vec![
            MatchGroup {
                item_key: Some("2.k|k|k".to_owned()),
                uris: vec![
                    MatchEntry {
                        uri: "2.a|b|c".to_owned(),
                        rule: None,
                    },
                    MatchEntry {
                        uri: "2.d|e|f".to_owned(),
                        rule: Some(3),
                    },
                ],
                blob: None,
            },
            MatchGroup {
                item_key: None,
                uris: vec![],
                blob: None,
            },
        ];
        let line =
            encode_match_uri(&Id::Int(8), "https://x.example/a?b=\"c\"", 2, &groups).unwrap();
        assert_eq!(
            text(&line),
            r#"{"id":8,"type":"match-uri","target":"https://x.example/a?b=\"c\"","default_match":2,"groups":[{"item_key":"2.k|k|k","uris":[{"uri":"2.a|b|c","match":null},{"uri":"2.d|e|f","match":3}]},{"uris":[]}]}"#
        );
        let request = parse_request(line.as_bytes().trim_ascii_end()).unwrap();
        let RequestKind::MatchUri(parsed) = &request.kind else {
            panic!("not match-uri")
        };
        assert_eq!(parsed.target, "https://x.example/a?b=\"c\"");
        assert_eq!(parsed.default_match, 2);
        assert_eq!(parsed.groups, groups);
        assert_eq!(request.kind.type_name(), "match-uri");
        assert_eq!(
            encode_request(&request).unwrap().as_bytes(),
            line.as_bytes()
        );
        // The pieces the client packs with add up to the line.
        let total = match_overhead_len(&Id::Int(8), &parsed.target, 2)
            + groups.iter().map(match_group_len).sum::<usize>()
            + (groups.len() - 1);
        assert_eq!(total, line.len());
    }

    #[test]
    fn match_uri_accepts_a_missing_match_and_a_big_rule_and_refuses_bad_defaults() {
        let ok = br#"{"id":1,"type":"match-uri","target":"t","default_match":5,"groups":[{"uris":[{"uri":"u"},{"uri":"v","match":300}]}]}"#;
        let RequestKind::MatchUri(parsed) = parse_request(ok).unwrap().kind else {
            panic!("not match-uri")
        };
        assert_eq!(parsed.groups[0].uris[0].rule, None);
        assert_eq!(parsed.groups[0].uris[1].rule, Some(300));
        for default in ["4", "6", "-1", "\"0\"", "null", "1.0"] {
            let line = format!(
                r#"{{"id":1,"type":"match-uri","target":"t","default_match":{default},"groups":[]}}"#
            );
            let error = parse_request(line.as_bytes()).err().unwrap();
            assert_eq!(error.id, Some(Id::Int(1)), "{default}");
        }
    }

    #[test]
    fn the_debug_of_a_match_uri_request_shows_no_target() {
        let request = MatchUri {
            target: "https://secret.example".to_owned(),
            default_match: 0,
            groups: vec![],
        };
        let shown = format!("{request:?}");
        assert!(!shown.contains("secret"), "{shown}");
        let shown = format!(
            "{:?}",
            Request {
                profile: None,
                id: Id::Int(1),
                kind: RequestKind::MatchUri(request)
            }
        );
        assert!(!shown.contains("secret"), "{shown}");
    }
}

#[cfg(test)]
mod blob_tests {
    use super::*;

    fn blob() -> SealedBlob {
        SealedBlob {
            wrapped_cek: "2.a|b|c".into(),
            envelope: "AAAA".into(),
        }
    }

    fn line(text: &str) -> Result<RequestKind, InvalidRequest> {
        parse_request(text.as_bytes()).map(|request| request.kind)
    }

    #[test]
    fn open_blob_round_trips_and_omits_what_is_not_wanted() {
        let items = vec![
            BlobItem {
                item_key: None,
                blob: blob(),
                password: false,
                uris: false,
                notes: false,
            },
            BlobItem {
                item_key: Some("2.k|k|k".into()),
                blob: blob(),
                password: true,
                uris: true,
                notes: true,
            },
        ];
        let encoded = encode_open_blob(&Id::Int(9), &items).unwrap();
        let text = std::str::from_utf8(encoded.as_bytes()).unwrap().trim_end();
        assert_eq!(
            text,
            r#"{"id":9,"type":"open-blob","items":[{"blob":{"wrapped_cek":"2.a|b|c","envelope":"AAAA"}},{"item_key":"2.k|k|k","blob":{"wrapped_cek":"2.a|b|c","envelope":"AAAA"},"password":true,"uris":true,"notes":true}]}"#
        );
        let Ok(RequestKind::OpenBlob(open)) = line(text) else {
            panic!("not open-blob")
        };
        assert_eq!(open.items, items);
        assert_eq!(
            encoded.as_bytes().len(),
            open_blob_overhead_len(&Id::Int(9))
                + items.iter().map(blob_item_len).sum::<usize>()
                + items.len()
                - 1
        );
        let shown = format!("{open:?}");
        assert!(
            !shown.contains("2.a|b|c") && !shown.contains("AAAA"),
            "{shown}"
        );
    }

    #[test]
    fn a_blob_is_the_other_source_of_totp_and_of_a_match_group() {
        let request = line(
            r#"{"id":1,"type":"totp","item_key":null,"blob":{"wrapped_cek":"2.a|b|c","envelope":"AAAA"}}"#,
        );
        let Ok(RequestKind::Totp(totp)) = request else {
            panic!("not totp")
        };
        assert_eq!(totp.source, TotpSource::Blob(blob()));
        let encoded = encode_totp(&Id::Int(1), None, &totp.source).unwrap();
        assert!(line(std::str::from_utf8(encoded.as_bytes()).unwrap().trim_end()).is_ok());

        let groups = vec![MatchGroup {
            item_key: None,
            uris: Vec::new(),
            blob: Some(blob()),
        }];
        let encoded = encode_match_uri(&Id::Int(2), "https://example.com", 0, &groups).unwrap();
        let text = std::str::from_utf8(encoded.as_bytes()).unwrap().trim_end();
        assert!(!text.contains("\"uris\""), "{text}");
        let Ok(RequestKind::MatchUri(request)) = line(text) else {
            panic!("not match-uri")
        };
        assert_eq!(request.groups, groups);
    }

    #[test]
    fn both_sources_or_neither_and_wrong_types_are_invalid() {
        for bad in [
            r#"{"id":1,"type":"totp"}"#,
            r#"{"id":1,"type":"totp","secret":"x","blob":{"wrapped_cek":"a","envelope":"b"}}"#,
            r#"{"id":1,"type":"totp","blob":{"wrapped_cek":"a"}}"#,
            r#"{"id":1,"type":"match-uri","target":"t","default_match":0,"groups":[{}]}"#,
            r#"{"id":1,"type":"match-uri","target":"t","default_match":0,"groups":[{"uris":[],"blob":{"wrapped_cek":"a","envelope":"b"}}]}"#,
            r#"{"id":1,"type":"open-blob"}"#,
            r#"{"id":1,"type":"open-blob","items":[{}]}"#,
            r#"{"id":1,"type":"open-blob","items":[{"blob":{"wrapped_cek":"a","envelope":"b"},"password":null}]}"#,
            r#"{"id":1,"type":"open-blob","items":[{"blob":{"wrapped_cek":1,"envelope":"b"}}]}"#,
        ] {
            assert!(line(bad).is_err(), "{bad}");
        }
    }

    fn parsed(line: &str) -> Result<RequestKind, InvalidRequest> {
        parse_request(line.as_bytes()).map(|request| request.kind)
    }

    #[test]
    fn a_profile_is_a_name_of_the_rule_or_absent() {
        for line in [
            r#"{"id":1,"type":"status"}"#,
            r#"{"id":1,"type":"status","profile":null}"#,
        ] {
            assert_eq!(parse_request(line.as_bytes()).unwrap().profile, None);
        }
        let named = parse_request(br#"{"id":1,"type":"sync","profile":"work-2_a"}"#).unwrap();
        assert_eq!(named.profile.as_deref(), Some("work-2_a"));
        for name in [r#""""#, r#""-a""#, r#""Work""#, "7", r#"["a"]"#] {
            let line = format!(r#"{{"id":1,"type":"status","profile":{name}}}"#);
            assert!(parse_request(line.as_bytes()).is_err(), "{name}");
        }
        let long = format!(
            r#"{{"id":1,"type":"status","profile":"{}"}}"#,
            "a".repeat(33)
        );
        assert!(parse_request(long.as_bytes()).is_err());
    }

    #[test]
    fn all_is_a_boolean_that_excludes_a_profile() {
        assert!(matches!(
            parsed(r#"{"id":1,"type":"sign-out","all":true}"#),
            Ok(RequestKind::SignOut { all: true })
        ));
        assert!(matches!(
            parsed(r#"{"id":1,"type":"lock","all":false,"profile":"default"}"#),
            Ok(RequestKind::Lock { all: false })
        ));
        assert!(parsed(r#"{"id":1,"type":"lock","all":true,"profile":"default"}"#).is_err());
        assert!(parsed(r#"{"id":1,"type":"lock","all":"yes"}"#).is_err());
    }

    #[test]
    fn a_sign_in_round_trips_and_a_check_carries_no_secret() {
        let sign_in = SignIn {
            server: Some("https://vault.example.test".to_owned()),
            email: None,
            ca_file: None,
            password: Some(SecretBytes::new(b"synthetic \"pass\"".to_vec())),
            totp_code: Some(SecretBytes::new(b"123456".to_vec())),
            check: false,
        };
        let line = encode_sign_in(&Id::Int(1), &sign_in).unwrap();
        let Ok(RequestKind::SignIn(back)) =
            parsed(std::str::from_utf8(line.as_bytes()).unwrap().trim_end())
        else {
            panic!("not a sign-in")
        };
        assert_eq!(back.server.as_deref(), Some("https://vault.example.test"));
        assert_eq!(back.password.unwrap().expose_bytes(), b"synthetic \"pass\"");
        assert_eq!(back.totp_code.unwrap().expose_bytes(), b"123456");
        assert!(!back.check);
        for refused in [
            r#"{"id":1,"type":"sign-in","check":true,"password":"eA=="}"#,
            r#"{"id":1,"type":"sign-in","check":true,"totp_code":"eA=="}"#,
            r#"{"id":1,"type":"sign-in"}"#,
            r#"{"id":1,"type":"sign-in","password":"not base64"}"#,
        ] {
            assert!(parsed(refused).is_err(), "{refused}");
        }
        assert!(matches!(
            parsed(r#"{"id":1,"type":"sign-in","check":true}"#),
            Ok(RequestKind::SignIn(check)) if check.check
        ));
    }
}
