//! The write requests and their answers (`ipc-contract.md` sections 6.17 to 6.22).
//!
//! What the CLI sends is PRIVATE and travels as plain strings; the item secrets are SECRET and
//! travel as base64 in zeroizing types, borrowed from the line when read and encoded straight
//! into a [`LineBuffer`](crate::LineBuffer) when written (`TM-MEM-12`, `TM-SOCK-7`). No type
//! here shows a value in `Debug`.

use crate::answer::ErrorCode;
use std::fmt;
use std::io::{self, Write as _};

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use crate::framing::{LineBuffer, LineTooLong};
use crate::message::{Id, decode_secret};
use crate::read::{Selector, Skipped};
use crate::secret::SecretBytes;

/// One URI of a new item or of `add_uris`, with its own match rule.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UriEntry {
    /// The URI. PRIVATE.
    pub uri: String,
    /// The rule number (0 to 3 or 5); `null` is the default rule.
    #[serde(rename = "match", default)]
    pub rule: Option<u8>,
}

/// A field `item edit` can clear.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClearField {
    /// The username.
    Username,
    /// The password.
    Password,
    /// The TOTP secret.
    Totp,
    /// The notes.
    Notes,
    /// The folder.
    Folder,
    /// The URIs.
    Uris,
}

/// A secret a check request names, so that the refusals precede the prompt.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SecretField {
    /// The password.
    Password,
    /// The TOTP secret.
    Totp,
    /// The notes.
    Notes,
}

/// The non-secret fields `item edit` sets; an absent one leaves the stored value.
#[derive(Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct EditSet {
    /// The new name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// The new username.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    /// The new folder, an ID or a name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub folder: Option<String>,
    /// URIs to add.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub add_uris: Vec<UriEntry>,
}

/// The `item-create` fields.
#[derive(Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ItemCreateBody {
    /// The name.
    pub name: String,
    /// The username.
    #[serde(default)]
    pub username: Option<String>,
    /// The URIs, possibly none.
    #[serde(default)]
    pub uris: Vec<UriEntry>,
    /// The folder, an ID or a name.
    #[serde(default)]
    pub folder: Option<String>,
}

/// The `item-edit` fields.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ItemEditBody {
    /// The item: a selector with no `id`.
    pub selector: Selector,
    /// The values to set.
    #[serde(default, skip_serializing_if = "is_default")]
    pub set: EditSet,
    /// The fields to clear.
    #[serde(default)]
    pub clear: Vec<ClearField>,
    /// On a check: the secrets that will be sent.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub secrets: Vec<SecretField>,
}

/// The `item-delete` fields.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ItemDeleteBody {
    /// The item: a selector with no `id`.
    pub selector: Selector,
    /// Delete for good instead of moving to the trash.
    #[serde(default)]
    pub permanent: bool,
}

/// The `item-repair` fields.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ItemRepairBody {
    /// The values that keep items; with none, every item. No `id`.
    pub selector: Selector,
    /// Report what would be repaired and send nothing.
    #[serde(default)]
    pub dry_run: bool,
}

/// What happened to one item of a repair.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RepairResult {
    /// The missing checksums were added.
    Repaired,
    /// A dry run: they would be added.
    Planned,
    /// Nothing is missing; a stored URI has a wrong checksum or cannot be read.
    Unverified,
    /// Checksums are missing, but the item holds an encryption that is not written back.
    Unsupported,
    /// The server refused the update.
    Rejected,
    /// No answer says what came of the update.
    Unknown,
    /// The run stopped before this item.
    NotAttempted,
}

/// One item of a repair report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RepairRow {
    /// The item's ID.
    pub id: String,
    /// The URIs with no checksum.
    pub missing: u64,
    /// The URIs left as stored.
    pub unverified: u64,
    /// What happened.
    pub result: RepairResult,
}

/// The report of a repair.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RepairOk {
    /// Whether nothing was to be sent.
    pub dry_run: bool,
    /// The items with something to report.
    pub items: Vec<RepairRow>,
    /// Why the run ended before the last item.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stopped: Option<ErrorCode>,
}

/// The `item-restore` fields.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ItemRestoreBody {
    /// The item's ID (`id` is the request's).
    pub id_of_item: String,
}

/// The `folder-create` fields.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FolderCreateBody {
    /// The name.
    pub name: String,
}

/// The `folder-rename` fields.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FolderRenameBody {
    /// The folder, an ID or a name.
    pub folder: String,
    /// Its new name.
    pub new_name: String,
}

/// The `folder-delete` fields.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FolderDeleteBody {
    /// The folder, an ID or a name.
    pub folder: String,
}

fn is_default<T: Default + PartialEq>(value: &T) -> bool {
    *value == T::default()
}

/// Which write, with its non-secret fields.
#[derive(Clone, PartialEq, Eq)]
pub enum WriteBody {
    /// `item-create`.
    ItemCreate(ItemCreateBody),
    /// `item-edit`.
    ItemEdit(Box<ItemEditBody>),
    /// `item-delete`.
    ItemDelete(Box<ItemDeleteBody>),
    /// `item-repair`.
    ItemRepair(Box<ItemRepairBody>),
    /// `item-restore`.
    ItemRestore(ItemRestoreBody),
    /// `folder-create`.
    FolderCreate(FolderCreateBody),
    /// `folder-rename`.
    FolderRename(FolderRenameBody),
    /// `folder-delete`.
    FolderDelete(FolderDeleteBody),
}

impl WriteBody {
    /// The `type` of the request.
    #[must_use]
    pub const fn type_name(&self) -> &'static str {
        match self {
            Self::ItemCreate(_) => "item-create",
            Self::ItemEdit(_) => "item-edit",
            Self::ItemDelete(_) => "item-delete",
            Self::ItemRepair(_) => "item-repair",
            Self::ItemRestore(_) => "item-restore",
            Self::FolderCreate(_) => "folder-create",
            Self::FolderRename(_) => "folder-rename",
            Self::FolderDelete(_) => "folder-delete",
        }
    }

    /// Whether the request type takes secrets.
    const fn takes_secrets(&self) -> bool {
        matches!(self, Self::ItemCreate(_) | Self::ItemEdit(_))
    }
}

/// The item secrets of a write. SECRET: no `Debug`, no `Clone`.
#[derive(Default)]
pub struct Secrets {
    /// The password.
    pub password: Option<SecretBytes>,
    /// The TOTP secret, trimmed.
    pub totp: Option<SecretBytes>,
    /// The notes.
    pub notes: Option<SecretBytes>,
}

impl Secrets {
    /// Whether none is held.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.password.is_none() && self.totp.is_none() && self.notes.is_none()
    }

    const fn named(&self) -> [(&'static str, Option<&SecretBytes>); 3] {
        [
            ("password", self.password.as_ref()),
            ("totp", self.totp.as_ref()),
            ("notes", self.notes.as_ref()),
        ]
    }
}

/// A write request: a check, or the write itself (`ipc-contract.md` section 6.17).
pub struct WriteRequest {
    /// Only run what needs no secret, and answer the stamp.
    pub check: bool,
    /// The account stamp of the check; a missing one is answered `not_logged_in`.
    pub stamp: Option<String>,
    /// The fields.
    pub body: WriteBody,
    /// The secrets; none on a check.
    pub secrets: Secrets,
}

impl fmt::Debug for WriteRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WriteRequest")
            .field("type", &self.body.type_name())
            .field("check", &self.check)
            .finish_non_exhaustive()
    }
}

#[derive(Deserialize)]
struct Head {
    #[serde(default)]
    check: bool,
    stamp: Option<serde_json::Value>,
}

#[derive(Deserialize, Default)]
struct SecretsWire<'a> {
    #[serde(borrow)]
    password: Option<&'a str>,
    #[serde(borrow)]
    totp: Option<&'a str>,
    #[serde(borrow)]
    notes: Option<&'a str>,
}

#[derive(Deserialize)]
struct EditSecretsWire<'a> {
    #[serde(borrow, default)]
    set: SecretsWire<'a>,
}

impl SecretsWire<'_> {
    fn decode(self) -> Option<Secrets> {
        let secret =
            |text: Option<&str>| text.map_or(Some(None), |text| decode_secret(text).map(Some));
        Some(Secrets {
            password: secret(self.password)?,
            totp: secret(self.totp)?,
            notes: secret(self.notes)?,
        })
    }
}

/// The rules a URI without one of its own can have.
fn rules_valid(uris: &[UriEntry]) -> bool {
    uris.iter()
        .all(|uri| uri.rule.is_none_or(|rule| matches!(rule, 0..=3 | 5)))
}

/// A selector that names by `item` and never by `id`.
const fn selector_valid(selector: &Selector) -> bool {
    selector.item.is_some() && selector.id.is_none() && matches!(selector.default_match, 0..=3 | 5)
}

fn body<T: DeserializeOwned>(line: &[u8]) -> Option<T> {
    // What is wrong is not reported: the answer is one `invalid_request`.
    // arch-lint: allow(no-silent-result-drop)
    serde_json::from_slice(line).ok()
}

/// Read a write request of the type `kind`; `None` when a field is missing, of the wrong type or
/// against a rule of the request.
pub fn parse(kind: &str, line: &[u8]) -> Option<WriteRequest> {
    let head: Head = body(line)?;
    let parsed = match kind {
        "item-create" => {
            let fields: ItemCreateBody = body(line)?;
            rules_valid(&fields.uris).then_some(WriteBody::ItemCreate(fields))?
        }
        "item-edit" => {
            let fields: ItemEditBody = body(line)?;
            (selector_valid(&fields.selector) && rules_valid(&fields.set.add_uris))
                .then(|| WriteBody::ItemEdit(Box::new(fields)))?
        }
        "item-delete" => {
            let fields: ItemDeleteBody = body(line)?;
            selector_valid(&fields.selector).then(|| WriteBody::ItemDelete(Box::new(fields)))?
        }
        "item-repair" => {
            let fields: ItemRepairBody = body(line)?;
            let selector = &fields.selector;
            (selector.id.is_none() && matches!(selector.default_match, 0..=3 | 5))
                .then(|| WriteBody::ItemRepair(Box::new(fields)))?
        }
        "item-restore" => WriteBody::ItemRestore(body(line)?),
        "folder-create" => WriteBody::FolderCreate(body(line)?),
        "folder-rename" => WriteBody::FolderRename(body(line)?),
        "folder-delete" => WriteBody::FolderDelete(body(line)?),
        _ => return None,
    };
    let secrets = match &parsed {
        WriteBody::ItemCreate(_) => {
            // A SECRET that is not a JSON string without escapes is not valid base64.
            // arch-lint: allow(no-silent-result-drop)
            let wire: SecretsWire<'_> = serde_json::from_slice(line).ok()?;
            wire.decode()?
        }
        WriteBody::ItemEdit(_) => {
            // As above.
            // arch-lint: allow(no-silent-result-drop)
            let wire: EditSecretsWire<'_> = serde_json::from_slice(line).ok()?;
            wire.set.decode()?
        }
        _ => Secrets::default(),
    };
    if head.check && !secrets.is_empty() {
        return None;
    }
    Some(WriteRequest {
        check: head.check,
        stamp: match head.stamp {
            Some(serde_json::Value::String(stamp)) => Some(stamp),
            _ => None,
        },
        body: parsed,
        secrets,
    })
}

/// The members of `value`'s object, without its braces.
fn members(value: &impl Serialize) -> io::Result<Vec<u8>> {
    let mut text = serde_json::to_vec(value).map_err(io::Error::from)?;
    if text.first() != Some(&b'{') || text.last() != Some(&b'}') {
        return Err(io::ErrorKind::InvalidData.into());
    }
    text.pop();
    text.remove(0);
    Ok(text)
}

fn push_secrets(line: &mut LineBuffer, secrets: &Secrets, mut separate: bool) -> io::Result<()> {
    for (name, secret) in secrets.named() {
        let Some(secret) = secret else {
            continue;
        };
        if separate {
            line.write_all(b",")?;
        }
        separate = true;
        write!(line, "\"{name}\":\"")?;
        line.push_base64(secret.expose_bytes())
            .map_err(|_| io::Error::from(io::ErrorKind::OutOfMemory))?;
        line.write_all(b"\"")?;
    }
    Ok(())
}

fn write_fields(line: &mut LineBuffer, request: &WriteRequest) -> io::Result<()> {
    let fields = match &request.body {
        WriteBody::ItemCreate(fields) => members(fields)?,
        WriteBody::ItemEdit(fields) => {
            // `set` is written by hand: its secrets must not pass through a serde value.
            let mut plain = ItemEditBody::clone(fields);
            plain.set = EditSet::default();
            members(&plain)?
        }
        WriteBody::ItemDelete(fields) => members(fields.as_ref())?,
        WriteBody::ItemRepair(fields) => members(fields.as_ref())?,
        WriteBody::ItemRestore(fields) => members(fields)?,
        WriteBody::FolderCreate(fields) => members(fields)?,
        WriteBody::FolderRename(fields) => members(fields)?,
        WriteBody::FolderDelete(fields) => members(fields)?,
    };
    line.write_all(b",")?;
    line.write_all(&fields)?;
    match &request.body {
        WriteBody::ItemEdit(fields) => {
            line.write_all(b",\"set\":{")?;
            let plain = members(&fields.set)?;
            line.write_all(&plain)?;
            push_secrets(line, &request.secrets, !plain.is_empty())?;
            line.write_all(b"}")
        }
        body if body.takes_secrets() => push_secrets(line, &request.secrets, true),
        _ => Ok(()),
    }
}

/// Encode a write request as one line, borrowing the secrets.
///
/// # Errors
///
/// [`LineTooLong`] when the line would pass the limit.
pub fn encode_write(
    id: &Id,
    request: &WriteRequest,
    profile: Option<&str>,
) -> Result<LineBuffer, LineTooLong> {
    let mut line = LineBuffer::new();
    let result = (|| {
        line.write_all(b"{\"id\":")?;
        serde_json::to_writer(&mut line, id).map_err(io::Error::from)?;
        write!(line, ",\"type\":\"{}\"", request.body.type_name())?;
        if request.check {
            line.write_all(b",\"check\":true")?;
        }
        if let Some(stamp) = &request.stamp {
            line.write_all(b",\"stamp\":")?;
            serde_json::to_writer(&mut line, stamp).map_err(io::Error::from)?;
        }
        write_fields(&mut line, request)?;
        crate::message::close_line(&mut line, profile)
    })();
    result.map_err(|_| LineTooLong)?;
    line.finish()?;
    Ok(line)
}

/// The answer of a check (`ipc-contract.md` section 6.17).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckOk {
    /// The account stamp the write echoes.
    pub stamp: String,
    /// The item or folder a selecting write resolved.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    /// What the selection left out.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub skipped: Option<Skipped>,
}

/// What the cache holds after an accepted write.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CacheState {
    /// It shows the change.
    Updated,
    /// The server accepted the write and the cache could not be brought up to date.
    Stale,
}

/// The answer of a write.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WriteOk {
    /// The ID written; `null` when the server accepted a create with an unreadable answer.
    pub id: Option<String>,
    /// `item-edit`: whether anything was sent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub changed: Option<bool>,
    /// `item-delete`: whether the item was removed for good.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub permanent: Option<bool>,
    /// `item-edit`: stored URIs left as they are, their checksum wrong or unreadable.
    #[serde(default, skip_serializing_if = "is_default")]
    pub unverified_uris: usize,
    /// `item-repair`: the report.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repair: Option<RepairOk>,
    /// The cache.
    pub cache: CacheState,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::message::{RequestKind, agreeing as parse_request};

    fn parsed(line: &str) -> Option<WriteRequest> {
        match parse_request(line.as_bytes()).ok()?.kind {
            RequestKind::Write(request) => Some(*request),
            _ => None,
        }
    }

    fn secret(text: &str) -> SecretBytes {
        SecretBytes::new(text.as_bytes().to_vec())
    }

    fn round_trip(request: &WriteRequest) -> WriteRequest {
        let line = encode_write(&Id::Int(1), request, None).unwrap();
        parsed(std::str::from_utf8(line.as_bytes()).unwrap().trim_end()).unwrap()
    }

    #[test]
    fn a_create_carries_its_secrets_in_base64_and_round_trips() {
        let request = WriteRequest {
            check: false,
            stamp: Some("stamp".to_owned()),
            body: WriteBody::ItemCreate(ItemCreateBody {
                name: "n".to_owned(),
                username: None,
                uris: vec![UriEntry {
                    uri: "u".to_owned(),
                    rule: Some(3),
                }],
                folder: None,
            }),
            secrets: Secrets {
                password: Some(secret("example-value")),
                totp: None,
                notes: Some(secret("")),
            },
        };
        let line = encode_write(&Id::Int(1), &request, None).unwrap();
        let text = std::str::from_utf8(line.as_bytes()).unwrap();
        assert!(
            text.contains(r#""password":"ZXhhbXBsZS12YWx1ZQ==""#),
            "{text}"
        );
        assert!(!text.contains("example-value"));
        let back = round_trip(&request);
        assert!(back.body == request.body);
        assert_eq!(back.stamp.as_deref(), Some("stamp"));
        assert_eq!(
            back.secrets.password.unwrap().expose_bytes(),
            b"example-value"
        );
        assert_eq!(back.secrets.notes.unwrap().expose_bytes(), b"");
        assert!(back.secrets.totp.is_none());
    }

    #[test]
    fn an_edit_puts_its_secrets_inside_set() {
        let body = ItemEditBody {
            selector: Selector {
                item: Some("x".to_owned()),
                ..Selector::default()
            },
            set: EditSet::default(),
            clear: vec![ClearField::Notes],
            secrets: Vec::new(),
        };
        for set_name in [None, Some("new".to_owned())] {
            let mut body = body.clone();
            body.set.name = set_name;
            let request = WriteRequest {
                check: false,
                stamp: None,
                body: WriteBody::ItemEdit(Box::new(body)),
                secrets: Secrets {
                    password: Some(secret("p")),
                    ..Secrets::default()
                },
            };
            let back = round_trip(&request);
            assert!(back.body == request.body);
            assert_eq!(back.secrets.password.unwrap().expose_bytes(), b"p");
        }
    }

    #[test]
    fn a_check_with_a_secret_and_fields_against_the_rules_are_refused() {
        for line in [
            r#"{"id":1,"type":"item-create","check":true,"name":"n","password":"eA=="}"#,
            r#"{"id":1,"type":"item-create","name":"n","password":"not base64"}"#,
            r#"{"id":1,"type":"item-create","name":"n","uris":[{"uri":"u","match":4}]}"#,
            r#"{"id":1,"type":"item-delete","selector":{"id":"x","default_match":0}}"#,
            r#"{"id":1,"type":"item-edit","selector":{"item":"x","default_match":4}}"#,
            r#"{"id":1,"type":"folder-rename","folder":"f"}"#,
        ] {
            assert!(parsed(line).is_none(), "{line}");
        }
        let restore = parsed(r#"{"id":1,"type":"item-restore","id_of_item":"x","stamp":7}"#);
        assert!(restore.is_some_and(|request| request.stamp.is_none()));
    }
}
