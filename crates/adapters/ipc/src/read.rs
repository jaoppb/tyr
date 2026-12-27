//! The read requests and their answers: `item-list`, `item-get`, `item-totp` and `folder-list`
//! (`ipc-contract.md` sections 6.12 to 6.16), and the split of an answer into lines (4.1).
//!
//! What the CLI sends is PRIVATE and travels as plain strings; what the agent decrypted is SECRET
//! or PRIVATE, travels as base64 in zeroizing types and is encoded straight into a
//! [`LineBuffer`](crate::LineBuffer) (`TM-MEM-12`, `TM-SOCK-7`). No type here shows a value in
//! `Debug`.

use std::fmt;
use std::io::{self, Write};

use serde::{Deserialize, Serialize};

use crate::answer::MalformedResponse;
use crate::message::{Counter, Sink, decode_secret};
use crate::secret::SecretBytes;

/// The lines a client accepts for one chunked answer (`ipc-contract.md` section 4.1).
pub const MAX_CHUNK_LINES: usize = 256;

/// The rules a URI without one of its own can have: the numbers of `bitwarden-contracts.md`
/// section 19.1, never 4.
const fn is_match_rule(number: u8) -> bool {
    matches!(number, 0..=3 | 5)
}

/// The item of `item-get` and `item-totp` (`ipc-contract.md` section 6.13): what was typed, or
/// with `id` exactly the item with that ID.
#[derive(Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Selector {
    /// `<item>`: an ID, a URL or a name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub item: Option<String>,
    /// `--username`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    /// `--folder`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub folder: Option<String>,
    /// `--uri`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uri: Option<String>,
    /// `cli.default_uri_match`.
    pub default_match: u8,
    /// The item with this ID, with no narrowing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
}

impl Selector {
    /// One of `item` and `id`, `id` alone, and a rule that exists.
    const fn is_valid(&self) -> bool {
        let named = self.item.is_some()
            || self.username.is_some()
            || self.folder.is_some()
            || self.uri.is_some();
        let target = if self.id.is_some() {
            !named
        } else {
            self.item.is_some()
        };
        target && is_match_rule(self.default_match)
    }
}

impl fmt::Debug for Selector {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Selector(..)")
    }
}

/// Which of the three views `item get` asks for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum View {
    /// The labelled view: no password.
    Human,
    /// The `item_get` document.
    Json,
    /// One value.
    Field,
}

/// The value of the view `field`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FieldName {
    /// The item ID.
    Id,
    /// The name.
    Name,
    /// The username.
    Username,
    /// The password.
    Password,
    /// The first URI.
    Uri,
    /// The notes.
    Notes,
    /// The folder name.
    Folder,
}

/// The `item-list` request.
#[derive(Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ItemListRequest {
    /// The trashed items instead of the untrashed ones.
    #[serde(default)]
    pub trash: bool,
    /// `--folder`.
    #[serde(default)]
    pub folder: Option<String>,
    /// `--name`.
    #[serde(default)]
    pub name: Option<String>,
    /// `--uri`.
    #[serde(default)]
    pub uri: Option<String>,
    /// `cli.default_uri_match`; required with `uri`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_match: Option<u8>,
}

impl ItemListRequest {
    /// Whether the fields follow the rules of the request.
    #[must_use]
    pub fn is_valid(&self) -> bool {
        self.default_match.is_none_or(is_match_rule)
            && (self.uri.is_none() || self.default_match.is_some())
    }
}

impl fmt::Debug for ItemListRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ItemListRequest(..)")
    }
}

/// The `item-get` request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ItemGetRequest {
    /// The item.
    pub selector: Selector,
    /// What is printed.
    pub view: View,
    /// The value of the view `field`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub field: Option<FieldName>,
    /// The picker can open: answer candidates instead of an error.
    #[serde(default)]
    pub candidates: bool,
    /// `cli.fuzzy_match`.
    #[serde(default)]
    pub fuzzy: bool,
}

impl ItemGetRequest {
    /// Whether the fields follow the rules of the request.
    #[must_use]
    pub fn is_valid(&self) -> bool {
        self.selector.is_valid() && (self.view == View::Field) == self.field.is_some()
    }
}

/// The `item-totp` request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ItemTotpRequest {
    /// The item.
    pub selector: Selector,
    /// The picker can open.
    #[serde(default)]
    pub candidates: bool,
    /// `cli.fuzzy_match`.
    #[serde(default)]
    pub fuzzy: bool,
}

impl ItemTotpRequest {
    /// Whether the fields follow the rules of the request.
    #[must_use]
    pub const fn is_valid(&self) -> bool {
        self.selector.is_valid()
    }
}

/// What was left out of the whole cache, and the URIs that were not checked.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Skipped {
    /// Items that could not be decrypted.
    pub items: u64,
    /// Folders whose name could not be decrypted.
    pub folders: u64,
    /// URIs that could not be decrypted and so were not checked.
    pub uris: u64,
}

/// One listed item, or one candidate of the picker.
pub struct Row {
    /// The ID.
    pub id: String,
    /// The name.
    pub name: SecretBytes,
    /// The username.
    pub username: Option<SecretBytes>,
    /// The folder name.
    pub folder: Option<SecretBytes>,
}

/// One listed folder.
pub struct FolderRow {
    /// The ID.
    pub id: String,
    /// The name.
    pub name: SecretBytes,
}

/// One line of an `item-list` answer. `skipped` is on the final line only.
pub struct ItemListOk {
    /// The items of this line.
    pub items: Vec<Row>,
    /// Whether this is the last line.
    pub last: bool,
    /// The counts.
    pub skipped: Skipped,
}

/// One line of a `folder-list` answer.
pub struct FolderListOk {
    /// The folders of this line.
    pub folders: Vec<FolderRow>,
    /// Whether this is the last line.
    pub last: bool,
    /// The folders that could not be decrypted.
    pub skipped: u64,
}

/// One line of the candidates of the picker.
pub struct CandidatesOk {
    /// The candidates of this line.
    pub candidates: Vec<Row>,
    /// Whether this is the last line.
    pub last: bool,
    /// How many of all the candidates match exactly: all, or none when they are fuzzy.
    pub exact: u64,
    /// The counts.
    pub skipped: Skipped,
}

/// What the human and the `--json` view say of the password.
pub enum Secrecy {
    /// The human view: only whether one is stored.
    Stored(bool),
    /// The `--json` view: the password, `None` with none.
    Value(Option<SecretBytes>),
}

/// The item of the human and the `--json` view.
pub struct ItemContent {
    /// The ID.
    pub id: String,
    /// The name.
    pub name: SecretBytes,
    /// The username.
    pub username: Option<SecretBytes>,
    /// The password, or whether there is one.
    pub password: Secrecy,
    /// Every URI, in the stored order.
    pub uris: Vec<SecretBytes>,
    /// The folder name.
    pub folder: Option<SecretBytes>,
    /// Whether a TOTP secret is stored.
    pub has_totp: bool,
    /// The notes.
    pub notes: Option<SecretBytes>,
}

/// The answer of `item-get`.
pub enum ItemGetOk {
    /// The view `human` or `json`.
    Item {
        /// The item.
        item: Box<ItemContent>,
        /// The counts.
        skipped: Skipped,
    },
    /// The view `field`.
    Value {
        /// The value.
        value: SecretBytes,
        /// The counts.
        skipped: Skipped,
    },
    /// The candidates of the picker.
    Candidates(CandidatesOk),
}

/// The answer of `item-totp`.
pub enum ItemTotpOk {
    /// The current code.
    Code {
        /// The characters of the code.
        code: SecretBytes,
        /// The step in seconds.
        period: u32,
        /// Seconds until the code changes, from `period` down to 1.
        remaining_secs: u32,
        /// The counts.
        skipped: Skipped,
    },
    /// The candidates of the picker.
    Candidates(CandidatesOk),
}

/// An entry is larger than a line can hold, so the request fails with `too_large`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("an entry does not fit a line")]
pub struct EntryTooLarge;

fn json<W: Write, T: Serialize + ?Sized>(writer: &mut W, value: &T) -> io::Result<()> {
    serde_json::to_writer(writer, value).map_err(io::Error::from)
}

fn secret<W: Sink>(writer: &mut W, value: &SecretBytes) -> io::Result<()> {
    writer.write_all(b"\"")?;
    writer.base64(value.expose_bytes())?;
    writer.write_all(b"\"")
}

fn optional<W: Sink>(writer: &mut W, value: Option<&SecretBytes>) -> io::Result<()> {
    match value {
        Some(value) => secret(writer, value),
        None => writer.write_all(b"null"),
    }
}

fn row<W: Sink>(writer: &mut W, row: &Row) -> io::Result<()> {
    writer.write_all(b"{\"id\":")?;
    json(writer, &row.id)?;
    writer.write_all(b",\"name\":")?;
    secret(writer, &row.name)?;
    writer.write_all(b",\"username\":")?;
    optional(writer, row.username.as_ref())?;
    writer.write_all(b",\"folder\":")?;
    optional(writer, row.folder.as_ref())?;
    writer.write_all(b"}")
}

fn folder_row<W: Sink>(writer: &mut W, folder: &FolderRow) -> io::Result<()> {
    writer.write_all(b"{\"id\":")?;
    json(writer, &folder.id)?;
    writer.write_all(b",\"name\":")?;
    secret(writer, &folder.name)?;
    writer.write_all(b"}")
}

fn array<W: Sink, T>(
    writer: &mut W,
    entries: &[T],
    one: impl Fn(&mut W, &T) -> io::Result<()>,
) -> io::Result<()> {
    writer.write_all(b"[")?;
    for (index, entry) in entries.iter().enumerate() {
        if index > 0 {
            writer.write_all(b",")?;
        }
        one(writer, entry)?;
    }
    writer.write_all(b"]")
}

pub fn write_item_list<W: Sink>(writer: &mut W, answer: &ItemListOk) -> io::Result<()> {
    write!(writer, "{{\"final\":{},\"items\":", answer.last)?;
    array(writer, &answer.items, row)?;
    if answer.last {
        writer.write_all(b",\"skipped\":")?;
        json(writer, &answer.skipped)?;
    }
    writer.write_all(b"}")
}

pub fn write_folder_list<W: Sink>(writer: &mut W, answer: &FolderListOk) -> io::Result<()> {
    write!(writer, "{{\"final\":{},\"folders\":", answer.last)?;
    array(writer, &answer.folders, folder_row)?;
    if answer.last {
        write!(writer, ",\"skipped\":{}", answer.skipped)?;
    }
    writer.write_all(b"}")
}

fn write_candidates<W: Sink>(writer: &mut W, answer: &CandidatesOk) -> io::Result<()> {
    write!(writer, "{{\"final\":{},\"candidates\":", answer.last)?;
    array(writer, &answer.candidates, row)?;
    if answer.last {
        write!(
            writer,
            ",\"outcome\":\"candidates\",\"exact\":{},\"skipped\":",
            answer.exact
        )?;
        json(writer, &answer.skipped)?;
    }
    writer.write_all(b"}")
}

fn write_item<W: Sink>(writer: &mut W, item: &ItemContent) -> io::Result<()> {
    writer.write_all(b"{\"id\":")?;
    json(writer, &item.id)?;
    writer.write_all(b",\"name\":")?;
    secret(writer, &item.name)?;
    writer.write_all(b",\"username\":")?;
    optional(writer, item.username.as_ref())?;
    match &item.password {
        Secrecy::Stored(stored) => write!(writer, ",\"has_password\":{stored}")?,
        Secrecy::Value(password) => {
            writer.write_all(b",\"password\":")?;
            optional(writer, password.as_ref())?;
        }
    }
    writer.write_all(b",\"uris\":")?;
    array(writer, &item.uris, secret)?;
    writer.write_all(b",\"folder\":")?;
    optional(writer, item.folder.as_ref())?;
    write!(writer, ",\"has_totp\":{}", item.has_totp)?;
    writer.write_all(b",\"notes\":")?;
    optional(writer, item.notes.as_ref())?;
    writer.write_all(b"}")
}

pub fn write_item_get<W: Sink>(writer: &mut W, answer: &ItemGetOk) -> io::Result<()> {
    match answer {
        ItemGetOk::Candidates(candidates) => write_candidates(writer, candidates),
        ItemGetOk::Item { item, skipped } => {
            writer.write_all(b"{\"outcome\":\"item\",\"item\":")?;
            write_item(writer, item)?;
            writer.write_all(b",\"skipped\":")?;
            json(writer, skipped)?;
            writer.write_all(b"}")
        }
        ItemGetOk::Value { value, skipped } => {
            writer.write_all(b"{\"outcome\":\"item\",\"value\":")?;
            secret(writer, value)?;
            writer.write_all(b",\"skipped\":")?;
            json(writer, skipped)?;
            writer.write_all(b"}")
        }
    }
}

pub fn write_item_totp<W: Sink>(writer: &mut W, answer: &ItemTotpOk) -> io::Result<()> {
    match answer {
        ItemTotpOk::Candidates(candidates) => write_candidates(writer, candidates),
        ItemTotpOk::Code {
            code,
            period,
            remaining_secs,
            skipped,
        } => {
            writer.write_all(b"{\"outcome\":\"code\",\"code\":")?;
            secret(writer, code)?;
            write!(
                writer,
                ",\"period\":{period},\"remaining_secs\":{remaining_secs},\"skipped\":"
            )?;
            json(writer, skipped)?;
            writer.write_all(b"}")
        }
    }
}

/// What a line of a chunked answer costs outside its entries: the id, the head, the fields of the
/// final line at their largest and the newline. Generous, so that every line fits.
const LINE_OVERHEAD: usize = 512;

/// The most bytes of entries on one line.
const ENTRY_BUDGET: usize = crate::framing::MAX_LINE_BYTES - LINE_OVERHEAD;

fn split<T>(
    entries: Vec<T>,
    one: impl Fn(&mut Counter, &T) -> io::Result<()>,
) -> Result<Vec<Vec<T>>, EntryTooLarge> {
    let mut lines = Vec::new();
    let mut line = Vec::new();
    let mut size = 0;
    for entry in entries {
        let mut counter = Counter(0);
        // The counter never fails; serialising a string cannot either.
        // arch-lint: allow(no-silent-result-drop)
        let _ = one(&mut counter, &entry);
        // The comma before it.
        let length = counter.0 + 1;
        if length > ENTRY_BUDGET {
            return Err(EntryTooLarge);
        }
        if size + length > ENTRY_BUDGET {
            lines.push(std::mem::take(&mut line));
            size = 0;
        }
        size += length;
        line.push(entry);
    }
    lines.push(line);
    Ok(lines)
}

/// Split the rows of an answer into lines of at most 1 MiB; an entry is never split, and there
/// is always one line.
///
/// # Errors
///
/// [`EntryTooLarge`] when one entry cannot fit a line.
pub fn split_rows(rows: Vec<Row>) -> Result<Vec<Vec<Row>>, EntryTooLarge> {
    split(rows, row)
}

/// [`split_rows`] for folders.
///
/// # Errors
///
/// [`EntryTooLarge`] when one entry cannot fit a line.
pub fn split_folders(folders: Vec<FolderRow>) -> Result<Vec<Vec<FolderRow>>, EntryTooLarge> {
    split(folders, folder_row)
}

// The decoding side of the client.

fn decode(text: &str) -> Result<SecretBytes, MalformedResponse> {
    decode_secret(text).ok_or(MalformedResponse)
}

fn decode_optional(text: Option<&str>) -> Result<Option<SecretBytes>, MalformedResponse> {
    text.map(decode).transpose()
}

#[derive(Deserialize)]
struct RowWire<'a> {
    id: String,
    #[serde(borrow)]
    name: &'a str,
    #[serde(borrow)]
    username: Option<&'a str>,
    #[serde(borrow)]
    folder: Option<&'a str>,
}

fn decode_rows(rows: Vec<RowWire<'_>>) -> Result<Vec<Row>, MalformedResponse> {
    rows.into_iter()
        .map(|row| {
            Ok(Row {
                id: row.id,
                name: decode(row.name)?,
                username: decode_optional(row.username)?,
                folder: decode_optional(row.folder)?,
            })
        })
        .collect()
}

#[derive(Deserialize)]
pub struct ItemListWire<'a> {
    #[serde(rename = "final")]
    last: bool,
    #[serde(borrow)]
    items: Vec<RowWire<'a>>,
    skipped: Option<Skipped>,
}

impl ItemListWire<'_> {
    pub fn decode(self) -> Result<ItemListOk, MalformedResponse> {
        if self.last && self.skipped.is_none() {
            return Err(MalformedResponse);
        }
        Ok(ItemListOk {
            items: decode_rows(self.items)?,
            last: self.last,
            // Only the final line has the counts, checked above.
            // arch-lint: allow(no-silent-result-drop)
            skipped: self.skipped.unwrap_or_default(),
        })
    }
}

#[derive(Deserialize)]
struct FolderWire<'a> {
    id: String,
    #[serde(borrow)]
    name: &'a str,
}

#[derive(Deserialize)]
pub struct FolderListWire<'a> {
    #[serde(rename = "final")]
    last: bool,
    #[serde(borrow)]
    folders: Vec<FolderWire<'a>>,
    skipped: Option<u64>,
}

impl FolderListWire<'_> {
    pub fn decode(self) -> Result<FolderListOk, MalformedResponse> {
        if self.last && self.skipped.is_none() {
            return Err(MalformedResponse);
        }
        Ok(FolderListOk {
            folders: self
                .folders
                .into_iter()
                .map(|folder| {
                    Ok(FolderRow {
                        id: folder.id,
                        name: decode(folder.name)?,
                    })
                })
                .collect::<Result<_, _>>()?,
            last: self.last,
            // Only the final line has the count, checked above.
            // arch-lint: allow(no-silent-result-drop)
            skipped: self.skipped.unwrap_or_default(),
        })
    }
}

#[derive(Deserialize)]
struct ContentWire<'a> {
    id: String,
    #[serde(borrow)]
    name: &'a str,
    #[serde(borrow)]
    username: Option<&'a str>,
    has_password: Option<bool>,
    #[serde(borrow)]
    password: Option<&'a str>,
    #[serde(borrow)]
    uris: Vec<&'a str>,
    #[serde(borrow)]
    folder: Option<&'a str>,
    has_totp: bool,
    #[serde(borrow)]
    notes: Option<&'a str>,
}

impl ContentWire<'_> {
    /// The human view says `has_password`; the `--json` view has the password or `null`.
    fn decode(self) -> Result<ItemContent, MalformedResponse> {
        let password = match self.has_password {
            Some(stored) => Secrecy::Stored(stored),
            None => Secrecy::Value(decode_optional(self.password)?),
        };
        Ok(ItemContent {
            id: self.id,
            name: decode(self.name)?,
            username: decode_optional(self.username)?,
            password,
            uris: self
                .uris
                .into_iter()
                .map(decode)
                .collect::<Result<_, _>>()?,
            folder: decode_optional(self.folder)?,
            has_totp: self.has_totp,
            notes: decode_optional(self.notes)?,
        })
    }
}

/// One line of an `item-get` or `item-totp` answer: the chosen item, its code, or candidates.
#[derive(Deserialize)]
pub struct SelectionWire<'a> {
    outcome: Option<&'a str>,
    #[serde(rename = "final")]
    last: Option<bool>,
    exact: Option<u64>,
    #[serde(borrow)]
    candidates: Option<Vec<RowWire<'a>>>,
    #[serde(borrow)]
    item: Option<ContentWire<'a>>,
    #[serde(borrow)]
    value: Option<&'a str>,
    #[serde(borrow)]
    code: Option<&'a str>,
    period: Option<u32>,
    remaining_secs: Option<u32>,
    skipped: Option<Skipped>,
}

impl SelectionWire<'_> {
    fn candidates(
        rows: Vec<RowWire<'_>>,
        last: Option<bool>,
        exact: Option<u64>,
        skipped: Option<Skipped>,
    ) -> Result<CandidatesOk, MalformedResponse> {
        let last = last.ok_or(MalformedResponse)?;
        if last && (exact.is_none() || skipped.is_none()) {
            return Err(MalformedResponse);
        }
        Ok(CandidatesOk {
            candidates: decode_rows(rows)?,
            last,
            // Only the final line has these, checked above.
            // arch-lint: allow(no-silent-result-drop)
            exact: exact.unwrap_or_default(),
            // As above.
            // arch-lint: allow(no-silent-result-drop)
            skipped: skipped.unwrap_or_default(),
        })
    }

    pub fn decode_get(self) -> Result<ItemGetOk, MalformedResponse> {
        if let Some(rows) = self.candidates {
            return Self::candidates(rows, self.last, self.exact, self.skipped)
                .map(ItemGetOk::Candidates);
        }
        let skipped = self.skipped.ok_or(MalformedResponse)?;
        match (self.outcome, self.item, self.value) {
            (Some("item"), Some(item), None) => Ok(ItemGetOk::Item {
                item: Box::new(item.decode()?),
                skipped,
            }),
            (Some("item"), None, Some(value)) => Ok(ItemGetOk::Value {
                value: decode(value)?,
                skipped,
            }),
            _ => Err(MalformedResponse),
        }
    }

    pub fn decode_totp(self) -> Result<ItemTotpOk, MalformedResponse> {
        if let Some(rows) = self.candidates {
            return Self::candidates(rows, self.last, self.exact, self.skipped)
                .map(ItemTotpOk::Candidates);
        }
        let (Some("code"), Some(code), Some(period), Some(remaining_secs), Some(skipped)) = (
            self.outcome,
            self.code,
            self.period,
            self.remaining_secs,
            self.skipped,
        ) else {
            return Err(MalformedResponse);
        };
        // A step is at least a second and the remainder runs from the step down to 1.
        if code.is_empty() || period == 0 || remaining_secs == 0 || remaining_secs > period {
            return Err(MalformedResponse);
        }
        Ok(ItemTotpOk::Code {
            code: decode(code)?,
            period,
            remaining_secs,
            skipped,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::answer::{Expect, Outcome, Payload, Response, decode_response, encode_response};
    use crate::framing::MAX_LINE_BYTES;
    use crate::message::{Id, RequestKind, agreeing as parse_request};

    fn bytes(text: &str) -> SecretBytes {
        SecretBytes::new(text.as_bytes().to_vec())
    }

    fn line(response: Payload) -> Vec<u8> {
        let response = Response::ok(Some(Id::Int(13)), response);
        let encoded = encode_response(&response).unwrap();
        encoded.as_bytes().trim_ascii_end().to_vec()
    }

    fn entry(id: usize, name: usize) -> Row {
        Row {
            id: format!("{id}"),
            name: SecretBytes::new(vec![b'x'; name]),
            username: None,
            folder: None,
        }
    }

    #[test]
    fn a_request_outside_the_contract_is_refused() {
        for body in [
            r#""type":"item-list","uri":"https://example.test""#,
            r#""type":"item-list","default_match":4"#,
            r#""type":"item-list","trash":null"#,
            r#""type":"item-get","selector":{"item":"a","default_match":0},"view":"field""#,
            r#""type":"item-get","selector":{"item":"a","default_match":0},"view":"json","field":"id""#,
            r#""type":"item-get","selector":{"item":"a"},"view":"json""#,
            r#""type":"item-get","selector":{"default_match":0},"view":"json""#,
            r#""type":"item-totp","selector":{"id":"x","item":"a","default_match":0}"#,
            r#""type":"item-totp","selector":{"id":"x","uri":"a","default_match":0}"#,
        ] {
            let line = format!(r#"{{"id":1,{body}}}"#);
            assert!(parse_request(line.as_bytes()).is_err(), "{body}");
        }
        let line = br#"{"id":1,"type":"item-totp","selector":{"id":"x","default_match":5}}"#;
        assert!(matches!(
            parse_request(line).unwrap().kind,
            RequestKind::ItemTotp(_)
        ));
    }

    #[test]
    fn a_list_line_matches_the_contract_and_reads_back() {
        let answer = ItemListOk {
            items: vec![Row {
                id: "a".to_owned(),
                name: bytes("example"),
                username: Some(bytes("alice")),
                folder: None,
            }],
            last: true,
            skipped: Skipped::default(),
        };
        let line = line(Payload::ItemList(answer));
        assert_eq!(
            std::str::from_utf8(&line).unwrap(),
            r#"{"id":13,"ok":{"final":true,"items":[{"id":"a","name":"ZXhhbXBsZQ==","username":"YWxpY2U=","folder":null}],"skipped":{"items":0,"folders":0,"uris":0}}}"#
        );
        let Outcome::Ok(Payload::ItemList(back)) =
            decode_response(&line, Expect::ItemList).unwrap().outcome
        else {
            panic!("not a list")
        };
        assert_eq!(back.items[0].name.expose_bytes(), b"example");
        assert!(back.last);
    }

    #[test]
    fn a_large_answer_is_split_into_lines_that_fit_with_nothing_lost() {
        let rows: Vec<Row> = (0..3000).map(|id| entry(id, 900)).collect();
        let lines = split_rows(rows).unwrap();
        assert!(lines.len() > 2, "{}", lines.len());
        let mut seen = 0;
        let count = lines.len();
        for (index, items) in lines.into_iter().enumerate() {
            for item in &items {
                assert_eq!(item.id, format!("{seen}"));
                seen += 1;
            }
            let answer = ItemListOk {
                items,
                last: index + 1 == count,
                skipped: Skipped {
                    items: u64::MAX,
                    folders: u64::MAX,
                    uris: u64::MAX,
                },
            };
            assert!(line(Payload::ItemList(answer)).len() < MAX_LINE_BYTES);
        }
        assert_eq!(seen, 3000);
    }

    #[test]
    fn an_empty_answer_is_one_line_and_an_entry_past_a_line_is_refused() {
        assert_eq!(split_rows(Vec::new()).unwrap().len(), 1);
        assert_eq!(
            split_rows(vec![entry(1, MAX_LINE_BYTES)]).err(),
            Some(EntryTooLarge)
        );
    }
}
