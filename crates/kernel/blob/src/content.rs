//! The version 1 content of a login blob (section 22.6). Every string in it is plain text.
//! Unknown keys, custom fields, password history and passkeys are not read.

use crate::cbor::{Value, by_key, decode};
use crate::{BlobError, unpad};

const VERSION: &str = "1";
const LOGIN: &str = "login";

/// One URI of a login.
pub struct Uri<'a> {
    /// The URI, plain text.
    pub uri: &'a str,
    /// The match rule: `None` for `null` (the default rule), else the number.
    pub rule: Option<i64>,
}

/// A login. It borrows the decrypted bytes, which the caller zeroizes, and has no `Debug`.
pub struct Login<'a> {
    /// The name.
    pub name: &'a str,
    /// The notes.
    pub notes: Option<&'a str>,
    /// The username.
    pub username: Option<&'a str>,
    /// The password.
    pub password: Option<&'a str>,
    /// The TOTP secret.
    pub totp: Option<&'a str>,
    /// The URIs, without the entries that have no `uri`.
    pub uris: Vec<Uri<'a>>,
}

type Map<'a> = [(Value<'a>, Value<'a>)];

/// The text of `key`; absent and `null` are `None`, another type is malformed.
fn optional_text<'a>(map: &Map<'a>, key: &str) -> Result<Option<&'a str>, BlobError> {
    match by_key(map, key)? {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Text(text)) => Ok(Some(text)),
        Some(_) => Err(BlobError::Malformed),
    }
}

fn map_of<'m, 'a>(value: Option<&'m Value<'a>>) -> Result<&'m Map<'a>, BlobError> {
    match value {
        Some(Value::Map(map)) => Ok(map),
        _ => Err(BlobError::Malformed),
    }
}

fn uri<'a>(value: &Value<'a>) -> Result<Option<Uri<'a>>, BlobError> {
    let map = map_of(Some(value))?;
    let rule = match by_key(map, "match")? {
        None | Some(Value::Null) => None,
        Some(value) => {
            let number = value.int().ok_or(BlobError::Malformed)?;
            // A number past `i64` has no rule, like any other unknown number.
            // arch-lint: allow(no-silent-result-drop)
            Some(i64::try_from(number).unwrap_or(i64::MAX))
        }
    };
    Ok(optional_text(map, "uri")?.map(|uri| Uri { uri, rule }))
}

/// Read the decrypted, still padded, plaintext of an envelope.
///
/// # Errors
///
/// [`BlobError::Padding`], [`BlobError::ContentVersion`], [`BlobError::NotALogin`] or
/// [`BlobError::Malformed`].
pub fn parse_login(padded: &[u8]) -> Result<Login<'_>, BlobError> {
    let Value::Map(document) = decode(unpad(padded)?)? else {
        return Err(BlobError::Malformed);
    };
    if by_key(&document, "version")?.and_then(Value::text) != Some(VERSION) {
        return Err(BlobError::ContentVersion);
    }
    // The values below borrow from `padded`, so the decoded tree can drop with this call.
    let content = map_of(by_key(&document, "content")?)?;
    let data = map_of(by_key(content, "typeData")?)?;
    if by_key(data, "type")?.and_then(Value::text) != Some(LOGIN) {
        return Err(BlobError::NotALogin);
    }
    let uris = match by_key(data, "uris")? {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::Array(entries)) => entries
            .iter()
            .filter_map(|entry| uri(entry).transpose())
            .collect::<Result<_, _>>()?,
        Some(_) => return Err(BlobError::Malformed),
    };
    Ok(Login {
        name: optional_text(content, "name")?.ok_or(BlobError::Malformed)?,
        notes: optional_text(content, "notes")?,
        username: optional_text(data, "username")?,
        password: optional_text(data, "password")?,
        totp: optional_text(data, "totp")?,
        uris,
    })
}
