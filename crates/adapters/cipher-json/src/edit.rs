//! Editing a stored cipher (`bitwarden-contracts.md` sections 21.4 and 21.11).
//!
//! The object is read as an ordered list of its members, each value kept as the text the server
//! sent, so what is not edited goes back byte for byte. Nothing of a cipher is logged
//! (`TM-LEAK-1`).

use std::fmt;

use serde::Deserialize;
use serde::de::{Deserializer, MapAccess, Visitor};
use serde_json::value::RawValue;
use tyr_cipherstring::CipherString;
use tyr_vault::{Change, CipherEditor, CipherUpdate, StoredChecksum, StoredUri};
use tyr_vault_domain::RawCipher;

use crate::{JsonCipherReader, present};

/// The keys of a cipher object the update body carries as they are (the table of section 21.4).
/// `revisionDate` is renamed, `encryptedFor` added, and every other key is not sent.
const KEPT: [&str; 19] = [
    "archivedDate",
    "bankAccount",
    "card",
    "driversLicense",
    "identity",
    "passport",
    "secureNote",
    "sshKey",
    "favorite",
    "fields",
    "folderId",
    "key",
    "login",
    "name",
    "notes",
    "organizationId",
    "passwordHistory",
    "reprompt",
    "type",
];

/// The most entries of the password history.
const HISTORY: usize = 5;

/// The members of a JSON object in their order, each value as its own text.
struct Members(Vec<(String, Box<RawValue>)>);

impl<'de> Deserialize<'de> for Members {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Object;
        impl<'de> Visitor<'de> for Object {
            type Value = Members;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a JSON object")
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Members, A::Error> {
                let mut members = Members(Vec::new());
                while let Some((key, value)) = map.next_entry::<String, Box<RawValue>>()? {
                    members.put(&key, value);
                }
                Ok(members)
            }
        }
        deserializer.deserialize_map(Object)
    }
}

impl Members {
    fn read(text: &str) -> Option<Self> {
        present(serde_json::from_str(text))
    }

    /// The value of `key`, unless it is absent or `null`.
    fn get(&self, key: &str) -> Option<&RawValue> {
        self.0
            .iter()
            .find(|(held, _)| held == key)
            .map(|(_, value)| &**value)
            .filter(|value| value.get() != "null")
    }

    fn put(&mut self, key: &str, value: Box<RawValue>) {
        match self.0.iter_mut().find(|(held, _)| held == key) {
            Some((_, held)) => *held = value,
            None => self.0.push((key.to_owned(), value)),
        }
    }

    fn write(&self) -> String {
        let members: Vec<String> = self
            .0
            .iter()
            .map(|(key, value)| format!("{}:{}", string(key), value.get()))
            .collect();
        format!("{{{}}}", members.join(","))
    }
}

/// `text` as a JSON string.
fn string(text: &str) -> String {
    serde_json::Value::from(text).to_string()
}

/// `text`, which is JSON made here, as a raw value.
fn raw(text: String) -> Option<Box<RawValue>> {
    present(RawValue::from_string(text))
}

fn elements(value: Option<&RawValue>) -> Option<Vec<Box<RawValue>>> {
    value.map_or_else(
        || Some(Vec::new()),
        |value| present(serde_json::from_str(value.get())),
    )
}

fn array(elements: &[Box<RawValue>]) -> String {
    let texts: Vec<&str> = elements.iter().map(|element| element.get()).collect();
    format!("[{}]", texts.join(","))
}

/// Put what `change` says at `key`; `value` gives the JSON of a new value.
fn apply<T>(
    object: &mut Members,
    key: &str,
    change: &Change<T>,
    value: impl Fn(&T) -> String,
) -> Option<()> {
    let text = match change {
        Change::Keep => return Some(()),
        Change::Clear => "null".to_owned(),
        Change::Set(new) => value(new),
    };
    object.put(key, raw(text)?);
    Some(())
}

/// Move the stored password into the history and date the change (section 21.11): an entry only
/// when there was a password, the date also for the first one.
fn record_password_change(
    object: &mut Members,
    login: &mut Members,
    update: &CipherUpdate<'_>,
) -> Option<()> {
    let old = login
        .get("password")
        .filter(|old| old.get() != r#""""#)
        .map(RawValue::get);
    if old.is_none() && !matches!(update.password, Change::Set(_)) {
        return Some(());
    }
    if let Some(old) = old {
        let entry = format!(
            r#"{{"password":{old},"lastUsedDate":{}}}"#,
            string(update.now)
        );
        let mut history = elements(object.get("passwordHistory"))?;
        history.insert(0, raw(entry)?);
        history.truncate(HISTORY);
        object.put("passwordHistory", raw(array(&history))?);
    }
    login.put("passwordRevisionDate", raw(string(update.now))?);
    Some(())
}

/// Add the checksums of `update` to the stored entries, then the new ones. An entry that gets
/// nothing keeps its text.
fn edit_uris(login: &mut Members, update: &CipherUpdate<'_>) -> Option<()> {
    if !update.clear_uris && update.add_uris.is_empty() && update.checksums.is_empty() {
        return Some(());
    }
    let mut uris = if update.clear_uris {
        Vec::new()
    } else {
        elements(login.get("uris"))?
    };
    if !update.clear_uris {
        for (at, checksum) in &update.checksums {
            let entry = uris.get_mut(*at)?;
            let mut members = Members::read(entry.get())?;
            members.put("uriChecksum", raw(string(&checksum.to_wire()))?);
            *entry = raw(members.write())?;
        }
    }
    for (uri, checksum, rule) in &update.add_uris {
        let rule = rule.map_or_else(|| "null".to_owned(), |rule| rule.number().to_string());
        uris.push(raw(format!(
            r#"{{"uri":{},"uriChecksum":{},"match":{rule}}}"#,
            string(&uri.to_wire()),
            string(&checksum.to_wire())
        ))?);
    }
    login.put("uris", raw(array(&uris))?);
    Some(())
}

/// The string at `key` when it is one that holds something; `Err` when it is something else.
fn text_of(entry: &Members, key: &str) -> Result<Option<String>, ()> {
    let Some(value) = entry.get(key) else {
        return Ok(None);
    };
    match present(serde_json::from_str::<String>(value.get())) {
        Some(text) if text.is_empty() => Ok(None),
        Some(text) => Ok(Some(text)),
        None => Err(()),
    }
}

fn parsed(text: &str) -> Option<CipherString> {
    present(text.parse())
}

fn stored_uris(cipher: &RawCipher) -> Option<Vec<StoredUri>> {
    let object = Members::read(cipher.as_str())?;
    let Some(login) = object.get("login") else {
        return Some(Vec::new());
    };
    let login = Members::read(login.get())?;
    let mut stored = Vec::new();
    for (at, entry) in elements(login.get("uris"))?.iter().enumerate() {
        if entry.get() == "null" {
            continue;
        }
        let entry = Members::read(entry.get())?;
        let uri = match text_of(&entry, "uri") {
            Ok(None) => continue,
            Ok(Some(text)) => parsed(&text),
            Err(()) => None,
        };
        let checksum = match text_of(&entry, "uriChecksum") {
            Ok(None) => StoredChecksum::Missing,
            Ok(Some(text)) => {
                parsed(&text).map_or(StoredChecksum::Unreadable, StoredChecksum::Present)
            }
            Err(()) => StoredChecksum::Unreadable,
        };
        stored.push(StoredUri { at, uri, checksum });
    }
    Some(stored)
}

fn body(cipher: &RawCipher, update: &CipherUpdate<'_>) -> Option<String> {
    let stored = Members::read(cipher.as_str())?;
    let mut object = Members(Vec::new());
    for (key, value) in stored.0 {
        if key == "revisionDate" {
            object.put("lastKnownRevisionDate", value);
        } else if KEPT.contains(&key.as_str()) {
            object.put(&key, value);
        }
    }
    object.put("encryptedFor", raw(string(update.user.as_str()))?);

    let cipher_string = |value: &tyr_cipherstring::CipherString| string(&value.to_wire());
    if let Some(name) = &update.name {
        object.put("name", raw(cipher_string(name))?);
    }
    apply(&mut object, "notes", &update.notes, cipher_string)?;
    apply(&mut object, "folderId", &update.folder, |folder| {
        string(folder.as_str())
    })?;

    let mut login = match object.get("login") {
        Some(login) => Members::read(login.get())?,
        None => Members(Vec::new()),
    };
    // `uri` is computed by the server from the first entry of `uris`.
    login.0.retain(|(key, _)| key != "uri");
    if !update.password.is_keep() {
        record_password_change(&mut object, &mut login, update)?;
    }
    apply(&mut login, "username", &update.username, cipher_string)?;
    apply(&mut login, "password", &update.password, cipher_string)?;
    apply(&mut login, "totp", &update.totp, cipher_string)?;
    edit_uris(&mut login, update)?;
    object.put("login", raw(login.write())?);
    Some(object.write())
}

fn base64_part(part: &str) -> bool {
    let data = part.trim_end_matches('=');
    part.len() >= 24
        && part.len().is_multiple_of(4)
        && part.len() - data.len() <= 2
        && data
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/')
}

/// Whether `text` has the shape of a cipherstring of a type other than 2: `<type>.` and one to
/// three base64 parts of an IV's length or more, or the untyped `iv|ciphertext` of type 0.
fn is_other_encryption(text: &str) -> bool {
    let shaped = |body: &str, most: usize| {
        body.split('|').count() <= most && body.split('|').all(base64_part)
    };
    match text.split_once('.') {
        Some((kind, body)) => {
            !kind.is_empty()
                && kind.bytes().all(|b| b.is_ascii_digit())
                && kind != "2"
                && shaped(body, 3)
        }
        None => text
            .split_once('|')
            .is_some_and(|(iv, rest)| iv.len() == 24 && base64_part(iv) && shaped(rest, 2)),
    }
}

fn any_other_encryption(value: &serde_json::Value) -> bool {
    match value {
        serde_json::Value::String(text) => is_other_encryption(text),
        serde_json::Value::Array(values) => values.iter().any(any_other_encryption),
        serde_json::Value::Object(members) => members.values().any(any_other_encryption),
        _ => false,
    }
}

impl CipherEditor for JsonCipherReader {
    fn has_unsupported_encryption(&self, cipher: &RawCipher) -> bool {
        // A parsed tree of ciphertext only; an object that cannot be read is not edited.
        present(serde_json::from_str(cipher.as_str()))
            .is_none_or(|value| any_other_encryption(&value))
    }

    fn stored_uris(&self, cipher: &RawCipher) -> Option<Vec<StoredUri>> {
        stored_uris(cipher)
    }

    fn update_body(&self, cipher: &RawCipher, update: &CipherUpdate<'_>) -> Option<String> {
        body(cipher, update)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_shape_of_another_encryption_type_counts() {
        let iv = "AAAAAAAAAAAAAAAAAAAAAA==";
        let part = "BBBBBBBBBBBBBBBBBBBBBBBB";
        let other = [
            format!("0.{iv}|{part}"),
            format!("1.{iv}|{part}|{part}"),
            format!("4.{part}{part}"),
            format!("7.{part}"),
            format!("{iv}|{part}"),
        ];
        for text in &other {
            assert!(is_other_encryption(text), "{text}");
        }
        let fine = [
            format!("2.{iv}|{part}|{part}"),
            "1.38.0".to_owned(),
            "4.5".to_owned(),
            "2026-01-15T10:30:00.123456Z".to_owned(),
            "example|with a bar".to_owned(),
            "cipherDetails".to_owned(),
        ];
        for text in &fine {
            assert!(!is_other_encryption(text), "{text}");
        }
    }

    #[test]
    fn a_string_at_any_depth_is_looked_at_and_an_unreadable_object_is_not_editable() {
        let scan = |text: &str| {
            JsonCipherReader.has_unsupported_encryption(&RawCipher::new(text.to_owned()))
        };
        let deep = format!(r#"{{"a":[{{"b":"4.{}"}}]}}"#, "C".repeat(48));
        assert!(scan(&deep));
        assert!(!scan(r#"{"a":[1,null,true,"x"]}"#));
        assert!(scan("not json"));
    }
}
