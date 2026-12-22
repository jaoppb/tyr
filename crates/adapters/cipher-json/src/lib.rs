//! Reading a stored cipher (`local-state.md` section 3): the one place for every JSON operation on
//! a raw cipher (`crate-layout.md` section 3). It implements Vault's [`CipherReader`] with the skip
//! and drop rules of `bitwarden-contracts.md` section 9.1 and the blob detection of section 22.4.
//!
//! Private `camelCase` structs with borrowed strings and no `serde_json::Value`. Every field `tyr`
//! may look at is read leniently (a [`Text`], [`Obj`] or [`List`] that remembers it was of the
//! wrong JSON type), so a cipher that is skipped is never examined, and a kept cipher with a field
//! of the wrong type is "not understood". Wire names stay in here and in `tyr-api`. Nothing of a
//! cipher is logged or put in an error (`TM-LEAK-1`, `TM-LEAK-3`).

mod edit;

use std::borrow::Cow;
use std::fmt;

use serde::Deserialize;
use serde::de::{self, Deserializer, IgnoredAny, MapAccess, SeqAccess, Visitor};
use tyr_cipherstring::CipherString;
use tyr_vault::{
    CipherAnswers, CipherFormat, CipherIds, CipherRead, CipherReader, CipherTargets, TargetFacts,
};
use tyr_vault_domain::{
    Blob, Content, Fields, FolderId, ItemId, LoginItem, LoginUri, RawCipher, RevisionDate,
};

/// A string field: absent or `null`, a string, or something else.
#[derive(Default)]
enum Text<'a> {
    #[default]
    Null,
    Str(Cow<'a, str>),
    Wrong,
}

/// The `match` of a URI: absent or `null`, a number, or something else.
#[derive(Default)]
enum MatchRule {
    #[default]
    Null,
    /// An integer of the wire, wider than the cache keeps.
    Number(i128),
    /// Not a whole number, so not a rule.
    Fraction,
    Wrong,
}

struct MatchVisitor;

impl<'de> Visitor<'de> for MatchVisitor {
    type Value = MatchRule;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("any JSON value")
    }

    fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
        Ok(MatchRule::Null)
    }

    fn visit_none<E: de::Error>(self) -> Result<Self::Value, E> {
        Ok(MatchRule::Null)
    }

    fn visit_str<E: de::Error>(self, _: &str) -> Result<Self::Value, E> {
        Ok(MatchRule::Wrong)
    }

    fn visit_bool<E: de::Error>(self, _: bool) -> Result<Self::Value, E> {
        Ok(MatchRule::Wrong)
    }

    fn visit_i64<E: de::Error>(self, value: i64) -> Result<Self::Value, E> {
        Ok(MatchRule::Number(i128::from(value)))
    }

    fn visit_u64<E: de::Error>(self, value: u64) -> Result<Self::Value, E> {
        Ok(MatchRule::Number(i128::from(value)))
    }

    fn visit_f64<E: de::Error>(self, _: f64) -> Result<Self::Value, E> {
        Ok(MatchRule::Fraction)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, seq: A) -> Result<Self::Value, A::Error> {
        consume(seq);
        Ok(MatchRule::Wrong)
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        while map.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
        Ok(MatchRule::Wrong)
    }
}

impl<'de> Deserialize<'de> for MatchRule {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_any(MatchVisitor)
    }
}

/// Consume a value of any type, without keeping it.
fn consume<'de, A: SeqAccess<'de>>(mut seq: A) {
    while let Ok(Some(_)) = seq.next_element::<IgnoredAny>() {}
}

struct TextVisitor<'a>(std::marker::PhantomData<&'a ()>);

impl<'de: 'a, 'a> Visitor<'de> for TextVisitor<'a> {
    type Value = Text<'a>;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("any JSON value")
    }

    fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
        Ok(Text::Null)
    }

    fn visit_none<E: de::Error>(self) -> Result<Self::Value, E> {
        Ok(Text::Null)
    }

    fn visit_borrowed_str<E: de::Error>(self, value: &'de str) -> Result<Self::Value, E> {
        Ok(Text::Str(Cow::Borrowed(value)))
    }

    fn visit_str<E: de::Error>(self, value: &str) -> Result<Self::Value, E> {
        Ok(Text::Str(Cow::Owned(value.to_owned())))
    }

    fn visit_bool<E: de::Error>(self, _: bool) -> Result<Self::Value, E> {
        Ok(Text::Wrong)
    }

    fn visit_i64<E: de::Error>(self, _: i64) -> Result<Self::Value, E> {
        Ok(Text::Wrong)
    }

    fn visit_u64<E: de::Error>(self, _: u64) -> Result<Self::Value, E> {
        Ok(Text::Wrong)
    }

    fn visit_f64<E: de::Error>(self, _: f64) -> Result<Self::Value, E> {
        Ok(Text::Wrong)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, seq: A) -> Result<Self::Value, A::Error> {
        consume(seq);
        Ok(Text::Wrong)
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        while map.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
        Ok(Text::Wrong)
    }
}

impl<'de: 'a, 'a> Deserialize<'de> for Text<'a> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_any(TextVisitor(std::marker::PhantomData))
    }
}

/// An object field: absent or `null`, an object read as `T`, or something else.
enum Obj<T> {
    Null,
    Value(T),
    Wrong,
}

#[allow(
    clippy::derivable_impls,
    reason = "a derive would require `T: Default`, which the fields do not have"
)]
impl<T> Default for Obj<T> {
    fn default() -> Self {
        Self::Null
    }
}

struct ObjVisitor<T>(std::marker::PhantomData<T>);

impl<'de, T: Deserialize<'de>> Visitor<'de> for ObjVisitor<T> {
    type Value = Obj<T>;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("any JSON value")
    }

    fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
        Ok(Obj::Null)
    }

    fn visit_none<E: de::Error>(self) -> Result<Self::Value, E> {
        Ok(Obj::Null)
    }

    fn visit_str<E: de::Error>(self, _: &str) -> Result<Self::Value, E> {
        Ok(Obj::Wrong)
    }

    fn visit_bool<E: de::Error>(self, _: bool) -> Result<Self::Value, E> {
        Ok(Obj::Wrong)
    }

    fn visit_i64<E: de::Error>(self, _: i64) -> Result<Self::Value, E> {
        Ok(Obj::Wrong)
    }

    fn visit_u64<E: de::Error>(self, _: u64) -> Result<Self::Value, E> {
        Ok(Obj::Wrong)
    }

    fn visit_f64<E: de::Error>(self, _: f64) -> Result<Self::Value, E> {
        Ok(Obj::Wrong)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, seq: A) -> Result<Self::Value, A::Error> {
        consume(seq);
        Ok(Obj::Wrong)
    }

    fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<Self::Value, A::Error> {
        T::deserialize(de::value::MapAccessDeserializer::new(map)).map(Obj::Value)
    }
}

impl<'de, T: Deserialize<'de>> Deserialize<'de> for Obj<T> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_any(ObjVisitor(std::marker::PhantomData))
    }
}

/// An array field: absent or `null`, an array of `T`, or something else.
enum List<T> {
    Null,
    Value(Vec<T>),
    Wrong,
}

#[allow(
    clippy::derivable_impls,
    reason = "a derive would require `T: Default`, which the fields do not have"
)]
impl<T> Default for List<T> {
    fn default() -> Self {
        Self::Null
    }
}

struct ListVisitor<T>(std::marker::PhantomData<T>);

impl<'de, T: Deserialize<'de>> Visitor<'de> for ListVisitor<T> {
    type Value = List<T>;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("any JSON value")
    }

    fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
        Ok(List::Null)
    }

    fn visit_none<E: de::Error>(self) -> Result<Self::Value, E> {
        Ok(List::Null)
    }

    fn visit_str<E: de::Error>(self, _: &str) -> Result<Self::Value, E> {
        Ok(List::Wrong)
    }

    fn visit_bool<E: de::Error>(self, _: bool) -> Result<Self::Value, E> {
        Ok(List::Wrong)
    }

    fn visit_i64<E: de::Error>(self, _: i64) -> Result<Self::Value, E> {
        Ok(List::Wrong)
    }

    fn visit_u64<E: de::Error>(self, _: u64) -> Result<Self::Value, E> {
        Ok(List::Wrong)
    }

    fn visit_f64<E: de::Error>(self, _: f64) -> Result<Self::Value, E> {
        Ok(List::Wrong)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
        let mut values = Vec::new();
        while let Some(value) = seq.next_element()? {
            values.push(value);
        }
        Ok(List::Value(values))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        while map.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
        Ok(List::Wrong)
    }
}

impl<'de, T: Deserialize<'de>> Deserialize<'de> for List<T> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_any(ListVisitor(std::marker::PhantomData))
    }
}

/// A field of which only "is it `null`" matters, and, for `type`, "is it the number 1".
#[derive(Default)]
struct Marker {
    present: bool,
    one: bool,
}

struct MarkerVisitor;

impl<'de> Visitor<'de> for MarkerVisitor {
    type Value = Marker;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("any JSON value")
    }

    fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
        Ok(Marker::default())
    }

    fn visit_none<E: de::Error>(self) -> Result<Self::Value, E> {
        Ok(Marker::default())
    }

    fn visit_str<E: de::Error>(self, _: &str) -> Result<Self::Value, E> {
        Ok(Marker {
            present: true,
            one: false,
        })
    }

    fn visit_bool<E: de::Error>(self, _: bool) -> Result<Self::Value, E> {
        Ok(Marker {
            present: true,
            one: false,
        })
    }

    fn visit_i64<E: de::Error>(self, value: i64) -> Result<Self::Value, E> {
        Ok(Marker {
            present: true,
            one: value == 1,
        })
    }

    fn visit_u64<E: de::Error>(self, value: u64) -> Result<Self::Value, E> {
        Ok(Marker {
            present: true,
            one: value == 1,
        })
    }

    fn visit_f64<E: de::Error>(self, _: f64) -> Result<Self::Value, E> {
        Ok(Marker {
            present: true,
            one: false,
        })
    }

    fn visit_seq<A: SeqAccess<'de>>(self, seq: A) -> Result<Self::Value, A::Error> {
        consume(seq);
        Ok(Marker {
            present: true,
            one: false,
        })
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        while map.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
        Ok(Marker {
            present: true,
            one: false,
        })
    }
}

impl<'de> Deserialize<'de> for Marker {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_any(MarkerVisitor)
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CipherWire<'a> {
    #[serde(default, rename = "type")]
    kind: Marker,
    #[serde(default)]
    organization_id: Marker,
    #[serde(default)]
    deleted_date: Marker,
    #[serde(borrow, default)]
    id: Text<'a>,
    #[serde(borrow, default)]
    folder_id: Text<'a>,
    #[serde(borrow, default)]
    revision_date: Text<'a>,
    #[serde(borrow, default)]
    key: Text<'a>,
    #[serde(borrow, default)]
    name: Text<'a>,
    #[serde(borrow, default)]
    notes: Text<'a>,
    #[serde(borrow, default)]
    data: Text<'a>,
    #[serde(borrow, default)]
    login: Obj<LoginWire<'a>>,
}

#[derive(Deserialize)]
struct LoginWire<'a> {
    #[serde(borrow, default)]
    username: Text<'a>,
    #[serde(borrow, default)]
    password: Text<'a>,
    #[serde(borrow, default)]
    totp: Text<'a>,
    #[serde(borrow, default)]
    uris: List<Obj<UriWire<'a>>>,
}

#[derive(Deserialize)]
struct UriWire<'a> {
    #[serde(borrow, default)]
    uri: Text<'a>,
    #[serde(default, rename = "match")]
    match_rule: MatchRule,
}

/// The value of a parse that worked; why one did not is of no use, the entry is dropped.
fn present<T, E>(result: Result<T, E>) -> Option<T> {
    // arch-lint: allow(no-silent-result-drop)
    result.ok()
}

/// A field that was not usable.
const NOT_UNDERSTOOD: Unusable = Unusable::NotUnderstood;

/// How a field reads: set `dropped` when `tyr` cannot hold it.
struct Reader {
    dropped: bool,
}

impl Reader {
    /// An optional cipherstring: `null` is `None`; text that does not parse drops the entry.
    fn cipher(&mut self, text: &Text<'_>) -> Result<Option<CipherString>, Unusable> {
        match text {
            Text::Null => Ok(None),
            Text::Str(text) => {
                let parsed = present(text.parse::<CipherString>());
                self.dropped |= parsed.is_none();
                Ok(parsed)
            }
            Text::Wrong => Err(NOT_UNDERSTOOD),
        }
    }

    /// The match rule of a URI: `null` is `None`, a whole number from 0 to 255 is kept, any other
    /// number drops the entry, and a value that is not a number is "not understood".
    fn match_rule(&mut self, rule: &MatchRule) -> Result<Option<u8>, Unusable> {
        match rule {
            MatchRule::Null => Ok(None),
            MatchRule::Number(number) => {
                // A number outside 0 to 255 drops the entry, which the next line counts.
                // arch-lint: allow(no-silent-result-drop)
                let kept = u8::try_from(*number).ok();
                self.dropped |= kept.is_none();
                Ok(kept)
            }
            MatchRule::Fraction => {
                self.dropped = true;
                Ok(None)
            }
            MatchRule::Wrong => Err(NOT_UNDERSTOOD),
        }
    }

    /// A required cipherstring: `null` drops the entry too.
    fn required_cipher(&mut self, text: &Text<'_>) -> Result<Option<CipherString>, Unusable> {
        let parsed = self.cipher(text)?;
        self.dropped |= parsed.is_none();
        Ok(parsed)
    }

    /// A required identifier.
    fn id<T>(
        &mut self,
        text: &Text<'_>,
        parse: impl Fn(&str) -> Option<T>,
    ) -> Result<Option<T>, Unusable> {
        match text {
            Text::Null => {
                self.dropped = true;
                Ok(None)
            }
            Text::Str(text) => {
                let parsed = parse(text);
                self.dropped |= parsed.is_none();
                Ok(parsed)
            }
            Text::Wrong => Err(NOT_UNDERSTOOD),
        }
    }

    /// An optional identifier.
    fn optional_id<T>(
        &mut self,
        text: &Text<'_>,
        parse: impl Fn(&str) -> Option<T>,
    ) -> Result<Option<T>, Unusable> {
        match text {
            Text::Null => Ok(None),
            other => self.id(other, parse),
        }
    }
}

/// The value of `data` as a blob cipher has it: a JSON string whose top-level object has the key
/// `format_version` (section 22.4). Anything else is not a blob.
fn is_blob(data: &Text<'_>) -> bool {
    let Text::Str(text) = data else { return false };
    serde_json::from_str::<HasFormatVersion>(text).is_ok_and(|keys| keys.0)
}

/// A JSON object, read for one thing: does it have the key `format_version`, whatever its value.
struct HasFormatVersion(bool);

struct HasFormatVersionVisitor;

impl<'de> Visitor<'de> for HasFormatVersionVisitor {
    type Value = HasFormatVersion;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a JSON object")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        let mut found = false;
        while let Some(key) = map.next_key::<Cow<'de, str>>()? {
            found |= key == "format_version";
            map.next_value::<IgnoredAny>()?;
        }
        Ok(HasFormatVersion(found))
    }
}

impl<'de> Deserialize<'de> for HasFormatVersion {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_map(HasFormatVersionVisitor)
    }
}

/// Why a cipher is not a login item that can be held.
enum Unusable {
    /// A field it can hold is damaged: the entry is dropped.
    Dropped,
    /// A known field has the wrong JSON type.
    NotUnderstood,
}

/// The container of a blob cipher's `data`, read without a key (section 22.4).
#[derive(Deserialize)]
struct BlobWire<'a> {
    #[serde(default)]
    format_version: Marker,
    #[serde(borrow, default)]
    wrapped_cek: Text<'a>,
    #[serde(borrow, default)]
    envelope: Text<'a>,
}

/// The blob of a `data` that is one, when `tyr` can read it: `format_version` is the number 1,
/// `wrapped_cek` is a type 2 cipherstring, `envelope` is a non-empty standard base64 string and
/// the item key is `null` or a type 2 cipherstring. `None` for any other container. The content
/// is not opened.
fn readable_blob(data: &Text<'_>, key: &Text<'_>) -> Option<Blob> {
    let Text::Str(data) = data else { return None };
    let wire = present(serde_json::from_str::<BlobWire<'_>>(data))?;
    let Text::Str(wrapped_cek) = &wire.wrapped_cek else {
        return None;
    };
    let Text::Str(envelope) = &wire.envelope else {
        return None;
    };
    // A wrong type is not understood, as in a cipher of the field format: that is for the head.
    let key_is_usable = match key {
        Text::Null | Text::Wrong => true,
        Text::Str(key) => key.parse::<CipherString>().is_ok(),
    };
    let usable = wire.format_version.one && key_is_usable && is_base64(envelope);
    let wrapped_cek = present(wrapped_cek.parse::<CipherString>())?;
    usable.then(|| Blob {
        wrapped_cek,
        envelope: envelope.clone().into_owned(),
    })
}

/// Whether `text` is non-empty standard padded base64.
fn is_base64(text: &str) -> bool {
    let body = text.trim_end_matches('=');
    !body.is_empty()
        && text.len().is_multiple_of(4)
        && text.len() - body.len() <= 2
        && body
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'+' || byte == b'/')
}

/// The identity of an item, whatever its format.
struct Head {
    id: Option<ItemId>,
    folder_id: Option<FolderId>,
    revision_date: Option<RevisionDate>,
    item_key: Option<CipherString>,
}

fn head(reader: &mut Reader, wire: &CipherWire<'_>) -> Result<Head, Unusable> {
    Ok(Head {
        id: reader.id(&wire.id, |text| present(ItemId::parse(text)))?,
        folder_id: reader.optional_id(&wire.folder_id, |text| present(FolderId::parse(text)))?,
        revision_date: reader.id(&wire.revision_date, |text| {
            present(RevisionDate::parse(text))
        })?,
        item_key: reader.cipher(&wire.key)?,
    })
}

/// The item of `head` with `content`, unless a field it needs was not usable.
fn assemble(reader: &Reader, head: Head, content: Content) -> Result<LoginItem, Unusable> {
    match (head.id, head.revision_date) {
        (Some(id), Some(revision_date)) if !reader.dropped => Ok(LoginItem {
            id,
            folder_id: head.folder_id,
            revision_date,
            item_key: head.item_key,
            content,
        }),
        _ => Err(Unusable::Dropped),
    }
}

fn blob_item(wire: &CipherWire<'_>, blob: Blob) -> Result<LoginItem, Unusable> {
    let mut reader = Reader { dropped: false };
    let head = head(&mut reader, wire)?;
    assemble(&reader, head, Content::Blob(blob))
}

fn item(wire: &CipherWire<'_>) -> Result<LoginItem, Unusable> {
    let mut reader = Reader { dropped: false };
    let head = head(&mut reader, wire)?;
    let name = reader.required_cipher(&wire.name)?;
    let notes = reader.cipher(&wire.notes)?;
    let (mut username, mut password, mut totp, mut uris) = (None, None, None, Vec::new());
    match &wire.login {
        Obj::Null => {}
        Obj::Wrong => return Err(NOT_UNDERSTOOD),
        Obj::Value(login) => {
            username = reader.cipher(&login.username)?;
            password = reader.cipher(&login.password)?;
            totp = reader.cipher(&login.totp)?;
            match &login.uris {
                List::Null => {}
                List::Wrong => return Err(NOT_UNDERSTOOD),
                List::Value(entries) => {
                    for entry in entries {
                        match entry {
                            Obj::Null => {}
                            Obj::Wrong => return Err(NOT_UNDERSTOOD),
                            Obj::Value(entry) => {
                                // A URI whose `uri` is `null` is left out, not counted.
                                let match_rule = reader.match_rule(&entry.match_rule)?;
                                if let Some(uri) = reader.cipher(&entry.uri)? {
                                    uris.push(LoginUri { uri, match_rule });
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    let Some(name) = name else {
        return Err(Unusable::Dropped);
    };
    let fields = Fields {
        name,
        notes,
        username,
        password,
        totp,
        uris,
    };
    assemble(&reader, head, Content::Fields(fields))
}

/// Reads the JSON of a stored cipher object.
#[derive(Debug, Clone, Copy, Default)]
pub struct JsonCipherReader;

impl CipherReader for JsonCipherReader {
    fn read(&self, cipher: &RawCipher) -> CipherRead {
        // A derived struct also reads a JSON array; a cipher is an object.
        if !cipher.as_str().trim_start().starts_with('{') {
            return CipherRead::NotUnderstood;
        }
        let Ok(wire) = serde_json::from_str::<CipherWire<'_>>(cipher.as_str()) else {
            // Not even an object of the shape: a cipher the view cannot derive.
            return CipherRead::NotUnderstood;
        };
        // Another type or an organization cipher is not examined further, and not counted.
        if !wire.kind.one || wire.organization_id.present {
            return CipherRead::Skipped;
        }
        let read = if is_blob(&wire.data) {
            match readable_blob(&wire.data, &wire.key) {
                Some(blob) => blob_item(&wire, blob),
                None if wire.deleted_date.present => return CipherRead::Skipped,
                None => return CipherRead::Blob,
            }
        } else {
            item(&wire)
        };
        if wire.deleted_date.present {
            // A trashed cipher is listed when it reads well, and otherwise left alone: it was
            // never examined before the trash was listed, so it never fails a sync.
            return read.map_or(CipherRead::Skipped, CipherRead::Trashed);
        }
        match read {
            Ok(item) => CipherRead::Login(item),
            Err(Unusable::Dropped) => CipherRead::Dropped,
            Err(Unusable::NotUnderstood) => CipherRead::NotUnderstood,
        }
    }
}

/// Only the `id` of a cipher object.
#[derive(Deserialize)]
struct IdWire<'a> {
    #[serde(borrow, default)]
    id: Text<'a>,
}

impl CipherAnswers for JsonCipherReader {
    /// The answer of a cipher write is the cipher object as `/sync` has it (`bitwarden-contracts.md`
    /// section 21.7): kept byte for byte when it is a JSON object with an `id` of the UUID form.
    fn cipher(&self, body: &[u8]) -> Option<(ItemId, RawCipher)> {
        // Not text is not a cipher object: no error to report.
        let Ok(text) = std::str::from_utf8(body) else {
            return None;
        };
        let cipher = RawCipher::new(text.to_owned());
        let id = self.id(&cipher)?;
        Some((id, cipher))
    }
}

impl CipherIds for JsonCipherReader {
    fn id(&self, cipher: &RawCipher) -> Option<ItemId> {
        let Ok(wire) = serde_json::from_str::<IdWire<'_>>(cipher.as_str()) else {
            return None;
        };
        match wire.id {
            Text::Str(text) => present(ItemId::parse(&text)),
            Text::Null | Text::Wrong => None,
        }
    }
}

/// Only what a write by ID asks of a cipher object: a damaged field elsewhere does not stop a
/// write that encrypts nothing.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct FactsWire<'a> {
    #[serde(default, rename = "type")]
    kind: Marker,
    #[serde(default)]
    organization_id: Marker,
    #[serde(default)]
    deleted_date: Marker,
    #[serde(borrow, default)]
    folder_id: Text<'a>,
    #[serde(borrow, default)]
    data: Text<'a>,
    #[serde(borrow, default)]
    key: Text<'a>,
}

impl CipherTargets for JsonCipherReader {
    fn facts(&self, cipher: &RawCipher) -> Option<TargetFacts> {
        let wire = present(serde_json::from_str::<FactsWire<'_>>(cipher.as_str()))?;
        let folder_id = match &wire.folder_id {
            Text::Str(text) => present(FolderId::parse(text)),
            Text::Null | Text::Wrong => None,
        };
        Some(TargetFacts {
            organization: wire.organization_id.present,
            login: wire.kind.one,
            format: if !is_blob(&wire.data) {
                CipherFormat::Fields
            } else if readable_blob(&wire.data, &wire.key).is_some() {
                CipherFormat::ReadableBlob
            } else {
                CipherFormat::UnreadableBlob
            },
            trashed: wire.deleted_date.present,
            folder_id,
        })
    }
}
