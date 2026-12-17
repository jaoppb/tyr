//! The `/sync` answer (`bitwarden-contracts.md` sections 9 and 9.1): what `tyr` keeps, what it
//! skips and what it drops.
//!
//! Private `camelCase` structs with borrowed strings and no `serde_json::Value`. Every field
//! `tyr` may look at is read leniently (a [`Text`], [`Obj`] or [`List`] that remembers it was of
//! the wrong JSON type), so a cipher that is skipped is never examined, and a kept cipher with a
//! field of the wrong type makes the whole answer "not understood". Wire names stay in here.

use std::borrow::Cow;
use std::fmt;

use serde::Deserialize;
use serde::de::{self, Deserializer, IgnoredAny, MapAccess, SeqAccess, Visitor};
use tyr_cipherstring::CipherString;
use tyr_vault::{Fetched, ServerFailure};
use tyr_vault_domain::{Folder, FolderId, ItemId, LoginItem, LoginUri, RevisionDate};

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
struct Body<'a> {
    #[serde(borrow, default)]
    profile: Obj<Profile<'a>>,
    #[serde(borrow)]
    folders: Vec<FolderWire<'a>>,
    #[serde(borrow)]
    ciphers: Vec<CipherWire<'a>>,
}

#[derive(Deserialize)]
struct Profile<'a> {
    #[serde(borrow, default)]
    key: Text<'a>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct FolderWire<'a> {
    #[serde(borrow, default)]
    id: Text<'a>,
    #[serde(borrow, default)]
    name: Text<'a>,
    #[serde(borrow, default)]
    revision_date: Text<'a>,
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
const NOT_UNDERSTOOD: ServerFailure = ServerFailure::NotUnderstood;

/// How a field reads: set `dropped` when `tyr` cannot hold it.
struct Reader {
    dropped: bool,
}

impl Reader {
    /// An optional cipherstring: `null` is `None`; text that does not parse drops the entry.
    fn cipher(&mut self, text: &Text<'_>) -> Result<Option<CipherString>, ServerFailure> {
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
    fn match_rule(&mut self, rule: &MatchRule) -> Result<Option<u8>, ServerFailure> {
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
    fn required_cipher(&mut self, text: &Text<'_>) -> Result<Option<CipherString>, ServerFailure> {
        let parsed = self.cipher(text)?;
        self.dropped |= parsed.is_none();
        Ok(parsed)
    }

    /// A required identifier.
    fn id<T>(
        &mut self,
        text: &Text<'_>,
        parse: impl Fn(&str) -> Option<T>,
    ) -> Result<Option<T>, ServerFailure> {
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
    ) -> Result<Option<T>, ServerFailure> {
        match text {
            Text::Null => Ok(None),
            other => self.id(other, parse),
        }
    }
}

fn folder(wire: &FolderWire<'_>) -> Result<Result<Folder, ()>, ServerFailure> {
    let mut reader = Reader { dropped: false };
    let id = reader.id(&wire.id, |text| present(FolderId::parse(text)))?;
    let name = reader.required_cipher(&wire.name)?;
    let revision_date = reader.id(&wire.revision_date, |text| {
        present(RevisionDate::parse(text))
    })?;
    Ok(match (id, name, revision_date) {
        (Some(id), Some(name), Some(revision_date)) if !reader.dropped => Ok(Folder {
            id,
            name,
            revision_date,
        }),
        _ => Err(()),
    })
}

fn item(wire: &CipherWire<'_>) -> Result<Result<LoginItem, ()>, ServerFailure> {
    let mut reader = Reader { dropped: false };
    let id = reader.id(&wire.id, |text| present(ItemId::parse(text)))?;
    let folder_id = reader.optional_id(&wire.folder_id, |text| present(FolderId::parse(text)))?;
    let revision_date = reader.id(&wire.revision_date, |text| {
        present(RevisionDate::parse(text))
    })?;
    let item_key = reader.cipher(&wire.key)?;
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
    Ok(match (id, revision_date, name) {
        (Some(id), Some(revision_date), Some(name)) if !reader.dropped => Ok(LoginItem {
            id,
            folder_id,
            revision_date,
            item_key,
            name,
            notes,
            username,
            password,
            totp,
            uris,
        }),
        _ => Err(()),
    })
}

/// Read a `200` `/sync` answer.
pub fn fetched(body: &[u8]) -> Result<Fetched, ServerFailure> {
    let wire: Body<'_> = serde_json::from_slice(body).map_err(|_| NOT_UNDERSTOOD)?;
    let account_key = match &wire.profile {
        Obj::Value(Profile {
            key: Text::Str(text),
        }) => present(text.parse::<CipherString>()),
        _ => None,
    };
    let mut dropped = 0_u32;
    let mut folders = Vec::with_capacity(wire.folders.len());
    for wire in &wire.folders {
        match folder(wire)? {
            Ok(folder) => folders.push(folder),
            Err(()) => dropped = dropped.saturating_add(1),
        }
    }
    let mut items = Vec::new();
    for wire in &wire.ciphers {
        // A cipher that is skipped is not examined further, and not counted.
        if !wire.kind.one || wire.organization_id.present || wire.deleted_date.present {
            continue;
        }
        match item(wire)? {
            Ok(item) => items.push(item),
            Err(()) => dropped = dropped.saturating_add(1),
        }
    }
    Ok(Fetched {
        folders,
        items,
        account_key,
        dropped,
    })
}
