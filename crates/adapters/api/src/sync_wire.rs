//! The `/sync` answer (`bitwarden-contracts.md` section 9): the folders `tyr` keeps, the user's
//! identifier, the account key and every cipher object as the exact text the server sent.
//!
//! Private `camelCase` structs with borrowed strings and no `serde_json::Value`. The ciphers are
//! cut out of the body as raw text and never read here: their fields are read by
//! `tyr-cipher-json` (`local-state.md` section 3). A folder field of the wrong type makes the
//! whole answer "not understood". Wire names stay in here and in `tyr-cipher-json`.

use std::borrow::Cow;
use std::fmt;

use serde::Deserialize;
use serde::de::{self, Deserializer, IgnoredAny, MapAccess, SeqAccess, Visitor};
use serde_json::value::RawValue;
use tyr_cipherstring::CipherString;
use tyr_vault::{Fetched, ServerFailure};
use tyr_vault_domain::{Folder, FolderId, RawCipher, RevisionDate, UserId};

/// A string field: absent or `null`, a string, or something else.
#[derive(Default)]
enum Text<'a> {
    #[default]
    Null,
    Str(Cow<'a, str>),
    Wrong,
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

#[derive(Deserialize)]
struct Body<'a> {
    #[serde(borrow, default)]
    profile: Obj<Profile<'a>>,
    #[serde(borrow)]
    folders: Vec<FolderWire<'a>>,
    #[serde(borrow)]
    ciphers: Vec<&'a RawValue>,
}

#[derive(Deserialize)]
struct Profile<'a> {
    #[serde(borrow, default)]
    key: Text<'a>,
    #[serde(borrow, default)]
    id: Text<'a>,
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

/// The folder object of a write's answer (`id`, `name`, `revisionDate`): `None` when the body is
/// not one `tyr` can hold, as `/sync` would drop it.
pub fn folder_object(body: &[u8]) -> Option<Folder> {
    let wire: FolderWire<'_> = present(serde_json::from_slice(body))?;
    match folder(&wire) {
        Ok(Ok(folder)) => Some(folder),
        Ok(Err(())) | Err(_) => None,
    }
}

/// Whether `raw` is the text of a JSON object.
fn is_object(raw: &RawValue) -> bool {
    raw.get().trim_start().starts_with('{')
}

/// Read a `200` `/sync` answer.
pub fn fetched(body: &[u8]) -> Result<Fetched, ServerFailure> {
    let wire: Body<'_> = serde_json::from_slice(body).map_err(|_| NOT_UNDERSTOOD)?;
    let (account_key, user_id) = match &wire.profile {
        Obj::Value(profile) => (
            match &profile.key {
                Text::Str(text) => present(text.parse::<CipherString>()),
                _ => None,
            },
            match &profile.id {
                Text::Str(text) => present(UserId::parse(text)),
                _ => None,
            },
        ),
        _ => (None, None),
    };
    let mut dropped = 0_u32;
    let mut folders = Vec::with_capacity(wire.folders.len());
    for wire in &wire.folders {
        match folder(wire)? {
            Ok(folder) => folders.push(folder),
            Err(()) => dropped = dropped.saturating_add(1),
        }
    }
    let mut ciphers = Vec::with_capacity(wire.ciphers.len());
    for raw in &wire.ciphers {
        // The element is kept as it came; one that is not an object is not understood.
        if !is_object(raw) {
            return Err(NOT_UNDERSTOOD);
        }
        ciphers.push(RawCipher::new(raw.get().to_owned()));
    }
    Ok(Fetched {
        folders,
        ciphers,
        user_id,
        account_key,
        dropped,
    })
}
