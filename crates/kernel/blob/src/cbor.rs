//! A small, strict, decode-only CBOR reader (RFC 8949).
//!
//! Definite lengths only; unsigned and negative integers, byte strings, text strings, arrays,
//! maps, `false`, `true` and `null`. Tags, floats, other simple values and indefinite lengths are
//! refused. The depth and the input size are bounded, nothing is pre-allocated from a declared
//! length, and no path panics.

use crate::BlobError;

/// The deepest nesting read. A blob of section 22.6 needs five levels.
pub const MAX_DEPTH: usize = 32;

/// The largest input read: more than any blob that fits an IPC line.
pub const MAX_INPUT_LEN: usize = 2 * 1024 * 1024;

/// One decoded value. Strings borrow from the input.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Value<'a> {
    /// An unsigned integer.
    Uint(u64),
    /// The negative integer `-1 - n`.
    Nint(u64),
    /// A byte string.
    Bytes(&'a [u8]),
    /// A text string.
    Text(&'a str),
    /// An array.
    Array(Vec<Self>),
    /// A map, in the order of the input.
    Map(Vec<(Self, Self)>),
    /// `false` or `true`.
    Bool(bool),
    /// `null`.
    Null,
}

impl<'a> Value<'a> {
    /// The integer, of either sign.
    #[must_use]
    pub fn int(&self) -> Option<i128> {
        match self {
            Self::Uint(n) => Some(i128::from(*n)),
            Self::Nint(n) => Some(-1 - i128::from(*n)),
            _ => None,
        }
    }

    /// The text.
    #[must_use]
    pub const fn text(&self) -> Option<&'a str> {
        match self {
            Self::Text(text) => Some(text),
            _ => None,
        }
    }

    /// The bytes.
    #[must_use]
    pub const fn bytes(&self) -> Option<&'a [u8]> {
        match self {
            Self::Bytes(bytes) => Some(bytes),
            _ => None,
        }
    }
}

/// The value of the integer label `label` in `map`.
///
/// # Errors
///
/// [`BlobError::Malformed`] when the label is there twice.
pub fn by_label<'m, 'a>(
    map: &'m [(Value<'a>, Value<'a>)],
    label: i128,
) -> Result<Option<&'m Value<'a>>, BlobError> {
    unique(map, |key| key.int() == Some(label))
}

/// The value of the text key `key` in `map`.
///
/// # Errors
///
/// [`BlobError::Malformed`] when the key is there twice.
pub fn by_key<'m, 'a>(
    map: &'m [(Value<'a>, Value<'a>)],
    key: &str,
) -> Result<Option<&'m Value<'a>>, BlobError> {
    unique(map, |held| held.text() == Some(key))
}

fn unique<'m, 'a>(
    map: &'m [(Value<'a>, Value<'a>)],
    wanted: impl Fn(&Value<'a>) -> bool,
) -> Result<Option<&'m Value<'a>>, BlobError> {
    let mut found = map.iter().filter(|(key, _)| wanted(key));
    let first = found.next().map(|(_, value)| value);
    if found.next().is_some() {
        Err(BlobError::Malformed)
    } else {
        Ok(first)
    }
}

struct Reader<'a> {
    rest: &'a [u8],
}

impl<'a> Reader<'a> {
    fn take(&mut self, count: usize) -> Result<&'a [u8], BlobError> {
        let (taken, rest) = self
            .rest
            .split_at_checked(count)
            .ok_or(BlobError::Malformed)?;
        self.rest = rest;
        Ok(taken)
    }

    /// The major type and the argument of the next item.
    fn head(&mut self) -> Result<(u8, u8, u64), BlobError> {
        let first = *self.take(1)?.first().ok_or(BlobError::Malformed)?;
        let (major, info) = (first >> 5, first & 0x1f);
        let argument = match info {
            0..=23 => u64::from(info),
            24..=27 => self
                .take(1 << (info - 24))?
                .iter()
                .fold(0_u64, |acc, byte| (acc << 8) | u64::from(*byte)),
            _ => return Err(BlobError::Malformed),
        };
        Ok((major, info, argument))
    }

    /// A length that the rest of the input can hold, one byte at least per unit.
    fn length(&self, argument: u64) -> Result<usize, BlobError> {
        // A length past `usize` is past the input as well: one answer.
        // arch-lint: allow(no-silent-result-drop)
        let length = usize::try_from(argument).ok();
        length
            .filter(|length| *length <= self.rest.len())
            .ok_or(BlobError::Malformed)
    }

    fn value(&mut self, depth: usize) -> Result<Value<'a>, BlobError> {
        if depth > MAX_DEPTH {
            return Err(BlobError::Malformed);
        }
        let (major, info, argument) = self.head()?;
        Ok(match major {
            0 => Value::Uint(argument),
            1 => Value::Nint(argument),
            2 => {
                let length = self.length(argument)?;
                Value::Bytes(self.take(length)?)
            }
            3 => {
                let length = self.length(argument)?;
                let Ok(text) = std::str::from_utf8(self.take(length)?) else {
                    return Err(BlobError::Malformed);
                };
                Value::Text(text)
            }
            4 => {
                let count = self.length(argument)?;
                let mut items = Vec::new();
                for _ in 0..count {
                    items.push(self.value(depth + 1)?);
                }
                Value::Array(items)
            }
            5 => {
                let count = self.length(argument)?;
                let mut entries = Vec::new();
                for _ in 0..count {
                    let key = self.value(depth + 1)?;
                    entries.push((key, self.value(depth + 1)?));
                }
                Value::Map(entries)
            }
            7 if info == 20 => Value::Bool(false),
            7 if info == 21 => Value::Bool(true),
            7 if info == 22 => Value::Null,
            _ => return Err(BlobError::Malformed),
        })
    }
}

/// Read exactly one value from `input`.
///
/// # Errors
///
/// [`BlobError::Malformed`] for anything outside the subset, truncated or trailing input, and
/// input past the bounds.
pub fn decode(input: &[u8]) -> Result<Value<'_>, BlobError> {
    if input.len() > MAX_INPUT_LEN {
        return Err(BlobError::Malformed);
    }
    let mut reader = Reader { rest: input };
    let value = reader.value(0)?;
    if reader.rest.is_empty() {
        Ok(value)
    } else {
        Err(BlobError::Malformed)
    }
}
