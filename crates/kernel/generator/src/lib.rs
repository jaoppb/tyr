//! The password and passphrase generator (`cli-surface.md` section 3.17).
//!
//! Pure: no I/O, no `tyr-*` dependency. The random bytes come from a [`ByteSource`] the caller
//! supplies, and every choice is made by rejection sampling, never by a modulo of a byte, so no
//! character, word or position is likelier than another. The value is SECRET: it is returned in
//! a buffer that is wiped on drop (`TM-MEM-12`) and no error carries any of it.

mod select;
mod wordlist;

pub use wordlist::words;

use thiserror::Error;
use zeroize::Zeroizing;

use select::below;

/// The most characters a password may have.
pub const MAX_LENGTH: usize = 128;
/// The fewest and the most words a passphrase may have.
pub const WORDS_RANGE: std::ops::RangeInclusive<usize> = 3..=20;
/// The default password length.
pub const DEFAULT_LENGTH: usize = 20;
/// The default passphrase word count.
pub const DEFAULT_WORDS: usize = 6;

const LOWERCASE: &[u8] = b"abcdefghijklmnopqrstuvwxyz";
const UPPERCASE: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ";
const DIGITS: &[u8] = b"0123456789";
const SYMBOLS: &[u8] = b"!@#$%^&*";

/// The random source failed, or gave no more bytes. A unit error: it carries nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[error("the random source failed")]
pub struct SourceFailed;

/// An open-ended supply of random bytes. Rejection sampling cannot know how many it needs.
pub trait ByteSource {
    /// Fill `buffer` completely with random bytes.
    ///
    /// # Errors
    /// [`SourceFailed`] when it cannot; the buffer then holds nothing usable.
    fn fill(&mut self, buffer: &mut [u8]) -> Result<(), SourceFailed>;
}

/// Why no value was generated. None of them carries any part of a value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum GeneratorError {
    /// Every character class is off.
    #[error("at least one character class must be enabled")]
    NoClass,
    /// The length is below the number of enabled classes (or zero).
    #[error("the length is below the number of enabled classes")]
    TooShort,
    /// The length or the word count is outside its range.
    #[error("a value is out of its range")]
    OutOfRange,
    /// The random source failed; no partial value is returned.
    #[error("the random source failed")]
    Source(#[from] SourceFailed),
}

/// What a password is made of.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(clippy::struct_excessive_bools)] // one switch per character class
pub struct PasswordOptions {
    /// The number of characters, at most [`MAX_LENGTH`].
    pub length: usize,
    /// Lower-case letters.
    pub lowercase: bool,
    /// Upper-case letters.
    pub uppercase: bool,
    /// Digits.
    pub digits: bool,
    /// The symbols `!@#$%^&*`.
    pub symbols: bool,
}

impl Default for PasswordOptions {
    fn default() -> Self {
        Self {
            length: DEFAULT_LENGTH,
            lowercase: true,
            uppercase: true,
            digits: true,
            symbols: true,
        }
    }
}

/// What a passphrase is made of.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PassphraseOptions {
    /// The number of words, in [`WORDS_RANGE`].
    pub words: usize,
    /// Put between the words; may be empty.
    pub separator: String,
    /// Upper-case the first letter of each word.
    pub capitalize: bool,
    /// Append one random digit to one randomly chosen word.
    pub include_digit: bool,
}

impl Default for PassphraseOptions {
    fn default() -> Self {
        Self {
            words: DEFAULT_WORDS,
            separator: "-".to_owned(),
            capitalize: false,
            include_digit: false,
        }
    }
}

/// A generated value, wiped on drop.
pub type Secret = Zeroizing<String>;

fn into_secret(bytes: Zeroizing<Vec<u8>>) -> Secret {
    let mut bytes = bytes;
    // Only ASCII is ever pushed, so this cannot fail; the empty value is the harmless fallback.
    String::from_utf8(std::mem::take(&mut *bytes))
        .map_or_else(|_| Zeroizing::new(String::new()), Zeroizing::new)
}

/// Generate a password.
///
/// Every enabled class appears at least `min(3, floor(length / enabled classes))` times, at
/// random positions.
///
/// # Errors
/// [`GeneratorError::NoClass`], [`GeneratorError::TooShort`], [`GeneratorError::OutOfRange`] or
/// [`GeneratorError::Source`].
pub fn generate_password(
    options: &PasswordOptions,
    source: &mut impl ByteSource,
) -> Result<Secret, GeneratorError> {
    if options.length > MAX_LENGTH {
        return Err(GeneratorError::OutOfRange);
    }
    let classes: Vec<&[u8]> = [
        (options.lowercase, LOWERCASE),
        (options.uppercase, UPPERCASE),
        (options.digits, DIGITS),
        (options.symbols, SYMBOLS),
    ]
    .into_iter()
    .filter_map(|(on, set)| on.then_some(set))
    .collect();
    if classes.is_empty() {
        return Err(GeneratorError::NoClass);
    }
    let each = (options.length / classes.len()).min(3);
    if each == 0 {
        return Err(GeneratorError::TooShort);
    }
    let all: Zeroizing<Vec<u8>> = Zeroizing::new(classes.concat());
    let mut value: Zeroizing<Vec<u8>> = Zeroizing::new(Vec::with_capacity(options.length));
    for set in &classes {
        for _ in 0..each {
            value.push(pick(set, source)?);
        }
    }
    while value.len() < options.length {
        value.push(pick(&all, source)?);
    }
    for end in (1..value.len()).rev() {
        let other = below(source, end + 1)?;
        value.swap(end, other);
    }
    Ok(into_secret(value))
}

fn pick(set: &[u8], source: &mut impl ByteSource) -> Result<u8, SourceFailed> {
    let index = below(source, set.len())?;
    // `below` returns an index inside `set`.
    Ok(set[index])
}

/// Generate a passphrase of words of the EFF large list.
///
/// # Errors
/// [`GeneratorError::OutOfRange`] for a word count outside [`WORDS_RANGE`], or
/// [`GeneratorError::Source`].
pub fn generate_passphrase(
    options: &PassphraseOptions,
    source: &mut impl ByteSource,
) -> Result<Secret, GeneratorError> {
    if !WORDS_RANGE.contains(&options.words) {
        return Err(GeneratorError::OutOfRange);
    }
    let list = wordlist::words();
    let mut chosen: Vec<&'static str> = Vec::with_capacity(options.words);
    for _ in 0..options.words {
        let index = below(source, list.len())?;
        // `below` returns an index inside `list`.
        chosen.push(list[index]);
    }
    let digit_at = if options.include_digit {
        Some((below(source, options.words)?, pick(DIGITS, source)?))
    } else {
        None
    };
    let mut value: Zeroizing<Vec<u8>> = Zeroizing::new(Vec::with_capacity(
        options.words * 12 + options.separator.len() * options.words,
    ));
    for (position, word) in chosen.iter().enumerate() {
        if position > 0 {
            value.extend_from_slice(options.separator.as_bytes());
        }
        let start = value.len();
        value.extend_from_slice(word.as_bytes());
        if options.capitalize
            && let Some(first) = value.get_mut(start)
        {
            first.make_ascii_uppercase();
        }
        if let Some((at, digit)) = digit_at
            && at == position
        {
            value.push(digit);
        }
    }
    Ok(into_secret(value))
}
