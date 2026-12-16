//! Dynamic truncation (RFC 4226 section 5.3) and the formatting of a code.

use zeroize::{ZeroizeOnDrop, Zeroizing};

use crate::parse::Output;

const STEAM_ALPHABET: &[u8; 26] = b"23456789BCDFGHJKMNPQRTVWXY";
const STEAM_LENGTH: usize = 5;

/// A one-time code. It zeroizes on drop and implements no `Clone`, `Debug` or `Display`.
pub struct Code(Zeroizing<String>);

impl Code {
    /// The code text.
    #[must_use]
    pub fn expose_str(&self) -> &str {
        &self.0
    }
}

impl ZeroizeOnDrop for Code {}

/// The 31 bit value of the dynamic truncation, or `None` for a digest too short to truncate.
fn truncate(digest: &[u8]) -> Option<u32> {
    let offset = usize::from(*digest.last()? & 0x0f);
    let word = digest.get(offset..offset + 4)?;
    Some(u32::from_be_bytes([
        word[0] & 0x7f,
        word[1],
        word[2],
        word[3],
    ]))
}

/// The code of an HMAC digest the caller computed over [`crate::TotpSecret::message`]. Digits keep
/// their leading zeros. `None` only for a digest shorter than 20 bytes, which no supported
/// algorithm produces.
#[must_use]
pub fn format_code(digest: &[u8], output: Output) -> Option<Code> {
    let mut value = truncate(digest)?;
    match output {
        Output::Digits(digits) => {
            // The capacity is final, so nothing is reallocated and no copy is left behind.
            let mut text = Zeroizing::new(String::with_capacity(usize::from(digits)));
            for _ in 0..digits {
                text.insert(0, char::from_digit(value % 10, 10)?);
                value /= 10;
            }
            Some(Code(text))
        }
        Output::Steam => {
            let mut text = Zeroizing::new(String::with_capacity(STEAM_LENGTH));
            for _ in 0..STEAM_LENGTH {
                let Ok(index) = usize::try_from(value % 26) else {
                    return None;
                };
                text.push(char::from(*STEAM_ALPHABET.get(index)?));
                value /= 26;
            }
            Some(Code(text))
        }
    }
}
