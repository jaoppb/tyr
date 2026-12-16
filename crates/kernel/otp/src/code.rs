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
    let mut text = Zeroizing::new(Vec::with_capacity(8));
    match output {
        Output::Digits(digits) => {
            for _ in 0..digits {
                text.push(b'0' + u8::try_from(value % 10).ok()?);
                value /= 10;
            }
        }
        Output::Steam => {
            for _ in 0..STEAM_LENGTH {
                text.push(STEAM_ALPHABET[usize::try_from(value % 26).ok()?]);
                value /= 26;
            }
        }
    }
    if matches!(output, Output::Digits(_)) {
        text.reverse();
    }
    let text = Zeroizing::new(String::from_utf8(text.to_vec()).ok()?);
    Some(Code(text))
}
