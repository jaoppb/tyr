//! Cipherstring type 2: parse, validate and serialize (`bitwarden-contracts.md` section 11).
//!
//! Pure: no I/O, no cryptography. A [`CipherString`] only carries the three authenticated parts;
//! checking the MAC and decrypting belong to `tyr-crypto`. Every part of a cipherstring is
//! SECRET (`TM-LEAK-1`): nothing here prints or echoes an input.

use core::fmt;
use core::str::FromStr;

use base64ct::{Base64, Encoding};
use thiserror::Error;

/// Length of the IV of a type 2 cipherstring.
pub const IV_LEN: usize = 16;
/// Length of the MAC of a type 2 cipherstring.
pub const MAC_LEN: usize = 32;
/// Block length of AES, the unit of the ciphertext length.
pub const BLOCK_LEN: usize = 16;

/// The one cipherstring type `tyr` accepts: AES-256-CBC with HMAC-SHA256.
const TYPE_AES_CBC_HMAC: u32 = 2;

/// Well-known types that `tyr` does not accept: unauthenticated (0), RSA forms (3 to 6) and COSE
/// (7). Type 1 is not here: the vectors classify it as unknown.
const UNSUPPORTED_TYPES: [u32; 6] = [0, 3, 4, 5, 6, 7];

/// A cipherstring was refused. The message never carries the input.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum ParseError {
    /// A well-known type that `tyr` does not accept (unauthenticated or not type 2).
    #[error("unsupported cipherstring type")]
    UnsupportedType,
    /// A type number `tyr` does not know.
    #[error("unknown cipherstring type")]
    UnknownType,
    /// The structure, a base64 part or a part length is invalid.
    #[error("malformed cipherstring")]
    Malformed,
}

impl ParseError {
    /// The rejection class shared with `vectors.json`.
    #[must_use]
    pub const fn class(self) -> &'static str {
        match self {
            Self::UnsupportedType => "unsupported_type",
            Self::UnknownType => "unknown_type",
            Self::Malformed => "malformed",
        }
    }
}

/// A parsed type 2 cipherstring: IV, ciphertext and MAC.
///
/// The parts are SECRET (`TM-LEAK-1`), so `Debug` shows only the type and the ciphertext length,
/// and there is no `Display` and no serde implementation.
#[derive(Clone, PartialEq, Eq)]
pub struct CipherString {
    iv: [u8; IV_LEN],
    ciphertext: Vec<u8>,
    mac: [u8; MAC_LEN],
}

impl CipherString {
    /// Build a cipherstring from its three parts, as the encryption of `tyr-crypto` produces
    /// them. A ciphertext that is empty or not a multiple of 16 bytes is refused, as when
    /// parsing.
    ///
    /// # Errors
    /// [`ParseError::Malformed`] for such a ciphertext.
    pub fn from_parts(
        iv: [u8; IV_LEN],
        ciphertext: Vec<u8>,
        mac: [u8; MAC_LEN],
    ) -> Result<Self, ParseError> {
        if ciphertext.is_empty() || !ciphertext.len().is_multiple_of(BLOCK_LEN) {
            return Err(ParseError::Malformed);
        }
        Ok(Self {
            iv,
            ciphertext,
            mac,
        })
    }

    /// The 16-byte initialisation vector.
    #[must_use]
    pub const fn iv(&self) -> &[u8; IV_LEN] {
        &self.iv
    }

    /// The ciphertext: a non-zero multiple of 16 bytes, PKCS#7 padded.
    #[must_use]
    pub fn ciphertext(&self) -> &[u8] {
        &self.ciphertext
    }

    /// The 32-byte MAC over the IV followed by the ciphertext.
    #[must_use]
    pub const fn mac(&self) -> &[u8; MAC_LEN] {
        &self.mac
    }

    /// The wire form: `2.<iv>|<ciphertext>|<mac>`, standard base64 with padding.
    #[must_use]
    pub fn to_wire(&self) -> String {
        format!(
            "{TYPE_AES_CBC_HMAC}.{}|{}|{}",
            Base64::encode_string(&self.iv),
            Base64::encode_string(&self.ciphertext),
            Base64::encode_string(&self.mac),
        )
    }
}

impl fmt::Debug for CipherString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CipherString")
            .field("type", &TYPE_AES_CBC_HMAC)
            .field("ciphertext_len", &self.ciphertext.len())
            .finish_non_exhaustive()
    }
}

impl FromStr for CipherString {
    type Err = ParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let (type_text, body) = s.split_once('.').ok_or(ParseError::Malformed)?;
        classify_type(type_text)?;
        parse_body(body)
    }
}

/// Classify the type before the body is looked at: only type 2 returns `Ok`.
fn classify_type(text: &str) -> Result<(), ParseError> {
    let canonical = !text.is_empty()
        && text.bytes().all(|b| b.is_ascii_digit())
        && (text == "0" || !text.starts_with('0'));
    if !canonical {
        return Err(ParseError::Malformed);
    }
    // A number too large for the integer type is an unknown type, not a malformed one.
    let Ok(number) = text.parse::<u32>() else {
        return Err(ParseError::UnknownType);
    };
    if number == TYPE_AES_CBC_HMAC {
        Ok(())
    } else if UNSUPPORTED_TYPES.contains(&number) {
        Err(ParseError::UnsupportedType)
    } else {
        Err(ParseError::UnknownType)
    }
}

fn parse_body(body: &str) -> Result<CipherString, ParseError> {
    let mut parts = body.split('|');
    let (Some(iv), Some(ciphertext), Some(mac), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(ParseError::Malformed);
    };
    let iv: [u8; IV_LEN] = decode(iv)?.try_into().map_err(|_| ParseError::Malformed)?;
    let ciphertext = decode(ciphertext)?;
    if ciphertext.is_empty() || ciphertext.len() % BLOCK_LEN != 0 {
        return Err(ParseError::Malformed);
    }
    let mac: [u8; MAC_LEN] = decode(mac)?.try_into().map_err(|_| ParseError::Malformed)?;
    Ok(CipherString {
        iv,
        ciphertext,
        mac,
    })
}

/// Strict standard base64 with padding: no whitespace, no URL-safe alphabet.
fn decode(part: &str) -> Result<Vec<u8>, ParseError> {
    Base64::decode_vec(part).map_err(|_| ParseError::Malformed)
}
