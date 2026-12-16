//! Parsing the decrypted text of an item's TOTP field (`bitwarden-contracts.md` section 18.2).

use core::num::NonZeroU32;

use zeroize::{ZeroizeOnDrop, Zeroizing};

use crate::{base32, percent};

const OTPAUTH: &str = "otpauth://";
const STEAM: &str = "steam://";
const DEFAULT_PERIOD: u32 = 30;
const MAX_PERIOD: u32 = 86_400;

/// The text is not one of the supported forms. Carries no data: the secret is not echoed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NotSupported;

/// The hash behind the HMAC.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Algorithm {
    /// HMAC-SHA-1.
    Sha1,
    /// HMAC-SHA-256.
    Sha256,
    /// HMAC-SHA-512.
    Sha512,
}

/// What the truncated value becomes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Output {
    /// Decimal digits (6 to 8), zero padded on the left.
    Digits(u8),
    /// Five characters of the Steam alphabet.
    Steam,
}

/// A parsed TOTP secret. The key zeroizes on drop; the type implements no `Clone`, `Debug` or
/// `Display` (`TM-MEM-8`).
pub struct TotpSecret {
    key: Zeroizing<Vec<u8>>,
    algorithm: Algorithm,
    output: Output,
    period: NonZeroU32,
}

impl ZeroizeOnDrop for TotpSecret {}

impl TotpSecret {
    /// The HMAC key, for the caller that computes the digest.
    #[must_use]
    pub fn key(&self) -> &[u8] {
        &self.key
    }

    /// The hash of the HMAC.
    #[must_use]
    pub const fn algorithm(&self) -> Algorithm {
        self.algorithm
    }

    /// How the code is written.
    #[must_use]
    pub const fn output(&self) -> Output {
        self.output
    }

    /// The step in seconds, 1 to 86400.
    #[must_use]
    pub const fn period(&self) -> u32 {
        self.period.get()
    }

    /// The counter `floor(unix_secs / period)` (RFC 6238 section 4.2).
    #[must_use]
    pub fn counter(&self, unix_secs: u64) -> u64 {
        unix_secs / u64::from(self.period.get())
    }

    /// The message the HMAC authenticates: the counter as 8 bytes big-endian (RFC 4226 section 5.1).
    #[must_use]
    pub fn message(&self, unix_secs: u64) -> [u8; 8] {
        self.counter(unix_secs).to_be_bytes()
    }

    /// Seconds until the code changes: from `period` down to 1, never 0.
    #[must_use]
    pub fn remaining_secs(&self, unix_secs: u64) -> u32 {
        let period = u64::from(self.period.get());
        // The remainder is below `period`, so the difference is in 1..=period and fits a `u32`.
        let Ok(remaining) = u32::try_from(period - unix_secs % period) else {
            return self.period.get();
        };
        remaining
    }
}

/// Parse the decrypted bytes of a TOTP field. ASCII white space at both ends is trimmed first.
///
/// # Errors
///
/// [`NotSupported`] for text that is not UTF-8 or not one of the three forms of section 18.2.
pub fn parse(text: &[u8]) -> Result<TotpSecret, NotSupported> {
    let text = core::str::from_utf8(text.trim_ascii()).map_err(|_| NotSupported)?;
    if let Some(rest) = strip_prefix_ci(text, OTPAUTH) {
        parse_otpauth(rest)
    } else if let Some(rest) = strip_prefix_ci(text, STEAM) {
        Ok(TotpSecret {
            key: base32::decode(rest.as_bytes()).ok_or(NotSupported)?,
            algorithm: Algorithm::Sha1,
            output: Output::Steam,
            period: period_of(DEFAULT_PERIOD),
        })
    } else if text.contains("://") {
        Err(NotSupported)
    } else {
        Ok(TotpSecret {
            key: base32::decode(text.as_bytes()).ok_or(NotSupported)?,
            algorithm: Algorithm::Sha1,
            output: Output::Digits(6),
            period: period_of(DEFAULT_PERIOD),
        })
    }
}

const fn period_of(seconds: u32) -> NonZeroU32 {
    match NonZeroU32::new(seconds) {
        Some(period) => period,
        None => NonZeroU32::MIN,
    }
}

fn strip_prefix_ci<'a>(text: &'a str, prefix: &str) -> Option<&'a str> {
    let head = text.get(..prefix.len())?;
    head.eq_ignore_ascii_case(prefix)
        .then(|| &text[prefix.len()..])
}

/// A decimal number: ASCII digits only (no sign, no space), at most 9 of them.
fn decimal(text: &[u8]) -> Option<u32> {
    if text.is_empty() || text.len() > 9 || !text.iter().all(u8::is_ascii_digit) {
        return None;
    }
    text.iter()
        .try_fold(0_u32, |acc, digit| Some(acc * 10 + u32::from(digit - b'0')))
}

fn parse_otpauth(rest: &str) -> Result<TotpSecret, NotSupported> {
    let (path, query) = rest.split_once('?').ok_or(NotSupported)?;
    let Some((kind, _label)) = path.split_once('/') else {
        return Err(NotSupported);
    };
    if !kind.eq_ignore_ascii_case("totp") {
        return Err(NotSupported);
    }

    let mut secret = None;
    let mut algorithm = None;
    let mut digits = None;
    let mut period = None;
    for pair in query.split('&').filter(|pair| !pair.is_empty()) {
        let (name, value) = pair
            .split_once('=')
            .map_or((pair, ""), |(name, value)| (name, value));
        let slot = if name.eq_ignore_ascii_case("secret") {
            &mut secret
        } else if name.eq_ignore_ascii_case("algorithm") {
            &mut algorithm
        } else if name.eq_ignore_ascii_case("digits") {
            &mut digits
        } else if name.eq_ignore_ascii_case("period") {
            &mut period
        } else {
            continue;
        };
        if value.is_empty() || slot.is_some() {
            return Err(NotSupported);
        }
        *slot = Some(percent::decode(value.as_bytes()).ok_or(NotSupported)?);
    }

    let key = base32::decode(secret.ok_or(NotSupported)?.as_slice()).ok_or(NotSupported)?;
    let algorithm = match algorithm {
        None => Algorithm::Sha1,
        Some(name) if name.eq_ignore_ascii_case(b"SHA1") => Algorithm::Sha1,
        Some(name) if name.eq_ignore_ascii_case(b"SHA256") => Algorithm::Sha256,
        Some(name) if name.eq_ignore_ascii_case(b"SHA512") => Algorithm::Sha512,
        Some(_) => return Err(NotSupported),
    };
    let digits = match digits {
        None => 6,
        Some(text) => match u8::try_from(decimal(&text).ok_or(NotSupported)?) {
            Ok(digits) if (6..=8).contains(&digits) => digits,
            _ => return Err(NotSupported),
        },
    };
    let period = match period {
        None => DEFAULT_PERIOD,
        Some(text) => decimal(&text)
            .filter(|period| (1..=MAX_PERIOD).contains(period))
            .ok_or(NotSupported)?,
    };
    Ok(TotpSecret {
        key,
        algorithm,
        output: Output::Digits(digits),
        period: period_of(period),
    })
}
