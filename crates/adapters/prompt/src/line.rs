//! Turning a line of bytes into the values of the prompt port.

use tyr_identity::PromptError;
use tyr_identity_domain::{MasterPassword, TotpCode};
use tyr_vault::ItemSecretError;
use tyr_vault_domain::Plaintext;
use zeroize::{Zeroize, Zeroizing};

use crate::MAX_LINE;

/// A line under construction: a buffer of fixed capacity that is wiped on drop.
pub struct Line(Zeroizing<Vec<u8>>);

impl Line {
    pub fn new() -> Self {
        Self(Zeroizing::new(Vec::with_capacity(MAX_LINE)))
    }

    /// Append a byte; a line that would pass [`MAX_LINE`] is too long.
    pub fn push(&mut self, byte: u8) -> Result<(), PromptError> {
        if self.0.len() == MAX_LINE {
            return Err(PromptError::TooLong);
        }
        self.0.push(byte);
        Ok(())
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Drop a trailing carriage return, as of a `\r\n` line ending.
    pub fn strip_carriage_return(&mut self) {
        if self.0.last() == Some(&b'\r') {
            if let Some(last) = self.0.last_mut() {
                last.zeroize();
            }
            self.0.pop();
        }
    }

    /// The password, taken as typed.
    pub fn into_password(mut self) -> MasterPassword {
        MasterPassword::new(std::mem::take(&mut *self.0))
    }

    /// The value as given: an item's password, TOTP secret or notes. The CLI trims and checks.
    pub fn into_plaintext(mut self) -> Plaintext {
        Plaintext::new(std::mem::take(&mut *self.0))
    }

    /// The code, trimmed of ASCII white space.
    pub fn into_code(mut self) -> Result<TotpCode, PromptError> {
        let bytes = std::mem::take(&mut *self.0);
        let (start, end) = bytes
            .iter()
            .position(|byte| !byte.is_ascii_whitespace())
            .zip(bytes.iter().rposition(|byte| !byte.is_ascii_whitespace()))
            .map_or((0, 0), |(first, last)| (first, last + 1));
        let mut bytes = Zeroizing::new(bytes);
        bytes.copy_within(start..end, 0);
        bytes.truncate(end - start);
        // Wipe what the shift left behind the new end.
        let kept = bytes.len();
        let capacity = bytes.capacity();
        bytes.resize(capacity, 0);
        bytes.truncate(kept);
        let text = String::from_utf8(std::mem::take(&mut *bytes)).map_err(|error| {
            Zeroizing::new(error.into_bytes());
            PromptError::Failed
        })?;
        Ok(TotpCode::new(text))
    }

    /// The email, as text. PRIVATE, not secret, but the buffer is wiped all the same.
    pub fn into_email(self) -> Result<String, PromptError> {
        String::from_utf8(self.0.to_vec()).map_err(|_| PromptError::Failed)
    }
}

/// The error of the credential port as the error of the item-secret port.
pub const fn item_secret_error(error: PromptError) -> ItemSecretError {
    match error {
        PromptError::Unavailable => ItemSecretError::Unavailable,
        PromptError::Cancelled => ItemSecretError::Cancelled,
        PromptError::TooLong => ItemSecretError::TooLong,
        PromptError::Failed => ItemSecretError::Failed,
        PromptError::PinentryUnsafe => ItemSecretError::PinentryUnsafe,
        PromptError::PinentryFailed => ItemSecretError::PinentryFailed,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn line(text: &[u8]) -> Line {
        let mut line = Line::new();
        for byte in text {
            line.push(*byte).unwrap();
        }
        line
    }

    #[test]
    fn the_limit_is_exact() {
        let mut full = Line::new();
        for _ in 0..MAX_LINE {
            full.push(b'x').unwrap();
        }
        assert_eq!(full.push(b'x'), Err(PromptError::TooLong));
    }

    #[test]
    fn the_buffer_never_reallocates() {
        let mut line = Line::new();
        let before = line.0.as_ptr();
        for _ in 0..MAX_LINE {
            line.push(b'x').unwrap();
        }
        assert_eq!(before, line.0.as_ptr());
    }

    #[test]
    fn a_code_is_trimmed_and_a_password_is_not() {
        assert_eq!(
            line(b" \t123 456 \r").into_code().unwrap().expose_str(),
            "123 456"
        );
        assert_eq!(line(b"").into_code().unwrap().expose_str(), "");
        assert_eq!(line(b"  ").into_code().unwrap().expose_str(), "");
        assert_eq!(line(b" pa ss ").into_password().expose_bytes(), b" pa ss ");
    }

    #[test]
    fn invalid_text_is_a_failure() {
        assert_eq!(
            line(&[0xff, 0xfe]).into_code().unwrap_err(),
            PromptError::Failed
        );
        assert_eq!(line(&[0xff]).into_email().unwrap_err(), PromptError::Failed);
    }

    #[test]
    fn a_carriage_return_is_stripped_once() {
        let mut one = line(b"ab\r");
        one.strip_carriage_return();
        assert_eq!(one.into_password().expose_bytes(), b"ab");
        let mut two = line(b"ab\r\r");
        two.strip_carriage_return();
        assert_eq!(two.into_password().expose_bytes(), b"ab\r");
    }
}
