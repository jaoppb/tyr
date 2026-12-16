//! The decrypted bytes of one field.

use zeroize::{ZeroizeOnDrop, Zeroizing};

/// The decrypted bytes of one field, zeroized on drop (`TM-MEM-8`, `TM-MEM-12`).
///
/// There is no `Clone`, `Debug`, `Display` or serialization: the bytes are read only through
/// [`Plaintext::expose_bytes`] and [`Plaintext::as_utf8`].
pub struct Plaintext(Zeroizing<Vec<u8>>);

impl Plaintext {
    /// Take ownership of `bytes`.
    #[must_use]
    pub fn new(bytes: Vec<u8>) -> Self {
        Self(Zeroizing::new(bytes))
    }

    /// The bytes.
    #[must_use]
    pub fn expose_bytes(&self) -> &[u8] {
        &self.0
    }

    /// The bytes as text, or `None` when they are not valid UTF-8.
    #[must_use]
    pub fn as_utf8(&self) -> Option<&str> {
        // Not UTF-8 is an answer here (`None`), not an error to report.
        // arch-lint: allow(no-silent-result-drop)
        core::str::from_utf8(&self.0).ok()
    }
}

impl ZeroizeOnDrop for Plaintext {}
