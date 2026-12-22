//! Secret payload types of the wire: they zeroize on drop and implement no `Clone`, `Debug`,
//! `Display`, `PartialEq` or serde trait (`TM-MEM-8`).

use zeroize::{ZeroizeOnDrop, Zeroizing};

/// Secret bytes: a master password or a decrypted value.
pub struct SecretBytes(Zeroizing<Vec<u8>>);

impl SecretBytes {
    /// Take ownership of `bytes`.
    #[must_use]
    pub fn new(bytes: Vec<u8>) -> Self {
        Self(Zeroizing::new(bytes))
    }

    /// Take ownership of bytes that already zeroize, with no copy.
    #[must_use]
    pub const fn from_zeroizing(bytes: Zeroizing<Vec<u8>>) -> Self {
        Self(bytes)
    }

    /// The bytes. The borrow keeps the value alive; copy it only where needed.
    #[must_use]
    pub fn expose_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl ZeroizeOnDrop for SecretBytes {}

/// A secret string: the master password hash.
pub struct SecretText(Zeroizing<String>);

impl SecretText {
    /// Take ownership of `text`.
    #[must_use]
    pub fn new(text: String) -> Self {
        Self(Zeroizing::new(text))
    }

    /// The text. The borrow keeps the value alive; copy it only where needed.
    #[must_use]
    pub fn expose_str(&self) -> &str {
        &self.0
    }
}

impl ZeroizeOnDrop for SecretText {}
