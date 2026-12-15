//! Secret output types. They zeroize on drop and implement no `Clone`, `Debug` or `Display`.

use zeroize::{ZeroizeOnDrop, Zeroizing};

/// A secret string, such as the base64 master password hash.
pub struct SecretString(Zeroizing<String>);

impl SecretString {
    pub(super) const fn new(value: Zeroizing<String>) -> Self {
        Self(value)
    }

    /// The secret text. The borrow keeps the value alive; copy it only where needed.
    #[must_use]
    pub fn expose_str(&self) -> &str {
        &self.0
    }
}

impl ZeroizeOnDrop for SecretString {}

/// The decrypted bytes of a field. Raw bytes: the kernel does not check UTF-8.
pub struct Plaintext(Zeroizing<Vec<u8>>);

impl Plaintext {
    pub(super) const fn new(value: Zeroizing<Vec<u8>>) -> Self {
        Self(value)
    }

    /// The decrypted bytes.
    #[must_use]
    pub fn expose_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl ZeroizeOnDrop for Plaintext {}
