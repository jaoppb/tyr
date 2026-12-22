//! Reading a stored cipher: the port to the adapter that knows its JSON, and the derivation of the
//! read view from the raw objects (`local-state.md` section 3, `bitwarden-contracts.md` sections
//! 9.1 and 22.4).
//!
//! Vault never looks inside a [`RawCipher`]; [`CipherReader`] does, and says what the cipher is.

use thiserror::Error;
use tyr_vault_domain::{LoginItem, RawCipher};

/// What a stored cipher is to the read commands.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CipherRead {
    /// Not a personal login item: another type, an organization cipher, or a trashed cipher that
    /// cannot be read. Not examined further and not counted.
    Skipped,
    /// A cipher stored as one encrypted blob (section 22.4): kept, left out, counted on its own.
    Blob,
    /// A personal, untrashed login item that cannot be held: counted as dropped.
    Dropped,
    /// A personal, untrashed login item with a known field of the wrong JSON type.
    NotUnderstood,
    /// A personal, untrashed login item.
    Login(LoginItem),
    /// A personal, trashed login item.
    Trashed(LoginItem),
}

/// The adapter that reads the JSON of a stored cipher.
pub trait CipherReader {
    /// What `cipher` is, by the skip and drop rules of `bitwarden-contracts.md` section 9.1.
    fn read(&self, cipher: &RawCipher) -> CipherRead;
}

/// A cipher has a known field of the wrong JSON type: the sync fails.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[error("a cipher has a field of an unexpected type")]
pub struct NotUnderstood;

/// The read view of a set of stored ciphers and what was left out of it.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Derived {
    /// The personal, untrashed login items.
    pub items: Vec<LoginItem>,
    /// The personal, trashed login items.
    pub trashed: Vec<LoginItem>,
    /// Untrashed login items that could not be held.
    pub dropped: u32,
    /// Ciphers stored as one encrypted blob.
    pub blobs: u32,
}

impl Derived {
    /// Take one read cipher into the view. `NotUnderstood` is counted as dropped here: the
    /// strict derivation never gets this far with one.
    fn add(&mut self, read: CipherRead) {
        match read {
            CipherRead::Skipped => {}
            CipherRead::Blob => self.blobs = self.blobs.saturating_add(1),
            CipherRead::Dropped | CipherRead::NotUnderstood => {
                self.dropped = self.dropped.saturating_add(1);
            }
            CipherRead::Login(item) => self.items.push(item),
            CipherRead::Trashed(item) => self.trashed.push(item),
        }
    }
}

/// The read view of `ciphers` at sync time: a cipher with a field of the wrong type is an error.
///
/// # Errors
///
/// [`NotUnderstood`].
pub fn derive_strict(
    ciphers: &[RawCipher],
    reader: &impl CipherReader,
) -> Result<Derived, NotUnderstood> {
    let mut derived = Derived::default();
    for cipher in ciphers {
        match reader.read(cipher) {
            CipherRead::NotUnderstood => return Err(NotUnderstood),
            read => derived.add(read),
        }
    }
    Ok(derived)
}

/// The read view of `ciphers` on a read command: what cannot be held is left out, silently, as
/// the dropped entries have always been.
#[must_use]
pub fn derive_lenient(ciphers: &[RawCipher], reader: &impl CipherReader) -> Derived {
    let mut derived = Derived::default();
    for cipher in ciphers {
        derived.add(reader.read(cipher));
    }
    derived
}
