//! The content-encryption key: a padded CBOR `COSE_Key` (RFC 9052 section 7, section 22.6).

use crate::cbor::{Value, by_label, decode};
use crate::{BlobError, unpad};

const KEY_TYPE: i128 = 1;
const KEY_ID: i128 = 2;
const ALGORITHM: i128 = 3;
const KEY_OPERATIONS: i128 = 4;
const KEY_BYTES: i128 = -1;

const SYMMETRIC: i128 = 4;
/// COSE algorithm 3: AES-256-GCM, the only one `tyr` opens.
pub const A256GCM: i128 = 3;

/// A padded COSE key is longer than a legacy 64-byte key.
const LEGACY_KEY_LEN: usize = 64;
const KEY_LEN: usize = 32;
const KEY_ID_LEN: usize = 16;

/// The content-encryption key of one blob. It borrows the unwrapped bytes, which the caller
/// zeroizes, and has no `Debug`.
pub struct Cek<'a> {
    pub(crate) id: &'a [u8],
    key: &'a [u8],
}

impl<'a> Cek<'a> {
    /// The 32 AES-256-GCM key bytes.
    #[must_use]
    pub const fn bytes(&self) -> &'a [u8] {
        self.key
    }

    /// The 16-byte key id.
    #[must_use]
    pub const fn id(&self) -> &'a [u8] {
        self.id
    }
}

/// Read the plaintext of a `wrapped_cek`.
///
/// # Errors
///
/// [`BlobError::Malformed`] for anything that is not the padded COSE key of section 22.6 and
/// [`BlobError::Algorithm`] for a key of another algorithm.
pub fn parse_cek(padded: &[u8]) -> Result<Cek<'_>, BlobError> {
    if padded.len() <= LEGACY_KEY_LEN {
        return Err(BlobError::Malformed);
    }
    let Value::Map(map) = decode(unpad(padded)?)? else {
        return Err(BlobError::Malformed);
    };
    let int = |label| Ok::<_, BlobError>(by_label(&map, label)?.and_then(Value::int));
    let bytes = |label| Ok::<_, BlobError>(by_label(&map, label)?.and_then(Value::bytes));
    if int(KEY_TYPE)? != Some(SYMMETRIC) {
        return Err(BlobError::Malformed);
    }
    if int(ALGORITHM)? != Some(A256GCM) {
        return Err(BlobError::Algorithm);
    }
    match by_label(&map, KEY_OPERATIONS)? {
        None => {}
        Some(Value::Array(operations))
            if operations.iter().all(|op| matches!(op.int(), Some(3..=6))) => {}
        Some(_) => return Err(BlobError::Malformed),
    }
    let id = bytes(KEY_ID)?.filter(|id| id.len() == KEY_ID_LEN);
    let key = bytes(KEY_BYTES)?.filter(|key| key.len() == KEY_LEN);
    match (id, key) {
        (Some(id), Some(key)) => Ok(Cek { id, key }),
        _ => Err(BlobError::Malformed),
    }
}
