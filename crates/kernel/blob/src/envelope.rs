//! The `COSE_Encrypt0` message of a blob (RFC 9052 section 5.2, section 22.6).

use crate::cbor::{Value, by_label, decode};
use crate::key::A256GCM;
use crate::{BlobError, Cek};

const ALGORITHM: i128 = 1;
const CONTENT_TYPE: i128 = 3;
const KEY_ID: i128 = 4;
const IV: i128 = 5;
const OBJECT_NAMESPACE: i128 = -80_002;
const CONTENT_NAMESPACE: i128 = -80_001;

const PADDED_CBOR: &str = "application/x.bitwarden.cbor-padded";
/// The object namespace of a data envelope.
const DATA_ENVELOPE: i128 = 2;
/// The content namespace of a vault item.
const VAULT_ITEM: i128 = 1;

/// The length of an AES-GCM nonce.
const NONCE_LEN: usize = 12;

/// The parts of one envelope, borrowed from its bytes.
pub struct Envelope<'a> {
    protected: &'a [u8],
    nonce: &'a [u8],
    ciphertext: &'a [u8],
}

/// Read the untagged three-element array of `bytes`.
///
/// # Errors
///
/// [`BlobError::Malformed`].
pub fn parse_envelope(bytes: &[u8]) -> Result<Envelope<'_>, BlobError> {
    let Value::Array(parts) = decode(bytes)? else {
        return Err(BlobError::Malformed);
    };
    let [
        Value::Bytes(protected),
        Value::Map(unprotected),
        Value::Bytes(ciphertext),
    ] = parts.as_slice()
    else {
        return Err(BlobError::Malformed);
    };
    let nonce = by_label(unprotected, IV)?
        .and_then(Value::bytes)
        .filter(|nonce| nonce.len() == NONCE_LEN)
        .ok_or(BlobError::Malformed)?;
    Ok(Envelope {
        protected,
        nonce,
        ciphertext,
    })
}

impl<'a> Envelope<'a> {
    /// The 12-byte nonce.
    #[must_use]
    pub const fn nonce(&self) -> &'a [u8] {
        self.nonce
    }

    /// The ciphertext with its tag appended.
    #[must_use]
    pub const fn ciphertext(&self) -> &'a [u8] {
        self.ciphertext
    }

    /// The checks of the protected header, made before decrypting: the key id is the key's, a
    /// namespace that is there is the expected one (a missing one is accepted, as the `SDK`
    /// does), the content type is padded CBOR and the algorithm is the key's.
    ///
    /// # Errors
    ///
    /// [`BlobError::KeyId`], [`BlobError::Namespace`], [`BlobError::ContentType`],
    /// [`BlobError::Algorithm`] or [`BlobError::Malformed`].
    pub fn check(&self, key: &Cek<'_>) -> Result<(), BlobError> {
        let Value::Map(header) = decode(self.protected)? else {
            return Err(BlobError::Malformed);
        };
        if by_label(&header, KEY_ID)?.and_then(Value::bytes) != Some(key.id) {
            return Err(BlobError::KeyId);
        }
        for (label, expected) in [
            (OBJECT_NAMESPACE, DATA_ENVELOPE),
            (CONTENT_NAMESPACE, VAULT_ITEM),
        ] {
            if by_label(&header, label)?.is_some_and(|value| value.int() != Some(expected)) {
                return Err(BlobError::Namespace);
            }
        }
        if by_label(&header, CONTENT_TYPE)?.and_then(Value::text) != Some(PADDED_CBOR) {
            return Err(BlobError::ContentType);
        }
        if by_label(&header, ALGORITHM)?.and_then(Value::int) != Some(A256GCM) {
            return Err(BlobError::Algorithm);
        }
        Ok(())
    }

    /// The associated data: the `Enc_structure` `["Encrypt0", protected, h'']` of RFC 9052
    /// section 5.3, with the protected bytes exactly as received.
    #[must_use]
    pub fn associated_data(&self) -> Vec<u8> {
        const CONTEXT: &[u8] = b"Encrypt0";
        let mut out = Vec::with_capacity(self.protected.len() + CONTEXT.len() + 16);
        // An array of three.
        out.push(0x83);
        push(&mut out, 3, CONTEXT);
        push(&mut out, 2, self.protected);
        push(&mut out, 2, &[]);
        out
    }
}

/// One string of major type `major`, with the shortest head.
fn push(out: &mut Vec<u8>, major: u8, bytes: &[u8]) {
    let major = major << 5;
    // A length past `u64` cannot exist; the largest is the safe answer.
    // arch-lint: allow(no-silent-result-drop)
    let length = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
    let wide = length.to_be_bytes();
    let (info, tail): (u8, &[u8]) = match length {
        0..=23 => (wide[7], &[]),
        24..=0xff => (24, &wide[7..]),
        0x100..=0xffff => (25, &wide[6..]),
        0x1_0000..=0xffff_ffff => (26, &wide[4..]),
        _ => (27, &wide),
    };
    out.push(major | info);
    out.extend_from_slice(tail);
    out.extend_from_slice(bytes);
}
