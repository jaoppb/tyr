//! The checksums of stored URIs (`cli-surface.md` sections 3.19 and 3.21,
//! `bitwarden-contracts.md` section 21.15): which entries have none and get one, and which have
//! one that does not fit and are left as stored.

use tyr_cipherstring::CipherString;
use tyr_uri_checksum::{is_uri_checksum, uri_checksum};
use tyr_vault_domain::Plaintext;

use crate::{DecryptError, DecryptGroup, Decryptor};

/// The checksum a stored URI entry holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StoredChecksum {
    /// None: absent, `null` or empty.
    Missing,
    /// A cipherstring.
    Present(CipherString),
    /// Something that is not a cipherstring.
    Unreadable,
}

/// One entry of the stored `login.uris` that has a URI, as the adapter reads it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredUri {
    /// Its position in `login.uris`.
    pub at: usize,
    /// The URI, `None` when it is not a cipherstring.
    pub uri: Option<CipherString>,
    /// Its checksum.
    pub checksum: StoredChecksum,
}

/// What the stored URIs of one item need.
#[derive(Default)]
pub struct Audit {
    /// The entries with no checksum, each with the plaintext of the one it gets.
    pub missing: Vec<(usize, Plaintext)>,
    /// The entries left as stored: a checksum that is wrong, or a value that cannot be read.
    pub unverified: usize,
}

/// The checksum of `uri` as a value to encrypt.
pub fn checksum_plaintext(uri: &Plaintext) -> Plaintext {
    Plaintext::new(uri_checksum(uri.expose_bytes()).as_bytes().to_vec())
}

/// Decrypt the URIs of `stored`, and the checksums they have, and sort them.
pub fn audit(
    item_key: Option<&CipherString>,
    stored: &[StoredUri],
    decryptor: &mut impl Decryptor,
) -> Result<Audit, DecryptError> {
    let mut fields = Vec::new();
    for entry in stored {
        if let Some(uri) = &entry.uri {
            fields.push(uri);
            if let StoredChecksum::Present(checksum) = &entry.checksum {
                fields.push(checksum);
            }
        }
    }
    let mut results = if fields.is_empty() {
        Vec::new().into_iter()
    } else {
        decryptor
            .decrypt(&[DecryptGroup { item_key, fields }])?
            .into_iter()
            .next()
            .ok_or(DecryptError::Failed)?
            .into_iter()
    };
    let mut next = || results.next().ok_or(DecryptError::Failed);
    let mut audit = Audit::default();
    for entry in stored {
        if entry.uri.is_none() {
            audit.unverified += 1;
            continue;
        }
        let uri = next()?;
        match (&entry.checksum, uri) {
            (StoredChecksum::Missing, Ok(uri)) => {
                audit.missing.push((entry.at, checksum_plaintext(&uri)));
            }
            (StoredChecksum::Present(_), uri) => {
                let fits = match (uri, next()?) {
                    (Ok(uri), Ok(held)) => is_uri_checksum(uri.expose_bytes(), held.expose_bytes()),
                    _ => false,
                };
                if !fits {
                    audit.unverified += 1;
                }
            }
            (StoredChecksum::Missing | StoredChecksum::Unreadable, _) => audit.unverified += 1,
        }
    }
    Ok(audit)
}
