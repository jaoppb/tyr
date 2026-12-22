//! The JSON of `vault.json` (`local-state.md` section 3): `tyr`'s own document around the kept
//! folders and every cipher object of `/sync` exactly as the server sent it.
//!
//! A cipher is copied as raw text and never read or written again, so its key order, spacing and
//! unknown fields are untouched (`TM-DISK-1`, `TM-DISK-2`). The set of keys of the document is
//! closed by `TM-DISK-3`.

use std::io;

use serde::{Deserialize, Serialize};
use serde_json::value::RawValue;
use tyr_cipherstring::CipherString;
use tyr_vault::StoreError;
use tyr_vault_domain::{Folder, FolderId, RawCipher, RevisionDate, Snapshot, SyncTime, UserId};
use zeroize::Zeroizing;

/// The format version of `vault.json`. The other state files stay at version 1.
const VAULT_VERSION: u32 = 3;

/// The versions of `v0.1.0` and `v0.2.0`: read as no cache, replaced by the next sync.
const OLD_VAULT_VERSIONS: [u32; 2] = [1, 2];

#[derive(Serialize, Deserialize)]
struct FolderFile {
    id: String,
    name: String,
    revision_date: String,
}

#[derive(Serialize)]
struct VaultFileOut<'a> {
    version: u32,
    synced_at: String,
    user_id: Option<&'a str>,
    folders: Vec<FolderFile>,
    ciphers: Vec<Box<RawValue>>,
}

#[derive(Deserialize)]
struct VaultFileIn {
    version: u32,
    synced_at: String,
    user_id: Option<String>,
    folders: Vec<FolderFile>,
    ciphers: Vec<Box<RawValue>>,
}

/// Whether `raw` is the text of a JSON object.
fn is_object(raw: &RawValue) -> bool {
    raw.get().trim_start().starts_with('{')
}

impl<'a> VaultFileOut<'a> {
    fn from_snapshot(snapshot: &'a Snapshot) -> Result<Self, StoreError> {
        Ok(Self {
            version: VAULT_VERSION,
            synced_at: snapshot.synced_at.to_rfc3339(),
            user_id: snapshot.user_id.as_ref().map(UserId::as_str),
            folders: snapshot
                .folders
                .iter()
                .map(|folder| FolderFile {
                    id: folder.id.as_str().to_owned(),
                    name: folder.name.to_wire(),
                    revision_date: folder.revision_date.as_str().to_owned(),
                })
                .collect(),
            ciphers: snapshot
                .ciphers
                .iter()
                .map(|cipher| {
                    serde_json::from_str::<Box<RawValue>>(cipher.as_str())
                        .map_err(|_| StoreError::Io)
                })
                .collect::<Result<Vec<_>, StoreError>>()?,
        })
    }
}

impl VaultFileIn {
    /// Any folder that does not parse, and any cipher that is not an object, makes the whole file
    /// unreadable; a cipher the read view cannot derive does not.
    fn into_snapshot(self) -> Result<Snapshot, StoreError> {
        if self.version != VAULT_VERSION {
            return Err(StoreError::Unreadable);
        }
        let folders = self
            .folders
            .iter()
            .map(|folder| {
                Ok(Folder {
                    id: FolderId::parse(&folder.id).map_err(|_| StoreError::Unreadable)?,
                    name: folder
                        .name
                        .parse::<CipherString>()
                        .map_err(|_| StoreError::Unreadable)?,
                    revision_date: RevisionDate::parse(&folder.revision_date)
                        .map_err(|_| StoreError::Unreadable)?,
                })
            })
            .collect::<Result<Vec<_>, StoreError>>()?;
        let ciphers = self
            .ciphers
            .iter()
            .map(|raw| {
                if is_object(raw) {
                    Ok(RawCipher::new(raw.get().to_owned()))
                } else {
                    Err(StoreError::Unreadable)
                }
            })
            .collect::<Result<Vec<_>, StoreError>>()?;
        // A user id that is not a UUID is as good as none.
        // arch-lint: allow(no-silent-result-drop)
        let user_id = self.user_id.and_then(|id| UserId::parse(&id).ok());
        Ok(Snapshot {
            synced_at: SyncTime::parse(&self.synced_at).map_err(|_| StoreError::Unreadable)?,
            user_id,
            folders,
            ciphers,
        })
    }
}

/// Counts the bytes written, so the real buffer is allocated once at its final size and never
/// reallocated, which would leave an unwiped copy behind.
struct Counter(usize);

impl io::Write for Counter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0 += buf.len();
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// The bytes of `vault.json` for `snapshot`, in a zeroizing buffer of exactly their size.
pub fn encode(snapshot: &Snapshot) -> Result<Zeroizing<Vec<u8>>, StoreError> {
    let document = VaultFileOut::from_snapshot(snapshot)?;
    let mut counter = Counter(0);
    serde_json::to_writer(&mut counter, &document).map_err(|_| StoreError::Io)?;
    let mut buffer = Zeroizing::new(Vec::with_capacity(counter.0));
    serde_json::to_writer(&mut *buffer, &document).map_err(|_| StoreError::Io)?;
    Ok(buffer)
}

/// Only the version of a document, whatever else it holds.
#[derive(Deserialize)]
struct Header {
    version: u32,
}

/// The snapshot a `vault.json` holds; `None` for a file of version 1 or 2, which is read as no
/// cache (`local-state.md` section 3).
pub fn decode(bytes: &[u8]) -> Result<Option<Snapshot>, StoreError> {
    let header: Header = serde_json::from_slice(bytes).map_err(|_| StoreError::Unreadable)?;
    if OLD_VAULT_VERSIONS.contains(&header.version) {
        return Ok(None);
    }
    serde_json::from_slice::<VaultFileIn>(bytes)
        .map_err(|_| StoreError::Unreadable)?
        .into_snapshot()
        .map(Some)
}
