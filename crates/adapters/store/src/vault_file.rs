//! The JSON of `vault.json` (`local-state.md` section 3): `tyr`'s own document, holding only the
//! kept folders and login items, every encrypted field as the server's cipherstring.
//!
//! Nothing here decrypts or re-encrypts: a cipherstring is parsed and written back as the same
//! text (`TM-DISK-1`, `TM-DISK-2`). The set of keys is closed by `TM-DISK-3`.

use std::io;

use serde::{Deserialize, Serialize};
use tyr_cipherstring::CipherString;
use tyr_vault::StoreError;
use tyr_vault_domain::{
    Folder, FolderId, ItemId, LoginItem, LoginUri, RevisionDate, Snapshot, SyncTime,
};
use zeroize::Zeroizing;

/// The format version of `vault.json`. The other state files stay at version 1.
const VAULT_VERSION: u32 = 2;

/// The version of `v0.1.0`, whose URIs carried no match rule: read as no cache.
const OLD_VAULT_VERSION: u32 = 1;

#[derive(Serialize, Deserialize)]
struct FolderFile {
    id: String,
    name: String,
    revision_date: String,
}

#[derive(Serialize, Deserialize)]
struct ItemFile {
    id: String,
    folder_id: Option<String>,
    revision_date: String,
    key: Option<String>,
    name: String,
    notes: Option<String>,
    username: Option<String>,
    password: Option<String>,
    totp: Option<String>,
    uris: Vec<UriFile>,
}

#[derive(Serialize, Deserialize)]
struct UriFile {
    uri: String,
    #[serde(rename = "match")]
    match_rule: Option<u8>,
}

#[derive(Serialize, Deserialize)]
struct VaultFile {
    version: u32,
    synced_at: String,
    folders: Vec<FolderFile>,
    items: Vec<ItemFile>,
}

fn wire(cipher: Option<&CipherString>) -> Option<String> {
    cipher.map(CipherString::to_wire)
}

impl VaultFile {
    fn from_snapshot(snapshot: &Snapshot) -> Self {
        Self {
            version: VAULT_VERSION,
            synced_at: snapshot.synced_at.to_rfc3339(),
            folders: snapshot
                .folders
                .iter()
                .map(|folder| FolderFile {
                    id: folder.id.as_str().to_owned(),
                    name: folder.name.to_wire(),
                    revision_date: folder.revision_date.as_str().to_owned(),
                })
                .collect(),
            items: snapshot
                .items
                .iter()
                .map(|item| ItemFile {
                    id: item.id.as_str().to_owned(),
                    folder_id: item.folder_id.as_ref().map(|id| id.as_str().to_owned()),
                    revision_date: item.revision_date.as_str().to_owned(),
                    key: wire(item.item_key.as_ref()),
                    name: item.name.to_wire(),
                    notes: wire(item.notes.as_ref()),
                    username: wire(item.username.as_ref()),
                    password: wire(item.password.as_ref()),
                    totp: wire(item.totp.as_ref()),
                    uris: item
                        .uris
                        .iter()
                        .map(|uri| UriFile {
                            uri: uri.uri.to_wire(),
                            match_rule: uri.match_rule,
                        })
                        .collect(),
                })
                .collect(),
        }
    }

    /// Any entry that does not parse makes the whole file unreadable.
    fn into_snapshot(self) -> Result<Snapshot, StoreError> {
        if self.version != VAULT_VERSION {
            return Err(StoreError::Unreadable);
        }
        let cipher = |text: &str| {
            text.parse::<CipherString>()
                .map_err(|_| StoreError::Unreadable)
        };
        let optional = |text: Option<&str>| text.map(cipher).transpose();
        let folders = self
            .folders
            .iter()
            .map(|folder| {
                Ok(Folder {
                    id: FolderId::parse(&folder.id).map_err(|_| StoreError::Unreadable)?,
                    name: cipher(&folder.name)?,
                    revision_date: RevisionDate::parse(&folder.revision_date)
                        .map_err(|_| StoreError::Unreadable)?,
                })
            })
            .collect::<Result<Vec<_>, StoreError>>()?;
        let items = self
            .items
            .iter()
            .map(|item| {
                Ok(LoginItem {
                    id: ItemId::parse(&item.id).map_err(|_| StoreError::Unreadable)?,
                    folder_id: item
                        .folder_id
                        .as_deref()
                        .map(FolderId::parse)
                        .transpose()
                        .map_err(|_| StoreError::Unreadable)?,
                    revision_date: RevisionDate::parse(&item.revision_date)
                        .map_err(|_| StoreError::Unreadable)?,
                    item_key: optional(item.key.as_deref())?,
                    name: cipher(&item.name)?,
                    notes: optional(item.notes.as_deref())?,
                    username: optional(item.username.as_deref())?,
                    password: optional(item.password.as_deref())?,
                    totp: optional(item.totp.as_deref())?,
                    uris: item
                        .uris
                        .iter()
                        .map(|uri| {
                            Ok(LoginUri {
                                uri: cipher(&uri.uri)?,
                                match_rule: uri.match_rule,
                            })
                        })
                        .collect::<Result<Vec<_>, StoreError>>()?,
                })
            })
            .collect::<Result<Vec<_>, StoreError>>()?;
        Ok(Snapshot {
            synced_at: SyncTime::parse(&self.synced_at).map_err(|_| StoreError::Unreadable)?,
            folders,
            items,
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
    let document = VaultFile::from_snapshot(snapshot);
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

/// The snapshot a `vault.json` holds; `None` for a file of the version of `v0.1.0`, which is read
/// as no cache (`local-state.md` section 3).
pub fn decode(bytes: &[u8]) -> Result<Option<Snapshot>, StoreError> {
    let header: Header = serde_json::from_slice(bytes).map_err(|_| StoreError::Unreadable)?;
    if header.version == OLD_VAULT_VERSION {
        return Ok(None);
    }
    serde_json::from_slice::<VaultFile>(bytes)
        .map_err(|_| StoreError::Unreadable)?
        .into_snapshot()
        .map(Some)
}
