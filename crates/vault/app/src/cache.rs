//! The cache after a write (`local-state.md` section 7, #43 D3): three generic operations on the
//! stored snapshot. A write never rewrites a cached object locally: what enters the cache is a
//! full object the server sent, or nothing at all and an ordinary sync follows.
//!
//! `synced_at` and `user_id` are never touched here. The caller holds the state lock.

use tyr_vault_domain::{Folder, FolderId, ItemId, RawCipher, Snapshot};

use crate::{SnapshotStore, StoreError};

/// What finds the identifier of a stored cipher: the adapter that knows its JSON.
pub trait CipherIds {
    /// The `id` of `cipher`, or `None` when it has none that is usable.
    fn id(&self, cipher: &RawCipher) -> Option<ItemId>;
}

fn loaded(store: &impl SnapshotStore) -> Result<Snapshot, StoreError> {
    store.load()?.ok_or(StoreError::Unreadable)
}

/// Replace the folder entry of `folder.id`, or add it after the last one.
///
/// # Errors
///
/// [`StoreError`]; the stored snapshot is then as it was.
pub fn put_folder(store: &mut impl SnapshotStore, folder: Folder) -> Result<(), StoreError> {
    let mut snapshot = loaded(store)?;
    match snapshot
        .folders
        .iter_mut()
        .find(|held| held.id == folder.id)
    {
        Some(held) => *held = folder,
        None => snapshot.folders.push(folder),
    }
    store.save(&snapshot)
}

/// Remove the folder entry of `id`; none is fine.
///
/// # Errors
///
/// [`StoreError`]; the stored snapshot is then as it was.
pub fn remove_folder(store: &mut impl SnapshotStore, id: &FolderId) -> Result<(), StoreError> {
    let mut snapshot = loaded(store)?;
    snapshot.folders.retain(|held| held.id != *id);
    store.save(&snapshot)
}

/// Replace the cipher entry of `id` with `cipher`, byte for byte, or add it after the last one.
/// Every other entry keeps its text.
///
/// # Errors
///
/// [`StoreError`]; the stored snapshot is then as it was.
pub fn put_cipher(
    store: &mut impl SnapshotStore,
    ids: &impl CipherIds,
    id: &ItemId,
    cipher: RawCipher,
) -> Result<(), StoreError> {
    let mut snapshot = loaded(store)?;
    match snapshot
        .ciphers
        .iter_mut()
        .find(|held| ids.id(held).as_ref() == Some(id))
    {
        Some(held) => *held = cipher,
        None => snapshot.ciphers.push(cipher),
    }
    store.save(&snapshot)
}

/// Remove the cipher entry of `id`; none is fine.
///
/// # Errors
///
/// [`StoreError`]; the stored snapshot is then as it was.
pub fn remove_cipher(
    store: &mut impl SnapshotStore,
    ids: &impl CipherIds,
    id: &ItemId,
) -> Result<(), StoreError> {
    let mut snapshot = loaded(store)?;
    snapshot
        .ciphers
        .retain(|held| ids.id(held).as_ref() != Some(id));
    store.save(&snapshot)
}
