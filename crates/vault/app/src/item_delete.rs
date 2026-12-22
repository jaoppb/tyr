//! Trash, purge and restore a login item (`cli-surface.md` sections 3.22 and 3.23,
//! `bitwarden-contracts.md` sections 21.7 and 21.13, `local-state.md` section 7).
//!
//! Only the ID is sent, so a stale cache never changes a different item. The caller has resolved
//! the ID and the refusals under the state lock and holds it until these return.

use tyr_vault_domain::ItemId;

use crate::{
    AccessTokenSource, Applied, CipherAnswers, CipherIds, FolderError, Method, SnapshotStore,
    WriteError, WriteRequest, WriteServer, put_cipher, remove_cipher, send_write,
};

fn request(method: Method, id: &ItemId, suffix: &str) -> WriteRequest {
    WriteRequest {
        method,
        path: format!("/api/ciphers/{}{suffix}", id.as_str()),
        body: None,
    }
}

/// Send `request`; a rejection is followed by one sync.
fn send<T: AccessTokenSource>(
    request: &WriteRequest,
    tokens: &mut T,
    server: &mut impl WriteServer<T::Token>,
    resync: &mut impl FnMut() -> bool,
) -> Result<Applied, FolderError> {
    match send_write(tokens, server, request) {
        Ok(applied) => Ok(applied),
        Err(WriteError::Rejected) => Err(FolderError::Rejected { synced: resync() }),
        Err(error) => Err(error.into()),
    }
}

/// Move the item to the trash. The cache comes from the sync that follows: `true` when it
/// failed and the cache is stale.
///
/// # Errors
///
/// [`FolderError`] of the request.
pub fn trash_item<T: AccessTokenSource>(
    id: &ItemId,
    tokens: &mut T,
    server: &mut impl WriteServer<T::Token>,
    mut resync: impl FnMut() -> bool,
) -> Result<bool, FolderError> {
    send(
        &request(Method::Put, id, "/delete"),
        tokens,
        server,
        &mut resync,
    )?;
    Ok(!resync())
}

/// Delete the item for good and remove its cache entry: `true` when the cache is stale.
///
/// # Errors
///
/// [`FolderError`] of the request.
pub fn purge_item<T: AccessTokenSource>(
    id: &ItemId,
    store: &mut impl SnapshotStore,
    ids: &impl CipherIds,
    tokens: &mut T,
    server: &mut impl WriteServer<T::Token>,
    mut resync: impl FnMut() -> bool,
) -> Result<bool, FolderError> {
    let applied = send(
        &request(Method::Delete, id, ""),
        tokens,
        server,
        &mut resync,
    )?;
    // An answer that is not the empty one is not what a purge answers: the sync decides.
    if !applied.body.is_empty() {
        return Ok(!resync());
    }
    Ok(remove_cipher(store, ids, id).is_err())
}

/// Move the item out of the trash and replace its cache entry with the server's answer: `true`
/// when the cache is stale.
///
/// # Errors
///
/// [`FolderError`] of the request.
pub fn restore_item<T: AccessTokenSource>(
    id: &ItemId,
    store: &mut impl SnapshotStore,
    answers: &(impl CipherAnswers + CipherIds),
    tokens: &mut T,
    server: &mut impl WriteServer<T::Token>,
    mut resync: impl FnMut() -> bool,
) -> Result<bool, FolderError> {
    let applied = send(
        &request(Method::Put, id, "/restore"),
        tokens,
        server,
        &mut resync,
    )?;
    match answers.cipher(&applied.body) {
        Some((answered, raw)) if answered == *id => {
            Ok(put_cipher(store, answers, id, raw).is_err())
        }
        _ => Ok(!resync()),
    }
}
