//! `item repair`: add the URI checksums that stored items lack (`cli-surface.md` section 3.27,
//! `bitwarden-contracts.md` section 21.18).
//!
//! Every item is looked at first, and nothing is written by a dry run. Each affected item is then
//! read from the cache again, sealed and sent in one update with its `revisionDate`, so that an
//! item the server has moved on from is refused and not overwritten. Pure, as `item edit` is: the
//! state lock and the selection belong to the caller.

use tyr_cipherstring::CipherString;
use tyr_vault_domain::{Content, ItemId, RawCipher, Snapshot, UserId};

use crate::item_edit::{CipherUpdate, send_update};
use crate::uri_checksum::{Audit, audit};
use crate::{
    AccessTokenSource, Change, CipherAnswers, CipherEditor, CipherIds, CipherRead, CipherReader,
    DecryptError, Decryptor, EncryptField, EncryptGroup, EncryptKey, Encryptor, FieldKind,
    FolderError, SnapshotStore, WriteServer,
};

/// What happened to one item with something to say about.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RepairOutcome {
    /// The missing checksums were added.
    Repaired,
    /// A dry run: they would be added.
    Planned,
    /// Nothing is missing; a stored URI has a wrong checksum or cannot be read.
    Unverified,
    /// Checksums are missing, but the item holds an encryption `tyr` does not write back.
    Unsupported,
    /// The server refused the update: nothing of the item changed.
    Rejected,
    /// The update was sent and no answer says what came of it.
    Unknown,
    /// The run stopped before this item.
    NotAttempted,
}

/// One item of the report. Items with nothing missing and nothing wrong are not in it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepairedItem {
    /// The item.
    pub id: ItemId,
    /// The URIs with no checksum.
    pub missing: usize,
    /// The URIs left as stored: a wrong checksum, or a value that cannot be read.
    pub unverified: usize,
    /// What happened.
    pub outcome: RepairOutcome,
}

/// What a repair left behind.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Repair {
    /// The items with something to report, in the order of the request.
    pub items: Vec<RepairedItem>,
    /// Why the run ended before the last item.
    pub stopped: Option<FolderError>,
    /// A change the server accepted could not be brought into the cache.
    pub cache_stale: bool,
}

/// A stored item as far as its checksums go.
struct Looked<'a> {
    cipher: &'a RawCipher,
    item_key: Option<CipherString>,
    audit: Audit,
}

const fn decrypt_error(error: DecryptError) -> FolderError {
    match error {
        DecryptError::Locked => FolderError::Locked,
        DecryptError::Unavailable => FolderError::Unavailable,
        DecryptError::Failed => FolderError::Failed,
    }
}

fn loaded(store: &impl SnapshotStore) -> Result<Snapshot, FolderError> {
    store
        .load()
        .map_err(FolderError::State)?
        .ok_or(FolderError::NotSynced)
}

/// The checksums of the item `id` in `snapshot`; `None` when it is gone, is a blob cipher (never
/// written) or is no login.
fn look<'a>(
    id: &ItemId,
    snapshot: &'a Snapshot,
    agent: &mut impl Decryptor,
    adapter: &(impl CipherReader + CipherEditor + CipherIds),
) -> Result<Option<Looked<'a>>, FolderError> {
    let Some(cipher) = snapshot
        .ciphers
        .iter()
        .find(|held| adapter.id(held).as_ref() == Some(id))
    else {
        return Ok(None);
    };
    let (CipherRead::Login(item) | CipherRead::Trashed(item)) = adapter.read(cipher) else {
        return Ok(None);
    };
    if !matches!(item.content, Content::Fields(_)) {
        return Ok(None);
    }
    let entries = adapter.stored_uris(cipher).ok_or(FolderError::Failed)?;
    let audit = audit(item.item_key.as_ref(), &entries, agent).map_err(decrypt_error)?;
    Ok(Some(Looked {
        cipher,
        item_key: item.item_key,
        audit,
    }))
}

/// The update body that adds the missing checksums of `looked`.
fn body(
    looked: &Looked<'_>,
    user: &UserId,
    now: &str,
    agent: &mut impl Encryptor,
    adapter: &impl CipherEditor,
) -> Result<String, FolderError> {
    let fields = looked
        .audit
        .missing
        .iter()
        .map(|(_, checksum)| EncryptField {
            value: checksum,
            kind: FieldKind::Plain,
            same_as: None,
        })
        .collect();
    let key = looked
        .item_key
        .as_ref()
        .map_or(EncryptKey::User, EncryptKey::Item);
    let group = agent
        .encrypt(&[EncryptGroup { key, fields }])?
        .into_iter()
        .next()
        .ok_or(FolderError::Failed)?;
    if group.results.len() != looked.audit.missing.len() {
        return Err(FolderError::Failed);
    }
    let checksums = looked
        .audit
        .missing
        .iter()
        .zip(group.results)
        .map(|((at, _), sealed)| Ok((*at, sealed.map_err(|_| FolderError::Failed)?)))
        .collect::<Result<Vec<_>, FolderError>>()?;
    let update = CipherUpdate {
        user,
        name: None,
        username: Change::Keep,
        password: Change::Keep,
        totp: Change::Keep,
        notes: Change::Keep,
        folder: Change::Keep,
        clear_uris: false,
        add_uris: Vec::new(),
        checksums,
        now,
    };
    adapter
        .update_body(looked.cipher, &update)
        .ok_or(FolderError::Failed)
}

/// The report of every item of `ids` that has something to say, with nothing written.
fn plan(
    ids: &[ItemId],
    snapshot: &Snapshot,
    agent: &mut impl Decryptor,
    adapter: &(impl CipherReader + CipherEditor + CipherIds),
) -> Result<Vec<RepairedItem>, FolderError> {
    let mut items = Vec::new();
    for id in ids {
        let Some(looked) = look(id, snapshot, agent, adapter)? else {
            continue;
        };
        let (missing, unverified) = (looked.audit.missing.len(), looked.audit.unverified);
        let outcome = if missing == 0 {
            if unverified == 0 {
                continue;
            }
            RepairOutcome::Unverified
        } else if adapter.has_unsupported_encryption(looked.cipher) {
            RepairOutcome::Unsupported
        } else {
            RepairOutcome::Planned
        };
        items.push(RepairedItem {
            id: id.clone(),
            missing,
            unverified,
            outcome,
        });
    }
    Ok(items)
}

/// Repair one item: what became of it, and whether the cache is now stale.
#[allow(clippy::too_many_arguments)] // the ports of the write seam
fn repair_one<T: AccessTokenSource, S: SnapshotStore, A: Decryptor + Encryptor>(
    id: &ItemId,
    now: &str,
    store: &mut S,
    agent: &mut A,
    tokens: &mut T,
    server: &mut impl WriteServer<T::Token>,
    adapter: &(impl CipherReader + CipherEditor + CipherAnswers + CipherIds),
    resync: impl FnOnce() -> bool,
) -> Result<bool, FolderError> {
    // Read again: an earlier update or a sync may have replaced the cache.
    let snapshot = loaded(store)?;
    let user = snapshot.user_id.as_ref().ok_or(FolderError::NotSynced)?;
    let Some(looked) = look(id, &snapshot, agent, adapter)? else {
        return Ok(false);
    };
    if looked.audit.missing.is_empty() {
        return Ok(false);
    }
    let body = body(&looked, user, now, agent, adapter)?;
    send_update(id, body, store, tokens, server, adapter, resync)
}

/// Add the missing checksums of the items of `ids`, under the state lock the caller holds, or with
/// `dry_run` only report them.
///
/// A rejected update is reported and the run goes on, after the ordinary sync of `resync`. Any
/// other failure of an update or of the run stops it: [`Repair::stopped`] says why and the items
/// not reached are [`RepairOutcome::NotAttempted`]. Running it again repairs what is left.
///
/// # Errors
///
/// [`FolderError`] when the items cannot even be looked at: nothing was sent.
#[allow(clippy::too_many_arguments)] // the ports of the write seam
pub fn repair_items<T: AccessTokenSource, S: SnapshotStore, A: Decryptor + Encryptor>(
    ids: &[ItemId],
    dry_run: bool,
    now: &str,
    store: &mut S,
    agent: &mut A,
    tokens: &mut T,
    server: &mut impl WriteServer<T::Token>,
    adapter: &(impl CipherReader + CipherEditor + CipherAnswers + CipherIds),
    mut resync: impl FnMut() -> bool,
) -> Result<Repair, FolderError> {
    let snapshot = loaded(store)?;
    let mut repair = Repair {
        items: plan(ids, &snapshot, agent, adapter)?,
        ..Repair::default()
    };
    if dry_run {
        return Ok(repair);
    }
    for item in &mut repair.items {
        if item.outcome != RepairOutcome::Planned {
            continue;
        }
        if repair.stopped.is_some() {
            item.outcome = RepairOutcome::NotAttempted;
            continue;
        }
        let done = repair_one(
            &item.id,
            now,
            store,
            agent,
            tokens,
            server,
            adapter,
            &mut resync,
        );
        item.outcome = match done {
            Ok(stale) => {
                repair.cache_stale |= stale;
                RepairOutcome::Repaired
            }
            Err(FolderError::Rejected { .. } | FolderError::Unreadable) => RepairOutcome::Rejected,
            Err(error) => {
                let outcome = if error == FolderError::OutcomeUnknown {
                    RepairOutcome::Unknown
                } else {
                    RepairOutcome::NotAttempted
                };
                repair.stopped = Some(error);
                outcome
            }
        };
    }
    Ok(repair)
}
