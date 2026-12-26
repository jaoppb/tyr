//! The seven writes (`ipc-contract.md` sections 6.17 to 6.22, `cli-surface.md` sections 3.18 to
//! 3.26).
//!
//! A write is two requests. The **check** runs what needs no secret and answers the account stamp;
//! it sends nothing and takes no turn. The **write** echoes the stamp, waits its turn in the
//! queue of the profile, resolves the selector and the refusals again against the cache as it then
//! is, and runs the Vault use case, which encrypts, sends and brings the cache up to date
//! (`local-state.md` section 7). A turn that was taken runs to its end whether or not the CLI is
//! still there.
//!
//! Nothing of a request is logged (`TM-LEAK-1`, `TM-LEAK-2`); the secrets are wiped with the
//! request (`TM-MEM-12`).

use std::sync::Arc;

use tokio::sync::OwnedMutexGuard;
use tokio::task::spawn_blocking;
use tracing::Span;
use tyr_identity::LocalState;
use tyr_ipc::{
    CacheState, CheckOk, ClearField, ErrorBody, ErrorCode, ItemCreateBody, ItemEditBody, Payload,
    RepairOk, RepairResult, RepairRow, SecretBytes, SecretField, Secrets, Selector as WireSelector,
    Skipped, UriEntry, WriteBody, WriteOk, WriteRequest,
};
use tyr_key_bridge::VaultKeys;
use tyr_keyring_domain::LockState;
use tyr_vault::Clock as _;
use tyr_vault::{
    After, Change, CreateError, EditError, FolderError, FolderSelectError, ItemEdit, LoadError,
    Matched, NewItem, NewUri, Repair, RepairOutcome, SelectedWriteError, Selector, SnapshotStore,
    Target, TargetError, WriteRefusal, create_folder, create_item, delete_folder, delete_needs_key,
    delete_target, edit_item, edit_target, folder_by_id, load_view, name_is_taken, purge_item,
    rename_folder, repair_items, restore_item, restore_target, select_all, select_folder,
    trash_item,
};
use tyr_vault_domain::{ItemId, Plaintext, Snapshot, VaultView};

use crate::backend::Backend;
use crate::background::now;
use crate::connection::Peer;
use crate::current::Current;
use crate::memory::View;
use crate::reads::{default_match, item_undecryptable, locked, select_error, skipped};
use crate::scheduler::Trigger;
use crate::state::Entry;
use crate::token::SharedToken;
use crate::usecases::{
    account_and_stamp, account_changed, blocking, busy, detailed, failed, internal, loaded,
    log_failed, not_logged_in, rate_limited, report, run_sync, store_error, unreachable, usage,
};

/// The answer of a write request, and whether it used the key, which restarts the idle timer.
pub type Answered = (Result<Payload, ErrorBody>, bool);

/// Answer one write request.
#[allow(
    clippy::significant_drop_tightening,
    reason = "the turn is handed to the thread that writes"
)]
pub async fn write<B: Backend>(
    entry: Arc<Entry<B>>,
    request: Box<WriteRequest>,
    peer: &Peer,
) -> Answered {
    if request.check {
        let answer = blocking(move || check(&entry, &request)).await;
        return split(answer.map(|(ok, used_key)| (Payload::Check(ok), used_key)));
    }
    let worker = Arc::clone(&entry);
    let precheck = blocking(move || {
        // Loading a profile moves the epoch: the write starts under the one that results.
        loaded(&worker)?;
        let epoch = worker.profile.stamp().epoch();
        precheck(&worker, &request).map(|()| (request, epoch))
    })
    .await;
    let (request, epoch) = match precheck {
        Ok(ready) => ready,
        Err(body) => return (Err(body), false),
    };
    // A request still waiting when its connection closes is removed without starting.
    let turn = tokio::select! {
        turn = tokio::time::timeout(
            entry.backend().queue_wait(),
            Arc::clone(&entry.profile.queue).lock_owned(),
        ) => turn,
        () = peer.closed() => return (Err(internal()), false),
    };
    let Ok(turn) = turn else {
        return (Err(busy()), false);
    };
    if peer.gone() {
        return (Err(internal()), false);
    }
    let span = Span::current();
    let run = spawn_blocking(move || span.in_scope(|| apply(&entry, *request, epoch, turn)));
    let answer = match run.await {
        Ok(answer) => answer,
        Err(error) => {
            tracing::warn!(%error, "a write did not finish");
            Err(internal())
        }
    };
    split(answer.map(|(ok, used_key)| (Payload::Write(ok), used_key)))
}

fn split(answer: Result<(Payload, bool), ErrorBody>) -> Answered {
    match answer {
        Ok((payload, used_key)) => (Ok(payload), used_key),
        Err(body) => (Err(body), false),
    }
}

/// The session and, for a write, the stamp: the first steps of the order of a write.
fn session<B: Backend>(entry: &Arc<Entry<B>>) -> Result<String, ErrorBody> {
    let (status, stamp) = account_and_stamp(entry)?;
    match stamp {
        Some(stamp) if status.logged_in => Ok(stamp),
        _ => Err(not_logged_in()),
    }
}

fn stamp_is<B: Backend>(entry: &Arc<Entry<B>>, wanted: Option<&str>) -> Result<String, ErrorBody> {
    let current = session(entry)?;
    if wanted == Some(current.as_str()) {
        Ok(current)
    } else {
        Err(account_changed())
    }
}

/// The cache as the server's objects and as the read view.
struct Cache {
    snapshot: Snapshot,
    view: VaultView,
}

/// The cache; a create also needs the account's user id (`bitwarden-contracts.md` 21.10).
fn cache<B: Backend>(entry: &Arc<Entry<B>>, body: &WriteBody) -> Result<Cache, ErrorBody> {
    let store = View::held(entry);
    let not_synced = || failed(ErrorCode::NotSynced, "there is no cache");
    let view = load_view(&store, &entry.backend().reader()).map_err(|error| match error {
        LoadError::NotSynced => not_synced(),
        LoadError::Store(error) => store_error(error),
    })?;
    let snapshot = store.load().map_err(store_error)?.ok_or_else(not_synced)?;
    let needs_user = matches!(
        body,
        WriteBody::ItemCreate(_) | WriteBody::ItemEdit(_) | WriteBody::ItemRepair(_)
    );
    if needs_user && snapshot.user_id.is_none() {
        return Err(not_synced());
    }
    Ok(Cache { snapshot, view })
}

fn wire_selector(selector: &WireSelector) -> Selector {
    Selector {
        // A selector of a write was parsed with an `item`.
        // arch-lint: allow(no-silent-result-drop)
        item: selector.item.clone().unwrap_or_default(),
        username: selector.username.clone(),
        folder: selector.folder.clone(),
        uri: selector.uri.clone(),
        default_match: default_match(selector.default_match),
    }
}

/// Whether the write needs the key: it encrypts, or a name is used.
fn needs_key<B: Backend>(
    entry: &Entry<B>,
    cache: &Cache,
    body: &WriteBody,
) -> Result<bool, ErrorBody> {
    Ok(match body {
        WriteBody::ItemCreate(_)
        | WriteBody::ItemEdit(_)
        | WriteBody::ItemRepair(_)
        | WriteBody::FolderCreate(_)
        | WriteBody::FolderRename(_) => true,
        WriteBody::ItemRestore(_) => false,
        WriteBody::FolderDelete(fields) => {
            folder_by_id(&cache.view.folders, &fields.folder).is_none()
        }
        WriteBody::ItemDelete(fields) => delete_needs_key(
            &cache.snapshot,
            &cache.view,
            &wire_selector(&fields.selector),
            fields.permanent,
            &entry.backend().reader(),
        )
        .map_err(|error| target_error(error, None))?,
    })
}

fn require_unlocked<B: Backend>(entry: &Entry<B>, stamp: &str) -> Result<(), ErrorBody> {
    if entry.slot().status().state == LockState::Locked {
        return Err(locked(Some(stamp)));
    }
    Ok(())
}

/// What a selecting write resolved, and what that left out.
#[derive(Default)]
struct Resolved {
    target: Option<Target>,
    id: Option<String>,
    /// `item-repair`: the items, and what selecting them left out.
    matched: Option<Matched>,
}

impl Resolved {
    fn skipped(&self) -> Option<Skipped> {
        if let Some(matched) = &self.matched {
            return Some(skipped(
                matched.skipped_items,
                matched.skipped_folders,
                matched.unchecked_uris,
            ));
        }
        self.target.as_ref().map(|target| {
            skipped(
                target.skipped_items,
                target.skipped_folders,
                target.unchecked_uris,
            )
        })
    }
}

fn empty() -> ErrorBody {
    usage("empty")
}

fn filled(value: &str) -> Result<(), ErrorBody> {
    if value.is_empty() {
        Err(empty())
    } else {
        Ok(())
    }
}

fn uris_filled(uris: &[UriEntry]) -> Result<(), ErrorBody> {
    uris.iter().try_for_each(|uri| filled(&uri.uri))
}

/// The fields of an edit that need no secret: no edit at all, a field both set and cleared, and
/// empty values (`cli-surface.md` section 3.19). `sent` are the secrets the CLI sends.
fn edit_fields(body: &ItemEditBody, sent: &[SecretField]) -> Result<(), ErrorBody> {
    let values = &body.set;
    for value in [&values.name, &values.username, &values.folder]
        .into_iter()
        .flatten()
    {
        filled(value)?;
    }
    uris_filled(&values.add_uris)?;
    let nothing = values.name.is_none()
        && values.username.is_none()
        && values.folder.is_none()
        && values.add_uris.is_empty()
        && body.clear.is_empty()
        && sent.is_empty();
    if nothing {
        return Err(usage("no_edit"));
    }
    let clashes = body.clear.iter().any(|field| match field {
        ClearField::Username => values.username.is_some(),
        ClearField::Folder => values.folder.is_some(),
        ClearField::Password => sent.contains(&SecretField::Password),
        ClearField::Totp => sent.contains(&SecretField::Totp),
        ClearField::Notes => sent.contains(&SecretField::Notes),
        // With `add_uris` it replaces the list.
        ClearField::Uris => false,
    });
    if clashes {
        return Err(usage("clear_and_set"));
    }
    Ok(())
}

fn sent_secrets(secrets: &Secrets) -> Vec<SecretField> {
    [
        (secrets.password.is_some(), SecretField::Password),
        (secrets.totp.is_some(), SecretField::Totp),
        (secrets.notes.is_some(), SecretField::Notes),
    ]
    .into_iter()
    .filter_map(|(sent, field)| sent.then_some(field))
    .collect()
}

/// The selector, the refusals and the fields of `body`, against `cache`. `sent` are the secrets
/// of an edit.
fn resolve<B: Backend>(
    entry: &Entry<B>,
    cache: &Cache,
    body: &WriteBody,
    sent: &[SecretField],
    keys: &mut VaultKeys,
    stamp: &str,
) -> Result<Resolved, ErrorBody> {
    let reader = entry.backend().reader();
    let folders = &cache.view.folders;
    let of_target = |target: Target| Resolved {
        id: Some(target.id.as_str().to_owned()),
        target: Some(target),
        matched: None,
    };
    let of_id = |id: &str| Resolved {
        id: Some(id.to_owned()),
        ..Resolved::default()
    };
    let refused = |error| target_error(error, Some(stamp));
    let folder_error = |error| folder_select_error(error, stamp);
    Ok(match body {
        WriteBody::ItemCreate(fields) => {
            if let Some(selector) = &fields.folder {
                filled(selector)?;
                select_folder(folders, selector, keys).map_err(folder_error)?;
            }
            filled(&fields.name)?;
            if let Some(username) = &fields.username {
                filled(username)?;
            }
            uris_filled(&fields.uris)?;
            Resolved::default()
        }
        WriteBody::ItemEdit(fields) => {
            let target = edit_target(
                &cache.snapshot,
                &cache.view,
                &wire_selector(&fields.selector),
                keys,
                &reader,
            )
            .map_err(refused)?;
            if let Some(selector) = &fields.set.folder {
                select_folder(folders, selector, keys).map_err(folder_error)?;
            }
            edit_fields(fields, sent)?;
            of_target(target)
        }
        WriteBody::ItemDelete(fields) => {
            let selector = &fields.selector;
            let by_url = selector.uri.is_some()
                || selector
                    .item
                    .as_deref()
                    .is_some_and(|item| item.contains("://"));
            if fields.permanent && by_url {
                return Err(usage("permanent_by_url"));
            }
            let target = delete_target(
                &cache.snapshot,
                &cache.view,
                &wire_selector(selector),
                fields.permanent,
                keys,
                &reader,
            )
            .map_err(refused)?;
            of_target(target)
        }
        WriteBody::ItemRepair(fields) => Resolved {
            matched: Some(repaired(cache, &fields.selector, keys, stamp)?),
            ..Resolved::default()
        },
        WriteBody::ItemRestore(fields) => {
            let id = item_id(&fields.id_of_item)?;
            restore_target(&cache.snapshot, &id, &reader).map_err(refused)?;
            of_id(id.as_str())
        }
        WriteBody::FolderCreate(fields) => {
            filled(&fields.name)?;
            refuse_taken(folders, &fields.name, keys, stamp)?;
            Resolved::default()
        }
        WriteBody::FolderRename(fields) => {
            let id = select_folder(folders, &fields.folder, keys).map_err(folder_error)?;
            filled(&fields.new_name)?;
            refuse_taken(folders, &fields.new_name, keys, stamp)?;
            of_id(id.as_str())
        }
        WriteBody::FolderDelete(fields) => {
            let id = select_folder(folders, &fields.folder, keys).map_err(folder_error)?;
            of_id(id.as_str())
        }
    })
}

/// The items of an `item-repair`: the trash too, since an official client can restore an item
/// and then save it.
fn repaired(
    cache: &Cache,
    selector: &WireSelector,
    keys: &mut VaultKeys,
    stamp: &str,
) -> Result<Matched, ErrorBody> {
    for value in [
        &selector.item,
        &selector.username,
        &selector.folder,
        &selector.uri,
    ]
    .into_iter()
    .flatten()
    {
        filled(value)?;
    }
    let view = &cache.view;
    let all = VaultView {
        synced_at: view.synced_at,
        folders: view.folders.clone(),
        items: view.items.iter().chain(&view.trashed).cloned().collect(),
        trashed: Vec::new(),
    };
    select_all(&all, keys, &wire_selector(selector))
        .map_err(|error| select_error(error, Some(stamp)))
}

fn refuse_taken(
    folders: &[tyr_vault_domain::Folder],
    name: &str,
    keys: &mut VaultKeys,
    stamp: &str,
) -> Result<(), ErrorBody> {
    if name_is_taken(folders, name, keys).map_err(|error| folder_write_error(error, stamp))? {
        return Err(folder_write_error(FolderError::Exists, stamp));
    }
    Ok(())
}

fn item_id(text: &str) -> Result<ItemId, ErrorBody> {
    ItemId::parse(text).map_err(|_| failed(ErrorCode::InvalidRequest, "not an item ID"))
}

/// The check: the steps of the order of a write that need no secret.
fn check<B: Backend>(
    entry: &Arc<Entry<B>>,
    request: &WriteRequest,
) -> Result<(CheckOk, bool), ErrorBody> {
    let stamp = session(entry)?;
    let cache = cache(entry, &request.body)?;
    let key = needs_key(entry, &cache, &request.body)?;
    if key {
        require_unlocked(entry, &stamp)?;
    }
    let mut keys = VaultKeys::new(entry.slot());
    let announced = match &request.body {
        WriteBody::ItemEdit(fields) => fields.secrets.clone(),
        _ => Vec::new(),
    };
    let resolved = resolve(entry, &cache, &request.body, &announced, &mut keys, &stamp)?;
    let skipped = resolved.skipped();
    Ok((
        CheckOk {
            stamp,
            id: resolved.id,
            skipped,
        },
        key,
    ))
}

/// What a write is refused for before it takes a turn.
fn precheck<B: Backend>(entry: &Arc<Entry<B>>, request: &WriteRequest) -> Result<(), ErrorBody> {
    let stamp = stamp_is(entry, request.stamp.as_deref())?;
    let cache = cache(entry, &request.body)?;
    if needs_key(entry, &cache, &request.body)? {
        require_unlocked(entry, &stamp)?;
    }
    Ok(())
}

fn plaintext(text: &str) -> Plaintext {
    Plaintext::new(text.as_bytes().to_vec())
}

fn secret(secret: Option<SecretBytes>) -> Result<Option<Plaintext>, ErrorBody> {
    secret
        .map(|secret| {
            if secret.expose_bytes().is_empty() {
                Err(empty())
            } else {
                Ok(Plaintext::new(secret.expose_bytes().to_vec()))
            }
        })
        .transpose()
}

fn new_uris(uris: &[UriEntry]) -> Vec<NewUri> {
    uris.iter()
        .map(|entry| NewUri {
            uri: plaintext(&entry.uri),
            rule: entry.rule.map(default_match),
        })
        .collect()
}

fn new_item(fields: &ItemCreateBody, secrets: Secrets) -> Result<NewItem, ErrorBody> {
    Ok(NewItem {
        name: plaintext(&fields.name),
        username: fields.username.as_deref().map(plaintext),
        password: secret(secrets.password)?,
        totp: secret(secrets.totp)?,
        notes: secret(secrets.notes)?,
        uris: new_uris(&fields.uris),
        folder: fields.folder.clone(),
    })
}

fn change<T>(set: Option<T>, clear: bool) -> Change<T> {
    match set {
        Some(value) => Change::Set(value),
        None if clear => Change::Clear,
        None => Change::Keep,
    }
}

fn item_edit(fields: &ItemEditBody, secrets: Secrets) -> Result<ItemEdit, ErrorBody> {
    let clear = |field| fields.clear.contains(&field);
    let set = &fields.set;
    Ok(ItemEdit {
        name: set.name.as_deref().map(plaintext),
        username: change(
            set.username.as_deref().map(plaintext),
            clear(ClearField::Username),
        ),
        password: change(secret(secrets.password)?, clear(ClearField::Password)),
        totp: change(secret(secrets.totp)?, clear(ClearField::Totp)),
        notes: change(secret(secrets.notes)?, clear(ClearField::Notes)),
        folder: change(set.folder.clone(), clear(ClearField::Folder)),
        clear_uris: clear(ClearField::Uris),
        add_uris: new_uris(&set.add_uris),
    })
}

/// What a use case of a write left.
struct Done {
    id: Option<String>,
    changed: Option<bool>,
    permanent: Option<bool>,
    unverified_uris: usize,
    repair: Option<RepairOk>,
    stale: bool,
}

impl Done {
    const fn of(id: Option<String>, stale: bool) -> Self {
        Self {
            id,
            changed: None,
            permanent: None,
            unverified_uris: 0,
            repair: None,
            stale,
        }
    }
}

/// The write itself, in the turn it took: the stamp, the selector and the refusals again, then the
/// use case. A sign-out that lands meanwhile ends it: with nothing sent it is `not_logged_in`, and
/// once the request is on its way the outcome is unknown, since no cache is left to show it.
fn apply<B: Backend>(
    entry: &Arc<Entry<B>>,
    request: WriteRequest,
    epoch: u64,
    _turn: OwnedMutexGuard<()>,
) -> Result<(WriteOk, bool), ErrorBody> {
    let WriteRequest {
        stamp: wanted,
        body,
        secrets,
        ..
    } = request;
    let stamp = stamp_is(entry, wanted.as_deref())?;
    let cache = cache(entry, &body)?;
    let used_key = needs_key(entry, &cache, &body)?;
    let mut keys = VaultKeys::new(entry.slot());
    let sent = sent_secrets(&secrets);
    let resolved = resolve(entry, &cache, &body, &sent, &mut keys, &stamp)?;

    let current = Current::new(entry, epoch);
    let mut store = View::since(entry, epoch);
    let outcome = send(
        entry, &current, &mut store, body, secrets, &resolved, &mut keys, &stamp,
    );
    let moved = current.signed_out();
    // The notification of its own write is skipped, so a write whose result the cache may not
    // show asks for the sync itself.
    let unseen = match &outcome {
        Ok(done) => {
            done.stale
                || done.repair.as_ref().is_some_and(|repair| {
                    repair
                        .items
                        .iter()
                        .any(|row| row.result == RepairResult::Unknown)
                })
        }
        Err(body) => body.code == ErrorCode::OutcomeUnknown,
    };
    if unseen && !moved && current.sent() {
        entry.background.notified(now(entry.backend()));
    }
    match outcome {
        Ok(done) if current.sent() && (store.was_refused() || (moved && done.stale)) => {
            tracing::debug!(id = ?done.id, "the write was accepted after a sign-out");
            Err(signed_out())
        }
        Ok(done) => Ok((
            WriteOk {
                id: done.id,
                changed: done.changed,
                permanent: done.permanent,
                unverified_uris: done.unverified_uris,
                repair: done.repair,
                cache: if done.stale {
                    CacheState::Stale
                } else {
                    CacheState::Updated
                },
            },
            used_key,
        )),
        Err(_) if moved && !current.sent() => Err(not_logged_in()),
        Err(body) if moved && body.code == ErrorCode::OutcomeUnknown => Err(signed_out()),
        Err(body) => {
            tracing::debug!(code = ?body.code, "the write failed");
            Err(body)
        }
    }
}

fn signed_out() -> ErrorBody {
    detailed(
        ErrorCode::OutcomeUnknown,
        "signed_out",
        "a sign-out interrupted the write",
    )
}

/// Run the Vault use case of `body`.
#[allow(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    reason = "the parts of one write, one arm per request"
)]
fn send<B: Backend>(
    entry: &Arc<Entry<B>>,
    current: &Current<'_, B>,
    store: &mut View<B>,
    body: WriteBody,
    secrets: Secrets,
    resolved: &Resolved,
    keys: &mut VaultKeys,
    stamp: &str,
) -> Result<Done, ErrorBody> {
    let backend = entry.backend();
    let account = store
        .load_account()
        .map_err(crate::usecases::state_error)?
        .ok_or_else(not_logged_in)?;
    // The epoch the write started under, never the present one: a sign-out since then makes
    // every one of these ports stale.
    let epoch = current.epoch();
    let refresher = backend.tokens(View::since(entry, epoch));
    let mut tokens = current.guard(SharedToken::new(entry, epoch, refresher));
    let mut server = current.guard(backend.writer(&account));
    let reader = backend.reader();
    let folders = backend.folders();
    // The one ordinary sync some writes need, inside the write's turn: it moves the background
    // schedule as `tyr vault sync` does.
    let resync = || {
        entry.background.inline_started(now(entry.backend()));
        let answer = run_sync(entry, epoch);
        if let Err(body) = &answer {
            log_failed("sync", body.code);
        }
        report(entry, epoch, Trigger::Command, None, &answer, || {});
        answer.is_ok()
    };
    let failed_folder = |error| folder_write_error(error, stamp);
    let failed_selected = |error: SelectedWriteError| match error {
        SelectedWriteError::Write(error) => folder_write_error(error, stamp),
        SelectedWriteError::Select(error) => folder_select_error(error, stamp),
    };
    Ok(match body {
        WriteBody::ItemCreate(fields) => {
            let item = new_item(&fields, secrets)?;
            let created = create_item(item, store, keys, &mut tokens, &mut server, &reader, resync)
                .map_err(|error| match error {
                    CreateError::Select(error) => folder_select_error(error, stamp),
                    CreateError::TotpUnsupported => totp_unsupported(),
                    CreateError::Write(error) => folder_write_error(error, stamp),
                })?;
            Done::of(
                created.id.map(|id| id.as_str().to_owned()),
                created.cache_stale,
            )
        }
        WriteBody::ItemEdit(fields) => {
            let target = resolved.target.as_ref().ok_or_else(internal)?;
            let edit = item_edit(&fields, secrets)?;
            let edited = edit_item(
                &target.id,
                edit,
                &backend.clock().now().to_rfc3339(),
                store,
                keys,
                &mut tokens,
                &mut server,
                &reader,
                resync,
            )
            .map_err(|error| match error {
                EditError::Select(error) => folder_select_error(error, stamp),
                EditError::TotpUnsupported => totp_unsupported(),
                EditError::Write(error) => folder_write_error(error, stamp),
            })?;
            Done {
                changed: Some(edited.changed),
                unverified_uris: edited.unverified_uris,
                ..Done::of(resolved.id.clone(), edited.cache_stale)
            }
        }
        WriteBody::ItemDelete(fields) => {
            let target = resolved.target.as_ref().ok_or_else(internal)?;
            let stale = if fields.permanent {
                purge_item(&target.id, store, &reader, &mut tokens, &mut server, resync)
            } else {
                trash_item(&target.id, &mut tokens, &mut server, resync)
            }
            .map_err(failed_folder)?;
            Done {
                permanent: Some(fields.permanent),
                ..Done::of(resolved.id.clone(), stale)
            }
        }
        WriteBody::ItemRepair(fields) => {
            let matched = resolved.matched.as_ref().ok_or_else(internal)?;
            let repair = repair_items(
                &matched.ids,
                fields.dry_run,
                &backend.clock().now().to_rfc3339(),
                store,
                keys,
                &mut tokens,
                &mut server,
                &reader,
                resync,
            )
            .map_err(failed_folder)?;
            let stale = repair.cache_stale;
            Done {
                repair: Some(repair_report(repair, fields.dry_run, stamp)),
                ..Done::of(None, stale)
            }
        }
        WriteBody::ItemRestore(fields) => {
            let id = item_id(&fields.id_of_item)?;
            let stale = restore_item(&id, store, &reader, &mut tokens, &mut server, resync)
                .map_err(failed_folder)?;
            Done::of(resolved.id.clone(), stale)
        }
        WriteBody::FolderCreate(fields) => {
            let created = create_folder(
                &fields.name,
                store,
                keys,
                &mut tokens,
                &mut server,
                &folders,
                resync,
            )
            .map_err(failed_folder)?;
            Done::of(
                created.id.map(|id| id.as_str().to_owned()),
                created.cache_stale,
            )
        }
        WriteBody::FolderRename(fields) => {
            let changed = rename_folder(
                &fields.folder,
                &fields.new_name,
                store,
                keys,
                &mut tokens,
                &mut server,
                After {
                    reader: &folders,
                    resync,
                },
            )
            .map_err(failed_selected)?;
            Done::of(Some(changed.id.as_str().to_owned()), changed.cache_stale)
        }
        WriteBody::FolderDelete(fields) => {
            let changed = delete_folder(
                &fields.folder,
                store,
                keys,
                &mut tokens,
                &mut server,
                resync,
            )
            .map_err(failed_selected)?;
            Done::of(Some(changed.id.as_str().to_owned()), changed.cache_stale)
        }
    })
}

/// The report of a repair as the socket carries it.
fn repair_report(repair: Repair, dry_run: bool, stamp: &str) -> RepairOk {
    // A count past `u64` cannot exist.
    // arch-lint: allow(no-silent-result-drop)
    let count = |number: usize| u64::try_from(number).unwrap_or(u64::MAX);
    RepairOk {
        dry_run,
        stopped: repair
            .stopped
            .map(|error| folder_write_error(error, stamp).code),
        items: repair
            .items
            .into_iter()
            .map(|item| RepairRow {
                id: item.id.as_str().to_owned(),
                missing: count(item.missing),
                unverified: count(item.unverified),
                result: match item.outcome {
                    RepairOutcome::Repaired => RepairResult::Repaired,
                    RepairOutcome::Planned => RepairResult::Planned,
                    RepairOutcome::Unverified => RepairResult::Unverified,
                    RepairOutcome::Unsupported => RepairResult::Unsupported,
                    RepairOutcome::Rejected => RepairResult::Rejected,
                    RepairOutcome::Unknown => RepairResult::Unknown,
                    RepairOutcome::NotAttempted => RepairResult::NotAttempted,
                },
            })
            .collect(),
    }
}

fn totp_unsupported() -> ErrorBody {
    failed(
        ErrorCode::TotpUnsupported,
        "the TOTP secret is not supported",
    )
}

fn folder_write_error(error: FolderError, stamp: &str) -> ErrorBody {
    let rejected = |synced| ErrorBody {
        synced: Some(synced),
        ..failed(ErrorCode::WriteRejected, "the server rejected the change")
    };
    match error {
        FolderError::NotSynced => failed(ErrorCode::NotSynced, "there is no cache"),
        FolderError::Exists => failed(ErrorCode::FolderExists, "a folder with that name exists"),
        FolderError::Locked => locked(Some(stamp)),
        FolderError::Unavailable
        | FolderError::Unsupported
        | FolderError::Failed
        | FolderError::Unreadable => internal(),
        FolderError::NotSignedIn => not_logged_in(),
        FolderError::SessionExpired => failed(ErrorCode::SessionExpired, "the session expired"),
        FolderError::Rejected { synced } => rejected(synced),
        FolderError::RateLimited => rate_limited(),
        FolderError::Unreachable => unreachable("network"),
        FolderError::Certificate => unreachable("certificate"),
        FolderError::OutcomeUnknown => failed(ErrorCode::OutcomeUnknown, "the outcome is unknown"),
        FolderError::State(error) => store_error(error),
    }
}

/// A folder selector that named none or several: the detail tells the CLI that the IDs, and the
/// hint, are about folders.
fn folder_select_error(error: FolderSelectError, stamp: &str) -> ErrorBody {
    match error {
        FolderSelectError::NoMatch => detailed(ErrorCode::NoMatch, "folder", "no folder matches"),
        FolderSelectError::Ambiguous(ids) => ErrorBody {
            candidates: ids.iter().map(|id| id.as_str().to_owned()).collect(),
            ..detailed(
                ErrorCode::AmbiguousMatch,
                "folder",
                "more than one folder matches",
            )
        },
        FolderSelectError::Agent(error) => folder_write_error(error, stamp),
    }
}

const fn refusal_code(refusal: WriteRefusal) -> ErrorCode {
    match refusal {
        WriteRefusal::OrganizationItem => ErrorCode::OrganizationItem,
        WriteRefusal::NotALogin => ErrorCode::NotALogin,
        WriteRefusal::UnreadableFormat => ErrorCode::UnreadableFormat,
        WriteRefusal::ReadOnlyFormat => ErrorCode::ReadOnlyFormat,
        WriteRefusal::ItemTrashed => ErrorCode::ItemTrashed,
        WriteRefusal::ItemNotTrashed => ErrorCode::ItemNotTrashed,
    }
}

fn target_error(error: TargetError, stamp: Option<&str>) -> ErrorBody {
    match error {
        TargetError::Refused(refusal) => failed(refusal_code(refusal), "the item is refused"),
        TargetError::UnsupportedEncryption => failed(
            ErrorCode::UnsupportedEncryption,
            "the item holds an unsupported encryption format",
        ),
        TargetError::ItemUndecryptable => item_undecryptable(),
        TargetError::NotCached {
            skipped_items,
            skipped_folders,
            unchecked_uris,
        } => ErrorBody {
            skipped: Some(skipped(skipped_items, skipped_folders, unchecked_uris)),
            ..detailed(ErrorCode::NoMatch, "id_not_cached", "no item matches")
        },
        TargetError::Select(error) => select_error(error, stamp),
    }
}
