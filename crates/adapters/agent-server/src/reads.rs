//! The requests that read the vault: `item-list`, `item-get`, `item-totp` and `folder-list`
//! (`ipc-contract.md` sections 6.12 to 6.16).
//!
//! Each loads the cache from disk (`local-state.md` section 10.1), drives a Vault use case over
//! the key slot and answers what the command prints, as lines of at most 1 MiB. In the order of
//! the contract: the state, the session, the cache, then the key. Nothing decrypted is kept after
//! the answer (`TM-MEM-15`) and nothing of a request or an answer is logged (`TM-LEAK-1`,
//! `TM-LEAK-2`). The caller restarts the idle timer once the last line is encoded.

use std::sync::Arc;

use tyr_identity::account_status;
use tyr_ipc::{
    CandidatesOk, ErrorBody, ErrorCode, FieldName, FolderListOk, FolderRow, ItemContent, ItemGetOk,
    ItemGetRequest, ItemListOk, ItemListRequest, ItemTotpOk, ItemTotpRequest, Payload, Row,
    Secrecy, SecretBytes, Selector as WireSelector, Skipped, View, split_folders, split_rows,
};
use tyr_key_bridge::VaultKeys;
use tyr_keyring_domain::LockState;
use tyr_vault::{
    DefaultMatch, Field, GetError, ItemFilter, ItemSummary, ListError, LoadError, SelectError,
    Selection, Selector, TotpError, Want, find_candidates, get_item, item_totp, list_folders,
    list_items, load_view, select_id, select_item,
};
use tyr_vault_domain::{ItemId, VaultView};

use crate::backend::Backend;
use crate::state::Shared;
use crate::usecases::{account_and_stamp, blocking, failed, internal, state_error, store_error};

/// The lines of an answer, in order: at least one.
pub type Lines = Result<Vec<Payload>, ErrorBody>;

/// What a read works on once every check has passed.
struct Prepared {
    view: VaultView,
    keys: VaultKeys,
    /// The account stamp a `locked` answer carries.
    stamp: Option<String>,
}

fn locked(stamp: Option<&str>) -> ErrorBody {
    ErrorBody {
        stamp: stamp.map(Box::from),
        ..failed(ErrorCode::Locked, "the agent is locked")
    }
}

/// The state, the session, the cache and the key, in that order. The key is checked also when the
/// cache holds nothing to decrypt, so the answer never depends on the content of the vault.
fn prepare<B: Backend>(shared: &Shared<B>) -> Result<Prepared, ErrorBody> {
    let backend = &shared.backend;
    let state = backend.state().map_err(state_error)?;
    if !account_status(&state).map_err(state_error)?.logged_in {
        return Err(failed(ErrorCode::NotLoggedIn, "not signed in"));
    }
    let (_, stamp) = account_and_stamp(backend, &shared.profile, &state)?;
    let snapshots = backend.snapshots().map_err(state_error)?;
    let view = load_view(&snapshots, &backend.reader()).map_err(|error| match error {
        LoadError::NotSynced => failed(ErrorCode::NotSynced, "there is no cache"),
        LoadError::Store(error) => store_error(error),
    })?;
    if shared.profile.slot.status().state == LockState::Locked {
        return Err(locked(stamp.as_deref()));
    }
    Ok(Prepared {
        view,
        keys: VaultKeys::new(Arc::clone(&shared.profile.slot)),
        stamp,
    })
}

/// A count past `u64` cannot exist.
fn count(number: usize) -> u64 {
    // arch-lint: allow(no-silent-result-drop)
    u64::try_from(number).unwrap_or(u64::MAX)
}

fn skipped(items: usize, folders: usize, uris: usize) -> Skipped {
    Skipped {
        items: count(items),
        folders: count(folders),
        uris: count(uris),
    }
}

fn secret(text: &str) -> SecretBytes {
    SecretBytes::new(text.as_bytes().to_vec())
}

fn row(summary: &ItemSummary) -> Row {
    Row {
        id: summary.id.as_str().to_owned(),
        name: secret(&summary.name),
        username: summary.username.as_deref().map(|text| secret(text)),
        folder: summary.folder.as_deref().map(|text| secret(text)),
    }
}

/// The rule of a number the request was parsed with: 0 to 3 or 5.
const fn default_match(number: u8) -> DefaultMatch {
    match number {
        1 => DefaultMatch::Host,
        2 => DefaultMatch::StartsWith,
        3 => DefaultMatch::Exact,
        5 => DefaultMatch::Never,
        _ => DefaultMatch::Domain,
    }
}

fn undecryptable() -> ErrorBody {
    ErrorBody {
        detail: Some("undecryptable".to_owned()),
        ..failed(ErrorCode::Internal, "nothing could be decrypted")
    }
}

fn item_undecryptable() -> ErrorBody {
    ErrorBody {
        detail: Some("item_undecryptable".to_owned()),
        ..failed(ErrorCode::Internal, "the item could not be decrypted")
    }
}

fn too_large() -> ErrorBody {
    failed(ErrorCode::TooLarge, "an entry does not fit a line")
}

fn list_error(error: ListError, stamp: Option<&str>) -> ErrorBody {
    match error {
        ListError::Locked => locked(stamp),
        ListError::Undecryptable => undecryptable(),
        ListError::Unavailable | ListError::Failed => internal(),
    }
}

fn select_error(error: SelectError, stamp: Option<&str>) -> ErrorBody {
    match error {
        SelectError::Locked => locked(stamp),
        SelectError::Undecryptable => undecryptable(),
        SelectError::Unavailable | SelectError::Failed => internal(),
        SelectError::ItemUndecryptable {
            skipped_items,
            skipped_folders,
        } => ErrorBody {
            skipped: Some(skipped(skipped_items, skipped_folders, 0)),
            ..item_undecryptable()
        },
        SelectError::NoMatch {
            skipped_items,
            skipped_folders,
            unchecked_uris,
        } => ErrorBody {
            skipped: Some(skipped(skipped_items, skipped_folders, unchecked_uris)),
            ..failed(ErrorCode::NoMatch, "no item matches")
        },
        SelectError::Ambiguous {
            candidates,
            skipped_items,
            skipped_folders,
            unchecked_uris,
        } => ErrorBody {
            candidates: candidates.iter().map(|id| id.as_str().to_owned()).collect(),
            skipped: Some(skipped(skipped_items, skipped_folders, unchecked_uris)),
            ..failed(ErrorCode::AmbiguousMatch, "more than one item matches")
        },
    }
}

pub async fn item_list<B: Backend>(shared: Arc<Shared<B>>, request: ItemListRequest) -> Lines {
    blocking(move || {
        let Prepared {
            view,
            mut keys,
            stamp,
        } = prepare(&shared)?;
        let filter = ItemFilter {
            name: request.name,
            folder: request.folder,
            uri: request.uri,
            // A list without `--uri` has no rule to apply.
            // arch-lint: allow(no-silent-result-drop)
            default_match: default_match(request.default_match.unwrap_or_default()),
            trash: request.trash,
        };
        let list = list_items(&view, &mut keys, &filter)
            .map_err(|error| list_error(error, stamp.as_deref()))?;
        let counts = skipped(
            list.skipped_items,
            list.skipped_folders,
            list.unchecked_uris,
        );
        let rows = list.items.iter().map(row).collect();
        let lines = split_rows(rows).map_err(|_| too_large())?;
        let total = lines.len();
        Ok(lines
            .into_iter()
            .enumerate()
            .map(|(index, items)| {
                Payload::ItemList(ItemListOk {
                    items,
                    last: index + 1 == total,
                    skipped: counts,
                })
            })
            .collect())
    })
    .await
}

pub async fn folder_list<B: Backend>(shared: Arc<Shared<B>>) -> Lines {
    blocking(move || {
        let Prepared {
            view,
            mut keys,
            stamp,
        } = prepare(&shared)?;
        let list =
            list_folders(&view, &mut keys).map_err(|error| list_error(error, stamp.as_deref()))?;
        let folders = list
            .folders
            .iter()
            .map(|folder| FolderRow {
                id: folder.id.as_str().to_owned(),
                name: secret(&folder.name),
            })
            .collect();
        let lines = split_folders(folders).map_err(|_| too_large())?;
        let total = lines.len();
        Ok(lines
            .into_iter()
            .enumerate()
            .map(|(index, folders)| {
                Payload::FolderList(FolderListOk {
                    folders,
                    last: index + 1 == total,
                    skipped: count(list.skipped),
                })
            })
            .collect())
    })
    .await
}

/// What the selection of `item-get` and `item-totp` ended in.
enum Chosen<'a> {
    Item(Box<Selection<'a>>),
    Candidates(Vec<CandidatesOk>),
}

/// The candidates of the picker, as lines.
fn candidate_lines(
    rows: Vec<Row>,
    exact: u64,
    counts: Skipped,
) -> Result<Vec<CandidatesOk>, ErrorBody> {
    let lines = split_rows(rows).map_err(|_| too_large())?;
    let total = lines.len();
    Ok(lines
        .into_iter()
        .enumerate()
        .map(|(index, candidates)| CandidatesOk {
            candidates,
            last: index + 1 == total,
            exact,
            skipped: counts,
        })
        .collect())
}

/// `ipc-contract.md` section 6.13. With `candidates`, several matches, or a fuzzy one, are
/// answered as rows for the picker; a single exact match is chosen at once.
fn choose<'a>(
    view: &'a VaultView,
    keys: &mut VaultKeys,
    selector: WireSelector,
    candidates: bool,
    fuzzy: bool,
    stamp: Option<&str>,
) -> Result<Chosen<'a>, ErrorBody> {
    let failed_selection = |error| select_error(error, stamp);
    let item = |selection| Chosen::Item(Box::new(selection));
    if let Some(id) = &selector.id {
        // An ID that is not one names no item.
        let id = ItemId::parse(id).map_err(|_| {
            failed_selection(SelectError::NoMatch {
                skipped_items: 0,
                skipped_folders: 0,
                unchecked_uris: 0,
            })
        })?;
        return select_id(view, keys, &id)
            .map(item)
            .map_err(failed_selection);
    }
    let wanted = Selector {
        // A selector without `id` was parsed with an `item`.
        // arch-lint: allow(no-silent-result-drop)
        item: selector.item.unwrap_or_default(),
        username: selector.username,
        folder: selector.folder,
        uri: selector.uri,
        default_match: default_match(selector.default_match),
    };
    if !candidates {
        return select_item(view, keys, &wanted)
            .map(item)
            .map_err(failed_selection);
    }
    let found = find_candidates(view, keys, &wanted, fuzzy).map_err(failed_selection)?;
    let offered = found.summaries().len();
    if offered == 0 || (offered == 1 && !found.fuzzy) {
        return found.unattended().map(item).map_err(failed_selection);
    }
    let counts = skipped(
        found.skipped_items,
        found.skipped_folders,
        found.unchecked_uris,
    );
    let exact = if found.fuzzy { 0 } else { count(offered) };
    let rows = found.summaries().map(row).collect();
    candidate_lines(rows, exact, counts).map(Chosen::Candidates)
}

const fn want(view: View, field: Option<FieldName>) -> Want {
    match (view, field) {
        (View::Json, _) => Want::Json,
        (View::Field, Some(field)) => Want::Field(match field {
            FieldName::Id => Field::Id,
            FieldName::Name => Field::Name,
            FieldName::Username => Field::Username,
            FieldName::Password => Field::Password,
            FieldName::Uri => Field::Uri,
            FieldName::Notes => Field::Notes,
            FieldName::Folder => Field::Folder,
        }),
        // The request was parsed with a field for the view `field` and for no other.
        (View::Human | View::Field, _) => Want::Human,
    }
}

pub async fn item_get<B: Backend>(shared: Arc<Shared<B>>, request: Box<ItemGetRequest>) -> Lines {
    blocking(move || {
        let request = *request;
        let Prepared {
            view,
            mut keys,
            stamp,
        } = prepare(&shared)?;
        let selection = match choose(
            &view,
            &mut keys,
            request.selector,
            request.candidates,
            request.fuzzy,
            stamp.as_deref(),
        )? {
            Chosen::Candidates(lines) => {
                return Ok(lines
                    .into_iter()
                    .map(|line| Payload::ItemGet(ItemGetOk::Candidates(line)))
                    .collect());
            }
            Chosen::Item(selection) => selection,
        };
        let counts = skipped(
            selection.skipped_items,
            selection.skipped_folders,
            selection.unchecked_uris,
        );
        let wanted = want(request.view, request.field);
        let failed_get = |error| {
            let body = match error {
                GetError::Locked => return locked(stamp.as_deref()),
                GetError::Unavailable | GetError::Failed => internal(),
                GetError::FieldAbsent => {
                    failed(ErrorCode::FieldAbsent, "the item has no such field")
                }
                GetError::ItemUndecryptable => item_undecryptable(),
            };
            ErrorBody {
                skipped: Some(counts),
                ..body
            }
        };
        let detail = get_item(&selection, &mut keys, wanted).map_err(failed_get)?;
        let bytes =
            |value: &tyr_vault_domain::Plaintext| SecretBytes::new(value.expose_bytes().to_vec());
        let answer = match wanted {
            Want::Field(field) => ItemGetOk::Value {
                value: SecretBytes::new(
                    detail
                        .value(field)
                        .ok_or_else(|| failed_get(GetError::FieldAbsent))?
                        .to_vec(),
                ),
                skipped: counts,
            },
            Want::Human | Want::Json => {
                let password = if wanted == Want::Json {
                    Secrecy::Value(detail.password.as_ref().map(bytes))
                } else {
                    Secrecy::Stored(detail.has_password)
                };
                let summary = row(&detail.summary);
                ItemGetOk::Item {
                    item: Box::new(ItemContent {
                        id: summary.id,
                        name: summary.name,
                        username: summary.username,
                        password,
                        uris: detail.uris.iter().map(bytes).collect(),
                        folder: summary.folder,
                        has_totp: detail.has_totp,
                        notes: detail.notes.as_ref().map(bytes),
                    }),
                    skipped: counts,
                }
            }
        };
        Ok(vec![Payload::ItemGet(answer)])
    })
    .await
}

pub async fn item_totp_request<B: Backend>(
    shared: Arc<Shared<B>>,
    request: Box<ItemTotpRequest>,
) -> Lines {
    blocking(move || {
        let request = *request;
        let Prepared {
            view,
            mut keys,
            stamp,
        } = prepare(&shared)?;
        let selection = match choose(
            &view,
            &mut keys,
            request.selector,
            request.candidates,
            request.fuzzy,
            stamp.as_deref(),
        )? {
            Chosen::Candidates(lines) => {
                return Ok(lines
                    .into_iter()
                    .map(|line| Payload::ItemTotp(ItemTotpOk::Candidates(line)))
                    .collect());
            }
            Chosen::Item(selection) => selection,
        };
        let counts = skipped(
            selection.skipped_items,
            selection.skipped_folders,
            selection.unchecked_uris,
        );
        let code = item_totp(&selection, &mut keys).map_err(|error| {
            let body = match error {
                TotpError::Locked => return locked(stamp.as_deref()),
                TotpError::FieldAbsent => {
                    failed(ErrorCode::FieldAbsent, "the item has no such field")
                }
                TotpError::Unsupported => failed(
                    ErrorCode::TotpUnsupported,
                    "the TOTP secret is not supported",
                ),
                TotpError::Undecryptable => item_undecryptable(),
                TotpError::Unavailable | TotpError::Failed => internal(),
            };
            ErrorBody {
                skipped: Some(counts),
                ..body
            }
        })?;
        Ok(vec![Payload::ItemTotp(ItemTotpOk::Code {
            code: SecretBytes::new(code.code.expose_bytes().to_vec()),
            period: code.period,
            remaining_secs: code.remaining_secs,
            skipped: counts,
        })])
    })
    .await
}
