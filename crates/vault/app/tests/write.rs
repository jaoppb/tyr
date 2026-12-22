//! The write seam and `create_folder` against fakes of every port: the one repeat after a `401`,
//! the classification of each failure, the cache after an accepted write. Synthetic values only
//! (`TM-LEAK-7`).

use std::cell::{Cell, RefCell};

use tyr_cipherstring::CipherString;
use tyr_vault::{
    AccessTokenSource, After, Applied, BlobRequest, CipherIds, DecryptError, DecryptGroup,
    Decryptor, EncryptError, EncryptGroup, EncryptedGroup, Encryptor, FieldError, FolderError,
    FolderReader, FolderSelectError, Method, OpenedBlob, SelectedWriteError, SnapshotStore,
    StoreError, TokenError, WriteError, WriteFailure, WriteRequest, WriteServer, create_folder,
    delete_folder, folder_by_id, put_cipher, put_folder, remove_cipher, remove_folder,
    rename_folder, select_folder, send_write,
};
use tyr_vault_domain::{
    Folder, FolderId, ItemId, Plaintext, RawCipher, RevisionDate, Snapshot, SyncTime,
};

const A: &str = "2.AAAAAAAAAAAAAAAAAAAAAA==|AAAAAAAAAAAAAAAAAAAAAA==|AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
const B: &str = "2.AAAAAAAAAAAAAAAAAAAAAQ==|AAAAAAAAAAAAAAAAAAAAAA==|AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
const NEW: &str = "2.AAAAAAAAAAAAAAAAAAAAAw==|AAAAAAAAAAAAAAAAAAAAAA==|AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
const ID_1: &str = "0b1c2d3e-4f50-4a61-8b72-93a4b5c6d7e1";
const ID_2: &str = "0b1c2d3e-4f50-4a61-8b72-93a4b5c6d7e2";
const ID_NEW: &str = "0b1c2d3e-4f50-4a61-8b72-93a4b5c6d7e3";

fn folder(id: &str, name: &str) -> Folder {
    Folder {
        id: FolderId::parse(id).unwrap(),
        name: name.parse::<CipherString>().unwrap(),
        revision_date: RevisionDate::parse("2026-01-15T10:30:00Z").unwrap(),
    }
}

fn raw(id: &str, extra: &str) -> RawCipher {
    // Key order and spacing are the server's: they must survive a patch of another entry.
    RawCipher::new(format!(
        r#"{{ "name":"x" , "id":"{id}",{extra} "zzz": 1 }}"#
    ))
}

struct Ids;

impl CipherIds for Ids {
    fn id(&self, cipher: &RawCipher) -> Option<ItemId> {
        let text = cipher.as_str();
        let start = text.find(r#""id":""#)? + 6;
        ItemId::parse(&text[start..start + 36]).ok()
    }
}

#[derive(Default)]
struct Store {
    snapshot: Option<Snapshot>,
    saves: usize,
    fail_save: bool,
}

impl Store {
    fn with(folders: Vec<Folder>, ciphers: Vec<RawCipher>) -> Self {
        Self {
            snapshot: Some(Snapshot {
                synced_at: SyncTime::parse("2025-12-31T23:59:59Z").unwrap(),
                user_id: None,
                folders,
                ciphers,
            }),
            ..Self::default()
        }
    }
}

impl SnapshotStore for Store {
    fn load(&self) -> Result<Option<Snapshot>, StoreError> {
        Ok(self.snapshot.clone())
    }
    fn save(&mut self, snapshot: &Snapshot) -> Result<(), StoreError> {
        if self.fail_save {
            return Err(StoreError::Io);
        }
        self.saves += 1;
        self.snapshot = Some(snapshot.clone());
        Ok(())
    }
    fn delete(&mut self) -> Result<(), StoreError> {
        self.snapshot = None;
        Ok(())
    }
}

/// Decrypts `"N"` cipherstrings by a table and encrypts to `NEW`.
struct Agent {
    names: Vec<(CipherString, Option<&'static str>)>,
    encrypted: Vec<Vec<u8>>,
    encrypt_error: Option<EncryptError>,
    decrypt_error: Option<DecryptError>,
}

impl Agent {
    fn new(names: Vec<(&str, Option<&'static str>)>) -> Self {
        Self {
            names: names
                .into_iter()
                .map(|(cipher, plain)| (cipher.parse().unwrap(), plain))
                .collect(),
            encrypted: Vec::new(),
            encrypt_error: None,
            decrypt_error: None,
        }
    }
}

impl Decryptor for Agent {
    fn decrypt(
        &mut self,
        groups: &[DecryptGroup<'_>],
    ) -> Result<Vec<Vec<Result<Plaintext, FieldError>>>, DecryptError> {
        if let Some(error) = self.decrypt_error {
            return Err(error);
        }
        Ok(groups
            .iter()
            .map(|group| {
                group
                    .fields
                    .iter()
                    .map(|field| {
                        self.names
                            .iter()
                            .find(|(cipher, _)| cipher == *field)
                            .and_then(|(_, plain)| *plain)
                            .map(|plain| Plaintext::new(plain.as_bytes().to_vec()))
                            .ok_or(FieldError)
                    })
                    .collect()
            })
            .collect())
    }

    fn open_blobs(
        &mut self,
        _: &[BlobRequest<'_>],
    ) -> Result<Vec<Result<OpenedBlob, FieldError>>, DecryptError> {
        Err(DecryptError::Failed)
    }
}

impl Encryptor for Agent {
    fn encrypt(
        &mut self,
        groups: &[EncryptGroup<'_>],
    ) -> Result<Vec<EncryptedGroup>, EncryptError> {
        if let Some(error) = self.encrypt_error {
            return Err(error);
        }
        let mut out = Vec::new();
        for group in groups {
            let mut results = Vec::new();
            for field in &group.fields {
                self.encrypted.push(field.value.expose_bytes().to_vec());
                results.push(Ok(NEW.parse::<CipherString>().unwrap()));
            }
            out.push(EncryptedGroup {
                item_key: None,
                results,
                same: Vec::new(),
            });
        }
        Ok(out)
    }
}

#[derive(Default)]
struct Tokens {
    current: Cell<u32>,
    renewed: Cell<u32>,
    fail: Option<TokenError>,
}

impl AccessTokenSource for Tokens {
    type Token = u32;
    fn current(&mut self) -> Result<u32, TokenError> {
        self.current.set(self.current.get() + 1);
        self.fail.map_or(Ok(1), Err)
    }
    fn renew(&mut self) -> Result<u32, TokenError> {
        self.renewed.set(self.renewed.get() + 1);
        self.fail.map_or(Ok(2), Err)
    }
}

struct Server {
    script: RefCell<Vec<Result<Applied, WriteFailure>>>,
    seen: Vec<(u32, WriteRequest)>,
}

impl Server {
    const fn answering(script: Vec<Result<Applied, WriteFailure>>) -> Self {
        Self {
            script: RefCell::new(script),
            seen: Vec::new(),
        }
    }
}

impl WriteServer<u32> for Server {
    fn send(&mut self, token: &u32, request: &WriteRequest) -> Result<Applied, WriteFailure> {
        self.seen.push((*token, request.clone()));
        self.script.borrow_mut().remove(0)
    }
}

fn applied(text: &str) -> Applied {
    Applied {
        body: text.as_bytes().to_vec(),
    }
}

fn answer() -> String {
    format!(
        r#"{{"id":"{ID_NEW}","name":"{NEW}","object":"folder","revisionDate":"2026-02-01T00:00:00Z"}}"#
    )
}

/// A reader that understands exactly the folder object of [`answer`].
struct Reader;

impl FolderReader for Reader {
    fn folder(&self, body: &[u8]) -> Option<Folder> {
        (body == answer().as_bytes()).then(|| folder(ID_NEW, NEW))
    }
}

fn request() -> WriteRequest {
    WriteRequest {
        method: Method::Post,
        path: "/api/folders".to_owned(),
        body: Some("{}".to_owned()),
    }
}

#[test]
fn a_401_renews_the_token_once_and_repeats_the_write_once() {
    let mut tokens = Tokens::default();
    let mut server = Server::answering(vec![Err(WriteFailure::Unauthorized), Ok(applied(""))]);
    send_write(&mut tokens, &mut server, &request()).unwrap();
    assert_eq!(
        server.seen.iter().map(|(t, _)| *t).collect::<Vec<_>>(),
        [1, 2]
    );
    assert_eq!(tokens.renewed.get(), 1);
}

#[test]
fn a_second_401_is_session_expired_after_exactly_two_requests() {
    let mut tokens = Tokens::default();
    let mut server = Server::answering(vec![
        Err(WriteFailure::Unauthorized),
        Err(WriteFailure::Unauthorized),
    ]);
    let error = send_write(&mut tokens, &mut server, &request()).unwrap_err();
    assert_eq!(error, WriteError::SessionExpired);
    assert_eq!(server.seen.len(), 2);
}

#[test]
fn no_other_failure_is_repeated_and_each_is_classified() {
    for (failure, expected) in [
        (WriteFailure::Rejected, WriteError::Rejected),
        (WriteFailure::Unreadable, WriteError::Unreadable),
        (WriteFailure::RateLimited, WriteError::RateLimited),
        (WriteFailure::Unreachable, WriteError::Unreachable),
        (WriteFailure::Certificate, WriteError::Certificate),
        (WriteFailure::OutcomeUnknown, WriteError::OutcomeUnknown),
    ] {
        let mut tokens = Tokens::default();
        let mut server = Server::answering(vec![Err(failure)]);
        let error = send_write(&mut tokens, &mut server, &request()).unwrap_err();
        assert_eq!(error, expected);
        assert_eq!(server.seen.len(), 1, "{failure:?} is never repeated");
        assert_eq!(tokens.renewed.get(), 0);
    }
}

#[test]
fn a_token_that_cannot_be_had_sends_nothing() {
    let mut tokens = Tokens {
        fail: Some(TokenError::SessionExpired),
        ..Tokens::default()
    };
    let mut server = Server::answering(vec![]);
    let error = send_write(&mut tokens, &mut server, &request()).unwrap_err();
    assert_eq!(error, WriteError::SessionExpired);
    assert_eq!(server.seen.len(), 0);
}

fn run(
    name: &str,
    store: &mut Store,
    agent: &mut Agent,
    server: &mut Server,
    synced: &Cell<u32>,
    sync_ok: bool,
) -> Result<tyr_vault::Created, FolderError> {
    let mut tokens = Tokens::default();
    create_folder(name, store, agent, &mut tokens, server, &Reader, || {
        synced.set(synced.get() + 1);
        sync_ok
    })
}

#[test]
fn a_folder_answer_adds_one_entry_and_nothing_else_moves() {
    let ciphers = vec![raw(ID_1, ""), raw(ID_2, " \"k\" : [1, 2],")];
    let mut store = Store::with(vec![folder(ID_1, A)], ciphers.clone());
    let before = store.snapshot.clone().unwrap();
    let mut agent = Agent::new(vec![(A, Some("Work"))]);
    let mut server = Server::answering(vec![Ok(applied(&answer()))]);
    let synced = Cell::new(0);
    let created = run("Home", &mut store, &mut agent, &mut server, &synced, true).unwrap();
    assert_eq!(created.id.unwrap().as_str(), ID_NEW);
    assert!(!created.cache_stale);
    assert_eq!(synced.get(), 0, "a folder answer needs no sync");
    let after = store.snapshot.unwrap();
    assert_eq!(after.folders.len(), 2);
    assert_eq!(after.folders[0], before.folders[0]);
    assert_eq!(after.ciphers, ciphers);
    assert_eq!(after.synced_at, before.synced_at);
    assert_eq!(after.user_id, before.user_id);
    // What was encrypted is the typed name, once, and the request is the documented create.
    assert_eq!(agent.encrypted, [b"Home".to_vec()]);
    let (_, sent) = &server.seen[0];
    assert_eq!(sent.method, Method::Post);
    assert_eq!(sent.path, "/api/folders");
    assert_eq!(
        sent.body.as_deref(),
        Some(format!(r#"{{"name":"{NEW}"}}"#).as_str())
    );
}

#[test]
fn a_name_a_cached_folder_has_is_exists_nothing_sent_case_folded_and_unreadable_names_skipped() {
    for (typed, held) in [("work", "Work"), ("WORK", "work"), ("Work", "Work")] {
        let mut store = Store::with(vec![folder(ID_1, A)], vec![]);
        let mut agent = Agent::new(vec![(A, Some(held))]);
        let mut server = Server::answering(vec![]);
        let error = run(
            typed,
            &mut store,
            &mut agent,
            &mut server,
            &Cell::new(0),
            true,
        )
        .unwrap_err();
        assert_eq!(error, FolderError::Exists);
        assert_eq!(server.seen.len(), 0);
        assert_eq!(agent.encrypted.len(), 0);
    }
    // No trimming and no substring; a name that cannot be decrypted is not compared.
    let mut store = Store::with(vec![folder(ID_1, A), folder(ID_2, B)], vec![]);
    let mut agent = Agent::new(vec![(A, Some("Work ")), (B, None)]);
    let mut server = Server::answering(vec![Ok(applied(&answer()))]);
    run(
        "Work",
        &mut store,
        &mut agent,
        &mut server,
        &Cell::new(0),
        true,
    )
    .unwrap();
}

#[test]
fn no_cache_is_not_synced() {
    let mut store = Store::default();
    let mut agent = Agent::new(vec![]);
    let mut server = Server::answering(vec![]);
    let error = run(
        "x",
        &mut store,
        &mut agent,
        &mut server,
        &Cell::new(0),
        true,
    )
    .unwrap_err();
    assert_eq!(error, FolderError::NotSynced);
}

#[test]
fn agent_failures_stop_before_the_request() {
    for (decrypt, encrypt, expected) in [
        (Some(DecryptError::Locked), None, FolderError::Locked),
        (
            Some(DecryptError::Unavailable),
            None,
            FolderError::Unavailable,
        ),
        (None, Some(EncryptError::Locked), FolderError::Locked),
        (
            None,
            Some(EncryptError::Unsupported),
            FolderError::Unsupported,
        ),
        (None, Some(EncryptError::TooLarge), FolderError::Failed),
    ] {
        let mut store = Store::with(vec![folder(ID_1, A)], vec![]);
        let mut agent = Agent::new(vec![(A, Some("Work"))]);
        agent.decrypt_error = decrypt;
        agent.encrypt_error = encrypt;
        let mut server = Server::answering(vec![]);
        let error = run(
            "x",
            &mut store,
            &mut agent,
            &mut server,
            &Cell::new(0),
            true,
        )
        .unwrap_err();
        assert_eq!(error, expected);
        assert_eq!(server.seen.len(), 0);
    }
}

#[test]
fn a_rejected_write_syncs_once_and_leaves_the_cache_as_it_was() {
    for sync_ok in [true, false] {
        let mut store = Store::with(vec![folder(ID_1, A)], vec![]);
        let mut agent = Agent::new(vec![(A, Some("Work"))]);
        let mut server = Server::answering(vec![Err(WriteFailure::Rejected)]);
        let synced = Cell::new(0);
        let error = run("x", &mut store, &mut agent, &mut server, &synced, sync_ok).unwrap_err();
        assert_eq!(error, FolderError::Rejected { synced: sync_ok });
        assert_eq!(synced.get(), 1);
        assert_eq!(store.saves, 0, "the use case itself wrote nothing");
        assert_eq!(server.seen.len(), 1, "nothing is retried");
    }
}

#[test]
fn an_unknown_outcome_is_never_retried_syncs_nothing_and_touches_no_cache() {
    let mut store = Store::with(vec![folder(ID_1, A)], vec![]);
    let mut agent = Agent::new(vec![(A, Some("Work"))]);
    let mut server = Server::answering(vec![Err(WriteFailure::OutcomeUnknown)]);
    let synced = Cell::new(0);
    let error = run("x", &mut store, &mut agent, &mut server, &synced, true).unwrap_err();
    assert_eq!(error, FolderError::OutcomeUnknown);
    assert_eq!((synced.get(), store.saves, server.seen.len()), (0, 0, 1));
}

#[test]
fn nothing_applied_failures_map_and_sync_nothing() {
    for (failure, expected) in [
        (WriteFailure::RateLimited, FolderError::RateLimited),
        (WriteFailure::Unreachable, FolderError::Unreachable),
        (WriteFailure::Certificate, FolderError::Certificate),
        (WriteFailure::Unreadable, FolderError::Unreadable),
        (WriteFailure::Unauthorized, FolderError::SessionExpired),
    ] {
        let mut store = Store::with(vec![], vec![]);
        let mut agent = Agent::new(vec![]);
        let mut server = Server::answering(vec![Err(failure), Err(failure)]);
        let synced = Cell::new(0);
        let error = run("x", &mut store, &mut agent, &mut server, &synced, true).unwrap_err();
        assert_eq!(error, expected);
        assert_eq!(synced.get(), 0);
    }
}

#[test]
fn an_unparseable_2xx_is_a_success_that_syncs_and_warns_only_when_the_sync_fails() {
    for (sync_ok, stale) in [(true, false), (false, true)] {
        let mut store = Store::with(vec![folder(ID_1, A)], vec![]);
        let mut agent = Agent::new(vec![(A, Some("Work"))]);
        let mut server = Server::answering(vec![Ok(applied("<html>"))]);
        let synced = Cell::new(0);
        let created = run("x", &mut store, &mut agent, &mut server, &synced, sync_ok).unwrap();
        assert_eq!(created.id, None);
        assert_eq!(created.cache_stale, stale);
        assert_eq!(synced.get(), 1);
        assert_eq!(server.seen.len(), 1, "a create is never repeated");
    }
}

#[test]
fn a_failed_patch_after_an_accepted_write_is_a_success_with_a_stale_cache() {
    let mut store = Store::with(vec![folder(ID_1, A)], vec![]);
    store.fail_save = true;
    let mut agent = Agent::new(vec![(A, Some("Work"))]);
    let mut server = Server::answering(vec![Ok(applied(&answer()))]);
    let created = run(
        "x",
        &mut store,
        &mut agent,
        &mut server,
        &Cell::new(0),
        true,
    )
    .unwrap();
    assert_eq!(created.id.unwrap().as_str(), ID_NEW);
    assert!(created.cache_stale);
}

#[test]
fn a_cipher_answer_replaces_exactly_one_entry_byte_for_byte() {
    let first = raw(ID_1, "");
    let second = raw(ID_2, " \"k\" : [1,  2],");
    let third = raw(ID_NEW, "");
    let mut store = Store::with(vec![], vec![first.clone(), second]);
    let replacement = RawCipher::new(format!(r#"{{"id":"{ID_2}", "name":"y","new":true}}"#));
    put_cipher(
        &mut store,
        &Ids,
        &ItemId::parse(ID_2).unwrap(),
        replacement.clone(),
    )
    .unwrap();
    assert_eq!(
        store.snapshot.as_ref().unwrap().ciphers,
        [first.clone(), replacement]
    );
    // An id that is not there is added after the last one.
    put_cipher(
        &mut store,
        &Ids,
        &ItemId::parse(ID_NEW).unwrap(),
        third.clone(),
    )
    .unwrap();
    assert_eq!(store.snapshot.as_ref().unwrap().ciphers.len(), 3);
    assert_eq!(store.snapshot.as_ref().unwrap().ciphers[2], third);
    assert_eq!(store.snapshot.as_ref().unwrap().ciphers[0], first);
    // A removal drops that entry only.
    remove_cipher(&mut store, &Ids, &ItemId::parse(ID_1).unwrap()).unwrap();
    assert_eq!(store.snapshot.as_ref().unwrap().ciphers.len(), 2);
    remove_cipher(&mut store, &Ids, &ItemId::parse(ID_1).unwrap()).unwrap();
    assert_eq!(store.snapshot.as_ref().unwrap().ciphers.len(), 2);
}

#[test]
fn a_folder_entry_is_replaced_by_id_or_added_or_removed() {
    let mut store = Store::with(vec![folder(ID_1, A), folder(ID_2, B)], vec![]);
    put_folder(&mut store, folder(ID_1, NEW)).unwrap();
    let folders = &store.snapshot.as_ref().unwrap().folders;
    assert_eq!(folders[0], folder(ID_1, NEW));
    assert_eq!(folders[1], folder(ID_2, B));
    put_folder(&mut store, folder(ID_NEW, A)).unwrap();
    assert_eq!(store.snapshot.as_ref().unwrap().folders.len(), 3);
    remove_folder(&mut store, &FolderId::parse(ID_2).unwrap()).unwrap();
    assert_eq!(store.snapshot.as_ref().unwrap().folders.len(), 2);
    assert_eq!(
        store.snapshot.as_ref().unwrap().synced_at,
        SyncTime::parse("2025-12-31T23:59:59Z").unwrap()
    );
}

fn selecting(
    selector: &str,
    names: Vec<(&str, Option<&'static str>)>,
    folders: &[Folder],
) -> Result<FolderId, FolderSelectError> {
    select_folder(folders, selector, &mut Agent::new(names))
}

#[test]
fn a_folder_is_selected_by_a_cached_id_first_then_by_exact_name() {
    let folders = vec![folder(ID_1, A), folder(ID_2, B)];
    let names = vec![(A, Some("Work")), (B, Some("Home"))];
    assert_eq!(
        selecting(ID_2, names.clone(), &folders).unwrap().as_str(),
        ID_2
    );
    // An ID is not a name, and the shape alone selects nothing that is not cached.
    assert_eq!(folder_by_id(&folders, ID_NEW), None);
    assert_eq!(
        selecting(ID_NEW, names.clone(), &folders),
        Err(FolderSelectError::NoMatch)
    );
    assert_eq!(
        selecting("hOmE", names.clone(), &folders).unwrap().as_str(),
        ID_2
    );
    // No trimming, no substring.
    for bad in ["Home ", "Hom", ""] {
        assert_eq!(
            selecting(bad, names.clone(), &folders),
            Err(FolderSelectError::NoMatch)
        );
    }
    // An undecryptable name is selectable by ID only.
    let hidden = vec![(A, Some("Work")), (B, None)];
    assert_eq!(
        selecting(ID_2, hidden.clone(), &folders).unwrap().as_str(),
        ID_2
    );
    assert_eq!(
        selecting("Home", hidden, &folders),
        Err(FolderSelectError::NoMatch)
    );
    // Two folders with one name.
    let same = vec![(A, Some("Work")), (B, Some("work"))];
    match selecting("WORK", same, &folders) {
        Err(FolderSelectError::Ambiguous(ids)) => assert_eq!(ids.len(), 2),
        other => panic!("{other:?}"),
    }
}

#[test]
fn a_rename_replaces_the_one_entry_and_refuses_a_taken_name_also_its_own() {
    let mut store = Store::with(vec![folder(ID_1, A), folder(ID_2, B)], vec![raw(ID_1, "")]);
    let mut agent = Agent::new(vec![(A, Some("Work")), (B, Some("Home"))]);
    let mut server = Server::answering(vec![Ok(applied(&answer_for(ID_2)))]);
    let mut tokens = Tokens::default();
    let changed = rename_folder(
        "Home",
        "Play",
        &mut store,
        &mut agent,
        &mut tokens,
        &mut server,
        After {
            reader: &Reader2,
            resync: || false,
        },
    )
    .unwrap();
    assert_eq!(changed.id.as_str(), ID_2);
    assert!(!changed.cache_stale);
    let (_, sent) = &server.seen[0];
    assert_eq!(
        (sent.method, sent.path.as_str()),
        (Method::Put, format!("/api/folders/{ID_2}").as_str())
    );
    let after = store.snapshot.unwrap();
    assert_eq!(after.folders[0], folder(ID_1, A));
    assert_eq!(after.folders[1], folder(ID_2, NEW));
    assert_eq!(after.ciphers, [raw(ID_1, "")]);
    // The folder's own name is taken too: nothing is compared away.
    let mut store = Store::with(vec![folder(ID_1, A)], vec![]);
    let mut agent = Agent::new(vec![(A, Some("Work"))]);
    let mut server = Server::answering(vec![]);
    let error = rename_folder(
        ID_1,
        "work",
        &mut store,
        &mut agent,
        &mut Tokens::default(),
        &mut server,
        After {
            reader: &Reader2,
            resync: || false,
        },
    )
    .unwrap_err();
    assert_eq!(error, SelectedWriteError::Write(FolderError::Exists));
    assert_eq!(server.seen.len(), 0);
}

fn answer_for(id: &str) -> String {
    format!(
        r#"{{"id":"{id}","name":"{NEW}","object":"folder","revisionDate":"2026-02-01T00:00:00Z"}}"#
    )
}

struct Reader2;

impl FolderReader for Reader2 {
    fn folder(&self, body: &[u8]) -> Option<Folder> {
        (body == answer_for(ID_2).as_bytes()).then(|| folder(ID_2, NEW))
    }
}

/// A decryptor that must never be asked.
struct Never;

impl Decryptor for Never {
    fn decrypt(
        &mut self,
        _: &[DecryptGroup<'_>],
    ) -> Result<Vec<Vec<Result<Plaintext, FieldError>>>, DecryptError> {
        panic!("a selector that is a cached ID needs no agent");
    }

    fn open_blobs(
        &mut self,
        _: &[BlobRequest<'_>],
    ) -> Result<Vec<Result<OpenedBlob, FieldError>>, DecryptError> {
        Err(DecryptError::Failed)
    }
}

#[test]
fn a_delete_by_id_never_asks_the_agent_syncs_once_and_rewrites_no_cached_object() {
    let mut store = Store::with(vec![folder(ID_1, A)], vec![raw(ID_1, "")]);
    let mut server = Server::answering(vec![Ok(applied(""))]);
    let synced = Cell::new(0);
    let changed = delete_folder(
        ID_1,
        &store,
        &mut Never,
        &mut Tokens::default(),
        &mut server,
        || {
            synced.set(synced.get() + 1);
            true
        },
    )
    .unwrap();
    assert_eq!(
        (changed.id.as_str(), changed.cache_stale, synced.get()),
        (ID_1, false, 1)
    );
    let (_, sent) = &server.seen[0];
    assert_eq!((sent.method, sent.body.is_none()), (Method::Delete, true));
    assert_eq!(
        store.saves, 0,
        "the cache is the sync's, nothing is patched here"
    );
    // A failed sync after the accepted delete is a stale cache, not an error.
    let mut server = Server::answering(vec![Ok(applied("ignored"))]);
    let changed = delete_folder(
        ID_1,
        &store,
        &mut Never,
        &mut Tokens::default(),
        &mut server,
        || false,
    )
    .unwrap();
    assert!(changed.cache_stale);
    let _ = &mut store;
}

#[test]
fn a_rejected_delete_syncs_once_and_an_unknown_outcome_syncs_nothing() {
    let store = Store::with(vec![folder(ID_1, A)], vec![]);
    for (failure, synced_calls, expected) in [
        (
            WriteFailure::Rejected,
            1,
            FolderError::Rejected { synced: true },
        ),
        (WriteFailure::OutcomeUnknown, 0, FolderError::OutcomeUnknown),
    ] {
        let mut server = Server::answering(vec![Err(failure)]);
        let synced = Cell::new(0);
        let error = delete_folder(
            ID_1,
            &store,
            &mut Never,
            &mut Tokens::default(),
            &mut server,
            || {
                synced.set(synced.get() + 1);
                true
            },
        )
        .unwrap_err();
        assert_eq!(error, SelectedWriteError::Write(expected));
        assert_eq!((synced.get(), server.seen.len()), (synced_calls, 1));
    }
}
