//! The `sync` use case against fakes of every port.

use std::cell::RefCell;

use tyr_cipherstring::CipherString;
use tyr_vault::{
    AccessTokenSource, AccountKeyCheck, CipherRead, CipherReader, Clock, FetchError, Fetched,
    ServerFailure, SnapshotStore, StoreError, SyncError, SyncReport, TokenError, VaultServer,
    last_sync, sync,
};
use tyr_vault_domain::{
    Content, Fields, Folder, FolderId, ItemId, LoginItem, RawCipher, RevisionDate, Snapshot,
    SyncTime,
};

// A synthetic cipherstring (`TM-LEAK-7`).
const CIPHER: &str = "2.AAAAAAAAAAAAAAAAAAAAAA==|AAAAAAAAAAAAAAAAAAAAAA==|AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";

fn cipher() -> CipherString {
    CIPHER.parse().unwrap()
}

fn date() -> RevisionDate {
    RevisionDate::parse("2026-01-15T10:30:00Z").unwrap()
}

fn folder() -> Folder {
    Folder {
        id: FolderId::parse("0b1c2d3e-4f50-4a61-8b72-93a4b5c6d7e8").unwrap(),
        name: cipher(),
        revision_date: date(),
    }
}

fn item() -> LoginItem {
    LoginItem {
        id: ItemId::parse("1b1c2d3e-4f50-4a61-8b72-93a4b5c6d7e8").unwrap(),
        folder_id: None,
        revision_date: date(),
        item_key: None,
        content: Content::Fields(Fields {
            name: cipher(),
            notes: None,
            username: None,
            password: None,
            totp: None,
            uris: Vec::new(),
        }),
    }
}

fn raw(text: &str) -> RawCipher {
    RawCipher::new(text.to_owned())
}

/// Reads a raw cipher whose text is the tag of what it is.
struct Tagged;

impl CipherReader for Tagged {
    fn read(&self, cipher: &RawCipher) -> CipherRead {
        match cipher.as_str() {
            "login" => CipherRead::Login(item()),
            "trashed" => CipherRead::Trashed(item()),
            "blob" => CipherRead::Blob,
            "dropped" => CipherRead::Dropped,
            "odd" => CipherRead::NotUnderstood,
            _ => CipherRead::Skipped,
        }
    }
}

fn fetched(dropped: u32) -> Fetched {
    Fetched {
        folders: vec![folder()],
        ciphers: vec![raw("login"), raw("login"), raw("trashed")],
        user_id: None,
        account_key: Some(cipher()),
        dropped,
    }
}

#[derive(Default)]
struct Tokens {
    current: Option<Result<u32, TokenError>>,
    renew: Option<Result<u32, TokenError>>,
    current_calls: u32,
    renew_calls: u32,
}

impl AccessTokenSource for Tokens {
    type Token = u32;

    fn current(&mut self) -> Result<u32, TokenError> {
        self.current_calls += 1;
        self.current.unwrap_or(Ok(1))
    }

    fn renew(&mut self) -> Result<u32, TokenError> {
        self.renew_calls += 1;
        self.renew.unwrap_or(Ok(2))
    }
}

struct Server {
    answers: Vec<Result<Fetched, FetchError>>,
    seen: Vec<u32>,
}

impl Server {
    const fn new(answers: Vec<Result<Fetched, FetchError>>) -> Self {
        Self {
            answers,
            seen: Vec::new(),
        }
    }
}

impl VaultServer<u32> for Server {
    fn fetch(&mut self, token: &u32) -> Result<Fetched, FetchError> {
        self.seen.push(*token);
        assert!(!self.answers.is_empty(), "an unexpected request");
        self.answers.remove(0)
    }
}

struct KeyCheck(Result<bool, StoreError>);

impl AccountKeyCheck for KeyCheck {
    fn is_current(&self, _: Option<&CipherString>) -> Result<bool, StoreError> {
        self.0
    }
}

#[derive(Default)]
struct Store {
    saved: RefCell<Vec<Snapshot>>,
    save_error: Option<StoreError>,
}

impl SnapshotStore for Store {
    fn load(&self) -> Result<Option<Snapshot>, StoreError> {
        Ok(self.saved.borrow().last().cloned())
    }

    fn save(&mut self, snapshot: &Snapshot) -> Result<(), StoreError> {
        if let Some(error) = self.save_error {
            return Err(error);
        }
        self.saved.borrow_mut().push(snapshot.clone());
        Ok(())
    }

    fn delete(&mut self) -> Result<(), StoreError> {
        self.saved.borrow_mut().clear();
        Ok(())
    }
}

struct FixedClock(u64);

impl Clock for FixedClock {
    fn now(&self) -> SyncTime {
        SyncTime::from_unix_secs(self.0).unwrap()
    }
}

fn run(
    tokens: &mut Tokens,
    server: &mut Server,
    key: Result<bool, StoreError>,
    store: &mut Store,
) -> Result<SyncReport, SyncError> {
    sync(
        tokens,
        server,
        &KeyCheck(key),
        &Tagged,
        store,
        &FixedClock(1_768_473_000),
    )
}

#[test]
fn success_saves_the_snapshot_with_the_time_of_the_clock() {
    let (mut tokens, mut server, mut store) = (
        Tokens::default(),
        Server::new(vec![Ok(fetched(3))]),
        Store::default(),
    );
    let report = run(&mut tokens, &mut server, Ok(true), &mut store).unwrap();
    assert_eq!((report.items, report.folders, report.dropped), (2, 1, 3));
    assert_eq!(report.blobs, 0);
    assert_eq!(report.synced_at.to_rfc3339(), "2026-01-15T10:30:00Z");
    assert_eq!((tokens.current_calls, tokens.renew_calls), (1, 0));
    assert_eq!(server.seen, [1]);
    let saved = store.saved.borrow();
    assert_eq!(saved.len(), 1);
    assert_eq!(saved[0].synced_at, report.synced_at);
    // Every cipher is kept as it came, the trashed one included.
    assert_eq!((saved[0].cipher_count(), saved[0].folder_count()), (3, 1));
}

#[test]
fn a_refused_token_is_renewed_once_and_the_fetch_repeated_once() {
    let (mut tokens, mut server, mut store) = (
        Tokens::default(),
        Server::new(vec![Err(FetchError::Unauthorized), Ok(fetched(0))]),
        Store::default(),
    );
    run(&mut tokens, &mut server, Ok(true), &mut store).unwrap();
    assert_eq!((tokens.current_calls, tokens.renew_calls), (1, 1));
    assert_eq!(server.seen, [1, 2]);
    assert_eq!(store.saved.borrow().len(), 1);
}

#[test]
fn a_second_refusal_is_a_failure_after_exactly_two_fetches() {
    let (mut tokens, mut server, mut store) = (
        Tokens::default(),
        Server::new(vec![
            Err(FetchError::Unauthorized),
            Err(FetchError::Unauthorized),
            Ok(fetched(0)),
        ]),
        Store::default(),
    );
    let error = run(&mut tokens, &mut server, Ok(true), &mut store).unwrap_err();
    assert_eq!(error, SyncError::Failed);
    assert_eq!(server.seen.len(), 2);
    assert_eq!(tokens.renew_calls, 1);
    assert!(store.saved.borrow().is_empty());
}

#[test]
fn every_token_error_is_mapped_for_current_and_for_renew() {
    let cases = [
        (TokenError::NotSignedIn, SyncError::NotSignedIn),
        (TokenError::SessionExpired, SyncError::SessionExpired),
        (
            TokenError::Server(ServerFailure::RateLimited),
            SyncError::RateLimited,
        ),
        (
            TokenError::Server(ServerFailure::Unreachable),
            SyncError::Unreachable,
        ),
        (
            TokenError::Server(ServerFailure::Certificate),
            SyncError::Certificate,
        ),
        (
            TokenError::Server(ServerFailure::NotUnderstood),
            SyncError::Failed,
        ),
        (
            TokenError::State(StoreError::Unsafe),
            SyncError::State(StoreError::Unsafe),
        ),
        (
            TokenError::State(StoreError::Unreadable),
            SyncError::State(StoreError::Unreadable),
        ),
        (
            TokenError::State(StoreError::Io),
            SyncError::State(StoreError::Io),
        ),
    ];
    for (token_error, expected) in cases {
        let mut tokens = Tokens {
            current: Some(Err(token_error)),
            ..Tokens::default()
        };
        let (mut server, mut store) = (Server::new(Vec::new()), Store::default());
        assert_eq!(
            run(&mut tokens, &mut server, Ok(true), &mut store),
            Err(expected)
        );
        assert_eq!(server.seen.len(), 0);

        let mut tokens = Tokens {
            renew: Some(Err(token_error)),
            ..Tokens::default()
        };
        let mut server = Server::new(vec![Err(FetchError::Unauthorized)]);
        assert_eq!(
            run(&mut tokens, &mut server, Ok(true), &mut store),
            Err(expected)
        );
        assert_eq!(server.seen.len(), 1);
        assert!(store.saved.borrow().is_empty());
    }
}

#[test]
fn every_fetch_failure_is_mapped_without_a_renewal() {
    let cases = [
        (ServerFailure::RateLimited, SyncError::RateLimited),
        (ServerFailure::Unreachable, SyncError::Unreachable),
        (ServerFailure::Certificate, SyncError::Certificate),
        (ServerFailure::NotUnderstood, SyncError::Failed),
    ];
    for (failure, expected) in cases {
        let (mut tokens, mut store) = (Tokens::default(), Store::default());
        let mut server = Server::new(vec![Err(FetchError::Failure(failure))]);
        assert_eq!(
            run(&mut tokens, &mut server, Ok(true), &mut store),
            Err(expected)
        );
        assert_eq!(tokens.renew_calls, 0);
        assert!(store.saved.borrow().is_empty());

        // The same failure on the retry.
        let mut tokens = Tokens::default();
        let mut server = Server::new(vec![
            Err(FetchError::Unauthorized),
            Err(FetchError::Failure(failure)),
        ]);
        assert_eq!(
            run(&mut tokens, &mut server, Ok(true), &mut store),
            Err(expected)
        );
        assert!(store.saved.borrow().is_empty());
    }
}

#[test]
fn a_key_that_is_not_current_expires_the_session_and_writes_nothing() {
    let (mut tokens, mut server, mut store) = (
        Tokens::default(),
        Server::new(vec![Ok(fetched(0))]),
        Store::default(),
    );
    let error = run(&mut tokens, &mut server, Ok(false), &mut store).unwrap_err();
    assert_eq!(error, SyncError::SessionExpired);
    assert!(store.saved.borrow().is_empty());
}

#[test]
fn a_key_check_that_cannot_read_the_state_is_a_state_error() {
    let (mut tokens, mut server, mut store) = (
        Tokens::default(),
        Server::new(vec![Ok(fetched(0))]),
        Store::default(),
    );
    let error = run(
        &mut tokens,
        &mut server,
        Err(StoreError::Unreadable),
        &mut store,
    )
    .unwrap_err();
    assert_eq!(error, SyncError::State(StoreError::Unreadable));
    assert!(store.saved.borrow().is_empty());
}

#[test]
fn save_failures_are_mapped() {
    for (failure, expected) in [
        (StoreError::Io, SyncError::Failed),
        (StoreError::Unsafe, SyncError::State(StoreError::Unsafe)),
        (
            StoreError::Unreadable,
            SyncError::State(StoreError::Unreadable),
        ),
    ] {
        let (mut tokens, mut server) = (Tokens::default(), Server::new(vec![Ok(fetched(0))]));
        let mut store = Store {
            save_error: Some(failure),
            ..Store::default()
        };
        assert_eq!(
            run(&mut tokens, &mut server, Ok(true), &mut store),
            Err(expected)
        );
        assert!(store.saved.borrow().is_empty());
    }
}

#[test]
fn an_error_leaves_the_previous_snapshot_as_it_was() {
    let mut store = Store::default();
    let (mut tokens, mut server) = (Tokens::default(), Server::new(vec![Ok(fetched(0))]));
    run(&mut tokens, &mut server, Ok(true), &mut store).unwrap();
    let before = store.load().unwrap();
    let mut server = Server::new(vec![Err(FetchError::Failure(ServerFailure::Unreachable))]);
    run(&mut Tokens::default(), &mut server, Ok(true), &mut store).unwrap_err();
    assert_eq!(store.load().unwrap(), before);
}

fn snapshot_at(secs: u64) -> Snapshot {
    Snapshot {
        synced_at: SyncTime::from_unix_secs(secs).unwrap(),
        user_id: None,
        folders: Vec::new(),
        ciphers: Vec::new(),
    }
}

struct Failing(StoreError);

impl SnapshotStore for Failing {
    fn load(&self) -> Result<Option<Snapshot>, StoreError> {
        Err(self.0)
    }
    fn save(&mut self, _: &Snapshot) -> Result<(), StoreError> {
        Err(self.0)
    }
    fn delete(&mut self) -> Result<(), StoreError> {
        Err(self.0)
    }
}

#[test]
fn last_sync_is_none_without_a_snapshot() {
    assert_eq!(last_sync(&Store::default()).unwrap(), None);
}

#[test]
fn last_sync_is_the_snapshots_time() {
    let store = Store::default();
    store.saved.borrow_mut().push(snapshot_at(1_700_000_000));
    assert_eq!(
        last_sync(&store).unwrap(),
        Some(SyncTime::from_unix_secs(1_700_000_000).unwrap())
    );
}

#[test]
fn last_sync_returns_the_stores_error() {
    for error in [StoreError::Unsafe, StoreError::Unreadable, StoreError::Io] {
        assert_eq!(last_sync(&Failing(error)).unwrap_err(), error);
    }
}

fn fetched_ciphers(tags: &[&str]) -> Fetched {
    Fetched {
        ciphers: tags.iter().map(|tag| raw(tag)).collect(),
        ..fetched(1)
    }
}

#[test]
fn blob_ciphers_are_kept_counted_on_their_own_and_not_dropped() {
    let (mut tokens, mut store) = (Tokens::default(), Store::default());
    let mut server = Server::new(vec![Ok(fetched_ciphers(&[
        "login", "blob", "blob", "dropped",
    ]))]);
    let report = run(&mut tokens, &mut server, Ok(true), &mut store).unwrap();
    // One folder entry the fetch dropped plus one cipher the view dropped; the blobs are apart.
    assert_eq!((report.items, report.dropped, report.blobs), (1, 2, 2));
    assert_eq!(store.saved.borrow()[0].cipher_count(), 4);
}

#[test]
fn a_cipher_with_a_field_of_the_wrong_type_fails_the_sync_and_keeps_the_cache() {
    let mut store = Store::default();
    let mut server = Server::new(vec![Ok(fetched(0))]);
    run(&mut Tokens::default(), &mut server, Ok(true), &mut store).unwrap();
    let before = store.load().unwrap();
    let mut server = Server::new(vec![Ok(fetched_ciphers(&["login", "odd"]))]);
    let error = run(&mut Tokens::default(), &mut server, Ok(true), &mut store).unwrap_err();
    assert_eq!(error, SyncError::Failed);
    assert_eq!(store.load().unwrap(), before);
}
