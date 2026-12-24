//! `create_item` against fakes of every port: the body of contracts section 21.2, one `encrypt`
//! group under a new item key in a fixed order, the refusals before any request, the answer
//! classification and the cache after an accepted create. Synthetic values only (`TM-LEAK-7`).

use std::cell::{Cell, RefCell};

use tyr_cipherstring::CipherString;
use tyr_vault::{
    AccessTokenSource, Applied, BlobRequest, CipherAnswers, CipherIds, CreateError, DecryptError,
    DecryptGroup, Decryptor, DefaultMatch, EncryptError, EncryptFieldError, EncryptGroup,
    EncryptKey, EncryptedGroup, Encryptor, FieldError, FieldKind, FolderError, FolderSelectError,
    Method, NewItem, NewUri, OpenedBlob, SnapshotStore, StoreError, TokenError, WriteFailure,
    WriteRequest, WriteServer, create_item,
};
use tyr_vault_domain::{
    Folder, FolderId, ItemId, Plaintext, RawCipher, RevisionDate, Snapshot, SyncTime, UserId,
};

const KEY: &str = "2.AAAAAAAAAAAAAAAAAAAAAA==|AAAAAAAAAAAAAAAAAAAAAA==|AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
const FOLDER_NAME: &str = "2.AAAAAAAAAAAAAAAAAAAAAQ==|AAAAAAAAAAAAAAAAAAAAAA==|AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
const USER: &str = "e0000001-4f50-4a61-8b72-93a4b5c6d7e8";
const FOLDER: &str = "f0000001-4f50-4a61-8b72-93a4b5c6d7e8";
const ID_NEW: &str = "c0000002-4f50-4a61-8b72-93a4b5c6d7e8";

fn cipher(n: usize) -> CipherString {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    // A distinct 16-byte IV per `n`; the last character of the group has zero low bits.
    let iv = format!("AAAAAAAAAAAAAAAAAAAA{}A==", ALPHABET[n % 64] as char);
    format!("2.{iv}|AAAAAAAAAAAAAAAAAAAAAA==|AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")
        .parse()
        .unwrap()
}

struct Store {
    snapshot: Option<Snapshot>,
    saves: usize,
    fail_save: bool,
}

impl Store {
    fn new(user: bool) -> Self {
        Self {
            snapshot: Some(Snapshot {
                synced_at: SyncTime::parse("2025-12-31T23:59:59Z").unwrap(),
                user_id: user.then(|| UserId::parse(USER).unwrap()),
                folders: vec![Folder {
                    id: FolderId::parse(FOLDER).unwrap(),
                    name: FOLDER_NAME.parse().unwrap(),
                    revision_date: RevisionDate::parse("2026-01-15T10:30:00Z").unwrap(),
                }],
                ciphers: vec![RawCipher::new(r#"{"id":"x"}"#.to_owned())],
            }),
            saves: 0,
            fail_save: false,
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

type Asked = Vec<(&'static str, Vec<(Vec<u8>, FieldKind)>)>;

/// Decrypts the folder's name as `folder`; encrypts each value to `cipher(n)` and records what it
/// was asked, key arrangement included.
#[derive(Default)]
struct Agent {
    groups: Asked,
    refuse_totp: bool,
    error: Option<EncryptError>,
}

impl Decryptor for Agent {
    fn decrypt(
        &mut self,
        groups: &[DecryptGroup<'_>],
    ) -> Result<Vec<Vec<Result<Plaintext, FieldError>>>, DecryptError> {
        Ok(groups
            .iter()
            .map(|group| {
                group
                    .fields
                    .iter()
                    .map(|field| {
                        if field.to_wire() == FOLDER_NAME {
                            Ok(Plaintext::new(b"folder".to_vec()))
                        } else {
                            Err(FieldError)
                        }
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
        if let Some(error) = self.error {
            return Err(error);
        }
        let mut out = Vec::new();
        for group in groups {
            let key = match group.key {
                EncryptKey::New => "new",
                EncryptKey::User => "user",
                EncryptKey::Item(_) => "item",
            };
            self.groups.push((
                key,
                group
                    .fields
                    .iter()
                    .map(|f| (f.value.expose_bytes().to_vec(), f.kind))
                    .collect(),
            ));
            let results = group
                .fields
                .iter()
                .enumerate()
                .map(|(n, field)| {
                    if self.refuse_totp && field.kind == FieldKind::TotpSecret {
                        Err(EncryptFieldError::UnsupportedTotp)
                    } else {
                        Ok(cipher(n + 10))
                    }
                })
                .collect();
            out.push(EncryptedGroup {
                item_key: Some(KEY.parse().unwrap()),
                results,
                same: Vec::new(),
            });
        }
        Ok(out)
    }
}

struct Tokens;

impl AccessTokenSource for Tokens {
    type Token = u32;
    fn current(&mut self) -> Result<u32, TokenError> {
        Ok(1)
    }
    fn renew(&mut self) -> Result<u32, TokenError> {
        Ok(2)
    }
}

struct Server {
    script: RefCell<Vec<Result<Applied, WriteFailure>>>,
    seen: Vec<WriteRequest>,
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
    fn send(&mut self, _: &u32, request: &WriteRequest) -> Result<Applied, WriteFailure> {
        self.seen.push(request.clone());
        self.script.borrow_mut().remove(0)
    }
}

fn answer() -> Applied {
    Applied {
        body: format!(r#"{{"id":"{ID_NEW}","object":"cipherDetails"}}"#).into_bytes(),
    }
}

struct Answers;

impl CipherIds for Answers {
    fn id(&self, cipher: &RawCipher) -> Option<ItemId> {
        let text = cipher.as_str();
        let start = text.find(r#""id":""#)? + 6;
        ItemId::parse(text.get(start..start + 36)?).ok()
    }
}

impl CipherAnswers for Answers {
    fn cipher(&self, body: &[u8]) -> Option<(ItemId, RawCipher)> {
        let raw = RawCipher::new(String::from_utf8(body.to_vec()).ok()?);
        let id = self.id(&raw)?;
        Some((id, raw))
    }
}

fn plain(text: &str) -> Plaintext {
    Plaintext::new(text.as_bytes().to_vec())
}

fn item() -> NewItem {
    NewItem {
        name: plain("the name"),
        username: Some(plain("alice")),
        password: Some(plain("the password")),
        totp: Some(plain("JBSWY3DPEHPK3PXP")),
        notes: Some(plain("the notes")),
        uris: vec![
            NewUri {
                uri: plain("https://one.test"),
                rule: None,
            },
            NewUri {
                uri: plain("https://two.test"),
                rule: Some(DefaultMatch::Never),
            },
        ],
        folder: Some("FOLDER".to_owned()),
    }
}

fn run(
    item: NewItem,
    store: &mut Store,
    agent: &mut Agent,
    server: &mut Server,
    synced: &Cell<u32>,
    sync_ok: bool,
) -> Result<tyr_vault::CreatedItem, CreateError> {
    create_item(item, store, agent, &mut Tokens, server, &Answers, || {
        synced.set(synced.get() + 1);
        sync_ok
    })
}

#[test]
fn every_value_is_one_group_under_a_new_key_in_a_fixed_order_and_the_body_is_21_2() {
    let (mut store, mut agent) = (Store::new(true), Agent::default());
    let mut server = Server::answering(vec![Ok(answer())]);
    let synced = Cell::new(0);
    let created = run(item(), &mut store, &mut agent, &mut server, &synced, true).unwrap();
    assert_eq!(created.id.unwrap().as_str(), ID_NEW);
    assert!(!created.cache_stale);
    assert_eq!(synced.get(), 0);

    // One group, a new key, name then username, password, TOTP secret (marked), notes, URIs.
    assert_eq!(agent.groups.len(), 1);
    let (key, fields) = &agent.groups[0];
    assert_eq!(*key, "new");
    let values: Vec<(&[u8], FieldKind)> = fields.iter().map(|(v, k)| (v.as_slice(), *k)).collect();
    assert_eq!(
        values,
        [
            (&b"the name"[..], FieldKind::Plain),
            (b"alice", FieldKind::Plain),
            (b"the password", FieldKind::Plain),
            (b"JBSWY3DPEHPK3PXP", FieldKind::TotpSecret),
            (b"the notes", FieldKind::Plain),
            // Each URI and then its checksum, the base64 SHA-256 of it.
            (b"https://one.test", FieldKind::Plain),
            (
                b"nXb94OcTZYUf8vYJxBPSEbyRHt5j94OeCW5zwwRFAzM=",
                FieldKind::Plain
            ),
            (b"https://two.test", FieldKind::Plain),
            (
                b"gbAfVgWASqcFHkzUPeEbZIxzQ2nabYidrqyZgo2T0cs=",
                FieldKind::Plain
            ),
        ]
    );

    assert_eq!(server.seen.len(), 1);
    let request = &server.seen[0];
    assert_eq!(request.method, Method::Post);
    assert_eq!(request.path, "/api/ciphers");
    let c = |n: usize| cipher(n).to_wire();
    let expected = format!(
        concat!(
            r#"{{"type":1,"key":"{key}","encryptedFor":"{user}","name":"{n0}","notes":"{n4}","#,
            r#""folderId":"{folder}","organizationId":null,"favorite":false,"reprompt":0,"#,
            r#""login":{{"username":"{n1}","password":"{n2}","totp":"{n3}","#,
            r#""uris":[{{"uri":"{n5}","uriChecksum":"{n6}","match":null}},"#,
            r#"{{"uri":"{n7}","uriChecksum":"{n8}","match":5}}]}}}}"#
        ),
        key = KEY,
        user = USER,
        folder = FOLDER,
        n0 = c(10),
        n1 = c(11),
        n2 = c(12),
        n3 = c(13),
        n4 = c(14),
        n5 = c(15),
        n6 = c(16),
        n7 = c(17),
        n8 = c(18),
    );
    assert_eq!(request.body.as_deref(), Some(expected.as_str()));
    let text = request.body.as_deref().unwrap();
    assert!(!text.contains("lastKnownRevisionDate"));

    // The cache: the answer's object, byte for byte, after the last entry.
    let snapshot = store.snapshot.unwrap();
    assert_eq!(snapshot.ciphers.len(), 2);
    assert_eq!(snapshot.ciphers[0].as_str(), r#"{"id":"x"}"#);
    assert_eq!(
        snapshot.ciphers[1].as_str(),
        std::str::from_utf8(&answer().body).unwrap()
    );
    assert_eq!(snapshot.user_id.unwrap().as_str(), USER);
}

#[test]
fn absent_values_are_null_and_make_no_entry() {
    let (mut store, mut agent) = (Store::new(true), Agent::default());
    let mut server = Server::answering(vec![Ok(answer())]);
    let bare = NewItem {
        name: plain("n"),
        username: None,
        password: None,
        totp: None,
        notes: None,
        uris: Vec::new(),
        folder: None,
    };
    run(
        bare,
        &mut store,
        &mut agent,
        &mut server,
        &Cell::new(0),
        true,
    )
    .unwrap();
    assert_eq!(agent.groups[0].1.len(), 1);
    let body = server.seen[0].body.clone().unwrap();
    assert!(body.contains(r#""notes":null,"folderId":null"#), "{body}");
    assert!(
        body.contains(r#""login":{"username":null,"password":null,"totp":null,"uris":[]}"#),
        "{body}"
    );
}

#[test]
fn the_refusals_before_the_request_send_nothing() {
    // No cache, no user id.
    let mut store = Store::new(true);
    store.snapshot = None;
    let mut server = Server::answering(vec![Ok(answer())]);
    let (mut agent, synced) = (Agent::default(), Cell::new(0));
    assert_eq!(
        run(item(), &mut store, &mut agent, &mut server, &synced, true).unwrap_err(),
        CreateError::Write(FolderError::NotSynced)
    );
    let mut store = Store::new(false);
    assert_eq!(
        run(item(), &mut store, &mut agent, &mut server, &synced, true).unwrap_err(),
        CreateError::Write(FolderError::NotSynced)
    );
    // A folder that matches nothing, and no value is encrypted.
    let mut store = Store::new(true);
    let mut wrong = item();
    wrong.folder = Some("other".to_owned());
    assert_eq!(
        run(wrong, &mut store, &mut agent, &mut server, &synced, true).unwrap_err(),
        CreateError::Select(FolderSelectError::NoMatch)
    );
    assert_eq!(agent.groups.len(), 0);
    // The agent refuses the TOTP secret: nothing is sent.
    agent.refuse_totp = true;
    assert_eq!(
        run(item(), &mut store, &mut agent, &mut server, &synced, true).unwrap_err(),
        CreateError::TotpUnsupported
    );
    // The agent fails.
    let mut broken = Agent {
        error: Some(EncryptError::Locked),
        ..Agent::default()
    };
    assert_eq!(
        run(item(), &mut store, &mut broken, &mut server, &synced, true).unwrap_err(),
        CreateError::Write(FolderError::Locked)
    );
    assert!(server.seen.is_empty(), "nothing was sent");
    assert_eq!(store.saves, 0);
}

#[test]
fn the_answers_are_classified_and_a_create_is_never_repeated() {
    let cases: Vec<(Result<Applied, WriteFailure>, FolderError, u32)> = vec![
        (
            Err(WriteFailure::Rejected),
            FolderError::Rejected { synced: true },
            1,
        ),
        (Err(WriteFailure::Unreadable), FolderError::Unreadable, 0),
        (Err(WriteFailure::RateLimited), FolderError::RateLimited, 0),
        (Err(WriteFailure::Unreachable), FolderError::Unreachable, 0),
        (Err(WriteFailure::Certificate), FolderError::Certificate, 0),
        (
            Err(WriteFailure::OutcomeUnknown),
            FolderError::OutcomeUnknown,
            0,
        ),
    ];
    for (reply, expected, syncs) in cases {
        let mut store = Store::new(true);
        let mut server = Server::answering(vec![reply]);
        let synced = Cell::new(0);
        let error = run(
            item(),
            &mut store,
            &mut Agent::default(),
            &mut server,
            &synced,
            true,
        )
        .unwrap_err();
        assert_eq!(error, CreateError::Write(expected), "{expected:?}");
        assert_eq!(server.seen.len(), 1, "{expected:?}: never repeated");
        assert_eq!(synced.get(), syncs, "{expected:?}");
        assert_eq!(store.saves, 0);
    }
}

#[test]
fn a_2xx_that_is_not_a_cipher_syncs_and_a_failed_patch_is_a_stale_cache() {
    let mut store = Store::new(true);
    let mut server = Server::answering(vec![Ok(Applied {
        body: b"{}".to_vec(),
    })]);
    let synced = Cell::new(0);
    let created = run(
        item(),
        &mut store,
        &mut Agent::default(),
        &mut server,
        &synced,
        false,
    )
    .unwrap();
    assert_eq!(created.id, None);
    assert!(created.cache_stale, "the sync failed too");
    assert_eq!(synced.get(), 1);
    assert_eq!(server.seen.len(), 1);

    let mut store = Store::new(true);
    store.fail_save = true;
    let mut server = Server::answering(vec![Ok(answer())]);
    let created = run(
        item(),
        &mut store,
        &mut Agent::default(),
        &mut server,
        &Cell::new(0),
        true,
    )
    .unwrap();
    assert_eq!(created.id.unwrap().as_str(), ID_NEW);
    assert!(created.cache_stale);
}
