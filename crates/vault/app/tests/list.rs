//! The list use cases against a fake decryptor that records what it was asked.

use std::collections::{HashMap, HashSet};

use tyr_cipherstring::CipherString;
use tyr_vault::{
    BlobRequest, CipherRead, CipherReader, DecryptError, DecryptGroup, Decryptor, DefaultMatch,
    FieldError, ItemFilter, ListError, LoadError, MatchError, NotUnderstood, OpenedBlob,
    SnapshotStore, StoreError, UriAnswer, UriGroup, UriMatcher, derive_lenient, derive_strict,
    list_folders, list_items, load_view,
};
use tyr_vault_domain::{
    Content, Fields, Folder, FolderId, ItemId, LoginItem, LoginUri, Plaintext, RawCipher,
    RevisionDate, Snapshot, SyncTime, VaultView,
};

const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// A distinct synthetic cipherstring per `n` (`TM-LEAK-7`).
fn cipher(n: usize) -> CipherString {
    let first = char::from(ALPHABET[n]);
    format!("2.AAAAAAAAAAAAAAAAAAAAAA==|{first}AAAAAAAAAAAAAAAAAAAAA==|AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")
        .parse()
        .unwrap()
}

fn date() -> RevisionDate {
    RevisionDate::parse("2026-01-15T10:30:00Z").unwrap()
}

fn uuid(prefix: char, n: usize) -> String {
    format!("{prefix}{n:07x}-4f50-4a61-8b72-93a4b5c6d7e8")
}

/// The fields of an item of the field format, for the tests that damage or remove one.
trait Held {
    fn held(&self) -> &Fields;
    fn held_mut(&mut self) -> &mut Fields;
}

impl Held for LoginItem {
    fn held(&self) -> &Fields {
        match &self.content {
            Content::Fields(fields) => fields,
            Content::Blob(_) => panic!("a blob item has no fields"),
        }
    }

    fn held_mut(&mut self) -> &mut Fields {
        match &mut self.content {
            Content::Fields(fields) => fields,
            Content::Blob(_) => panic!("a blob item has no fields"),
        }
    }
}

/// What the fake knows: the plaintext of each cipherstring, by number.
#[derive(Default)]
struct World {
    next: usize,
    plain: HashMap<String, Vec<u8>>,
    bad: HashSet<String>,
    bad_keys: HashSet<String>,
}

impl World {
    fn text(&mut self, value: &[u8]) -> CipherString {
        self.next += 1;
        let c = cipher(self.next);
        self.plain.insert(c.to_wire(), value.to_vec());
        c
    }

    fn broken(&mut self) -> CipherString {
        self.next += 1;
        let c = cipher(self.next);
        self.bad.insert(c.to_wire());
        c
    }

    fn folder(&mut self, n: usize, name: &str) -> Folder {
        Folder {
            id: FolderId::parse(&uuid('f', n)).unwrap(),
            name: self.text(name.as_bytes()),
            revision_date: date(),
        }
    }

    fn item(
        &mut self,
        n: usize,
        name: &str,
        username: Option<&str>,
        folder: Option<&Folder>,
    ) -> LoginItem {
        LoginItem {
            id: ItemId::parse(&uuid('1', n)).unwrap(),
            folder_id: folder.map(|f| f.id.clone()),
            revision_date: date(),
            item_key: Some(self.text(b"key")),
            content: Content::Fields(Fields {
                name: self.text(name.as_bytes()),
                notes: Some(self.text(b"notes")),
                username: username.map(|u| self.text(u.as_bytes())),
                password: Some(self.text(b"password")),
                totp: Some(self.text(b"totp")),
                uris: vec![LoginUri {
                    uri: self.text(b"uri"),
                    match_rule: None,
                }],
            }),
        }
    }
}

fn snapshot(folders: Vec<Folder>, items: Vec<LoginItem>) -> VaultView {
    VaultView {
        synced_at: SyncTime::from_unix_secs(1_700_000_000).unwrap(),
        folders,
        items,
        trashed: Vec::new(),
    }
}

struct Fake<'w> {
    world: &'w World,
    fail: Option<DecryptError>,
    calls: Vec<Vec<(Option<String>, Vec<String>)>>,
}

impl<'w> Fake<'w> {
    const fn new(world: &'w World) -> Self {
        Self {
            world,
            fail: None,
            calls: Vec::new(),
        }
    }
}

/// These tests never match a URL.
impl UriMatcher for Fake<'_> {
    fn match_uris(
        &mut self,
        _: &str,
        _: DefaultMatch,
        _: &[UriGroup<'_>],
    ) -> Result<Vec<UriAnswer>, MatchError> {
        Err(MatchError::Failed)
    }
}

impl Decryptor for Fake<'_> {
    fn decrypt(
        &mut self,
        groups: &[DecryptGroup<'_>],
    ) -> Result<Vec<Vec<Result<Plaintext, FieldError>>>, DecryptError> {
        self.calls.push(
            groups
                .iter()
                .map(|g| {
                    (
                        g.item_key.map(CipherString::to_wire),
                        g.fields.iter().map(|f| f.to_wire()).collect(),
                    )
                })
                .collect(),
        );
        if let Some(error) = self.fail {
            return Err(error);
        }
        Ok(groups
            .iter()
            .map(|group| {
                let key_bad = group
                    .item_key
                    .is_some_and(|k| self.world.bad_keys.contains(&k.to_wire()));
                group
                    .fields
                    .iter()
                    .map(|field| {
                        let wire = field.to_wire();
                        match self.world.plain.get(&wire) {
                            Some(bytes) if !key_bad && !self.world.bad.contains(&wire) => {
                                Ok(Plaintext::new(bytes.clone()))
                            }
                            _ => Err(FieldError),
                        }
                    })
                    .collect()
            })
            .collect())
    }

    /// These tests hold no blob item.
    fn open_blobs(
        &mut self,
        _: &[BlobRequest<'_>],
    ) -> Result<Vec<Result<OpenedBlob, FieldError>>, DecryptError> {
        Err(DecryptError::Failed)
    }
}

fn names(list: &tyr_vault::ItemList) -> Vec<&str> {
    list.items.iter().map(|i| i.name.as_str()).collect()
}

#[test]
fn it_sends_the_folder_names_and_the_name_and_username_of_each_item_and_nothing_else() {
    let mut w = World::default();
    let f = w.folder(1, "Work");
    let a = w.item(1, "alpha", Some("alice"), Some(&f));
    let b = w.item(2, "beta", None, None);
    let snap = snapshot(vec![f.clone()], vec![a.clone(), b.clone()]);
    let mut fake = Fake::new(&w);
    list_items(&snap, &mut fake, &ItemFilter::default()).unwrap();
    assert_eq!(fake.calls.len(), 1);
    let sent = &fake.calls[0];
    assert_eq!(sent.len(), 3);
    assert_eq!(sent[0], (None, vec![f.name.to_wire()]));
    assert_eq!(
        sent[1],
        (
            a.item_key.as_ref().map(CipherString::to_wire),
            vec![
                a.held().name.to_wire(),
                a.held().username.as_ref().unwrap().to_wire()
            ]
        )
    );
    assert_eq!(
        sent[2],
        (
            b.item_key.as_ref().map(CipherString::to_wire),
            vec![b.held().name.to_wire()]
        )
    );
    let all: Vec<&String> = sent.iter().flat_map(|(_, f)| f).collect();
    for secret in [&a.held().password, &a.held().totp, &a.held().notes] {
        assert!(!all.contains(&&secret.as_ref().unwrap().to_wire()));
    }
    assert!(!all.contains(&&a.held().uris[0].uri.to_wire()));
}

#[test]
fn an_item_without_a_key_is_sent_under_the_user_key() {
    let mut w = World::default();
    let mut i = w.item(1, "alpha", None, None);
    i.item_key = None;
    let snap = snapshot(vec![], vec![i]);
    let mut fake = Fake::new(&w);
    let list = list_items(&snap, &mut fake, &ItemFilter::default()).unwrap();
    assert_eq!(list.items.len(), 1);
    assert_eq!(fake.calls[0][0].0, None);
}

#[test]
fn items_are_ordered_by_lower_name_then_name_then_username_then_id() {
    let mut w = World::default();
    let items = vec![
        w.item(9, "beta", Some("zed"), None),
        w.item(8, "Alpha", Some("bob"), None),
        w.item(7, "alpha", Some("bob"), None),
        w.item(6, "alpha", None, None),
        w.item(5, "alpha", Some("bob"), None),
        w.item(4, "Beta", None, None),
        w.item(3, "ÉCLAIR", None, None),
        w.item(2, "zeta", None, None),
    ];
    let snap = snapshot(vec![], items);
    let mut fake = Fake::new(&w);
    let list = list_items(&snap, &mut fake, &ItemFilter::default()).unwrap();
    let got: Vec<(String, Option<String>, String)> = list
        .items
        .iter()
        .map(|i| {
            let username = i.username.as_ref().map(|u| u.to_string());
            (i.name.to_string(), username, i.id.as_str().to_owned())
        })
        .collect();
    let expect = |name: &str, user: Option<&str>, n: usize| {
        (name.to_owned(), user.map(str::to_owned), uuid('1', n))
    };
    assert_eq!(
        got,
        vec![
            // "Alpha" sorts before "alpha" only after the lower-cased names tie.
            expect("Alpha", Some("bob"), 8),
            expect("alpha", None, 6),
            expect("alpha", Some("bob"), 5),
            expect("alpha", Some("bob"), 7),
            expect("Beta", None, 4),
            expect("beta", Some("zed"), 9),
            expect("zeta", None, 2),
            expect("ÉCLAIR", None, 3),
        ]
    );
}

#[test]
fn folders_are_ordered_likewise_and_listed_even_when_empty() {
    let mut w = World::default();
    let folders = vec![
        w.folder(3, "work"),
        w.folder(2, "Work"),
        w.folder(1, "work"),
        w.folder(4, "Archive"),
    ];
    let snap = snapshot(folders, vec![]);
    let mut fake = Fake::new(&w);
    let list = list_folders(&snap, &mut fake).unwrap();
    let got: Vec<(&str, &str)> = list
        .folders
        .iter()
        .map(|f| (f.name.as_str(), f.id.as_str()))
        .collect();
    let (i1, i2, i3, i4) = (uuid('f', 1), uuid('f', 2), uuid('f', 3), uuid('f', 4));
    assert_eq!(
        got,
        vec![
            ("Archive", i4.as_str()),
            ("Work", i2.as_str()),
            ("work", i1.as_str()),
            ("work", i3.as_str())
        ]
    );
    assert_eq!(fake.calls.len(), 1);
    assert_eq!(fake.calls[0].len(), 1);
    assert_eq!(fake.calls[0][0].0, None);
}

fn fixture(w: &mut World) -> VaultView {
    let work = w.folder(1, "Work");
    let home = w.folder(2, "work"); // same name, another case
    let accent = w.folder(3, "Éte");
    let items = vec![
        w.item(1, "Mail", Some("alice"), Some(&work)),
        w.item(2, "Bank", None, Some(&home)),
        w.item(3, "Wiki", Some("carol"), Some(&accent)),
        w.item(4, "Loose", None, None),
    ];
    snapshot(vec![work, home, accent], items)
}

fn listed(filter: &ItemFilter) -> Vec<String> {
    let mut w = World::default();
    let snap = fixture(&mut w);
    let mut fake = Fake::new(&w);
    let list = list_items(&snap, &mut fake, filter).unwrap();
    list.items.iter().map(|i| i.name.to_string()).collect()
}

fn filter(name: Option<&str>, folder: Option<&str>) -> ItemFilter {
    ItemFilter {
        name: name.map(str::to_owned),
        folder: folder.map(str::to_owned),
        uri: None,
        default_match: DefaultMatch::Domain,
        trash: false,
    }
}

#[test]
fn name_matches_exactly_and_without_regard_to_case() {
    assert_eq!(listed(&filter(Some("mAiL"), None)), ["Mail"]);
    assert_eq!(listed(&filter(Some("mai"), None)), Vec::<String>::new());
    assert_eq!(listed(&filter(Some(""), None)), Vec::<String>::new());
}

#[test]
fn folder_matches_by_name_across_folders_of_the_same_name() {
    assert_eq!(listed(&filter(None, Some("WORK"))), ["Bank", "Mail"]);
    // non-ASCII, lower-cased on both sides
    assert_eq!(listed(&filter(None, Some("éTE"))), ["Wiki"]);
}

#[test]
fn folder_matches_by_id_of_either_case() {
    assert_eq!(listed(&filter(None, Some(&uuid('f', 1)))), ["Mail"]);
    assert_eq!(
        listed(&filter(None, Some(&uuid('f', 1).to_uppercase()))),
        ["Mail"]
    );
}

#[test]
fn both_filters_must_hold_and_nothing_selects_a_loose_item() {
    assert_eq!(listed(&filter(Some("bank"), Some("work"))), ["Bank"]);
    assert_eq!(
        listed(&filter(Some("loose"), Some("work"))),
        Vec::<String>::new()
    );
    assert_eq!(listed(&filter(None, Some(""))), Vec::<String>::new());
    assert_eq!(listed(&filter(None, Some("nothing"))), Vec::<String>::new());
}

#[test]
fn the_summaries_carry_the_folder_name_or_none() {
    let mut w = World::default();
    let snap = fixture(&mut w);
    let mut fake = Fake::new(&w);
    let list = list_items(&snap, &mut fake, &ItemFilter::default()).unwrap();
    let pairs: Vec<(&str, Option<&str>, Option<&str>)> = list
        .items
        .iter()
        .map(|i| {
            let username = i.username.as_ref().map(|u| u.as_str());
            (
                i.name.as_str(),
                username,
                i.folder.as_ref().map(|f| f.as_str()),
            )
        })
        .collect();
    assert_eq!(
        pairs,
        vec![
            ("Bank", None, Some("work")),
            ("Loose", None, None),
            ("Mail", Some("alice"), Some("Work")),
            ("Wiki", Some("carol"), Some("Éte")),
        ]
    );
}

#[test]
fn an_item_with_a_failed_key_name_or_username_is_left_out_and_counted() {
    let mut w = World::default();
    let ok = w.item(1, "ok", Some("u"), None);
    let mut bad_key = w.item(2, "key", None, None);
    bad_key.item_key = Some(w.text(b"k"));
    w.bad_keys
        .insert(bad_key.item_key.as_ref().unwrap().to_wire());
    let mut bad_name = w.item(3, "name", None, None);
    bad_name.held_mut().name = w.broken();
    let mut bad_user = w.item(4, "user", Some("u"), None);
    bad_user.held_mut().username = Some(w.broken());
    let snap = snapshot(vec![], vec![ok, bad_key, bad_name, bad_user]);
    let mut fake = Fake::new(&w);
    let list = list_items(&snap, &mut fake, &ItemFilter::default()).unwrap();
    assert_eq!(names(&list), ["ok"]);
    assert_eq!(list.skipped_items, 3);
    assert_eq!(list.skipped_folders, 0);
}

#[test]
fn non_utf8_bytes_count_as_a_failure() {
    let mut w = World::default();
    let ok = w.item(1, "ok", None, None);
    let mut odd = w.item(2, "odd", None, None);
    odd.held_mut().name = w.text(&[0xff, 0xfe]);
    let snap = snapshot(vec![], vec![ok, odd]);
    let mut fake = Fake::new(&w);
    let list = list_items(&snap, &mut fake, &ItemFilter::default()).unwrap();
    assert_eq!(names(&list), ["ok"]);
    assert_eq!(list.skipped_items, 1);
}

#[test]
fn a_failed_folder_is_counted_and_its_items_stay_with_no_folder_and_select_by_id() {
    let mut w = World::default();
    let mut damaged = w.folder(1, "gone");
    damaged.name = w.broken();
    let fine = w.folder(2, "fine");
    let inside = w.item(1, "inside", None, Some(&damaged));
    let other = w.item(2, "other", None, Some(&fine));
    let snap = snapshot(vec![damaged.clone(), fine], vec![inside, other]);

    let mut fake = Fake::new(&w);
    let list = list_items(&snap, &mut fake, &ItemFilter::default()).unwrap();
    assert_eq!(list.skipped_folders, 1);
    let inside = list
        .items
        .iter()
        .find(|i| i.name.as_str() == "inside")
        .unwrap();
    assert_eq!(inside.folder, None);

    let mut fake = Fake::new(&w);
    let by_id = list_items(&snap, &mut fake, &filter(None, Some(damaged.id.as_str()))).unwrap();
    assert_eq!(names(&by_id), ["inside"]);
    // the counts are of the whole cache, before the filters
    assert_eq!(by_id.skipped_folders, 1);

    let mut fake = Fake::new(&w);
    let folders = list_folders(&snap, &mut fake).unwrap();
    assert_eq!(folders.skipped, 1);
    assert_eq!(folders.folders.len(), 1);
    assert_eq!(folders.folders[0].name.as_str(), "fine");
}

#[test]
fn a_dangling_folder_id_shows_no_folder_and_still_selects_by_id() {
    let mut w = World::default();
    let ghost = w.folder(9, "ghost");
    let item = w.item(1, "orphan", None, Some(&ghost));
    let snap = snapshot(vec![], vec![item]);
    let mut fake = Fake::new(&w);
    let list = list_items(&snap, &mut fake, &ItemFilter::default()).unwrap();
    assert_eq!(list.items[0].folder, None);
    assert_eq!(list.skipped_folders, 0);
    let mut fake = Fake::new(&w);
    let list = list_items(&snap, &mut fake, &filter(None, Some(ghost.id.as_str()))).unwrap();
    assert_eq!(names(&list), ["orphan"]);
}

#[test]
fn nothing_usable_is_undecryptable() {
    let mut w = World::default();
    let mut item = w.item(1, "x", None, None);
    item.held_mut().name = w.broken();
    let snap = snapshot(vec![], vec![item]);
    let mut fake = Fake::new(&w);
    assert_eq!(
        list_items(&snap, &mut fake, &ItemFilter::default()).unwrap_err(),
        ListError::Undecryptable
    );
    let mut folder = w.folder(1, "x");
    folder.name = w.broken();
    let snap = snapshot(vec![folder], vec![]);
    let mut fake = Fake::new(&w);
    assert_eq!(
        list_folders(&snap, &mut fake).unwrap_err(),
        ListError::Undecryptable
    );
}

#[test]
fn an_empty_snapshot_does_not_call_the_decryptor() {
    let w = World::default();
    let snap = snapshot(vec![], vec![]);
    let mut fake = Fake::new(&w);
    let items = list_items(&snap, &mut fake, &ItemFilter::default()).unwrap();
    let folders = list_folders(&snap, &mut fake).unwrap();
    assert_eq!((items.items.len(), folders.folders.len()), (0, 0));
    assert_eq!(fake.calls.len(), 0);
}

#[test]
fn request_failures_are_passed_on() {
    let mut w = World::default();
    let snap = fixture(&mut w);
    for (error, expect) in [
        (DecryptError::Locked, ListError::Locked),
        (DecryptError::Unavailable, ListError::Unavailable),
        (DecryptError::Failed, ListError::Failed),
    ] {
        let mut fake = Fake::new(&w);
        fake.fail = Some(error);
        assert_eq!(
            list_items(&snap, &mut fake, &ItemFilter::default()).unwrap_err(),
            expect
        );
        assert_eq!(list_folders(&snap, &mut fake).unwrap_err(), expect);
    }
}

#[test]
fn a_misshapen_answer_is_a_failure() {
    struct Short;
    impl UriMatcher for Short {
        fn match_uris(
            &mut self,
            _: &str,
            _: DefaultMatch,
            _: &[UriGroup<'_>],
        ) -> Result<Vec<UriAnswer>, MatchError> {
            Err(MatchError::Failed)
        }
    }
    impl Decryptor for Short {
        fn decrypt(
            &mut self,
            _: &[DecryptGroup<'_>],
        ) -> Result<Vec<Vec<Result<Plaintext, FieldError>>>, DecryptError> {
            Ok(vec![])
        }
        fn open_blobs(
            &mut self,
            _: &[BlobRequest<'_>],
        ) -> Result<Vec<Result<OpenedBlob, FieldError>>, DecryptError> {
            Ok(vec![])
        }
    }
    let mut w = World::default();
    let snap = fixture(&mut w);
    assert_eq!(
        list_items(&snap, &mut Short, &ItemFilter::default()).unwrap_err(),
        ListError::Failed
    );
}

#[test]
fn debug_of_a_list_shows_no_name() {
    let mut w = World::default();
    let snap = fixture(&mut w);
    let mut fake = Fake::new(&w);
    let items = list_items(&snap, &mut fake, &filter(Some("secretname"), None)).unwrap();
    let all = list_items(&snap, &mut Fake::new(&w), &filter(None, Some("work"))).unwrap();
    let folders = list_folders(&snap, &mut Fake::new(&w)).unwrap();
    let shown = format!(
        "{items:?} {all:?} {:?} {folders:?} {:?} {:?}",
        all.items,
        folders.folders,
        filter(Some("secretname"), Some("work")),
    );
    for forbidden in ["Mail", "Bank", "alice", "Work", "work", "Éte", "secretname"] {
        assert!(!shown.contains(forbidden), "{forbidden} in {shown}");
    }
    assert!(shown.contains(&uuid('1', 1)));
}

struct Store(Result<Option<Snapshot>, StoreError>);

impl SnapshotStore for Store {
    fn load(&self) -> Result<Option<Snapshot>, StoreError> {
        self.0.clone()
    }
    fn save(&mut self, _: &Snapshot) -> Result<(), StoreError> {
        unreachable!()
    }
    fn delete(&mut self) -> Result<(), StoreError> {
        unreachable!()
    }
}

/// Reads a raw cipher whose text is the tag of what it is.
struct Tagged;

impl CipherReader for Tagged {
    fn read(&self, cipher: &RawCipher) -> CipherRead {
        let mut world = World::default();
        let item = world.item(1, "Kept", None, None);
        match cipher.as_str() {
            "login" => CipherRead::Login(item),
            "trashed" => CipherRead::Trashed(item),
            "blob" => CipherRead::Blob,
            "dropped" => CipherRead::Dropped,
            "odd" => CipherRead::NotUnderstood,
            _ => CipherRead::Skipped,
        }
    }
}

fn stored(ciphers: &[&str]) -> Snapshot {
    Snapshot {
        synced_at: SyncTime::from_unix_secs(1_700_000_000).unwrap(),
        user_id: None,
        folders: Vec::new(),
        ciphers: ciphers
            .iter()
            .map(|text| RawCipher::new((*text).to_owned()))
            .collect(),
    }
}

#[test]
fn load_view_reports_no_cache_and_the_stores_errors() {
    assert_eq!(
        load_view(&Store(Ok(None)), &Tagged).unwrap_err(),
        LoadError::NotSynced
    );
    for error in [StoreError::Unsafe, StoreError::Unreadable, StoreError::Io] {
        assert_eq!(
            load_view(&Store(Err(error)), &Tagged).unwrap_err(),
            LoadError::Store(error)
        );
    }
}

#[test]
fn load_view_derives_the_read_view_and_keeps_trashed_apart() {
    let snap = stored(&[
        "login", "skip", "trashed", "blob", "dropped", "odd", "login",
    ]);
    let view = load_view(&Store(Ok(Some(snap.clone()))), &Tagged).unwrap();
    assert_eq!(view.synced_at, snap.synced_at);
    // A cipher the view cannot derive is left out, not an error, and not shown.
    assert_eq!((view.items.len(), view.trashed.len()), (2, 1));
}

#[test]
fn the_strict_derivation_counts_blobs_apart_and_fails_on_a_wrong_type() {
    let snap = stored(&["login", "blob", "blob", "dropped", "skip", "trashed"]);
    let derived = derive_strict(&snap.ciphers, &Tagged).unwrap();
    assert_eq!(
        (
            derived.items.len(),
            derived.trashed.len(),
            derived.dropped,
            derived.blobs
        ),
        (1, 1, 1, 2)
    );
    let odd = stored(&["login", "odd"]);
    assert_eq!(derive_strict(&odd.ciphers, &Tagged), Err(NotUnderstood));
    assert_eq!(derive_lenient(&odd.ciphers, &Tagged).dropped, 1);
}

fn trashed_world() -> (World, VaultView) {
    let mut w = World::default();
    let live = w.item(1, "Live", None, None);
    let gone = w.item(2, "Gone", None, None);
    let mut view = snapshot(vec![], vec![live]);
    view.trashed.push(gone);
    (w, view)
}

#[test]
fn trash_lists_only_the_trashed_items_and_the_default_never_does() {
    let (w, view) = trashed_world();
    let mut fake = Fake::new(&w);
    let mut f = filter(None, None);
    let normal = list_items(&view, &mut fake, &f).unwrap();
    assert_eq!(
        normal
            .items
            .iter()
            .map(|i| i.name.as_str())
            .collect::<Vec<_>>(),
        ["Live"]
    );
    f.trash = true;
    let trash = list_items(&view, &mut fake, &f).unwrap();
    assert_eq!(
        trash
            .items
            .iter()
            .map(|i| i.name.as_str())
            .collect::<Vec<_>>(),
        ["Gone"]
    );
    // The filters combine with it.
    f.name = Some("live".to_owned());
    assert_eq!(list_items(&view, &mut fake, &f).unwrap().items.len(), 0);
}
