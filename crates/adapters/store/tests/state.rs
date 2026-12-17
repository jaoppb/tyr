//! The files of `local-state.md` on a scratch directory. Synthetic values only (`TM-LEAK-7`).

use std::ffi::OsStr;
use std::fs;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};

use serde_json::Value;
use tyr_identity::{LocalState, StateError};
use tyr_identity_domain::{
    Account, CaFile, DeviceId, Email, KdfParams, ProtectedUserKey, RefreshToken, ServerUrl, Session,
};
use tyr_store::{EntryKind, StateDir, check_entry, resolve_state_dir};

const KEY: &str = "2.AAAAAAAAAAAAAAAAAAAAAA==|AAAAAAAAAAAAAAAAAAAAAA==|AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
const TOKEN: &str = "sentinel-refresh-token-0002";

fn scratch() -> PathBuf {
    static N: AtomicU32 = AtomicU32::new(0);
    let dir = std::env::temp_dir().join(format!(
        "tyr-store-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::Relaxed)
    ));
    fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
    dir
}

fn account(ca: Option<&str>) -> Account {
    Account {
        server: ServerUrl::parse("https://vault.example.test").unwrap(),
        email: Email::parse("user@example.test").unwrap(),
        device_id: DeviceId::parse("0a1b2c3d-0000-4000-8000-0123456789ab").unwrap(),
        ca_file: ca.map(|p| CaFile::new(PathBuf::from(p)).unwrap()),
    }
}

fn session(kdf: KdfParams) -> Session {
    Session {
        refresh_token: RefreshToken::new(TOKEN.to_owned()),
        kdf,
        protected_key: KEY.parse::<ProtectedUserKey>().unwrap(),
    }
}

const PBKDF2: KdfParams = KdfParams::Pbkdf2 {
    iterations: 600_000,
};
const ARGON2: KdfParams = KdfParams::Argon2id {
    iterations: 3,
    memory_mib: 64,
    parallelism: 4,
};

fn mode(path: &Path) -> u32 {
    fs::metadata(path).unwrap().permissions().mode() & 0o777
}

fn names(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    names
}

/// A state directory below a scratch parent, which does not exist yet.
fn fresh() -> (PathBuf, StateDir, PathBuf) {
    let parent = scratch();
    let path = parent.join("state").join("tyr");
    (parent, StateDir::at(path.clone()), path)
}

#[test]
fn both_files_round_trip_for_both_kdf_kinds() {
    for kdf in [PBKDF2, ARGON2] {
        let (parent, mut state, _) = fresh();
        state
            .save_account(&account(Some("/etc/tyr/ca.pem")))
            .unwrap();
        state.save_session(&session(kdf)).unwrap();
        assert_eq!(
            state.load_account().unwrap(),
            Some(account(Some("/etc/tyr/ca.pem")))
        );
        let loaded = state.load_session().unwrap().unwrap();
        assert_eq!(loaded.kdf, kdf);
        assert_eq!(loaded.refresh_token.expose_str(), TOKEN);
        assert_eq!(loaded.protected_key.to_wire(), KEY);
        fs::remove_dir_all(parent).unwrap();
    }
}

#[test]
fn an_account_without_a_ca_file_round_trips() {
    let (parent, mut state, _) = fresh();
    state.save_account(&account(None)).unwrap();
    assert_eq!(state.load_account().unwrap(), Some(account(None)));
    fs::remove_dir_all(parent).unwrap();
}

#[test]
fn a_missing_directory_or_file_is_absent() {
    let (parent, mut state, path) = fresh();
    assert_eq!(state.load_account().unwrap(), None);
    assert!(state.load_session().unwrap().is_none());
    state.delete_session().unwrap();
    assert!(!path.exists(), "reading must not create the directory");
    fs::remove_dir_all(parent).unwrap();
}

#[test]
fn resolve_state_dir_truth_table() {
    let cases: [(Option<&str>, Option<&str>, Option<&str>); 9] = [
        (Some("/x/state"), Some("/home/u"), Some("/x/state/tyr")),
        (None, Some("/home/u"), Some("/home/u/.local/state/tyr")),
        (Some(""), Some("/home/u"), Some("/home/u/.local/state/tyr")),
        (
            Some("relative"),
            Some("/home/u"),
            Some("/home/u/.local/state/tyr"),
        ),
        (Some("/x/state"), None, Some("/x/state/tyr")),
        (None, None, None),
        (Some(""), Some(""), None),
        (Some("relative"), Some("relative"), None),
        (None, Some(""), None),
    ];
    for (xdg, home, expected) in cases {
        let got = resolve_state_dir(xdg.map(OsStr::new), home.map(OsStr::new));
        assert_eq!(got, expected.map(PathBuf::from), "{xdg:?} {home:?}");
    }
}

#[test]
fn the_directory_is_created_0700_and_the_files_0600() {
    let (parent, mut state, path) = fresh();
    state.save_account(&account(None)).unwrap();
    state.save_session(&session(PBKDF2)).unwrap();
    assert_eq!(mode(&path), 0o700);
    assert_eq!(mode(&path.join("account.json")), 0o600);
    assert_eq!(mode(&path.join("session.json")), 0o600);
    fs::remove_dir_all(parent).unwrap();
}

#[test]
fn an_unsafe_directory_is_refused_and_never_repaired() {
    let (parent, mut state, path) = fresh();
    state.save_account(&account(None)).unwrap();
    state.save_session(&session(PBKDF2)).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(state.load_account().unwrap_err(), StateError::Unsafe);
    assert!(matches!(state.load_session(), Err(StateError::Unsafe)));
    assert_eq!(
        state.save_account(&account(None)).unwrap_err(),
        StateError::Unsafe
    );
    assert_eq!(state.delete_session().unwrap_err(), StateError::Unsafe);
    assert_eq!(mode(&path), 0o755);
    assert!(path.join("session.json").exists());
    fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
    fs::remove_dir_all(parent).unwrap();
}

#[test]
fn a_symlinked_directory_is_refused() {
    let parent = scratch();
    let real = parent.join("real");
    fs::DirBuilder::new().mode(0o700).create(&real).unwrap();
    let link = parent.join("link");
    symlink(&real, &link).unwrap();
    let mut state = StateDir::at(link);
    assert_eq!(state.load_account().unwrap_err(), StateError::Unsafe);
    assert_eq!(
        state.save_account(&account(None)).unwrap_err(),
        StateError::Unsafe
    );
    assert_eq!(names(&real), Vec::<String>::new());
    fs::remove_dir_all(parent).unwrap();
}

#[test]
fn a_file_where_the_directory_should_be_is_refused() {
    let parent = scratch();
    let path = parent.join("tyr");
    fs::write(&path, b"x").unwrap();
    assert_eq!(
        StateDir::at(path).load_account().unwrap_err(),
        StateError::Unsafe
    );
    fs::remove_dir_all(parent).unwrap();
}

#[test]
fn files_with_group_or_other_bits_are_refused() {
    for bits in [0o640, 0o604, 0o660, 0o666, 0o644] {
        let (parent, mut state, path) = fresh();
        state.save_account(&account(None)).unwrap();
        state.save_session(&session(PBKDF2)).unwrap();
        for name in ["account.json", "session.json"] {
            fs::set_permissions(path.join(name), fs::Permissions::from_mode(bits)).unwrap();
        }
        assert_eq!(
            state.load_account().unwrap_err(),
            StateError::Unsafe,
            "{bits:o}"
        );
        assert!(
            matches!(state.load_session(), Err(StateError::Unsafe)),
            "{bits:o}"
        );
        fs::remove_dir_all(parent).unwrap();
    }
}

#[test]
fn a_read_only_owner_file_is_accepted() {
    let (parent, mut state, path) = fresh();
    state.save_account(&account(None)).unwrap();
    fs::set_permissions(path.join("account.json"), fs::Permissions::from_mode(0o400)).unwrap();
    assert!(state.load_account().unwrap().is_some());
    fs::remove_dir_all(parent).unwrap();
}

#[test]
fn a_symlinked_file_is_refused() {
    let (parent, mut state, path) = fresh();
    state.save_account(&account(None)).unwrap();
    let real = parent.join("elsewhere.json");
    fs::rename(path.join("account.json"), &real).unwrap();
    symlink(&real, path.join("account.json")).unwrap();
    assert_eq!(state.load_account().unwrap_err(), StateError::Unsafe);
    fs::remove_dir_all(parent).unwrap();
}

#[test]
fn a_foreign_owner_is_refused_by_the_pure_check() {
    assert_eq!(check_entry(EntryKind::File, 1000, 0o600, 1000), Ok(()));
    assert_eq!(
        check_entry(EntryKind::File, 1001, 0o600, 1000),
        Err(StateError::Unsafe)
    );
    assert_eq!(check_entry(EntryKind::Directory, 1000, 0o700, 1000), Ok(()));
    assert_eq!(
        check_entry(EntryKind::Directory, 0, 0o700, 1000),
        Err(StateError::Unsafe)
    );
    assert_eq!(
        check_entry(EntryKind::Directory, 1000, 0o750, 1000),
        Err(StateError::Unsafe)
    );
    assert_eq!(
        check_entry(EntryKind::Directory, 1000, 0o500, 1000),
        Err(StateError::Unsafe)
    );
    assert_eq!(
        check_entry(EntryKind::Symlink, 1000, 0o600, 1000),
        Err(StateError::Unsafe)
    );
    assert_eq!(
        check_entry(EntryKind::Other, 1000, 0o600, 1000),
        Err(StateError::Unsafe)
    );
}

fn keys(path: &Path) -> Vec<String> {
    let value: Value = serde_json::from_slice(&fs::read(path).unwrap()).unwrap();
    let mut keys: Vec<String> = value.as_object().unwrap().keys().cloned().collect();
    keys.sort();
    keys
}

#[test]
fn the_files_hold_exactly_the_closed_key_set() {
    for kdf in [PBKDF2, ARGON2] {
        let (parent, mut state, path) = fresh();
        state.save_account(&account(None)).unwrap();
        state.save_session(&session(kdf)).unwrap();
        assert_eq!(
            keys(&path.join("account.json")),
            ["ca_file", "device_id", "email", "server", "version"]
        );
        assert_eq!(
            keys(&path.join("session.json")),
            ["kdf", "protected_key", "refresh_token", "version"]
        );
        let session_json: Value =
            serde_json::from_slice(&fs::read(path.join("session.json")).unwrap()).unwrap();
        let mut kdf_keys: Vec<&str> = session_json["kdf"]
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        kdf_keys.sort_unstable();
        let expected: &[&str] = if kdf == PBKDF2 {
            &["iterations", "kind"]
        } else {
            &["iterations", "kind", "memory_mib", "parallelism"]
        };
        assert_eq!(kdf_keys, expected);
        assert_eq!(session_json["version"], 1);
        fs::remove_dir_all(parent).unwrap();
    }
}

#[test]
fn no_temporary_file_is_left_after_a_write() {
    let (parent, mut state, path) = fresh();
    state.save_account(&account(None)).unwrap();
    state.save_session(&session(PBKDF2)).unwrap();
    state.save_session(&session(ARGON2)).unwrap();
    assert_eq!(names(&path), ["account.json", "session.json"]);
    fs::remove_dir_all(parent).unwrap();
}

#[test]
fn a_write_that_cannot_complete_leaves_the_old_file_intact() {
    // The rename fails because the target is a non-empty directory; the temporary file is removed.
    let (parent, mut state, path) = fresh();
    state.save_account(&account(None)).unwrap();
    let before = fs::read(path.join("account.json")).unwrap();
    fs::create_dir(path.join("session.json")).unwrap();
    fs::write(path.join("session.json").join("keep"), b"x").unwrap();
    assert_eq!(
        state.save_session(&session(PBKDF2)).unwrap_err(),
        StateError::Io
    );
    assert_eq!(names(&path), ["account.json", "session.json"]);
    assert_eq!(fs::read(path.join("account.json")).unwrap(), before);

    // The temporary name is taken by something that cannot be replaced: nothing is written.
    let tmp = path.join(format!(".account.json.tmp.{}", std::process::id()));
    fs::create_dir(&tmp).unwrap();
    assert_eq!(
        state
            .save_account(&account(Some("/etc/tyr/other.pem")))
            .unwrap_err(),
        StateError::Io
    );
    assert_eq!(fs::read(path.join("account.json")).unwrap(), before);
    fs::remove_dir_all(parent).unwrap();
}

#[test]
fn delete_session_removes_leftovers_and_keeps_the_account_byte_identical() {
    let (parent, mut state, path) = fresh();
    state
        .save_account(&account(Some("/etc/tyr/ca.pem")))
        .unwrap();
    state.save_session(&session(PBKDF2)).unwrap();
    fs::write(path.join(".session.json.tmp.12345"), TOKEN).unwrap();
    let account_before = fs::read(path.join("account.json")).unwrap();
    state.delete_session().unwrap();
    assert_eq!(names(&path), ["account.json"]);
    assert_eq!(fs::read(path.join("account.json")).unwrap(), account_before);
    assert!(state.load_session().unwrap().is_none());
    // A second delete is fine.
    state.delete_session().unwrap();
    fs::remove_dir_all(parent).unwrap();
}

fn put(path: &Path, name: &str, contents: &[u8]) {
    let file = path.join(name);
    fs::write(&file, contents).unwrap();
    fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();
}

fn seeded() -> (PathBuf, StateDir, PathBuf) {
    let (parent, mut state, path) = fresh();
    state.save_account(&account(None)).unwrap();
    (parent, state, path)
}

#[test]
fn corrupt_json_a_wrong_version_and_bad_values_are_unreadable() {
    let good_session = format!(
        r#"{{"version":1,"refresh_token":"{TOKEN}","kdf":{{"kind":"pbkdf2","iterations":1}},"protected_key":"{KEY}"}}"#
    );
    let bad_sessions = [
        "not json".to_owned(),
        "{}".to_owned(),
        good_session.replace(r#""version":1"#, r#""version":2"#),
        good_session.replace(r#""version":1"#, r#""version":"1""#),
        good_session.replace("pbkdf2", "scrypt"),
        good_session.replace(KEY, "0.AAAA"),
        good_session.replace(KEY, "garbage"),
    ];
    for bad in bad_sessions {
        let (parent, state, path) = seeded();
        put(&path, "session.json", bad.as_bytes());
        assert!(
            matches!(state.load_session(), Err(StateError::Unreadable)),
            "{bad}"
        );
        fs::remove_dir_all(parent).unwrap();
    }
    let good_account = r#"{"version":1,"server":"https://vault.example.test","email":"user@example.test","device_id":"0a1b2c3d-0000-4000-8000-0123456789ab","ca_file":null}"#;
    let bad_accounts = [
        "not json".to_owned(),
        good_account.replace(r#""version":1"#, r#""version":2"#),
        good_account.replace("https://vault", "http://vault"),
        good_account.replace("user@", "user"),
        good_account.replace("0a1b2c3d", "0A1B2C3D"),
        good_account.replace("null", r#""relative.pem""#),
    ];
    for bad in bad_accounts {
        let (parent, state, path) = seeded();
        put(&path, "account.json", bad.as_bytes());
        assert!(
            matches!(state.load_account(), Err(StateError::Unreadable)),
            "{bad}"
        );
        fs::remove_dir_all(parent).unwrap();
    }
}

#[test]
fn unknown_fields_are_ignored() {
    let (parent, mut state, path) = fresh();
    state.save_account(&account(None)).unwrap();
    let text = fs::read_to_string(path.join("account.json")).unwrap();
    put(
        &path,
        "account.json",
        text.replacen('{', r#"{"future":true,"#, 1).as_bytes(),
    );
    assert!(state.load_account().unwrap().is_some());
    fs::remove_dir_all(parent).unwrap();
}

#[test]
fn a_session_without_an_account_is_unreadable() {
    let (parent, mut state, path) = fresh();
    state.save_account(&account(None)).unwrap();
    state.save_session(&session(PBKDF2)).unwrap();
    fs::remove_file(path.join("account.json")).unwrap();
    assert!(matches!(state.load_session(), Err(StateError::Unreadable)));
    fs::remove_dir_all(parent).unwrap();
}

#[test]
fn an_oversized_file_is_unreadable_and_the_limit_itself_is_read() {
    let (parent, state, path) = seeded();
    put(&path, "session.json", &vec![b' '; 64 * 1024 + 1]);
    assert!(matches!(state.load_session(), Err(StateError::Unreadable)));
    // Exactly the limit is read (and then fails to parse, which is also Unreadable, not Io).
    put(&path, "session.json", &vec![b' '; 64 * 1024]);
    assert!(matches!(state.load_session(), Err(StateError::Unreadable)));
    fs::remove_dir_all(parent).unwrap();
}

// The vault cache, `vault.json` (`local-state.md` section 3).

mod cache {
    use std::fs;
    use std::os::unix::fs::{PermissionsExt, symlink};
    use std::path::Path;

    use serde_json::Value;
    use tyr_cipherstring::CipherString;
    use tyr_identity::LocalState;
    use tyr_store::StateDir;
    use tyr_vault::{SnapshotStore, StoreError};
    use tyr_vault_domain::{
        Folder, FolderId, ItemId, LoginItem, LoginUri, RevisionDate, Snapshot, SyncTime,
    };

    use super::{PBKDF2, account, fresh, mode, names, put, session};

    // Synthetic cipherstrings (`TM-LEAK-7`) that differ in each part.
    const CIPHERS: [&str; 3] = [
        "2.AAAAAAAAAAAAAAAAAAAAAA==|AAAAAAAAAAAAAAAAAAAAAA==|AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
        "2.BBBBBBBBBBBBBBBBBBBBBA==|AAAAAAAAAAAAAAAAAAAAAA==|AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAQ=",
        "2.AAAAAAAAAAAAAAAAAAAAAA==|CCCCCCCCCCCCCCCCCCCCCA==|AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
    ];

    fn cipher(index: usize) -> CipherString {
        CIPHERS[index].parse().unwrap()
    }

    fn date() -> RevisionDate {
        RevisionDate::parse("2026-01-15T10:30:00.123456Z").unwrap()
    }

    fn snapshot() -> Snapshot {
        let full = LoginItem {
            id: ItemId::parse("10000000-0000-4000-8000-000000000001").unwrap(),
            folder_id: Some(FolderId::parse("f0000000-0000-4000-8000-000000000001").unwrap()),
            revision_date: date(),
            item_key: Some(cipher(0)),
            name: cipher(1),
            notes: Some(cipher(2)),
            username: Some(cipher(0)),
            password: Some(cipher(1)),
            totp: Some(cipher(2)),
            uris: vec![
                LoginUri {
                    uri: cipher(0),
                    match_rule: None,
                },
                LoginUri {
                    uri: cipher(1),
                    match_rule: Some(4),
                },
            ],
        };
        let bare = LoginItem {
            id: ItemId::parse("10000000-0000-4000-8000-000000000002").unwrap(),
            folder_id: None,
            revision_date: date(),
            item_key: None,
            name: cipher(2),
            notes: None,
            username: None,
            password: None,
            totp: None,
            uris: Vec::new(),
        };
        Snapshot {
            synced_at: SyncTime::parse("2026-01-15T10:30:00Z").unwrap(),
            folders: vec![Folder {
                id: FolderId::parse("f0000000-0000-4000-8000-000000000001").unwrap(),
                name: cipher(1),
                revision_date: date(),
            }],
            items: vec![full, bare],
        }
    }

    fn document(path: &Path) -> Value {
        serde_json::from_slice(&fs::read(path.join("vault.json")).unwrap()).unwrap()
    }

    fn sorted_keys(value: &Value) -> Vec<&str> {
        let mut keys: Vec<&str> = value
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        keys.sort_unstable();
        keys
    }

    /// A directory with an account and a session, and a saved snapshot.
    fn saved() -> (std::path::PathBuf, StateDir, std::path::PathBuf) {
        let (parent, mut state, path) = fresh();
        state.save_account(&account(None)).unwrap();
        state.save_session(&session(PBKDF2)).unwrap();
        state.save(&snapshot()).unwrap();
        (parent, state, path)
    }

    #[test]
    fn a_snapshot_round_trips_and_the_file_is_0600() {
        let (parent, state, path) = saved();
        assert_eq!(state.load().unwrap(), Some(snapshot()));
        assert_eq!(mode(&path.join("vault.json")), 0o600);
        assert_eq!(mode(&path), 0o700);
        fs::remove_dir_all(parent).unwrap();
    }

    #[test]
    fn a_missing_cache_is_absent() {
        let (parent, state, path) = fresh();
        assert_eq!(state.load().unwrap(), None);
        fs::create_dir_all(&path).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
        assert_eq!(state.load().unwrap(), None);
        fs::remove_dir_all(parent).unwrap();
    }

    #[test]
    fn every_cipherstring_is_stored_as_the_same_text() {
        let (parent, _, path) = saved();
        let text = fs::read_to_string(path.join("vault.json")).unwrap();
        for cipher in CIPHERS {
            assert!(text.contains(cipher), "{cipher}");
        }
        fs::remove_dir_all(parent).unwrap();
    }

    #[test]
    fn the_file_holds_exactly_the_closed_key_set() {
        let (parent, _, path) = saved();
        let document = document(&path);
        assert_eq!(
            sorted_keys(&document),
            ["folders", "items", "synced_at", "version"]
        );
        assert_eq!(document["version"], 2);
        assert_eq!(document["synced_at"], "2026-01-15T10:30:00Z");
        assert_eq!(
            sorted_keys(&document["folders"][0]),
            ["id", "name", "revision_date"]
        );
        for item in document["items"].as_array().unwrap() {
            assert_eq!(
                sorted_keys(item),
                [
                    "folder_id",
                    "id",
                    "key",
                    "name",
                    "notes",
                    "password",
                    "revision_date",
                    "totp",
                    "uris",
                    "username",
                ]
            );
        }
        // Absent values are written as `null`, not left out.
        assert_eq!(document["items"][1]["key"], Value::Null);
        assert_eq!(document["items"][1]["uris"], serde_json::json!([]));
        fs::remove_dir_all(parent).unwrap();
    }

    #[test]
    fn no_temporary_file_is_left_after_a_write() {
        let (parent, mut state, path) = saved();
        state.save(&snapshot()).unwrap();
        assert_eq!(names(&path), ["account.json", "session.json", "vault.json"]);
        fs::remove_dir_all(parent).unwrap();
    }

    #[test]
    fn a_file_with_a_group_or_other_bit_is_refused() {
        for bits in [0o640, 0o604, 0o660, 0o666, 0o644] {
            let (parent, state, path) = saved();
            fs::set_permissions(path.join("vault.json"), fs::Permissions::from_mode(bits)).unwrap();
            assert_eq!(state.load().unwrap_err(), StoreError::Unsafe, "{bits:o}");
            fs::remove_dir_all(parent).unwrap();
        }
        let (parent, state, path) = saved();
        fs::set_permissions(path.join("vault.json"), fs::Permissions::from_mode(0o400)).unwrap();
        assert_eq!(state.load().unwrap(), Some(snapshot()));
        fs::remove_dir_all(parent).unwrap();
    }

    #[test]
    fn a_symbolic_link_is_refused() {
        let (parent, state, path) = saved();
        fs::rename(path.join("vault.json"), parent.join("real.json")).unwrap();
        symlink(parent.join("real.json"), path.join("vault.json")).unwrap();
        assert_eq!(state.load().unwrap_err(), StoreError::Unsafe);
        fs::remove_dir_all(parent).unwrap();
    }

    #[test]
    fn the_rule_of_each_uri_is_stored_and_read_back() {
        let (parent, state, path) = saved();
        let document = document(&path);
        assert_eq!(
            document["items"][0]["uris"][0],
            serde_json::json!({"uri": CIPHERS[0], "match": null})
        );
        assert_eq!(document["items"][0]["uris"][1]["match"], 4);
        let loaded = state.load().unwrap().unwrap();
        assert_eq!(loaded.items[0].uris[0].match_rule, None);
        assert_eq!(loaded.items[0].uris[1].match_rule, Some(4));
        fs::remove_dir_all(parent).unwrap();
    }

    #[test]
    fn a_cache_of_the_first_format_reads_as_no_cache() {
        let (parent, state, path) = saved();
        let old = format!(
            r#"{{"version":1,"synced_at":"2026-01-15T10:30:00Z","folders":[],"items":[{{"id":"10000000-0000-4000-8000-000000000001","folder_id":null,"revision_date":"x","key":null,"name":"{0}","notes":null,"username":null,"password":null,"totp":null,"uris":["{0}"]}}]}}"#,
            CIPHERS[0]
        );
        fs::write(path.join("vault.json"), old).unwrap();
        assert_eq!(state.load().unwrap(), None);
        // Version 1 is only a way to say "synced before the rules were kept": a damaged file of
        // that version is still unreadable.
        fs::write(path.join("vault.json"), r#"{"version":1"#).unwrap();
        assert!(state.load().is_err());
        fs::remove_dir_all(parent).unwrap();
    }

    #[test]
    fn what_is_not_our_document_is_unreadable() {
        let (parent, state, path) = saved();
        let good = fs::read_to_string(path.join("vault.json")).unwrap();
        let edit = |change: &dyn Fn(&mut Value)| {
            let mut value: Value = serde_json::from_str(&good).unwrap();
            change(&mut value);
            value.to_string()
        };
        let cases = [
            ("corrupt".to_owned(), "{ not json".to_owned()),
            ("empty".to_owned(), String::new()),
            ("array".to_owned(), "[]".to_owned()),
            ("version 3".to_owned(), edit(&|v| v["version"] = 3.into())),
            ("version 0".to_owned(), edit(&|v| v["version"] = 0.into())),
            (
                "no version".to_owned(),
                edit(&|v| {
                    v.as_object_mut().unwrap().remove("version");
                }),
            ),
            (
                "bad time".to_owned(),
                edit(&|v| v["synced_at"] = "yesterday".into()),
            ),
            (
                "time with an offset".to_owned(),
                edit(&|v| v["synced_at"] = "2026-01-15T10:30:00+00:00".into()),
            ),
            (
                "bad folder id".to_owned(),
                edit(&|v| v["folders"][0]["id"] = "x".into()),
            ),
            (
                "bad folder name".to_owned(),
                edit(&|v| v["folders"][0]["name"] = "plain".into()),
            ),
            (
                "bad item id".to_owned(),
                edit(&|v| v["items"][0]["id"] = "x".into()),
            ),
            (
                "bad folder reference".to_owned(),
                edit(&|v| v["items"][0]["folder_id"] = "x".into()),
            ),
            (
                "bad key".to_owned(),
                edit(&|v| v["items"][0]["key"] = "0.x".into()),
            ),
            (
                "bad name".to_owned(),
                edit(&|v| v["items"][0]["name"] = Value::Null),
            ),
            (
                "bad uri".to_owned(),
                edit(&|v| v["items"][0]["uris"][0] = 5.into()),
            ),
            (
                "uri without a uri".to_owned(),
                edit(&|v| {
                    v["items"][0]["uris"][0]
                        .as_object_mut()
                        .unwrap()
                        .remove("uri");
                }),
            ),
            (
                "bad match".to_owned(),
                edit(&|v| v["items"][0]["uris"][0]["match"] = "domain".into()),
            ),
            (
                "match out of range".to_owned(),
                edit(&|v| v["items"][0]["uris"][0]["match"] = 256.into()),
            ),
            (
                "uris missing".to_owned(),
                edit(&|v| {
                    v["items"][1].as_object_mut().unwrap().remove("uris");
                }),
            ),
            (
                "bad date".to_owned(),
                edit(&|v| v["items"][0]["revision_date"] = "".into()),
            ),
            (
                "items not a list".to_owned(),
                edit(&|v| v["items"] = "x".into()),
            ),
        ];
        for (name, text) in cases {
            put(&path, "vault.json", text.as_bytes());
            assert_eq!(state.load().unwrap_err(), StoreError::Unreadable, "{name}");
        }
        fs::remove_dir_all(parent).unwrap();
    }

    #[test]
    fn unknown_fields_are_ignored() {
        let (parent, state, path) = saved();
        let mut value = document(&path);
        value["future"] = 1.into();
        value["items"][0]["future"] = serde_json::json!({"a": 1});
        put(&path, "vault.json", value.to_string().as_bytes());
        assert_eq!(state.load().unwrap(), Some(snapshot()));
        fs::remove_dir_all(parent).unwrap();
    }

    #[test]
    fn an_oversized_file_is_unreadable() {
        let (parent, state, path) = saved();
        // A sparse file one byte over 64 MiB: it is refused from its size, without being read.
        put(&path, "vault.json", b"");
        let file = fs::OpenOptions::new()
            .write(true)
            .open(path.join("vault.json"))
            .unwrap();
        file.set_len(64 * 1024 * 1024 + 1).unwrap();
        assert_eq!(state.load().unwrap_err(), StoreError::Unreadable);
        // The 64 KiB limit of the other files does not apply to this one.
        let mut padded = serde_json::to_string(&document_of(&snapshot())).unwrap();
        padded.push_str(&" ".repeat(100 * 1024));
        put(&path, "vault.json", padded.as_bytes());
        assert_eq!(state.load().unwrap(), Some(snapshot()));
        fs::remove_dir_all(parent).unwrap();
    }

    fn document_of(snapshot: &Snapshot) -> Value {
        let (parent, mut state, path) = fresh();
        state.save(snapshot).unwrap();
        let value = document(&path);
        fs::remove_dir_all(parent).unwrap();
        value
    }

    #[test]
    fn a_write_that_cannot_complete_leaves_the_old_file_intact() {
        let (parent, mut state, path) = saved();
        let before = fs::read(path.join("vault.json")).unwrap();
        // The temporary name is taken by something that cannot be replaced: nothing is written.
        let tmp = path.join(format!(".vault.json.tmp.{}", std::process::id()));
        fs::create_dir(&tmp).unwrap();
        let mut changed = snapshot();
        changed.items.pop();
        assert_eq!(state.save(&changed).unwrap_err(), StoreError::Io);
        assert_eq!(fs::read(path.join("vault.json")).unwrap(), before);
        fs::remove_dir(&tmp).unwrap();

        // The rename fails because the target is a non-empty directory; the temporary file goes.
        let (parent2, mut state2, path2) = fresh();
        state2.save_account(&account(None)).unwrap();
        fs::create_dir(path2.join("vault.json")).unwrap();
        fs::write(path2.join("vault.json").join("keep"), b"x").unwrap();
        assert_eq!(state2.save(&snapshot()).unwrap_err(), StoreError::Io);
        assert_eq!(names(&path2), ["account.json", "vault.json"]);
        fs::remove_dir_all(parent2).unwrap();
        fs::remove_dir_all(parent).unwrap();
    }

    #[test]
    fn an_unsafe_directory_is_refused_for_the_cache_too() {
        let (parent, mut state, path) = saved();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(state.load().unwrap_err(), StoreError::Unsafe);
        assert_eq!(state.save(&snapshot()).unwrap_err(), StoreError::Unsafe);
        assert_eq!(state.delete().unwrap_err(), StoreError::Unsafe);
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
        fs::remove_dir_all(parent).unwrap();
    }

    #[test]
    fn delete_removes_the_file_and_leftovers_and_keeps_the_other_files_byte_identical() {
        let (parent, mut state, path) = saved();
        fs::write(path.join(".vault.json.tmp.12345"), "x").unwrap();
        fs::write(path.join(".vault.json.tmp.1"), "x").unwrap();
        fs::write(path.join(".other"), "keep").unwrap();
        let account_before = fs::read(path.join("account.json")).unwrap();
        let session_before = fs::read(path.join("session.json")).unwrap();
        state.delete().unwrap();
        assert_eq!(names(&path), [".other", "account.json", "session.json"]);
        assert_eq!(fs::read(path.join("account.json")).unwrap(), account_before);
        assert_eq!(fs::read(path.join("session.json")).unwrap(), session_before);
        assert_eq!(state.load().unwrap(), None);
        // A second delete, and one without a directory, are fine.
        state.delete().unwrap();
        let (parent2, mut missing, _) = fresh();
        missing.delete().unwrap();
        fs::remove_dir_all(parent2).unwrap();
        fs::remove_dir_all(parent).unwrap();
    }

    #[test]
    fn delete_session_leaves_the_cache_alone() {
        let (parent, mut state, path) = saved();
        let before = fs::read(path.join("vault.json")).unwrap();
        state.delete_session().unwrap();
        assert_eq!(names(&path), ["account.json", "vault.json"]);
        assert_eq!(fs::read(path.join("vault.json")).unwrap(), before);
        fs::remove_dir_all(parent).unwrap();
    }
}
