//! The files of `local-state.md` on a scratch directory. Synthetic values only (`TM-LEAK-7`).

use std::ffi::OsStr;
use std::fs;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};

use serde_json::Value;
use std::time::{Duration, Instant};

use tyr_identity::{LocalState, LockError, StateError};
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
    use tyr_vault_domain::{Folder, FolderId, RawCipher, RevisionDate, Snapshot, SyncTime, UserId};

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

    // Cipher objects as a server could send them: odd spacing, an unknown key, a key order of its
    // own, a trashed one, an organization one and a blob (`TM-DISK-1`: kept as sent).
    fn raw_ciphers() -> Vec<RawCipher> {
        let login = format!(
            r#"{{ "unknown":  {{"a": [1,  2]}},"type":1,"id":"10000000-0000-4000-8000-000000000001","name":"{0}", "key":"{1}","login":{{"username":null,"uris":[{{"uri":"{2}","match":4}}]}}, "deletedDate":null }}"#,
            CIPHERS[1], CIPHERS[0], CIPHERS[2]
        );
        let trashed = format!(
            r#"{{"id":"10000000-0000-4000-8000-000000000002","type":1,"name":"{0}","deletedDate":"2026-01-14T00:00:00Z"}}"#,
            CIPHERS[2]
        );
        let organization = r#"{"id":"10000000-0000-4000-8000-000000000003","type":2,"organizationId":"30000000-0000-4000-8000-000000000001","name":"é\u00e9"}"#.to_owned();
        let blob = r#"{"id":"10000000-0000-4000-8000-000000000004","type":1,"name":null,"data":"{\"format_version\":1}","login":null}"#.to_owned();
        [login, trashed, organization, blob]
            .into_iter()
            .map(RawCipher::new)
            .collect()
    }

    fn snapshot() -> Snapshot {
        Snapshot {
            synced_at: SyncTime::parse("2026-01-15T10:30:00Z").unwrap(),
            user_id: Some(UserId::parse("40000000-0000-4000-8000-000000000001").unwrap()),
            folders: vec![Folder {
                id: FolderId::parse("f0000000-0000-4000-8000-000000000001").unwrap(),
                name: cipher(1),
                revision_date: date(),
            }],
            ciphers: raw_ciphers(),
        }
    }

    /// The snapshot read back after the test re-wrote the document through `serde_json::Value`,
    /// which does not keep the text of a cipher: the objects are equal, their text is not.
    fn assert_same_objects(loaded: Option<Snapshot>) {
        let (loaded, expected) = (loaded.unwrap(), snapshot());
        assert_eq!(
            (loaded.synced_at, &loaded.user_id, &loaded.folders),
            (expected.synced_at, &expected.user_id, &expected.folders)
        );
        let value =
            |cipher: &RawCipher| -> Value { serde_json::from_str(cipher.as_str()).unwrap() };
        assert_eq!(
            loaded.ciphers.iter().map(value).collect::<Vec<_>>(),
            expected.ciphers.iter().map(value).collect::<Vec<_>>()
        );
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
    fn every_cipher_object_is_stored_as_the_exact_text_it_was_given() {
        let (parent, state, path) = saved();
        let text = fs::read_to_string(path.join("vault.json")).unwrap();
        for raw in raw_ciphers() {
            assert!(text.contains(raw.as_str()), "{raw:?}");
        }
        // And read back as the same text, in the same order.
        assert_eq!(state.load().unwrap().unwrap().ciphers, raw_ciphers());
        fs::remove_dir_all(parent).unwrap();
    }

    #[test]
    fn the_file_holds_exactly_the_closed_key_set() {
        let (parent, _, path) = saved();
        let document = document(&path);
        assert_eq!(
            sorted_keys(&document),
            ["ciphers", "folders", "synced_at", "user_id", "version"]
        );
        assert_eq!(document["version"], 3);
        assert_eq!(document["synced_at"], "2026-01-15T10:30:00Z");
        assert_eq!(document["user_id"], "40000000-0000-4000-8000-000000000001");
        assert_eq!(
            sorted_keys(&document["folders"][0]),
            ["id", "name", "revision_date"]
        );
        assert_eq!(document["ciphers"].as_array().unwrap().len(), 4);
        // No `items` array and no parsed item: the read view is never stored.
        assert!(document.get("items").is_none());
        fs::remove_dir_all(parent).unwrap();
    }

    #[test]
    fn the_version_is_a_number_at_the_top_of_the_file_which_a_v0_2_reader_rejects() {
        // The downgrade property `local-state.md` section 3 relies on: `v0.2.x` reads the
        // top-level `version` first and refuses any number but 1 and 2 (`state_unreadable`).
        let (parent, _, path) = saved();
        let text = fs::read_to_string(path.join("vault.json")).unwrap();
        assert!(text.starts_with(r#"{"version":3,"#), "{}", &text[..20]);
        assert!(document(&path)["version"].is_u64());
        fs::remove_dir_all(parent).unwrap();
    }

    #[test]
    fn a_user_id_that_is_not_a_uuid_reads_as_none_and_none_is_written_as_null() {
        let (parent, mut state, path) = saved();
        let mut value = document(&path);
        value["user_id"] = "not a uuid".into();
        put(&path, "vault.json", value.to_string().as_bytes());
        assert_eq!(state.load().unwrap().unwrap().user_id, None);
        let mut none = snapshot();
        none.user_id = None;
        state.save(&none).unwrap();
        assert_eq!(document(&path)["user_id"], Value::Null);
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

    // The files of `v0.1.0` and `v0.2.0`, from fixtures.
    const VERSION_1: &str = include_str!("fixtures/vault-v1.json");
    const VERSION_2: &str = include_str!("fixtures/vault-v2.json");

    #[test]
    fn a_cache_of_version_1_or_2_reads_as_no_cache_and_the_next_save_replaces_it() {
        for old in [VERSION_1, VERSION_2] {
            let (parent, mut state, path) = saved();
            fs::write(path.join("vault.json"), old).unwrap();
            assert_eq!(state.load().unwrap(), None);
            state.save(&snapshot()).unwrap();
            assert_eq!(state.load().unwrap(), Some(snapshot()));
            assert_eq!(document(&path)["version"], 3);
            fs::remove_dir_all(parent).unwrap();
        }
        // The version only says "synced before the format changed": a damaged file of an old
        // version is still unreadable.
        let (parent, state, path) = saved();
        for damaged in [r#"{"version":1"#, r#"{"version":2"#] {
            fs::write(path.join("vault.json"), damaged).unwrap();
            assert!(state.load().is_err(), "{damaged}");
        }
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
            ("version 4".to_owned(), edit(&|v| v["version"] = 4.into())),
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
                "cipher is a number".to_owned(),
                edit(&|v| v["ciphers"][0] = 5.into()),
            ),
            (
                "cipher is null".to_owned(),
                edit(&|v| v["ciphers"][1] = Value::Null),
            ),
            (
                "cipher is a string".to_owned(),
                edit(&|v| v["ciphers"][1] = "x".into()),
            ),
            (
                "cipher is a list".to_owned(),
                edit(&|v| v["ciphers"][2] = serde_json::json!([])),
            ),
            (
                "ciphers missing".to_owned(),
                edit(&|v| {
                    v.as_object_mut().unwrap().remove("ciphers");
                }),
            ),
            (
                "ciphers not a list".to_owned(),
                edit(&|v| v["ciphers"] = "x".into()),
            ),
            (
                "the version 2 items array only".to_owned(),
                edit(&|v| {
                    v.as_object_mut().unwrap().remove("ciphers");
                    v["items"] = serde_json::json!([]);
                }),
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
        value["folders"][0]["future"] = serde_json::json!({"a": 1});
        put(&path, "vault.json", value.to_string().as_bytes());
        assert_same_objects(state.load().unwrap());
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
        assert_same_objects(state.load().unwrap());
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
        changed.ciphers.pop();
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

const SHORT: Duration = Duration::from_millis(150);

#[test]
fn the_lock_file_is_created_0600_empty_and_kept_after_release() {
    let (_, state, dir) = fresh();
    let guard = state.lock(SHORT).unwrap();
    assert_eq!(mode(&dir.join("lock")), 0o600);
    assert_eq!(fs::metadata(dir.join("lock")).unwrap().len(), 0);
    drop(guard);
    assert!(dir.join("lock").exists());
}

#[test]
fn a_held_lock_is_busy_after_the_bound_and_free_once_released() {
    let (_, state, _) = fresh();
    let guard = state.lock(SHORT).unwrap();
    let started = Instant::now();
    assert_eq!(state.lock(SHORT).unwrap_err(), LockError::Busy);
    assert!(started.elapsed() >= SHORT);
    drop(guard);
    drop(state.lock(SHORT).unwrap());
}

#[test]
fn a_waiter_gets_the_lock_when_the_holder_lets_go() {
    let (_, state, _) = fresh();
    let guard = state.lock(SHORT).unwrap();
    let waiter = state;
    let handle = std::thread::spawn(move || waiter.lock(Duration::from_secs(10)).map(drop));
    std::thread::sleep(Duration::from_millis(100));
    drop(guard);
    handle.join().unwrap().unwrap();
}

#[test]
fn a_lock_file_left_by_a_dead_process_blocks_nothing() {
    let (_, state, dir) = fresh();
    drop(state.lock(SHORT).unwrap());
    // The file is still there, holding nothing: another process finds it free.
    assert!(dir.join("lock").exists());
    drop(state.lock(SHORT).unwrap());
}

#[test]
fn a_lock_file_that_is_a_symbolic_link_or_unsafe_is_refused() {
    let (_, state, dir) = fresh();
    drop(state.lock(SHORT).unwrap());
    fs::remove_file(dir.join("lock")).unwrap();
    let target = dir.join("elsewhere");
    fs::write(&target, b"").unwrap();
    symlink(&target, dir.join("lock")).unwrap();
    assert_eq!(
        state.lock(SHORT).unwrap_err(),
        LockError::State(StateError::Unsafe)
    );
    fs::remove_file(dir.join("lock")).unwrap();
    fs::write(dir.join("lock"), b"").unwrap();
    fs::set_permissions(dir.join("lock"), fs::Permissions::from_mode(0o644)).unwrap();
    assert_eq!(
        state.lock(SHORT).unwrap_err(),
        LockError::State(StateError::Unsafe)
    );
}

#[test]
fn a_named_profile_lives_under_profiles_with_exact_modes() {
    let (parent, state, path) = fresh();
    let mut work = state.profile("work");
    work.save_account(&account(None)).unwrap();
    work.save_session(&session(PBKDF2)).unwrap();
    assert_eq!(mode(&path.join("profiles")), 0o700);
    assert_eq!(mode(&path.join("profiles/work")), 0o700);
    assert_eq!(mode(&path.join("profiles/work/session.json")), 0o600);
    assert!(work.load_session().unwrap().is_some());
    // Nothing is shared: the default profile holds nothing.
    assert_eq!(state.profile("default").load_account().unwrap(), None);
    assert!(!path.join("account.json").exists());
    fs::remove_dir_all(parent).unwrap();
}

#[test]
fn the_default_profile_is_the_state_directory_itself() {
    let (parent, state, path) = fresh();
    state
        .profile("default")
        .save_account(&account(None))
        .unwrap();
    assert!(path.join("account.json").exists());
    assert!(!path.join("profiles").exists());
    assert_eq!(state.profile_names().unwrap(), Vec::<String>::new());
    fs::remove_dir_all(parent).unwrap();
}

#[test]
fn only_directories_are_listed_and_nothing_is_removed() {
    let (parent, state, path) = fresh();
    for name in ["work", "home", "default", "Not A Name"] {
        state.profile("seed").save_account(&account(None)).unwrap();
        fs::create_dir_all(path.join("profiles").join(name)).unwrap();
    }
    fs::write(path.join("profiles/notes"), "").unwrap();
    symlink(&parent, path.join("profiles/link")).unwrap();
    assert_eq!(
        state.profile_names().unwrap(),
        ["Not A Name", "default", "home", "seed", "work"]
    );
    assert!(path.join("profiles/notes").exists());
    assert!(path.join("profiles/link").symlink_metadata().is_ok());
    fs::remove_dir_all(parent).unwrap();
}

#[test]
fn a_profiles_or_profile_directory_that_is_not_safe_is_refused() {
    let (parent, state, path) = fresh();
    state.profile("work").save_account(&account(None)).unwrap();
    let dir = path.join("profiles/work");

    fs::set_permissions(&dir, fs::Permissions::from_mode(0o750)).unwrap();
    assert_eq!(
        state.profile("work").load_account(),
        Err(StateError::Unsafe)
    );
    assert_eq!(state.profile("work").sweep(), Err(StateError::Unsafe));
    assert_eq!(state.profile("default").load_account(), Ok(None));
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();

    symlink(&dir, path.join("profiles/link")).unwrap();
    assert_eq!(
        state.profile("link").load_account(),
        Err(StateError::Unsafe)
    );
    fs::write(path.join("profiles/file"), "").unwrap();
    assert_eq!(
        state.profile("file").save_account(&account(None)),
        Err(StateError::Unsafe)
    );

    let profiles = path.join("profiles");
    fs::set_permissions(&profiles, fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(state.profile_names(), Err(StateError::Unsafe));
    assert_eq!(
        state.profile("work").load_account(),
        Err(StateError::Unsafe)
    );
    fs::set_permissions(&profiles, fs::Permissions::from_mode(0o700)).unwrap();
    fs::rename(&profiles, parent.join("moved")).unwrap();
    symlink(parent.join("moved"), &profiles).unwrap();
    assert_eq!(state.profile_names(), Err(StateError::Unsafe));
    assert_eq!(
        state.profile("work").load_account(),
        Err(StateError::Unsafe)
    );
    fs::remove_dir_all(parent).unwrap();
}

#[test]
fn creating_a_profile_makes_its_directories_and_refuses_a_link() {
    let (parent, state, path) = fresh();
    state.profile("work").create().unwrap();
    assert_eq!(mode(&path.join("profiles/work")), 0o700);
    assert_eq!(names(&path.join("profiles/work")), Vec::<String>::new());
    symlink(&parent, path.join("profiles/link")).unwrap();
    assert_eq!(state.profile("link").create(), Err(StateError::Unsafe));
    fs::remove_dir_all(parent).unwrap();
}

#[test]
fn the_sweep_stays_in_its_profile() {
    let (parent, state, path) = fresh();
    state.profile("work").save_account(&account(None)).unwrap();
    let here = path.join("profiles/work/.session.json.tmp.1");
    let there = path.join(".session.json.tmp.1");
    fs::write(&here, "").unwrap();
    fs::write(&there, "").unwrap();
    state.profile("work").sweep().unwrap();
    assert!(!here.exists());
    assert!(there.exists());
    fs::remove_dir_all(parent).unwrap();
}
