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
