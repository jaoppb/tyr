//! The rules of the state directory on real directories: every case without root.

use std::ffi::OsStr;
use std::fs;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use tyr_state_dir::{EntryKind, Error, StateRoot, check_entry, resolve_state_dir};

fn scratch() -> PathBuf {
    static N: AtomicU32 = AtomicU32::new(0);
    let dir = std::env::temp_dir().join(format!(
        "tyr-state-dir-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::Relaxed)
    ));
    fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
    // The umask is process-wide; set the mode explicitly.
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
    dir
}

fn mode(path: &Path) -> u32 {
    fs::symlink_metadata(path).unwrap().permissions().mode() & 0o7777
}

#[test]
fn check_entry_is_a_truth_table() {
    let user = 1000;
    let table = [
        (EntryKind::File, user, 0o600, true),
        (EntryKind::File, user, 0o400, true),
        (EntryKind::File, 1001, 0o600, false),
        (EntryKind::File, user, 0o640, false),
        (EntryKind::File, user, 0o604, false),
        (EntryKind::Directory, user, 0o700, true),
        (EntryKind::Directory, 0, 0o700, false),
        (EntryKind::Directory, user, 0o750, false),
        (EntryKind::Directory, user, 0o500, false),
        (EntryKind::Symlink, user, 0o600, false),
        (EntryKind::Other, user, 0o600, false),
    ];
    for (kind, owner, mode, holds) in table {
        assert_eq!(
            check_entry(kind, owner, mode, user),
            if holds { Ok(()) } else { Err(Error::Unsafe) },
            "{kind:?} {owner} {mode:o}"
        );
    }
}

#[test]
fn the_location_is_xdg_state_home_then_home() {
    let os = |s| Some(OsStr::new(s));
    assert_eq!(
        resolve_state_dir(os("/x"), os("/home/u")),
        Some(PathBuf::from("/x/tyr"))
    );
    assert_eq!(
        resolve_state_dir(os("relative"), os("/home/u")),
        Some(PathBuf::from("/home/u/.local/state/tyr"))
    );
    assert_eq!(resolve_state_dir(os(""), None), None);
}

#[test]
fn opening_creates_nothing_and_creating_makes_each_level_0700() {
    let parent = scratch();
    let path = parent.join("a").join("tyr");
    let root = StateRoot::at(path.clone());

    assert!(root.open_dir(Some("work")).unwrap().is_none());
    assert!(!path.exists());

    root.open_or_create_dir(Some("work")).unwrap();
    for level in ["", "profiles", "profiles/work"] {
        assert_eq!(mode(&path.join(level)), 0o700, "{level}");
    }
    assert!(root.open_dir(Some("work")).unwrap().is_some());
    fs::remove_dir_all(parent).unwrap();
}

#[test]
fn an_unsafe_or_linked_level_is_refused_and_not_repaired() {
    let parent = scratch();
    let path = parent.join("tyr");
    let root = StateRoot::at(path.clone());
    root.open_or_create_dir(Some("work")).unwrap();

    let profiles = path.join("profiles");
    fs::set_permissions(&profiles, fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(root.open_dir(Some("work")).unwrap_err(), Error::Unsafe);
    assert_eq!(
        root.open_or_create_dir(Some("work")).unwrap_err(),
        Error::Unsafe
    );
    assert_eq!(root.profile_names().unwrap_err(), Error::Unsafe);
    assert_eq!(mode(&profiles), 0o755);
    fs::set_permissions(&profiles, fs::Permissions::from_mode(0o700)).unwrap();

    let link = parent.join("link");
    symlink(&path, &link).unwrap();
    assert_eq!(
        StateRoot::at(link).open_dir(None).unwrap_err(),
        Error::Unsafe
    );
    fs::remove_dir_all(parent).unwrap();
}

#[test]
fn the_profile_names_are_the_directories_sorted() {
    let parent = scratch();
    let root = StateRoot::at(parent.join("tyr"));
    assert_eq!(root.profile_names().unwrap(), Vec::<String>::new());

    for name in ["work", "default", "a"] {
        root.open_or_create_dir(Some(name)).unwrap();
    }
    let profiles = parent.join("tyr").join("profiles");
    fs::write(profiles.join("file"), b"").unwrap();
    symlink(profiles.join("a"), profiles.join("linked")).unwrap();

    assert_eq!(root.profile_names().unwrap(), ["a", "default", "work"]);
    fs::remove_dir_all(parent).unwrap();
}

#[test]
fn the_lock_is_one_at_a_time_and_its_file_is_checked() {
    let parent = scratch();
    let path = parent.join("tyr");
    let root = StateRoot::at(path.clone());

    let held = root.lock(Duration::ZERO).unwrap();
    assert_eq!(mode(&path), 0o700);
    assert_eq!(mode(&path.join("lock")) & 0o077, 0);
    assert_eq!(
        root.lock(Duration::from_millis(50)).unwrap_err(),
        Error::Busy
    );
    drop(held);
    drop(root.lock(Duration::ZERO).unwrap());

    fs::set_permissions(path.join("lock"), fs::Permissions::from_mode(0o644)).unwrap();
    assert_eq!(root.lock(Duration::ZERO).unwrap_err(), Error::Unsafe);
    fs::remove_file(path.join("lock")).unwrap();
    symlink(parent.join("elsewhere"), path.join("lock")).unwrap();
    assert_eq!(root.lock(Duration::ZERO).unwrap_err(), Error::Unsafe);
    assert!(!parent.join("elsewhere").exists());
    fs::remove_dir_all(parent).unwrap();
}
