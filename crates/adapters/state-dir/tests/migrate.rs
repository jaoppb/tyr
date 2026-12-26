//! The migration of `default` to `profiles/default/` on crafted directories.

use std::fs;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use tyr_state_dir::{Error, Migration, StateRoot};

const NEW: &str = "profiles/default";

struct State {
    parent: PathBuf,
    path: PathBuf,
}

impl Drop for State {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.parent).unwrap();
    }
}

impl State {
    fn new() -> Self {
        static N: AtomicU32 = AtomicU32::new(0);
        let parent = std::env::temp_dir().join(format!(
            "tyr-migrate-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        let path = parent.join("tyr");
        for dir in [&parent, &path] {
            fs::DirBuilder::new().mode(0o700).create(dir).unwrap();
            // The umask is process-wide; set the mode explicitly.
            fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).unwrap();
        }
        Self { parent, path }
    }

    /// Write each `name`, relative to the state directory, with `contents`.
    fn with(self, names: &[&str], contents: &str) -> Self {
        for name in names {
            let file = self.path.join(name);
            let dir = file.parent().unwrap();
            fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(dir)
                .unwrap();
            fs::write(file, contents).unwrap();
        }
        self
    }

    fn migrate(&self) -> Result<Migration, Error> {
        let root = StateRoot::at(self.path.clone());
        let lock = root.lock(Duration::ZERO).unwrap();
        root.migrate_default(&lock)
    }

    /// Every file under the state directory but `lock`, with its contents, sorted.
    fn files(&self) -> Vec<(String, String)> {
        fn walk(dir: &Path, base: &Path, found: &mut Vec<(String, String)>) {
            for entry in fs::read_dir(dir).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    walk(&path, base, found);
                } else if !path.ends_with("lock") {
                    let name = path.strip_prefix(base).unwrap().to_str().unwrap();
                    found.push((name.to_owned(), fs::read_to_string(&path).unwrap()));
                }
            }
        }
        let mut found = Vec::new();
        walk(&self.path, &self.path, &mut found);
        found.sort();
        found
    }
}

fn moved(contents: &str, names: &[&str]) -> Vec<(String, String)> {
    let mut all: Vec<_> = names
        .iter()
        .map(|name| (format!("{NEW}/{name}"), contents.to_owned()))
        .collect();
    all.sort();
    all
}

const ALL: [&str; 3] = ["account.json", "session.json", "vault.json"];

#[test]
fn the_three_files_move_and_a_second_call_does_nothing() {
    let state = State::new().with(&ALL, "old");
    assert_eq!(state.migrate(), Ok(Migration::Moved));
    assert_eq!(state.files(), moved("old", &ALL));
    for dir in ["profiles", NEW] {
        let mode = fs::metadata(state.path.join(dir))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o700, "{dir}");
    }
    assert_eq!(state.migrate(), Ok(Migration::NothingToDo));
    assert_eq!(state.files(), moved("old", &ALL));
}

#[test]
fn an_account_alone_moves() {
    let state = State::new().with(&["account.json"], "old");
    assert_eq!(state.migrate(), Ok(Migration::Moved));
    assert_eq!(state.files(), moved("old", &["account.json"]));
}

#[test]
fn a_half_done_move_finishes_from_each_state() {
    for done in [&["vault.json"][..], &["vault.json", "session.json"]] {
        let state = State::new();
        let new: Vec<String> = done.iter().map(|name| format!("{NEW}/{name}")).collect();
        let new: Vec<&str> = new.iter().map(String::as_str).collect();
        let old: Vec<&str> = ALL
            .into_iter()
            .filter(|name| !done.contains(name))
            .collect();
        let state = state.with(&new, "old").with(&old, "old");

        assert_eq!(state.migrate(), Ok(Migration::Moved), "{done:?}");
        assert_eq!(state.files(), moved("old", &ALL), "{done:?}");
    }
}

#[test]
fn a_file_in_both_places_moves_and_removes_nothing() {
    for both in ["vault.json", "session.json"] {
        let in_new = format!("{NEW}/{both}");
        let state = State::new()
            .with(&[&in_new], "new")
            .with(&ALL, "old")
            .with(&[".session.json.tmp.7"], "leftover");
        let before = state.files();

        assert_eq!(state.migrate(), Ok(Migration::LeftInBoth), "{both}");
        assert_eq!(state.files(), before, "{both}");
    }
}

#[test]
fn the_account_of_another_sign_in_in_the_new_place_moves_nothing() {
    let account = format!("{NEW}/account.json");
    let state = State::new()
        .with(&[&account], "second@example.test")
        .with(&["session.json", "vault.json"], "first");
    let before = state.files();

    assert_eq!(state.migrate(), Ok(Migration::LeftInBoth));
    assert_eq!(state.files(), before);
}

#[test]
fn a_migrated_directory_with_nothing_old_does_not_warn() {
    let account = format!("{NEW}/account.json");
    let state = State::new().with(&[&account], "new");
    assert_eq!(state.migrate(), Ok(Migration::NothingToDo));
}

#[test]
fn leftover_temporary_files_of_the_old_place_are_removed() {
    let leftovers = [
        ".account.json.tmp.1",
        ".session.json.tmp.2",
        ".vault.json.tmp.3",
    ];
    let state = State::new()
        .with(&["account.json"], "old")
        .with(&leftovers, "leftover");
    assert_eq!(state.migrate(), Ok(Migration::Moved));
    assert_eq!(state.files(), moved("old", &["account.json"]));

    let state = State::new().with(&leftovers, "leftover");
    assert_eq!(state.migrate(), Ok(Migration::NothingToDo));
    assert_eq!(state.files(), []);
}

#[test]
fn an_unsafe_profiles_directory_fails_until_it_is_repaired() {
    let state = State::new().with(&ALL, "old");
    let profiles = state.path.join("profiles");
    fs::DirBuilder::new().mode(0o700).create(&profiles).unwrap();
    fs::set_permissions(&profiles, fs::Permissions::from_mode(0o755)).unwrap();
    let before = state.files();

    assert_eq!(state.migrate(), Err(Error::Unsafe));
    assert_eq!(state.files(), before);

    fs::set_permissions(&profiles, fs::Permissions::from_mode(0o700)).unwrap();
    assert_eq!(state.migrate(), Ok(Migration::Moved));
    assert_eq!(state.files(), moved("old", &ALL));
}

#[test]
fn an_account_is_looked_for_and_never_opened() {
    let state = State::new();
    let root = StateRoot::at(state.path.clone());
    assert_eq!(root.account_exists("work"), Ok(false));
    root.open_or_create_dir(Some("work")).unwrap();
    assert_eq!(root.account_exists("work"), Ok(false));

    let account = state.path.join("profiles/work/account.json");
    fs::write(&account, b"").unwrap();
    // A file that nobody can read still exists.
    fs::set_permissions(&account, fs::Permissions::from_mode(0o000)).unwrap();
    assert_eq!(root.account_exists("work"), Ok(true));

    fs::set_permissions(
        state.path.join("profiles/work"),
        fs::Permissions::from_mode(0o755),
    )
    .unwrap();
    assert_eq!(root.account_exists("work"), Err(Error::Unsafe));
}
