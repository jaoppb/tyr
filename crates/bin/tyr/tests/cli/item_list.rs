//! `tyr item list` through the real binary, against the real agent in process, with the cache
//! built from the cipherstrings of `vectors.json` (both accounts), and against scripted fake
//! agents. Every test passes `--no-prompt`, so `/dev/tty` is never opened. Synthetic values only
//! (`TM-LEAK-7`).

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::process::Output;

use serde_json::{Value, json};
// arch-lint: allow(allow-dep) reason="test-only edges; tyr-cli is kept clear of them by the cargo tree gate"
use tyr_vault_domain::VaultView;

// arch-lint: allow(allow-dep) reason="test-only edges; tyr-cli is kept clear of them by the cargo tree gate"
use tyr_vault_domain::ItemId;
// arch-lint: allow(allow-dep) reason="test-only edges; tyr-cli is kept clear of them by the cargo tree gate"
use tyr_vault_domain::LoginItem;

use crate::auth_login::vectors::{self, Account};
use crate::harness::{
    FOLDER_ID, ITEM_A_ID, ITEM_B_ID, OnRead, RealAgent, StateHome, assert_error, assert_valid,
    error_of, example, fake_agent, fake_agent_read, folder, item, json_of, no_socket, plain,
    scratch, stderr_lines, types, tyr_stdin, vector_snapshot,
};

/// A real agent, a state directory with a logged-in vector account and its cache.
pub struct World {
    pub agent: RealAgent,
    pub home: StateHome,
    pub account: Account,
}

impl World {
    pub fn new(account: Account, unlocked: bool) -> Self {
        let snapshot = vector_snapshot(&account);
        Self::with_snapshot(account, &snapshot, unlocked)
    }

    pub fn with_snapshot(account: Account, snapshot: &VaultView, unlocked: bool) -> Self {
        let home = StateHome::new();
        home.seed_vector_account(&account);
        home.seed_snapshot(snapshot);
        let world = Self {
            agent: RealAgent::start(&home),
            home,
            account,
        };
        if unlocked {
            let out = world.raw(
                &["vault", "unlock", "--password-stdin"],
                &format!("{}\n", world.account.password),
            );
            assert_eq!(out.status.code(), Some(0));
        }
        world
    }

    fn raw(&self, args: &[&str], stdin: &str) -> Output {
        tyr_stdin(
            &self.agent.sock(),
            self.home.path(),
            args,
            &[],
            stdin.as_bytes(),
        )
    }

    /// Run a command with `--no-prompt`.
    pub fn run(&self, args: &[&str]) -> Output {
        let mut all = vec!["--no-prompt"];
        all.extend(args);
        self.raw(&all, "")
    }

    pub fn state(&self) -> String {
        let out = self.run(&["vault", "status", "--json"]);
        json_of(&out.stdout)["state"].as_str().unwrap().to_owned()
    }
}

fn accounts() -> [Account; 2] {
    [vectors::pbkdf2(), vectors::argon2id()]
}

fn item_a(account: &Account) -> Value {
    json!({"id": ITEM_A_ID, "name": plain(account, "name"), "username": plain(account, "username"),
           "folder": account.folder_plain})
}

fn item_b(account: &Account) -> Value {
    json!({"id": ITEM_B_ID, "name": account.folder_plain, "username": null, "folder": null})
}

#[test]
fn the_contract_holds_for_both_accounts() {
    for account in accounts() {
        let world = World::new(account, true);
        let out = world.run(&["item", "list", "--json"]);
        assert_eq!(out.status.code(), Some(0), "{}", world.account.suffix);
        assert_eq!(out.stderr, [] as [u8; 0]);
        let document = json_of(&out.stdout);
        assert_valid("item_list", &document);
        // "<suffix> Alpha Site" sorts before "Spike Folder".
        assert_eq!(
            document,
            json!([item_a(&world.account), item_b(&world.account)])
        );
        // One line, then a newline.
        let text = String::from_utf8(out.stdout).unwrap();
        assert_eq!(text.lines().count(), 1);
        assert!(text.ends_with('\n'));
    }
}

#[test]
fn the_human_output_is_one_line_per_item() {
    let world = World::new(vectors::pbkdf2(), true);
    let out = world.run(&["item", "list"]);
    assert_eq!(out.status.code(), Some(0));
    let a = &world.account;
    let expected = format!(
        "{ITEM_A_ID}  {}  {}  {}\n{ITEM_B_ID}  {}    \n",
        plain(a, "name"),
        plain(a, "username"),
        a.folder_plain,
        a.folder_plain
    );
    assert_eq!(String::from_utf8(out.stdout).unwrap(), expected);
    assert_eq!(out.stderr, [] as [u8; 0]);
}

fn listed(world: &World, args: &[&str]) -> Value {
    let mut all = vec!["item", "list", "--json"];
    all.extend(args);
    let out = world.run(&all);
    assert_eq!(out.status.code(), Some(0), "{args:?}");
    let document = json_of(&out.stdout);
    assert_valid("item_list", &document);
    document
}

#[test]
fn the_filters_select_by_name_folder_name_and_folder_id() {
    let world = World::new(vectors::pbkdf2(), true);
    let a = &world.account;
    let name = plain(a, "name");
    let only_a = json!([item_a(a)]);
    assert_eq!(listed(&world, &["--name", &name.to_uppercase()]), only_a);
    assert_eq!(
        listed(&world, &["--folder", &a.folder_plain.to_uppercase()]),
        only_a
    );
    assert_eq!(listed(&world, &["--folder", FOLDER_ID]), only_a);
    assert_eq!(
        listed(&world, &["--folder", &FOLDER_ID.to_uppercase()]),
        only_a
    );
    assert_eq!(
        listed(&world, &["--name", &name, "--folder", FOLDER_ID]),
        only_a
    );
    // Both flags must hold; an item without a folder cannot be selected.
    assert_eq!(
        listed(&world, &["--name", &a.folder_plain, "--folder", FOLDER_ID]),
        json!([])
    );
    assert_eq!(
        listed(&world, &["--name", &a.folder_plain]),
        json!([item_b(a)])
    );
}

#[test]
fn no_match_is_exit_0_with_an_empty_document_or_nothing_at_all() {
    let world = World::new(vectors::pbkdf2(), true);
    for args in [
        &["--name", "no such name"][..],
        &["--folder", "no such folder"],
        &["--folder", ""],
        &["--name", ""],
    ] {
        assert_eq!(listed(&world, args), json!([]));
        let mut all = vec!["item", "list"];
        all.extend(args);
        let human = world.run(&all);
        assert_eq!(human.status.code(), Some(0));
        assert_eq!(human.stdout, [] as [u8; 0]);
        assert_eq!(human.stderr, [] as [u8; 0]);
    }
    let json = world.run(&["item", "list", "--json", "--name", "nothing"]);
    assert_eq!(String::from_utf8(json.stdout).unwrap(), "[]\n");
}

#[test]
fn a_repeated_flag_is_a_usage_error() {
    let world = World::new(vectors::pbkdf2(), true);
    let out = world.run(&["item", "list", "--json", "--name", "a", "--name", "b"]);
    assert_eq!(out.status.code(), Some(2));
    assert_error(&out, "usage");
}

#[test]
fn a_locked_vault_with_no_prompt_is_exit_4_and_stays_locked() {
    let world = World::new(vectors::pbkdf2(), false);
    let out = world.run(&["item", "list", "--json"]);
    assert_eq!(out.status.code(), Some(4));
    assert_error(&out, "vault_locked");
    assert_eq!(error_of(&out), example("error-exit-04-vault_locked"));
    assert_eq!(world.state(), "locked");
}

#[test]
fn an_empty_cache_still_checks_the_key() {
    let account = vectors::pbkdf2();
    let mut empty = vector_snapshot(&account);
    empty.items.clear();
    empty.folders.clear();
    let locked = World::with_snapshot(account.clone(), &empty, false);
    let out = locked.run(&["item", "list", "--json"]);
    assert_eq!(out.status.code(), Some(4));
    assert_error(&out, "vault_locked");
    let unlocked = World::with_snapshot(account, &empty, true);
    let out = unlocked.run(&["item", "list", "--json"]);
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(String::from_utf8(out.stdout).unwrap(), "[]\n");
}

#[test]
fn no_cache_is_exit_14_once_the_agent_answers() {
    let home = StateHome::new();
    home.seed_vector_account(&vectors::pbkdf2());
    let agent = RealAgent::start(&home);
    for json in [true, false] {
        let mut args = vec!["--no-prompt", "item", "list"];
        if json {
            args.push("--json");
        }
        let out = tyr_stdin(&agent.sock(), home.path(), &args, &[], b"");
        assert_eq!(out.status.code(), Some(14));
        if json {
            assert_error(&out, "not_synced");
            assert_eq!(error_of(&out), example("error-exit-14-not_synced"));
        } else {
            assert_eq!(
                String::from_utf8(out.stderr).unwrap(),
                "tyr: the vault has not been synced. Run: tyr vault sync\n"
            );
        }
    }
}

#[test]
fn not_logged_in_is_exit_3_once_the_agent_answers() {
    let none = StateHome::new();
    let account_only = StateHome::new();
    account_only.seed_account();
    for home in [&none, &account_only] {
        let agent = RealAgent::start(home);
        let out = tyr_stdin(
            &agent.sock(),
            home.path(),
            &["--no-prompt", "item", "list", "--json"],
            &[],
            b"",
        );
        assert_eq!(out.status.code(), Some(3));
        assert_error(&out, "not_logged_in");
    }
}

#[test]
fn with_no_agent_the_state_is_never_looked_at() {
    // Not logged in: the agent is checked first (D13 of #44).
    let home = StateHome::new();
    let out = tyr_stdin(
        no_socket(),
        home.path(),
        &["--no-prompt", "item", "list", "--json"],
        &[],
        b"",
    );
    assert_eq!(out.status.code(), Some(11));
    assert_error(&out, "agent_unavailable");
}

#[test]
fn an_unsafe_or_unreadable_state_is_exit_22() {
    let account = vectors::pbkdf2();
    let unsafe_dir = {
        let home = StateHome::new();
        home.seed_vector_account(&account);
        home.seed_snapshot(&vector_snapshot(&account));
        fs::set_permissions(home.state_dir(), fs::Permissions::from_mode(0o755)).unwrap();
        home
    };
    let unsafe_file = {
        let home = StateHome::new();
        home.seed_vector_account(&account);
        home.seed_snapshot(&vector_snapshot(&account));
        fs::set_permissions(
            home.default_dir().join("vault.json"),
            fs::Permissions::from_mode(0o644),
        )
        .unwrap();
        home
    };
    let corrupt = {
        let home = StateHome::new();
        home.seed_vector_account(&account);
        home.seed_snapshot(&vector_snapshot(&account));
        let file = home.default_dir().join("vault.json");
        fs::write(&file, "not json").unwrap();
        fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();
        home
    };
    for (home, word) in [
        (&unsafe_dir, "unsafe"),
        (&unsafe_file, "unsafe"),
        (&corrupt, "unreadable"),
    ] {
        let agent = RealAgent::start(home);
        let out = tyr_stdin(
            &agent.sock(),
            home.path(),
            &["--no-prompt", "item", "list", "--json"],
            &[],
            b"",
        );
        assert_eq!(out.status.code(), Some(22), "{word}");
        assert_error(&out, &format!("state_{word}"));
        let message = error_of(&out)["error"]["message"]
            .as_str()
            .unwrap()
            .to_owned();
        assert!(message.contains(word), "{message}");
    }
}

fn synced_home(account: &Account) -> StateHome {
    let home = StateHome::new();
    home.seed_vector_account(account);
    home.seed_snapshot(&vector_snapshot(account));
    home
}

#[test]
fn agent_failures_are_exit_11_and_12_and_an_unsafe_socket_warns() {
    let account = vectors::pbkdf2();
    let home = synced_home(&account);
    let args = ["--no-prompt", "item", "list", "--json"];

    let out = tyr_stdin(no_socket(), home.path(), &args, &[], b"");
    assert_eq!(out.status.code(), Some(11));
    assert_error(&out, "agent_unavailable");

    let dir = scratch();
    let agent = fake_agent(&dir, 1);
    let out = tyr_stdin(&dir.join("agent.sock"), home.path(), &args, &[], b"");
    assert_eq!(out.status.code(), Some(12));
    assert_error(&out, "agent_version_mismatch");
    agent.join().unwrap();
    fs::remove_dir_all(dir).unwrap();

    let dir = scratch();
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
    let out = tyr_stdin(&dir.join("agent.sock"), home.path(), &args, &[], b"");
    assert_eq!(out.status.code(), Some(11));
    let lines = stderr_lines(&out);
    assert_eq!(lines.len(), 2, "{lines:?}");
    let warning: Value = serde_json::from_str(&lines[0]).unwrap();
    assert!(
        warning["warning"]["message"]
            .as_str()
            .unwrap()
            .starts_with("not connecting to the agent: "),
        "{warning}"
    );
    assert_error(&out, "agent_unavailable");
    fs::remove_dir(dir).unwrap();
}

/// Damaged entries: a field of another account is "not decrypted" for the agent too.
fn damaged_snapshot(account: &Account) -> VaultView {
    let mut snapshot = vector_snapshot(account);
    let broken_item_field = &account.item_negatives[0].cipherstring;
    let broken_folder = &account.user_negatives[0].cipherstring;
    // An item whose name is damaged.
    snapshot.items.push(item(
        "10000003-4f50-4a61-8b72-93a4b5c6d7e8",
        account,
        broken_item_field,
        None,
        None,
        true,
    ));
    // A folder whose name is damaged, with an intact item in it.
    let damaged = "f0000002-4f50-4a61-8b72-93a4b5c6d7e8";
    snapshot.folders.push(folder(damaged, broken_folder));
    snapshot.items.push(item(
        "10000004-4f50-4a61-8b72-93a4b5c6d7e8",
        account,
        &account.item_fields[0].1,
        None,
        Some(damaged),
        true,
    ));
    snapshot
}

#[test]
fn damaged_entries_are_left_out_with_a_count_warning() {
    let account = vectors::pbkdf2();
    let world = World::with_snapshot(account.clone(), &damaged_snapshot(&account), true);

    let out = world.run(&["item", "list", "--json"]);
    assert_eq!(out.status.code(), Some(0));
    let document = json_of(&out.stdout);
    assert_valid("item_list", &document);
    let inside = json!({"id": "10000004-4f50-4a61-8b72-93a4b5c6d7e8", "name": plain(&account, "name"),
                        "username": null, "folder": null});
    // "<suffix> Alpha Site" twice, the one with no username first, then "Spike Folder".
    assert_eq!(
        document,
        json!([inside, item_a(&account), item_b(&account)])
    );
    let lines = stderr_lines(&out);
    assert_eq!(
        lines,
        [
            r#"{"warning":{"message":"1 item could not be decrypted and was left out"}}"#,
            r#"{"warning":{"message":"1 folder could not be decrypted and was left out"}}"#,
        ]
    );

    let human = world.run(&["item", "list"]);
    assert_eq!(human.status.code(), Some(0));
    assert_eq!(
        stderr_lines(&human),
        [
            "tyr: warning: 1 item could not be decrypted and was left out",
            "tyr: warning: 1 folder could not be decrypted and was left out",
        ]
    );

    // The damaged folder's items are still selected by its ID.
    let by_id = world.run(&[
        "item",
        "list",
        "--json",
        "--folder",
        "f0000002-4f50-4a61-8b72-93a4b5c6d7e8",
    ]);
    assert_eq!(json_of(&by_id.stdout), json!([inside]));
}

#[test]
fn a_cache_of_another_accounts_ciphertext_is_exit_1_with_nothing_on_stdout() {
    let world = World::with_snapshot(
        vectors::pbkdf2(),
        &vector_snapshot(&vectors::argon2id()),
        true,
    );
    let out = world.run(&["item", "list", "--json"]);
    assert_eq!(out.status.code(), Some(1));
    assert_error(&out, "internal");
    let lines = stderr_lines(&out);
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert_eq!(
        error_of(&out)["error"]["message"],
        "the vault could not be decrypted with the key the agent holds. Run: tyr vault lock, then tyr vault unlock"
    );
}

fn scripted(state: &'static str, on_read: OnRead) -> (Output, Vec<String>) {
    let home = StateHome::new();
    let dir = scratch();
    let (agent, seen) = fake_agent_read(&dir, state, on_read);
    let out = tyr_stdin(
        &dir.join("agent.sock"),
        home.path(),
        &["--no-prompt", "item", "list", "--json"],
        &[],
        b"",
    );
    drop(agent);
    let seen = types(&seen);
    fs::remove_dir_all(dir).ok();
    (out, seen)
}

#[test]
fn request_errors_of_item_list_map_as_documented() {
    for (answer, exit, code) in [
        ("locked", 4, "vault_locked"),
        ("internal", 1, "internal"),
        ("too_large", 1, "internal"),
        ("invalid_request", 1, "internal"),
    ] {
        let (out, seen) = scripted("unlocked", OnRead::Error(answer));
        assert_eq!(out.status.code(), Some(exit), "{answer}");
        assert_error(&out, code);
        // One request: with no prompt, no unlock and nothing sent again.
        assert_eq!(seen, ["item-list"], "{answer}");
    }
    let (out, _) = scripted("unlocked", OnRead::Close);
    assert_eq!(out.status.code(), Some(11));
    assert_error(&out, "agent_unavailable");
}

#[test]
fn the_state_files_are_byte_identical_after_a_list() {
    let world = World::new(vectors::pbkdf2(), true);
    let read = |name: &str| fs::read(world.home.default_dir().join(name)).unwrap();
    let before = ["account.json", "session.json", "vault.json"].map(read);
    let out = world.run(&["item", "list", "--json"]);
    assert_eq!(out.status.code(), Some(0));
    let after = ["account.json", "session.json", "vault.json"].map(read);
    assert_eq!(before, after);
}

/// A copy of item A, in the trash: another ID, no folder and no username.
const ITEM_T_ID: &str = "10000009-4f50-4a61-8b72-93a4b5c6d7e8";

fn trash_snapshot(account: &Account) -> VaultView {
    let mut snapshot = vector_snapshot(account);
    snapshot.trashed.push(item(
        ITEM_T_ID,
        account,
        &plain_cipher(account, "name"),
        None,
        None,
        true,
    ));
    snapshot
}

fn plain_cipher(account: &Account, wanted: &str) -> String {
    account
        .item_fields
        .iter()
        .find(|f| f.0 == wanted)
        .unwrap()
        .1
        .clone()
}

fn trashed_item(account: &Account) -> Value {
    json!({"id": ITEM_T_ID, "name": plain(account, "name"), "username": null, "folder": null})
}

#[test]
fn trash_lists_only_the_trashed_items_and_the_default_never_shows_them() {
    for account in accounts() {
        let snapshot = trash_snapshot(&account);
        let world = World::with_snapshot(account, &snapshot, true);
        let suffix = world.account.suffix;

        let out = world.run(&["item", "list", "--trash", "--json"]);
        assert_eq!(out.status.code(), Some(0), "{suffix}");
        assert_eq!(out.stderr, [] as [u8; 0]);
        let document = json_of(&out.stdout);
        assert_valid("item_list", &document);
        assert_eq!(document, json!([trashed_item(&world.account)]), "{suffix}");

        // The read commands of before see what they saw: no trashed item in any of them.
        let out = world.run(&["item", "list", "--json"]);
        assert_eq!(
            json_of(&out.stdout),
            json!([item_a(&world.account), item_b(&world.account)]),
            "{suffix}"
        );
        // The filters combine with it.
        let name = plain(&world.account, "name");
        let out = world.run(&["item", "list", "--trash", "--name", &name, "--json"]);
        assert_eq!(json_of(&out.stdout), json!([trashed_item(&world.account)]));
        let out = world.run(&["item", "list", "--trash", "--folder", FOLDER_ID, "--json"]);
        assert_eq!(json_of(&out.stdout), json!([]));
        // The human columns are the same ones.
        let out = world.run(&["item", "list", "--trash"]);
        assert_eq!(
            String::from_utf8(out.stdout).unwrap(),
            format!("{ITEM_T_ID}  {}    \n", plain(&world.account, "name"))
        );
    }
}

#[test]
fn a_trashed_item_is_never_selected_by_a_read_command() {
    for account in accounts() {
        let snapshot = trash_snapshot(&account);
        let world = World::with_snapshot(account, &snapshot, true);
        // By ID: nothing is found, as for an ID that does not exist.
        for args in [
            vec!["item", "get", ITEM_T_ID, "--json"],
            vec!["item", "totp", ITEM_T_ID, "--json"],
        ] {
            let out = world.run(&args);
            assert_eq!(out.status.code(), Some(8), "{args:?}");
            assert_error(&out, "no_match");
        }
        // By name: the trashed twin does not make the name ambiguous.
        let name = plain(&world.account, "name");
        let out = world.run(&["item", "get", &name, "--json"]);
        assert_eq!(out.status.code(), Some(0), "{:?}", stderr_lines(&out));
        assert_eq!(json_of(&out.stdout)["id"], ITEM_A_ID);
    }
}

#[test]
fn trash_with_nothing_in_the_trash_is_an_empty_list() {
    let world = World::new(vectors::pbkdf2(), true);
    let out = world.run(&["item", "list", "--trash", "--json"]);
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(json_of(&out.stdout), json!([]));
}

#[test]
fn a_cache_of_version_1_or_2_is_not_synced_exit_14_and_another_version_is_unreadable() {
    let old = [
        include_str!("../../../../adapters/store/tests/fixtures/vault-v1.json"),
        include_str!("../../../../adapters/store/tests/fixtures/vault-v2.json"),
    ];
    for (text, code, exit) in [
        (old[0], "not_synced", 14),
        (old[1], "not_synced", 14),
        (r#"{"version":4}"#, "state_unreadable", 22),
    ] {
        let world = World::new(vectors::pbkdf2(), true);
        let file = world.home.default_dir().join("vault.json");
        fs::write(&file, text).unwrap();
        fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();
        world.home.reload();
        for args in [["item", "list", "--json"], ["item", "list", "--trash"]] {
            let out = world.run(&args);
            assert_eq!(out.status.code(), Some(exit), "{text}");
            if args[2] == "--json" {
                assert_error(&out, code);
            }
        }
    }
}

#[test]
fn a_vault_larger_than_one_line_is_listed_completely() {
    const ITEMS: usize = 12_000;
    let account = vectors::pbkdf2();
    let mut snapshot = vector_snapshot(&account);
    let item = snapshot.items[0].clone();
    let ids: Vec<String> = (0..ITEMS)
        .map(|n| format!("{n:08x}-4f50-4a61-8b72-93a4b5c6d7e8"))
        .collect();
    snapshot.items = ids
        .iter()
        .map(|id| LoginItem {
            id: ItemId::parse(id).unwrap(),
            ..item.clone()
        })
        .collect();
    let world = World::with_snapshot(account, &snapshot, true);
    let out = world.run(&["item", "list", "--json"]);
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(out.stderr, [] as [u8; 0]);
    // Past the 1 MiB of one line of the protocol, so the answer came in several.
    assert!(out.stdout.len() > 1_048_576, "{}", out.stdout.len());
    let listed = json_of(&out.stdout);
    let listed: Vec<&str> = listed
        .as_array()
        .unwrap()
        .iter()
        .map(|item| item["id"].as_str().unwrap())
        .collect();
    assert_eq!(listed, ids);
}
