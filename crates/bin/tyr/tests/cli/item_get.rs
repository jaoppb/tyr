//! `tyr item get` through the real binary, against the real agent in process (both vector
//! accounts) and against scripted fake agents. Every test passes `--no-prompt`, so `/dev/tty` is
//! never opened. Their stdout is a pipe, so the default is "no trailing newline". Synthetic
//! values only (`TM-LEAK-7`).

use std::fs;
use std::process::Output;

use serde_json::{Value, json};
use tyr_vault_domain::{LoginItem, VaultView};

use crate::auth_login::vectors::{self, Account};
use crate::harness::{
    FOLDER_ID, Held, ITEM_A_ID, ITEM_B_ID, OnDecrypt, OnTotp, StateHome, assert_error,
    assert_valid, error_of, example, fake_agent_scripted, item, json_of, plain, scratch,
    stderr_lines, tyr_stdin, vector_snapshot,
};
use crate::item_list::World;

/// A copy of item A with another ID, no username and no folder.
const ITEM_C_ID: &str = "10000003-4f50-4a61-8b72-93a4b5c6d7e8";
/// An item with an item key and a password that cannot be decrypted under it.
const ITEM_D_ID: &str = "10000004-4f50-4a61-8b72-93a4b5c6d7e8";
/// An item with nothing but a name.
const ITEM_E_ID: &str = "10000005-4f50-4a61-8b72-93a4b5c6d7e8";
/// An item whose name cannot be decrypted.
const ITEM_F_ID: &str = "10000006-4f50-4a61-8b72-93a4b5c6d7e8";

fn accounts() -> [Account; 2] {
    [vectors::pbkdf2(), vectors::argon2id()]
}

fn field_of(account: &Account, wanted: &str) -> String {
    account
        .item_fields
        .iter()
        .find(|f| f.0 == wanted)
        .unwrap()
        .1
        .clone()
}

/// Item A and B, plus: C (a twin of A without username and folder), D (a damaged password), E
/// (nothing but a name) and F (a damaged name).
fn big_snapshot(account: &Account) -> VaultView {
    let mut snapshot = vector_snapshot(account);
    let name = field_of(account, "name");
    snapshot
        .items
        .push(item(ITEM_C_ID, account, &name, None, None, true));
    let mut damaged: LoginItem = item(
        ITEM_D_ID,
        account,
        &field_of(account, "notes"),
        None,
        None,
        true,
    );
    damaged.held_mut().password = Some(account.folder_cipher.parse().unwrap());
    snapshot.items.push(damaged);
    let mut bare = item(ITEM_E_ID, account, &name, None, None, true);
    bare.held_mut().notes = None;
    bare.held_mut().password = None;
    bare.held_mut().totp = None;
    bare.held_mut().uris.clear();
    bare.held_mut().name = field_of(account, "username").parse().unwrap();
    snapshot.items.push(bare);
    snapshot.items.push(item(
        ITEM_F_ID,
        account,
        &account.under_user_key_rejected,
        None,
        None,
        false,
    ));
    snapshot
}

fn world(account: Account) -> World {
    let snapshot = big_snapshot(&account);
    World::with_snapshot(account, &snapshot, true)
}

/// The cache of items A and B only: nothing is damaged, so stderr stays empty.
fn clean_world(account: Account) -> World {
    World::new(account, true)
}

fn get(world: &World, args: &[&str]) -> Output {
    let mut all = vec!["item", "get"];
    all.extend(args);
    world.run(&all)
}

fn stdout(out: &Output) -> String {
    String::from_utf8(out.stdout.clone()).unwrap()
}

fn document_a(account: &Account) -> Value {
    json!({"id": ITEM_A_ID, "name": plain(account, "name"),
        "username": plain(account, "username"), "password": plain(account, "password"),
        "uris": [plain(account, "uri")], "folder": account.folder_plain,
        "notes": plain(account, "notes"), "has_totp": true})
}

#[test]
fn the_json_contract_holds_for_both_accounts() {
    for account in accounts() {
        let world = clean_world(account);
        let out = get(&world, &[ITEM_A_ID, "--json"]);
        assert_eq!(out.status.code(), Some(0), "{}", world.account.suffix);
        assert_eq!(out.stderr, [] as [u8; 0]);
        let document = json_of(&out.stdout);
        assert_valid("item_get", &document);
        assert_eq!(document, document_a(&world.account));
        let text = stdout(&out);
        assert_eq!(text.lines().count(), 1);
        assert!(text.ends_with('\n'));
        // The seed is never in the document.
        assert!(!text.contains(&plain(&world.account, "totp_secret")));
    }
}

#[test]
fn an_item_with_nothing_gives_null_empty_and_false() {
    let world = world(vectors::pbkdf2());
    let out = get(&world, &[ITEM_E_ID, "--json"]);
    assert_eq!(out.status.code(), Some(0));
    let document = json_of(&out.stdout);
    assert_valid("item_get", &document);
    assert_eq!(
        document,
        json!({"id": ITEM_E_ID, "name": plain(&world.account, "username"), "username": null,
            "password": null, "uris": [], "folder": null, "notes": null, "has_totp": false})
    );
}

#[test]
fn the_human_view_masks_the_password_and_lists_what_the_item_has() {
    for account in accounts() {
        let world = world(account);
        let a = &world.account;
        let out = get(&world, &[ITEM_A_ID]);
        assert_eq!(out.status.code(), Some(0));
        let expected = format!(
            "id: {ITEM_A_ID}\nname: {}\nusername: {}\npassword: ********\nuri: {}\nfolder: {}\ntotp: yes\nnotes: {}\n",
            plain(a, "name"),
            plain(a, "username"),
            plain(a, "uri"),
            a.folder_plain,
            plain(a, "notes"),
        );
        assert_eq!(stdout(&out), expected);
        assert!(!stdout(&out).contains(&plain(a, "password")));
        // Nothing but what it has, and `totp: no`.
        let out = get(&world, &[ITEM_E_ID]);
        assert_eq!(
            stdout(&out),
            format!(
                "id: {ITEM_E_ID}\nname: {}\ntotp: no\n",
                plain(a, "username")
            )
        );
    }
}

#[test]
fn the_human_view_does_not_decrypt_a_damaged_password() {
    let world = world(vectors::pbkdf2());
    let out = get(&world, &[ITEM_D_ID]);
    assert_eq!(out.status.code(), Some(0));
    assert!(stdout(&out).contains("password: ********\n"));
    let out = world.run(&["--json", "item", "get", ITEM_D_ID]);
    assert_eq!(out.status.code(), Some(1));
    assert_error(&out, "internal");
    assert_eq!(
        error_of(&out)["error"]["message"],
        "the item could not be decrypted. Run: tyr vault sync"
    );
    let out = get(&world, &[ITEM_D_ID, "--field", "password"]);
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(out.stdout, [] as [u8; 0]);
    assert_eq!(
        stderr_lines(&out).last().unwrap(),
        "tyr: the item could not be decrypted. Run: tyr vault sync"
    );
}

fn expected_field(account: &Account, field: &str) -> String {
    match field {
        "id" => ITEM_A_ID.to_owned(),
        "name" => plain(account, "name"),
        "username" => plain(account, "username"),
        "password" => plain(account, "password"),
        "uri" => plain(account, "uri"),
        "notes" => plain(account, "notes"),
        "folder" => account.folder_plain.clone(),
        _ => unreachable!(),
    }
}

#[test]
fn a_field_is_the_exact_value_and_the_newline_follows_the_flags() {
    for account in accounts() {
        let world = clean_world(account);
        for field in [
            "id", "name", "username", "password", "uri", "notes", "folder",
        ] {
            let value = expected_field(&world.account, field);
            let out = get(&world, &[ITEM_A_ID, "--field", field]);
            assert_eq!(out.status.code(), Some(0), "{field}");
            assert_eq!(stdout(&out), value, "{field}");
            assert_eq!(out.stderr, [] as [u8; 0]);
            let out = get(&world, &[ITEM_A_ID, "--field", field, "--newline"]);
            assert_eq!(stdout(&out), format!("{value}\n"), "{field}");
            let out = get(&world, &[ITEM_A_ID, "--field", field, "--no-newline"]);
            assert_eq!(stdout(&out), value, "{field}");
        }
    }
}

#[test]
fn each_absent_case_is_exit_13_with_the_example_document() {
    let world = world(vectors::pbkdf2());
    for (id, field) in [
        (ITEM_E_ID, "username"),
        (ITEM_E_ID, "password"),
        (ITEM_E_ID, "notes"),
        (ITEM_E_ID, "uri"),
        (ITEM_E_ID, "folder"),
        (ITEM_B_ID, "username"),
        (ITEM_B_ID, "folder"),
    ] {
        let out = get(&world, &[id, "--field", field]);
        assert_eq!(out.status.code(), Some(13), "{id} {field}");
        assert_eq!(out.stdout, [] as [u8; 0]);
        assert_eq!(
            stderr_lines(&out).last().unwrap(),
            "tyr: the item has no such field. Run: tyr item get <item>"
        );
    }
    // The JSON form of the error is the example: `--field` cannot be used with `--json`, so the
    // document comes from `item totp` on an item with no TOTP.
    let out = world.run(&["--json", "item", "totp", ITEM_E_ID]);
    assert_eq!(out.status.code(), Some(13));
    assert_error(&out, "field_absent");
    assert_eq!(
        error_of(&out)["error"],
        example("error-exit-13-field_absent")["error"]
    );
}

#[test]
fn selection_by_name_in_another_case_and_by_id_in_upper_case() {
    let world = world(vectors::pbkdf2());
    let name = plain(&world.account, "username");
    // E is the only item named like the username vector.
    let out = get(&world, &[&name.to_uppercase(), "--field", "id"]);
    assert_eq!(stdout(&out), ITEM_E_ID);
    let out = get(&world, &[&ITEM_A_ID.to_uppercase(), "--field", "id"]);
    assert_eq!(stdout(&out), ITEM_A_ID);
}

#[test]
fn no_match_is_exit_8_with_the_example_document() {
    let world = world(vectors::pbkdf2());
    for args in [
        &["no such item"][..],
        &["10000999-4f50-4a61-8b72-93a4b5c6d7e8"],
    ] {
        let mut all = vec!["--json", "item", "get"];
        all.extend(args);
        let out = world.run(&all);
        assert_eq!(out.status.code(), Some(8));
        assert_error(&out, "no_match");
        assert_eq!(
            error_of(&out)["error"],
            example("error-exit-08-no_match")["error"]
        );
    }
    // A wrong --username with an ID is no match too.
    let out = get(
        &world,
        &[ITEM_A_ID, "--username", "nobody", "--field", "id"],
    );
    assert_eq!(out.status.code(), Some(8));
    assert_eq!(out.stdout, [] as [u8; 0]);
}

#[test]
fn ambiguity_is_exit_9_and_the_narrowing_flags_resolve_it() {
    let world = world(vectors::pbkdf2());
    let name = plain(&world.account, "name");
    let out = world.run(&["--json", "item", "get", &name]);
    assert_eq!(out.status.code(), Some(9));
    assert_error(&out, "ambiguous_match");
    let document = error_of(&out);
    assert_eq!(
        document["error"]["candidates"],
        json!([ITEM_C_ID, ITEM_A_ID])
    );
    assert!(
        !document["error"]["message"]
            .as_str()
            .unwrap()
            .contains(ITEM_A_ID)
    );
    // The human line lists the IDs.
    let out = get(&world, &[&name]);
    assert_eq!(out.status.code(), Some(9));
    // The warning of the damaged item comes first, then the error line.
    let lines = stderr_lines(&out);
    assert_eq!(lines.len(), 2);
    let line = &lines[1];
    assert!(line.starts_with(&format!("tyr: 2 items match: {ITEM_C_ID}, {ITEM_A_ID}. ")));
    assert!(!line.contains(&name));

    let username = plain(&world.account, "username");
    let out = get(
        &world,
        &[
            &name,
            "--username",
            &username.to_uppercase(),
            "--field",
            "id",
        ],
    );
    assert_eq!(stdout(&out), ITEM_A_ID);
    let out = get(&world, &[&name, "--folder", FOLDER_ID, "--field", "id"]);
    assert_eq!(stdout(&out), ITEM_A_ID);
    let folder = world.account.folder_plain.to_lowercase();
    let out = get(&world, &[&name, "--folder", &folder, "--field", "id"]);
    assert_eq!(stdout(&out), ITEM_A_ID);
}

#[test]
fn a_damaged_other_item_warns_and_a_damaged_asked_item_fails() {
    let world = world(vectors::pbkdf2());
    let out = world.run(&["--json", "item", "get", ITEM_A_ID]);
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(
        stderr_lines(&out),
        [r#"{"warning":{"message":"1 item could not be decrypted and was left out"}}"#]
    );
    assert_valid("item_get", &json_of(&out.stdout));
    let out = get(&world, &[ITEM_A_ID]);
    assert_eq!(
        stderr_lines(&out),
        ["tyr: warning: 1 item could not be decrypted and was left out"]
    );
    // Asked by its ID, the damaged item is not "no match" and no name is tried.
    let out = world.run(&["--json", "item", "get", ITEM_F_ID]);
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(out.stdout, [] as [u8; 0]);
    let lines = stderr_lines(&out);
    assert_eq!(lines.len(), 2, "{lines:?}");
    assert_eq!(
        error_of(&out)["error"]["message"],
        "the item could not be decrypted. Run: tyr vault sync"
    );
}

#[test]
fn a_cache_of_another_accounts_ciphertext_is_the_undecryptable_message() {
    let other = vectors::pbkdf2();
    let snapshot = vector_snapshot(&other);
    let world = World::with_snapshot(vectors::argon2id(), &snapshot, true);
    let out = world.run(&["--json", "item", "get", ITEM_A_ID]);
    assert_eq!(out.status.code(), Some(1));
    assert_error(&out, "internal");
    assert_eq!(
        stderr_lines(&out).len(),
        1,
        "no warning when nothing was usable"
    );
    assert_eq!(
        error_of(&out)["error"]["message"],
        "the vault could not be decrypted with the key the agent holds. Run: tyr vault lock, then tyr vault unlock"
    );
}

#[test]
fn usage_errors_are_exit_2_and_echo_nothing_typed() {
    let world = world(vectors::pbkdf2());
    let typed = "TYPED-SENTINEL-4711";
    for args in [
        vec!["item", "get", typed, "--field", "password", "--json"],
        vec![
            "item",
            "get",
            typed,
            "--field",
            "password",
            "--newline",
            "--no-newline",
        ],
        vec!["item", "get", typed, "--newline", "--json"],
        vec!["item", "get", typed, "--no-newline", "--json"],
        vec!["item", "get", typed, "--newline"],
        vec!["item", "get", typed, "--no-newline"],
        vec!["item", "get", typed, "--field", typed],
        vec!["item", "get", typed, "--field", "totp"],
        vec![
            "item", "get", typed, "--field", "password", "--field", "name",
        ],
        vec![
            "item",
            "get",
            typed,
            "--username",
            typed,
            "--username",
            typed,
        ],
        vec!["item", "get", typed, typed],
        vec!["item", "get"],
    ] {
        let out = world.run(&args);
        assert_eq!(out.status.code(), Some(2), "{args:?}");
        assert_eq!(out.stdout, [] as [u8; 0]);
        let lines = stderr_lines(&out);
        assert_eq!(lines.len(), 1, "{args:?}: {lines:?}");
        assert!(!lines[0].contains(typed), "{args:?}: {}", lines[0]);
    }
    // The same through `--json`: a valid error document.
    let out = world.run(&["--json", "item", "get", typed, "--field", "password"]);
    assert_error(&out, "usage");
}

#[test]
fn the_state_files_are_byte_identical_after_a_get() {
    let world = clean_world(vectors::pbkdf2());
    let read = |name: &str| fs::read(world.home.state_dir().join(name)).unwrap();
    let before = ["account.json", "session.json", "vault.json"].map(read);
    for args in [
        &[ITEM_A_ID, "--json"][..],
        &[ITEM_A_ID],
        &[ITEM_A_ID, "--field", "password"],
    ] {
        assert_eq!(get(&world, args).status.code(), Some(0));
    }
    let after = ["account.json", "session.json", "vault.json"].map(read);
    assert_eq!(before, after);
}

fn scripted(capabilities: &'static [&'static str], args: &[&str]) -> (Output, Vec<String>) {
    let account = vectors::pbkdf2();
    let home = StateHome::new();
    home.seed_vector_account(&account);
    home.seed_snapshot(&vector_snapshot(&account));
    let dir = scratch();
    let (agent, seen) = fake_agent_scripted(
        &dir,
        "unlocked",
        capabilities,
        OnDecrypt::Value,
        OnTotp::Close,
    );
    let mut all = vec!["--no-prompt"];
    all.extend(args);
    let out = tyr_stdin(&dir.join("agent.sock"), home.path(), &all, &[], b"");
    drop(agent);
    let seen = seen.lock().unwrap().clone();
    fs::remove_dir_all(dir).ok();
    (out, seen)
}

#[test]
fn item_get_works_with_an_agent_that_has_no_totp_and_sends_the_documented_requests() {
    // The selection is one request, and a field of the selection is no second one.
    let (out, seen) = scripted(&[], &["item", "get", ITEM_A_ID, "--field", "id"]);
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(String::from_utf8(out.stdout).unwrap(), ITEM_A_ID);
    assert_eq!(seen, ["status", "decrypt"]);
    // A password is a second request, for that field only.
    let (out, seen) = scripted(&[], &["item", "get", ITEM_A_ID, "--field", "password"]);
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(String::from_utf8(out.stdout).unwrap(), "x");
    assert_eq!(seen, ["status", "decrypt", "decrypt"]);
    // An absent field is decided before the second request.
    let (out, seen) = scripted(&[], &["item", "get", ITEM_B_ID, "--field", "username"]);
    assert_eq!(out.status.code(), Some(13));
    assert_eq!(seen, ["status", "decrypt"]);
}
