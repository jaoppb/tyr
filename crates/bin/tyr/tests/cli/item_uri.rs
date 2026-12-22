//! A URL as the item argument and `--uri` (`cli-surface.md` sections 3.8 to 3.10 and 6), through the
//! real binary and the real agent in process, with the cache built from the cipherstrings of
//! `vectors.json`. Item A is the only item whose URI the agent can decrypt: item B has no item key,
//! so its URI is damaged and is counted, never matched. Synthetic values only (`TM-LEAK-7`).

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::process::Output;

use serde_json::{Value, json};
use tyr_vault_domain::VaultView;

use crate::auth_login::vectors::{self, Account};
use crate::harness::{
    ITEM_A_ID, OnDecrypt, OnTotp, assert_error, assert_valid, error_of, example,
    fake_agent_reading, fake_agent_scripted, item, json_of, plain, scratch, stderr_lines,
    tyr_stdin, vector_snapshot,
};
use crate::item_list::World;

/// A twin of item A, so that a URL of A is ambiguous.
const ITEM_C_ID: &str = "10000003-4f50-4a61-8b72-93a4b5c6d7e8";

/// The message of the warning for the one damaged URI of item B.
const UNCHECKED: &str = "1 URI could not be decrypted and was not checked";

fn name_of(account: &Account) -> String {
    plain(account, "name")
}

/// A URL with the registrable domain of item A's URI, but another host and path.
fn sibling_url(account: &Account) -> String {
    let uri = plain(account, "uri");
    let (scheme, rest) = uri.split_once("://").unwrap();
    let host = rest.split('/').next().unwrap();
    let domain = host.split_once('.').unwrap().1;
    format!("{scheme}://elsewhere.{domain}/other/page")
}

fn with_twin(account: &Account) -> VaultView {
    let mut snapshot = vector_snapshot(account);
    let name = account
        .item_fields
        .iter()
        .find(|f| f.0 == "name")
        .unwrap()
        .1
        .clone();
    snapshot
        .items
        .push(item(ITEM_C_ID, account, &name, None, None, true));
    snapshot
}

fn run(world: &World, args: &[&str]) -> Output {
    world.run(args)
}

fn warnings(out: &Output) -> Vec<String> {
    stderr_lines(out)
        .iter()
        .map(|line| {
            let value: Value = serde_json::from_str(line).unwrap();
            value["warning"]["message"]
                .as_str()
                .unwrap_or_default()
                .to_owned()
        })
        .collect()
}

#[test]
fn a_url_as_the_item_selects_the_item_with_a_matching_uri_for_both_accounts() {
    for account in [vectors::pbkdf2(), vectors::argon2id()] {
        let url = sibling_url(&account);
        let world = World::new(account, true);
        let out = run(&world, &["item", "get", &url, "--json"]);
        assert_eq!(out.status.code(), Some(0), "{}", world.account.suffix);
        let document = json_of(&out.stdout);
        assert_valid("item_get", &document);
        assert_eq!(document["id"], ITEM_A_ID);
        assert_eq!(document["uris"], json!([plain(&world.account, "uri")]));
        assert_eq!(warnings(&out), [UNCHECKED]);
        let out = run(&world, &["item", "get", &url, "--field", "name"]);
        assert_eq!(out.status.code(), Some(0));
        assert_eq!(
            String::from_utf8(out.stdout).unwrap(),
            name_of(&world.account)
        );
    }
}

#[test]
fn a_url_that_matches_nothing_is_no_match_and_a_name_is_still_a_name() {
    let world = World::new(vectors::pbkdf2(), true);
    let out = run(
        &world,
        &["item", "get", "https://nothing.unrelated.test/", "--json"],
    );
    assert_error(&out, "no_match");
    assert_eq!(out.status.code(), Some(8));
    let out = run(
        &world,
        &["item", "get", &name_of(&world.account), "--field", "id"],
    );
    assert_eq!(out.status.code(), Some(0));
}

#[test]
fn a_url_that_several_items_match_is_ambiguous_with_their_ids() {
    let account = vectors::pbkdf2();
    let url = sibling_url(&account);
    let snapshot = with_twin(&account);
    let world = World::with_snapshot(account, &snapshot, true);
    let out = run(&world, &["item", "get", &url, "--json"]);
    assert_error(&out, "ambiguous_match");
    let document = error_of(&out);
    assert_eq!(document["error"]["exit_code"], 9);
    assert_eq!(
        document["error"]["candidates"],
        json!([ITEM_C_ID, ITEM_A_ID])
    );
    // The typed URL is not echoed (`TM-LEAK-2`).
    assert!(!String::from_utf8(out.stderr).unwrap().contains(&url));
}

#[test]
fn uri_narrows_an_item_selected_by_name_and_both_must_match() {
    let account = vectors::pbkdf2();
    let url = sibling_url(&account);
    let name = name_of(&account);
    let snapshot = with_twin(&account);
    let world = World::with_snapshot(account, &snapshot, true);
    // The name is shared by A, C and B (B's name is the folder name, so not here): A and C.
    let out = run(&world, &["item", "get", &name, "--json"]);
    assert_error(&out, "ambiguous_match");
    let out = run(&world, &["item", "get", &name, "--uri", &url, "--json"]);
    assert_error(&out, "ambiguous_match");
    let out = run(
        &world,
        &[
            "item",
            "get",
            &name,
            "--uri",
            "https://nothing.unrelated.test/",
            "--json",
        ],
    );
    assert_error(&out, "no_match");
    let out = run(
        &world,
        &[
            "item",
            "get",
            &name,
            "--uri",
            &url,
            "--folder",
            &world.account.folder_plain,
            "--json",
        ],
    );
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(json_of(&out.stdout)["id"], ITEM_A_ID);
}

#[test]
fn an_id_is_narrowed_by_uri_too() {
    let world = World::new(vectors::pbkdf2(), true);
    let url = sibling_url(&world.account);
    let out = run(
        &world,
        &["item", "get", ITEM_A_ID, "--uri", &url, "--field", "id"],
    );
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(String::from_utf8(out.stdout).unwrap(), ITEM_A_ID);
    let out = run(
        &world,
        &[
            "item",
            "get",
            ITEM_A_ID,
            "--uri",
            "https://nothing.unrelated.test/",
            "--json",
        ],
    );
    assert_error(&out, "no_match");
}

#[test]
fn item_list_uri_keeps_the_matching_items() {
    let account = vectors::pbkdf2();
    let url = sibling_url(&account);
    let snapshot = with_twin(&account);
    let world = World::with_snapshot(account, &snapshot, true);
    let out = run(&world, &["item", "list", "--uri", &url, "--json"]);
    assert_eq!(out.status.code(), Some(0));
    let document = json_of(&out.stdout);
    assert_valid("item_list", &document);
    let ids: Vec<&str> = document
        .as_array()
        .unwrap()
        .iter()
        .map(|item| item["id"].as_str().unwrap())
        .collect();
    // By name, then username (none first): the twin C has none.
    assert_eq!(ids, [ITEM_C_ID, ITEM_A_ID]);
    assert_eq!(warnings(&out), [UNCHECKED]);
    let out = run(
        &world,
        &[
            "item",
            "list",
            "--uri",
            "https://nothing.unrelated.test/",
            "--json",
        ],
    );
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(json_of(&out.stdout), json!([]));
    let out = run(&world, &["item", "list", "--uri", "", "--json"]);
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(json_of(&out.stdout), json!([]));
    assert_eq!(out.stderr, [] as [u8; 0]);
}

#[test]
fn item_totp_takes_a_url_and_uri() {
    let account = vectors::pbkdf2();
    let url = sibling_url(&account);
    let world = World::new(account, true);
    let out = run(&world, &["item", "totp", &url, "--newline"]);
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(String::from_utf8(out.stdout).unwrap(), "324550\n");
    let name = name_of(&world.account);
    let out = run(&world, &["item", "totp", &name, "--uri", &url, "--newline"]);
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(String::from_utf8(out.stdout).unwrap(), "324550\n");
}

#[test]
fn the_default_rule_comes_from_the_configuration() {
    let account = vectors::pbkdf2();
    let url = sibling_url(&account);
    let world = World::new(account, true);
    let config = scratch();
    let dir = config.join("tyr");
    fs::create_dir(&dir).unwrap();
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
    let file = dir.join("config.toml");
    let with = |value: &str, args: &[&str]| {
        fs::write(&file, format!("[cli]\ndefault_uri_match = \"{value}\"\n")).unwrap();
        fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();
        tyr_stdin(
            &world.agent.sock(),
            world.home.path(),
            args,
            &[("XDG_CONFIG_HOME", config.to_str().unwrap())],
            b"",
        )
    };
    let args = ["--no-prompt", "item", "get", &url, "--field", "id"];
    // Base domain (the default): a sibling host matches.
    assert_eq!(with("domain", &args).status.code(), Some(0));
    // Host, exact and never: it does not.
    for value in ["host", "exact", "never"] {
        assert_eq!(with(value, &args).status.code(), Some(8), "{value}");
    }
}

#[test]
fn an_agent_without_the_capability_is_exit_12_only_when_a_url_is_used() {
    for (args, url_used) in [
        (
            vec!["item", "get", "https://x.example.test/", "--json"],
            true,
        ),
        (
            vec!["item", "get", "x", "--uri", "x.example.test", "--json"],
            true,
        ),
        (
            vec!["item", "list", "--uri", "x.example.test", "--json"],
            true,
        ),
        (vec!["item", "list", "--json"], false),
    ] {
        let state = crate::harness::StateHome::new();
        state.seed_logged_in();
        state.seed_snapshot(&vector_snapshot(&vectors::pbkdf2()));
        let dir = scratch();
        let (handle, seen) = fake_agent_reading(&dir, "unlocked", OnDecrypt::Value);
        let mut all = vec!["--no-prompt"];
        all.extend(&args);
        let out = tyr_stdin(&dir.join("agent.sock"), state.path(), &all, &[], b"");
        drop(handle);
        let requests = seen.lock().unwrap().clone();
        if url_used {
            assert_error(&out, "agent_version_mismatch");
            assert_eq!(out.status.code(), Some(12));
            assert!(!requests.contains(&"decrypt".to_owned()), "{args:?}");
            assert!(!requests.contains(&"match-uri".to_owned()), "{args:?}");
        } else {
            assert_eq!(out.status.code(), Some(0), "{args:?}");
        }
    }
}

#[test]
fn an_agent_that_announces_the_capability_is_asked_once() {
    let state = crate::harness::StateHome::new();
    state.seed_logged_in();
    state.seed_snapshot(&vector_snapshot(&vectors::pbkdf2()));
    let dir = scratch();
    let (handle, seen) = fake_agent_scripted(
        &dir,
        "unlocked",
        &["totp", "uri-match"],
        OnDecrypt::Value,
        OnTotp::Close,
    );
    let out = tyr_stdin(
        &dir.join("agent.sock"),
        state.path(),
        &[
            "--no-prompt",
            "item",
            "list",
            "--uri",
            "https://x.example.test/",
            "--json",
        ],
        &[],
        b"",
    );
    drop(handle);
    // The scripted agent answers `status` to a request it does not know, which is not a
    // `match-uri` answer: the command fails, but it asked exactly once after the decrypt.
    assert_eq!(out.status.code(), Some(1));
    let requests = seen.lock().unwrap().clone();
    assert_eq!(
        requests.iter().filter(|kind| *kind == "match-uri").count(),
        1,
        "{requests:?}"
    );
}

#[test]
fn the_documented_examples_still_validate() {
    assert_valid("item_get", &example("item-get"));
    assert_valid("item_list", &example("item-list"));
}
