//! The picker and fuzzy matching of `item get` and `item totp` through the real binary on a
//! pseudo-terminal (`cli-surface.md` section 6.1), against the real agent in process. Linux only:
//! the controlling terminal is made with `setsid -c`. That the write commands never open the
//! picker is in `item_edit.rs` and `item_delete.rs`. Synthetic values only (`TM-LEAK-7`).

use std::process::Output;

// arch-lint: allow(allow-dep) reason="test-only edges; tyr-cli is kept clear of them by the cargo tree gate"
use tyr_vault_domain::VaultView;

use crate::auth_login::vectors::{self, Account};
use crate::harness::{Held, ITEM_A_ID, item, plain, stderr_lines, vector_snapshot};
use crate::item_list::World;
use crate::terminal::{MENU, PICKER_AND_FUZZY, config_home, tyr_on_terminal};

/// A twin of item A without username, folder or TOTP secret: listed before it.
const TWIN: &str = "10000003-4f50-4a61-8b72-93a4b5c6d7e8";
const DOWN: &str = "\x1b[B";
const PICKER: &str = "[cli]\npicker = true\n";
const FUZZY: &str = "[cli]\nfuzzy_match = true\n";

fn snapshot(account: &Account) -> VaultView {
    let mut snapshot = vector_snapshot(account);
    let name = account
        .item_fields
        .iter()
        .find(|field| field.0 == "name")
        .unwrap()
        .1
        .clone();
    let mut twin = item(TWIN, account, &name, None, None, true);
    twin.held_mut().totp = None;
    snapshot.items.push(twin);
    snapshot
}

fn world() -> World {
    let account = vectors::pbkdf2();
    let snapshot = snapshot(&account);
    World::with_snapshot(account, &snapshot, true)
}

/// The text of item A's name with its letters spread out: a fuzzy match of A and the twin.
fn fuzzy_text(world: &World) -> String {
    let name = plain(&world.account, "name").to_lowercase();
    name.chars().step_by(2).collect()
}

fn run(world: &World, config: &str, args: &[&str], keys: &str) -> (Output, String) {
    let config = config_home(config);
    tyr_on_terminal(
        &world.agent.sock(),
        world.home.path(),
        &config,
        args,
        keys.as_bytes(),
    )
}

fn value(output: &Output) -> String {
    assert_eq!(output.status.code(), Some(0), "{:?}", stderr_lines(output));
    String::from_utf8(output.stdout.clone()).unwrap()
}

#[test]
fn several_matches_are_chosen_with_the_arrows_and_stdout_has_the_value_alone() {
    let world = world();
    let name = plain(&world.account, "name");
    let args = ["item", "get", name.as_str(), "--field", "id"];

    let (out, screen) = run(&world, PICKER, &args, "\r");
    assert_eq!(value(&out), TWIN);
    assert!(screen.contains(MENU), "{screen:?}");
    assert!(screen.contains(&name), "the rows carry the name");
    assert!(screen.contains(&plain(&world.account, "username")));
    assert!(screen.contains(&world.account.folder_plain));

    let (out, _) = run(&world, PICKER, &args, &format!("{DOWN}\r"));
    assert_eq!(value(&out), ITEM_A_ID);
}

#[test]
fn a_cancelled_picker_is_exit_130_with_nothing_on_stdout() {
    let world = world();
    let name = plain(&world.account, "name");
    for keys in ["\x1b", "q", "\x03"] {
        let (out, screen) = run(&world, PICKER, &["item", "get", &name], keys);
        assert!(screen.contains(MENU));
        assert_eq!(out.status.code(), Some(130));
        assert_eq!(stderr_lines(&out), ["tyr: cancelled."]);
        assert_eq!(out.stdout, [] as [u8; 0]);
    }
}

#[test]
fn without_the_setting_or_with_no_prompt_or_json_no_picker_opens() {
    let world = world();
    let name = plain(&world.account, "name");
    for (config, args) in [
        ("", vec!["item", "get", name.as_str()]),
        (FUZZY, vec!["item", "get", name.as_str()]),
        (
            PICKER_AND_FUZZY,
            vec!["--no-prompt", "item", "get", name.as_str()],
        ),
        (
            PICKER_AND_FUZZY,
            vec!["--json", "item", "get", name.as_str()],
        ),
        (
            PICKER_AND_FUZZY,
            vec!["--no-prompt", "item", "totp", name.as_str()],
        ),
        (
            PICKER_AND_FUZZY,
            vec!["--json", "item", "totp", name.as_str()],
        ),
    ] {
        let (out, screen) = run(&world, config, &args, "\r");
        assert_eq!(out.status.code(), Some(9), "{args:?}");
        assert_eq!(out.stdout, [] as [u8; 0]);
        assert!(!screen.contains(MENU), "{args:?}: {screen:?}");
    }
}

#[test]
fn a_fuzzy_match_is_only_used_once_confirmed() {
    let world = world();
    let text = fuzzy_text(&world);
    let username = plain(&world.account, "username");
    // Narrowed to item A: a single fuzzy match, still asked.
    let args = [
        "item",
        "get",
        text.as_str(),
        "--username",
        username.as_str(),
        "--field",
        "id",
    ];
    let (out, screen) = run(&world, PICKER_AND_FUZZY, &args, "\r");
    assert_eq!(value(&out), ITEM_A_ID);
    assert!(screen.contains("[1/1]"), "{screen:?}");

    // Without fuzzy matching, without the picker, or with nobody to ask: no match.
    for (config, extra) in [
        (PICKER, None),
        (FUZZY, None),
        ("", None),
        (PICKER_AND_FUZZY, Some("--no-prompt")),
        (PICKER_AND_FUZZY, Some("--json")),
    ] {
        // `--field` and `--json` do not go together.
        let mut args = match extra {
            Some("--json") => args[..5].to_vec(),
            _ => args.to_vec(),
        };
        args.extend(extra);
        let (out, screen) = run(&world, config, &args[..], "\r");
        assert_eq!(out.status.code(), Some(8), "{config:?} {extra:?}");
        assert_eq!(out.stdout, [] as [u8; 0]);
        assert!(!screen.contains(MENU));
    }
}

#[test]
fn an_exact_single_match_opens_no_picker() {
    let world = world();
    let username = plain(&world.account, "username");
    let name = plain(&world.account, "name");
    let args = [
        "item",
        "get",
        name.as_str(),
        "--username",
        username.as_str(),
        "--field",
        "id",
    ];
    let (out, screen) = run(&world, PICKER_AND_FUZZY, &args, "q");
    assert_eq!(value(&out), ITEM_A_ID);
    assert!(!screen.contains(MENU));
}

#[test]
fn item_totp_offers_the_same_items_and_one_without_a_secret_is_field_absent() {
    let world = world();
    let name = plain(&world.account, "name");
    let args = ["item", "totp", name.as_str()];
    let (out, _) = run(&world, PICKER, &args, "\r");
    assert_eq!(out.status.code(), Some(13));

    let (out, _) = run(&world, PICKER, &args, &format!("{DOWN}\r"));
    assert!(value(&out).chars().all(|c| c.is_ascii_alphanumeric()));
    assert_ne!(out.stdout, [] as [u8; 0]);
}
