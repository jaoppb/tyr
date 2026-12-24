//! `tyr item repair` through the real binary, the real agent in process and the mock server of
//! `item_create`. Synthetic values only (`TM-LEAK-7`).

use std::process::Output;

use serde_json::{Value, json};

use crate::auth_login::mock::Reply;
use crate::auth_login::vectors::{self, Account};
use crate::harness::{
    assert_error, assert_valid, checksum, example, json_of, opened, stderr_lines,
};
use crate::item_create::{Post, Seed, USER_ID, World};
use crate::item_edit::{entry, keyed, put, with, world_of};

const BARE: &str = "20000001-4f50-4a61-8b72-93a4b5c6d7e8";
const FINE: &str = "20000002-4f50-4a61-8b72-93a4b5c6d7e8";
const WRONG: &str = "20000003-4f50-4a61-8b72-93a4b5c6d7e8";
const TRASHED: &str = "20000004-4f50-4a61-8b72-93a4b5c6d7e8";

const ONE: &str = "https://one.example.test";
const TWO: &str = "https://two.example.test";

/// The `keyed` item under `id` with these URIs.
fn stored(account: &Account, id: &str, uris: &Value) -> String {
    with(&keyed(account), |cipher| {
        cipher["id"] = json!(id);
        cipher["login"]["uris"] = uris.clone();
    })
}

/// Two URIs with no checksum, a correct item, a wrong checksum, and a trashed item with none.
fn vault(account: &Account) -> Vec<String> {
    let bare = json!([entry(account, ONE, None), entry(account, TWO, None)]);
    let fine = json!([entry(account, ONE, Some(ONE))]);
    let wrong = json!([entry(account, ONE, Some(TWO))]);
    let trashed = with(
        &stored(account, TRASHED, &json!([entry(account, TWO, None)])),
        |c| {
            c["deletedDate"] = json!("2026-01-20T00:00:00Z");
        },
    );
    vec![
        stored(account, BARE, &bare),
        stored(account, FINE, &fine),
        stored(account, WRONG, &wrong),
        trashed,
    ]
}

/// A world whose server answers `posts` and, to a sync, the ciphers of `vault`.
fn world(account: Account, posts: Vec<Post>) -> World {
    let ciphers = vault(&account);
    let synced: Vec<Value> = ciphers
        .iter()
        .map(|c| serde_json::from_str(c).unwrap())
        .collect();
    let sync = Reply::json(
        200,
        &json!({"profile": {"key": account.protected_key, "id": USER_ID},
                "folders": [], "ciphers": synced})
        .to_string(),
    );
    let seed = Seed {
        sync: Some(sync),
        ..Seed::default()
    };
    let world = world_of(account, &ciphers, posts, &seed);
    put(&world, &ciphers);
    world
}

fn repair(world: &World, args: &[&str]) -> Output {
    let mut all = vec!["--no-prompt", "--json", "item", "repair"];
    all.extend_from_slice(args);
    world.run_with(&all, "", &[])
}

/// The rows of the report, by ID: missing, unverified, result.
fn rows(out: &Output) -> Vec<(String, u64, u64, String)> {
    let document = json_of(&out.stdout);
    assert_valid("item_repair", &document);
    let mut rows: Vec<_> = document["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|item| {
            (
                item["id"].as_str().unwrap().to_owned(),
                item["missing"].as_u64().unwrap(),
                item["unverified"].as_u64().unwrap(),
                item["result"].as_str().unwrap().to_owned(),
            )
        })
        .collect();
    rows.sort();
    rows
}

fn row(id: &str, missing: u64, unverified: u64, result: &str) -> (String, u64, u64, String) {
    (id.to_owned(), missing, unverified, result.to_owned())
}

fn updates(world: &World) -> Vec<(String, Value)> {
    world
        .requests("/api/ciphers/")
        .into_iter()
        .map(|request| {
            assert_eq!(request.method, "PUT");
            let id = request.path.trim_start_matches("/api/ciphers/").to_owned();
            (id, serde_json::from_slice(&request.body).unwrap())
        })
        .collect()
}

#[test]
fn a_dry_run_reports_and_writes_nothing() {
    let world = world(vectors::pbkdf2(), vec![Post::Echo]);
    let before = world.cache_text();
    let out = repair(&world, &["--dry-run"]);
    assert_eq!(out.status.code(), Some(0), "{:?}", stderr_lines(&out));
    assert_eq!(
        rows(&out),
        [
            row(BARE, 2, 0, "planned"),
            row(WRONG, 0, 1, "unverified"),
            row(TRASHED, 1, 0, "planned"),
        ]
    );
    assert_eq!(json_of(&out.stdout)["dry_run"], true);
    assert_eq!(
        stderr_lines(&out).len(),
        1,
        "the wrong checksum is warned about"
    );
    world.assert_untouched(&before);
    assert_valid("item_repair", &example("item-repair"));
}

#[test]
fn a_repair_adds_only_the_checksums_and_a_second_one_has_nothing_to_add() {
    for account in [vectors::pbkdf2(), vectors::argon2id()] {
        let world = world(account, vec![Post::Echo]);
        let cached = vault(&world.account);
        let out = repair(&world, &[]);
        assert_eq!(out.status.code(), Some(0), "{:?}", stderr_lines(&out));
        assert_eq!(
            rows(&out),
            [
                row(BARE, 2, 0, "repaired"),
                row(WRONG, 0, 1, "unverified"),
                row(TRASHED, 1, 0, "repaired"),
            ]
        );
        let sent = updates(&world);
        assert_eq!(sent.len(), 2, "one update per item that lacks a checksum");
        for (id, body) in &sent {
            let was: Value =
                serde_json::from_str(cached.iter().find(|c| c.contains(id.as_str())).unwrap())
                    .unwrap();
            let mut login = body["login"].clone();
            for (entry, uri) in
                login["uris"]
                    .as_array_mut()
                    .unwrap()
                    .iter_mut()
                    .zip(match id.as_str() {
                        BARE => &[ONE, TWO][..],
                        _ => &[TWO][..],
                    })
            {
                let added = entry
                    .as_object_mut()
                    .unwrap()
                    .remove("uriChecksum")
                    .unwrap();
                let key = &world.account.wrapped_item_key;
                assert_eq!(
                    opened(&world.account, key, added.as_str().unwrap()),
                    checksum(uri)
                );
            }
            let mut before = was["login"].clone();
            before.as_object_mut().unwrap().remove("uri");
            assert_eq!(login, before, "nothing else of the login changes");
            for key in [
                "name",
                "notes",
                "key",
                "fields",
                "passwordHistory",
                "folderId",
            ] {
                assert_eq!(body[key], was[key], "{key}");
            }
            assert_eq!(body["lastKnownRevisionDate"], was["revisionDate"]);
        }
        let again = repair(&world, &[]);
        assert_eq!(again.status.code(), Some(0), "{:?}", stderr_lines(&again));
        assert_eq!(rows(&again), [row(WRONG, 0, 1, "unverified")]);
        assert_eq!(updates(&world).len(), 2, "nothing more was sent");
    }
}

#[test]
fn the_values_keep_items_and_no_match_is_an_error() {
    let world = world(vectors::pbkdf2(), vec![Post::Echo]);
    let out = repair(&world, &[BARE, "--all", "--dry-run"]);
    assert_eq!(rows(&out), [row(BARE, 2, 0, "planned")]);
    // Every item has this username; only those with the URI are kept.
    let out = repair(&world, &["--uri", TWO, "--uri-checksums", "--dry-run"]);
    assert_eq!(
        rows(&out),
        [row(BARE, 2, 0, "planned"), row(TRASHED, 1, 0, "planned")]
    );
    let out = repair(&world, &["no such item"]);
    assert_error(&out, "no_match");
    assert_eq!(out.status.code(), Some(8));
    let out = repair(&world, &["--all", "--uri-checksums"]);
    assert_eq!(out.status.code(), Some(2));
    for args in [
        &[""][..],
        &["--username", ""],
        &["--folder", ""],
        &["--uri", ""],
    ] {
        let out = repair(&world, args);
        assert_error(&out, "usage");
        assert_eq!(out.status.code(), Some(2), "{args:?}");
    }
    assert_eq!(updates(&world), [] as [(String, Value); 0]);
}

#[test]
fn a_rejected_update_is_reported_and_the_run_goes_on() {
    let rejected = Post::Fixed(Reply::json(400, r#"{"message":"out of date"}"#));
    let world = world(vectors::pbkdf2(), vec![rejected, Post::Echo]);
    let out = repair(&world, &[]);
    assert_eq!(out.status.code(), Some(20), "{:?}", stderr_lines(&out));
    let results: Vec<String> = rows(&out).into_iter().map(|row| row.3).collect();
    assert_eq!(updates(&world).len(), 2, "the second item was still sent");
    assert_eq!(
        results.iter().filter(|r| *r == "rejected").count(),
        1,
        "{results:?}"
    );
    assert_eq!(results.iter().filter(|r| *r == "repaired").count(), 1);
}

#[test]
fn an_unknown_outcome_stops_the_run() {
    let lost = Post::Fixed(Reply::json(500, "{}"));
    let world = world(vectors::pbkdf2(), vec![lost, Post::Echo]);
    let out = repair(&world, &[]);
    assert_eq!(out.status.code(), Some(21), "{:?}", stderr_lines(&out));
    let results: Vec<String> = rows(&out).into_iter().map(|row| row.3).collect();
    assert!(results.contains(&"unknown".to_owned()), "{results:?}");
    assert!(results.contains(&"not_attempted".to_owned()), "{results:?}");
    assert_eq!(updates(&world).len(), 1);
}
