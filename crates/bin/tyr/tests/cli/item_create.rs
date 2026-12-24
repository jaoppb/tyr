//! `tyr item create` through the real binary, the real agent in process (it really encrypts and
//! decrypts) and a scripted mock of the server. The accounts are the two of `vectors.json`.
//! Every test passes `--no-prompt`, a stdin flag or the fake pinentry, so `/dev/tty` is never
//! opened (the terminal source is tested against a pseudo-terminal in `tyr-prompt`).
//! Synthetic values only (`TM-LEAK-7`).

use std::fs;
use std::process::Output;
use std::sync::{Arc, Mutex};

use serde_json::{Value, json};
use tyr_vault::SnapshotStore;
use tyr_vault_domain::UserId;

use crate::auth_login::mock::{Mock, Reply, Request};
use crate::auth_login::vectors::{self, Account};
use crate::harness::{
    FOLDER_ID, FakePinentry, LONG_LOCK_WAIT, RealAgent, SHORT_LOCK_WAIT, StateHome, assert_error,
    assert_valid, checksum, error_of, example, fake_agent, folder, json_of, no_socket, opened,
    scratch, stderr_lines,
    tyr_stdin, vector_snapshot,
};

pub const NEW_ID: &str = "c0000002-4f50-4a61-8b72-93a4b5c6d7e8";
pub const USER_ID: &str = "e0000001-4f50-4a61-8b72-93a4b5c6d7e8";
const OTHER_FOLDER: &str = "f0000003-4f50-4a61-8b72-93a4b5c6d7e8";
const NAME: &str = "Synthetic Typed Item 7c21";
const PASSWORD: &str = "synthetic-typed-password-4b9";
const TOTP: &str = "JBSWY3DPEHPK3PXP";

/// What the mock answers to `POST /api/ciphers`.
#[derive(Clone)]
pub enum Post {
    /// A full cipher object built from the body, as the server does (21.7).
    Echo,
    Fixed(Reply),
    /// Echo, but first damage the cache file at the path set later.
    DamageCache(Arc<Mutex<Option<std::path::PathBuf>>>),
}

/// The cipher object the server would answer for `body`.
fn echo(request: &Request) -> Reply {
    let mut object = json_of(&request.body);
    let map = object.as_object_mut().unwrap();
    // An update names the item in its path; a create gets a new id.
    let id = request.path.strip_prefix("/api/ciphers/").unwrap_or(NEW_ID);
    map.insert("id".to_owned(), json!(id));
    map.insert("object".to_owned(), json!("cipherDetails"));
    map.insert("revisionDate".to_owned(), json!("2026-02-01T00:00:00Z"));
    map.insert("deletedDate".to_owned(), Value::Null);
    map.remove("encryptedFor");
    map.remove("lastKnownRevisionDate");
    Reply::json(200, &object.to_string())
}

pub struct World {
    pub agent: RealAgent,
    pub home: StateHome,
    pub mock: Mock,
    pub account: Account,
}

impl World {
    pub fn new(account: Account, posts: Vec<Post>) -> Self {
        Self::build(account, posts, true, &Seed::default())
    }

    pub fn build(account: Account, posts: Vec<Post>, unlocked: bool, seed: &Seed) -> Self {
        let sync = seed.sync.clone().unwrap_or_else(|| {
            Reply::json(
                200,
                &json!({"profile": {"key": account.protected_key, "id": USER_ID},
                        "folders": [], "ciphers": []})
                .to_string(),
            )
        });
        let posts = Arc::new(Mutex::new(posts));
        let refreshes = Mutex::new(0_usize);
        let mock = Mock::start(move |request: &Request| match request.path.as_str() {
            "/identity/connect/token" => {
                let count = {
                    let mut held = refreshes.lock().unwrap();
                    *held += 1;
                    *held
                };
                Reply::json(
                    200,
                    &json!({"access_token": format!("SYNTHETIC-ACCESS-{count}"),
                            "refresh_token": format!("SYNTHETIC-REFRESH-{count}"),
                            "expires_in": 7200, "token_type": "Bearer"})
                    .to_string(),
                )
            }
            p if p.starts_with("/api/ciphers") => {
                let mut posts = posts.lock().unwrap();
                let next = if posts.len() > 1 {
                    posts.remove(0)
                } else {
                    posts[0].clone()
                };
                match next {
                    Post::Echo => echo(request),
                    Post::Fixed(reply) => reply,
                    Post::DamageCache(path) => {
                        let path = path.lock().unwrap().clone().unwrap();
                        fs::write(path, b"{}").unwrap();
                        echo(request)
                    }
                }
            }
            p if p.starts_with("/api/sync") => sync.clone(),
            _ => Reply::json(404, "{}"),
        });
        let home = StateHome::new();
        home.seed_vector_account_on(&account, &mock.http_url());
        if seed.cached {
            let mut view = vector_snapshot(&account);
            if seed.second_folder {
                view.folders
                    .push(folder(OTHER_FOLDER, &account.folder_cipher));
            }
            home.seed_snapshot(&view);
            let mut store = home.store();
            let mut snapshot = store.load().unwrap().unwrap();
            snapshot.user_id = seed.user.then(|| UserId::parse(USER_ID).unwrap());
            store.save(&snapshot).unwrap();
        }
        let world = Self {
            agent: RealAgent::start(),
            home,
            mock,
            account,
        };
        if unlocked {
            let out = world.run_with(
                &["vault", "unlock", "--password-stdin"],
                &format!("{}\n", world.account.password),
                &[],
            );
            assert_eq!(out.status.code(), Some(0));
        }
        world
    }

    pub fn run_with(&self, args: &[&str], stdin: &str, env: &[(&str, &str)]) -> Output {
        tyr_stdin(
            &self.agent.sock(),
            self.home.path(),
            args,
            env,
            stdin.as_bytes(),
        )
    }

    /// `item create --no-prompt --json` with `args`, `stdin` on standard input.
    pub fn create(&self, args: &[&str], stdin: &str) -> Output {
        let mut all = vec!["--no-prompt", "--json", "item", "create"];
        all.extend_from_slice(args);
        self.run_with(&all, stdin, &[])
    }

    pub fn requests(&self, path: &str) -> Vec<Request> {
        self.mock
            .requests()
            .into_iter()
            .filter(|request| request.path.starts_with(path))
            .collect()
    }

    pub fn cache_text(&self) -> String {
        fs::read_to_string(self.home.state_dir().join("vault.json")).unwrap()
    }

    pub fn cache(&self) -> Value {
        serde_json::from_str(&self.cache_text()).unwrap()
    }

    pub fn get(&self, id: &str) -> Value {
        let out = self.run_with(&["--no-prompt", "--json", "item", "get", id], "", &[]);
        assert_eq!(out.status.code(), Some(0), "{:?}", stderr_lines(&out));
        json_of(&out.stdout)
    }

    /// Nothing was sent and the cache is as it was.
    pub fn assert_untouched(&self, before: &str) {
        assert!(self.requests("/api/ciphers").is_empty(), "nothing was sent");
        assert_eq!(self.cache_text(), before, "the cache is untouched");
    }
}

#[derive(Clone)]
pub struct Seed {
    pub cached: bool,
    pub user: bool,
    pub second_folder: bool,
    pub sync: Option<Reply>,
}

impl Default for Seed {
    fn default() -> Self {
        Self {
            cached: true,
            user: true,
            second_folder: false,
            sync: None,
        }
    }
}

fn accounts() -> [Account; 2] {
    [vectors::pbkdf2(), vectors::argon2id()]
}

fn fixed(reply: Reply) -> Vec<Post> {
    vec![Post::Fixed(reply)]
}

fn html(status: u16) -> Reply {
    Reply::text(status, "text/html", "<html></html>")
}

fn body_of(world: &World) -> Value {
    let posts = world.requests("/api/ciphers");
    assert_eq!(posts.len(), 1, "exactly one create");
    json_of(&posts[0].body)
}

fn is_type_2(value: &Value) -> bool {
    value.as_str().is_some_and(|text| text.starts_with("2."))
}

#[test]
#[allow(clippy::too_many_lines)]
fn a_create_sends_the_documented_body_and_the_item_is_listed_and_read_at_once() {
    for account in accounts() {
        let world = World::new(account, vec![Post::Echo]);
        let before = world.cache();
        let folder_name = world.account.folder_plain.clone();
        let out = world.create(
            &[
                "--name",
                NAME,
                "--username",
                "alice",
                "--uri",
                "https://example.test/login",
                "--uri",
                "https://app.example.test",
                "--folder",
                &folder_name,
                "--password-stdin",
                "--totp-stdin",
                "--notes-stdin",
            ],
            &format!("{PASSWORD}\n{TOTP}\nfirst line\nsecond line\n"),
        );
        let suffix = world.account.suffix;
        assert_eq!(
            out.status.code(),
            Some(0),
            "{suffix}: {:?}",
            stderr_lines(&out)
        );
        assert_eq!(out.stderr, [] as [u8; 0]);
        let document = json_of(&out.stdout);
        assert_valid("item_create", &document);
        assert_eq!(document, json!({"id": NEW_ID}));
        assert_valid("item_create", &example("item-create"));

        let body = body_of(&world);
        let keys: std::collections::BTreeSet<&str> = body
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        assert_eq!(
            keys,
            [
                "type",
                "key",
                "encryptedFor",
                "name",
                "notes",
                "folderId",
                "organizationId",
                "favorite",
                "reprompt",
                "login"
            ]
            .into_iter()
            .collect(),
            "no lastKnownRevisionDate, no fields, no passwordHistory"
        );
        assert_eq!(body["type"], 1);
        assert_eq!(body["encryptedFor"], USER_ID);
        assert_eq!(body["folderId"], FOLDER_ID);
        assert_eq!(body["organizationId"], Value::Null);
        assert_eq!(body["favorite"], false);
        assert_eq!(body["reprompt"], 0);
        for field in [&body["key"], &body["name"], &body["notes"]] {
            assert!(is_type_2(field), "{field}");
        }
        let login = &body["login"];
        for field in [&login["username"], &login["password"], &login["totp"]] {
            assert!(is_type_2(field), "{field}");
        }
        let uris = login["uris"].as_array().unwrap();
        assert_eq!(uris.len(), 2);
        for (uri, plain) in uris
            .iter()
            .zip(["https://example.test/login", "https://app.example.test"])
        {
            assert!(is_type_2(&uri["uri"]) && is_type_2(&uri["uriChecksum"]));
            assert_eq!(uri["match"], Value::Null);
            // Under the new item key, which the cache now holds: read it back through the agent.
            let sent = |value: &Value| {
                let key = body["key"].as_str().unwrap();
                opened(&world.account, key, value.as_str().unwrap())
            };
            assert_eq!(sent(&uri["uri"]), plain);
            assert_eq!(sent(&uri["uriChecksum"]), checksum(plain));
        }
        let sent = String::from_utf8_lossy(&world.requests("/api/ciphers")[0].body).into_owned();
        for plain in [NAME, PASSWORD, TOTP, "first line", "example.test", "alice"] {
            assert!(!sent.contains(plain), "{plain} is never sent in the clear");
        }
        let posts = world.requests("/api/ciphers");
        assert_eq!(posts[0].method, "POST");
        assert_eq!(
            posts[0].header("authorization"),
            Some("Bearer SYNTHETIC-ACCESS-1")
        );
        assert!(world.requests("/api/sync").is_empty(), "no sync was needed");

        // The cache: the answer's object was added, every other entry is the same text.
        let after = world.cache();
        assert_eq!(after["synced_at"], before["synced_at"]);
        assert_eq!(after["user_id"], before["user_id"]);
        assert_eq!(after["folders"], before["folders"]);
        let old = before["ciphers"].as_array().unwrap().len();
        assert_eq!(after["ciphers"].as_array().unwrap().len(), old + 1);
        assert_eq!(after["ciphers"][old]["id"], NEW_ID);

        // The agent really encrypted it under the new item key: the item reads back.
        let item = world.get(NEW_ID);
        assert_eq!(item["name"], NAME);
        assert_eq!(item["username"], "alice");
        assert_eq!(item["password"], PASSWORD);
        assert_eq!(item["notes"], "first line\nsecond line");
        assert_eq!(item["folder"], folder_name);
        assert_eq!(item["has_totp"], true);
        assert_eq!(
            item["uris"],
            json!(["https://example.test/login", "https://app.example.test"])
        );
        let listed = world.run_with(&["--no-prompt", "--json", "item", "list"], "", &[]);
        assert!(
            json_of(&listed.stdout)
                .as_array()
                .unwrap()
                .iter()
                .any(|item| item["id"] == NEW_ID)
        );
    }
}

#[test]
fn a_create_with_only_a_name_asks_nothing_and_sends_null_secrets() {
    let world = World::new(vectors::pbkdf2(), vec![Post::Echo]);
    let out = world.create(&["--name", NAME], "");
    assert_eq!(out.status.code(), Some(0), "{:?}", stderr_lines(&out));
    let body = body_of(&world);
    assert_eq!(body["notes"], Value::Null);
    assert_eq!(body["folderId"], Value::Null);
    assert_eq!(body["login"]["password"], Value::Null);
    assert_eq!(body["login"]["totp"], Value::Null);
    assert_eq!(body["login"]["username"], Value::Null);
    assert_eq!(body["login"]["uris"], json!([]));
    let item = world.get(NEW_ID);
    assert_eq!(item["password"], Value::Null);
    assert_eq!(item["has_totp"], false);
}

#[test]
fn the_human_line_names_the_id_and_never_the_name() {
    let world = World::new(vectors::pbkdf2(), vec![Post::Echo]);
    let out = world.run_with(&["--no-prompt", "item", "create", "--name", NAME], "", &[]);
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(
        String::from_utf8(out.stdout).unwrap(),
        format!("created {NEW_ID}\n")
    );
}

#[test]
fn a_name_that_exists_is_allowed_and_each_create_has_its_own_id() {
    let world = World::new(vectors::pbkdf2(), vec![Post::Echo]);
    let existing = crate::harness::plain(&world.account, "name");
    for _ in 0..2 {
        let out = world.create(&["--name", &existing], "");
        assert_eq!(out.status.code(), Some(0), "{:?}", stderr_lines(&out));
        assert_eq!(json_of(&out.stdout), json!({"id": NEW_ID}));
    }
    assert_eq!(world.requests("/api/ciphers").len(), 2);
}

#[test]
fn the_password_asked_through_the_pinentry_has_the_documented_dialog_text() {
    let world = World::new(vectors::pbkdf2(), vec![Post::Echo]);
    let pinentry = FakePinentry::new();
    pinentry.answer(1, PASSWORD);
    pinentry.answer(2, TOTP);
    pinentry.answer(3, "one line of notes");
    let out = world.run_with(
        &[
            "--json",
            "item",
            "create",
            "--name",
            NAME,
            "--password",
            "--totp",
            "--notes",
        ],
        "",
        &[("XDG_CONFIG_HOME", &pinentry.config_home())],
    );
    assert_eq!(out.status.code(), Some(0), "{:?}", stderr_lines(&out));
    // Three dialogs, in the order password, TOTP secret, notes, each with its fixed text and no
    // item name; no repeat dialog and no `SETERROR`.
    assert_eq!(pinentry.runs(), 3);
    for (n, desc, prompt) in [
        (1, "Enter the new password of the item.", "Password:"),
        (2, "Enter the TOTP secret of the item.", "TOTP secret:"),
        (3, "Enter the notes of the item (one line).", "Notes:"),
    ] {
        let seen = pinentry.record("in", n);
        assert!(seen.contains(&format!("SETDESC {desc}\n")), "{seen}");
        assert!(seen.contains(&format!("SETPROMPT {prompt}\n")), "{seen}");
        assert!(!seen.contains("SETERROR"));
        assert!(!seen.contains(NAME));
    }
    let item = world.get(NEW_ID);
    assert_eq!(item["password"], PASSWORD);
    assert_eq!(item["notes"], "one line of notes");
    assert_eq!(item["has_totp"], true);
    // The typed values reached neither argv nor the environment of the dialog.
    assert!(!pinentry.everything_seen().contains(PASSWORD));
}

#[test]
fn a_pinentry_cancel_is_130_with_nothing_sent_and_the_cache_untouched() {
    let world = World::new(vectors::pbkdf2(), vec![Post::Echo]);
    let before = world.cache_text();
    let pinentry = FakePinentry::new();
    pinentry.answer(1, "CANCEL");
    let out = world.run_with(
        &["--json", "item", "create", "--name", NAME, "--password"],
        "",
        &[("XDG_CONFIG_HOME", &pinentry.config_home())],
    );
    assert_error(&out, "cancelled");
    assert_eq!(out.status.code(), Some(130));
    world.assert_untouched(&before);
    // A cancel at a later secret too.
    let pinentry = FakePinentry::new();
    pinentry.answer(1, PASSWORD);
    pinentry.answer(2, "CANCEL");
    let out = world.run_with(
        &[
            "--json",
            "item",
            "create",
            "--name",
            NAME,
            "--password",
            "--totp",
        ],
        "",
        &[("XDG_CONFIG_HOME", &pinentry.config_home())],
    );
    assert_eq!(out.status.code(), Some(130));
    world.assert_untouched(&before);
}

#[test]
fn an_empty_pinentry_answer_is_a_usage_error_and_nothing_is_stored() {
    let world = World::new(vectors::pbkdf2(), vec![Post::Echo]);
    let before = world.cache_text();
    let pinentry = FakePinentry::new();
    pinentry.answer(1, "");
    let out = world.run_with(
        &["--json", "item", "create", "--name", NAME, "--password"],
        "",
        &[("XDG_CONFIG_HOME", &pinentry.config_home())],
    );
    assert_error(&out, "usage");
    assert_eq!(out.status.code(), Some(2));
    world.assert_untouched(&before);
}

#[test]
fn a_generated_password_is_stored_and_never_printed() {
    let world = World::new(vectors::pbkdf2(), vec![Post::Echo]);
    let out = world.create(&["--name", NAME, "--generate"], "");
    assert_eq!(out.status.code(), Some(0), "{:?}", stderr_lines(&out));
    assert_eq!(out.stderr, [] as [u8; 0]);
    assert_eq!(json_of(&out.stdout), json!({"id": NEW_ID}));
    assert!(is_type_2(&body_of(&world)["login"]["password"]));
    let password = world.get(NEW_ID)["password"].as_str().unwrap().to_owned();
    // The defaults of `password generate`: 20 characters of the four classes.
    assert_eq!(password.chars().count(), 20);
    assert!(password.chars().any(|c| c.is_ascii_lowercase()));
    assert!(password.chars().any(|c| c.is_ascii_uppercase()));
    assert!(password.chars().any(|c| c.is_ascii_digit()));
    assert!(password.chars().any(|c| "!@#$%^&*".contains(c)));
    let everything = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(!everything.contains(&password));
    // Another create makes another password.
    let again = world.create(&["--name", NAME, "--generate"], "");
    assert_eq!(again.status.code(), Some(0));
}

#[test]
fn several_secrets_on_stdin_come_in_the_fixed_order_and_notes_keep_their_lines() {
    let world = World::new(vectors::pbkdf2(), vec![Post::Echo]);
    // Password and notes only: the TOTP line is not read.
    let out = world.create(
        &["--name", NAME, "--password-stdin", "--notes-stdin"],
        "pw one\r\nl1\r\n\r\nl3\n\n",
    );
    assert_eq!(out.status.code(), Some(0), "{:?}", stderr_lines(&out));
    let item = world.get(NEW_ID);
    assert_eq!(item["password"], "pw one");
    // One final newline dropped; the rest is kept as it is, blank lines included.
    assert_eq!(item["notes"], "l1\r\n\r\nl3\n");
    assert_eq!(item["has_totp"], false);
    // The TOTP secret is trimmed of ASCII white space; the password is not.
    let out = world.create(
        &["--name", NAME, "--password-stdin", "--totp-stdin"],
        " spaced \n \t JBSWY3DPEHPK3PXP \t \n",
    );
    assert_eq!(out.status.code(), Some(0), "{:?}", stderr_lines(&out));
    assert_eq!(world.get(NEW_ID)["password"], " spaced ");
}

#[test]
fn input_edge_cases_send_nothing_and_leave_the_cache_untouched() {
    let world = World::new(vectors::pbkdf2(), vec![Post::Echo]);
    let before = world.cache_text();
    let too_long = format!("{}\n", "x".repeat(1025));
    let notes_over = "n".repeat(7440);
    let notes_edge = "n".repeat(7439);
    // (arguments, stdin, exit code, code)
    let cases: Vec<(Vec<&str>, String, i32, &str)> = vec![
        // End of input before a wanted secret.
        (
            vec!["--password-stdin"],
            String::new(),
            10,
            "prompt_required",
        ),
        (
            vec!["--password-stdin", "--totp-stdin"],
            "pw\n".to_owned(),
            10,
            "prompt_required",
        ),
        (
            vec!["--password-stdin", "--notes-stdin"],
            "pw\n".to_owned(),
            10,
            "prompt_required",
        ),
        // `--no-prompt` with a secret still to be asked.
        (vec!["--password"], String::new(), 10, "prompt_required"),
        (vec!["--totp"], String::new(), 10, "prompt_required"),
        (vec!["--notes"], String::new(), 10, "prompt_required"),
        // An empty value is never stored.
        (vec!["--password-stdin"], "\n".to_owned(), 2, "usage"),
        (vec!["--totp-stdin"], " \t \n".to_owned(), 2, "usage"),
        (vec!["--notes-stdin"], "\n".to_owned(), 2, "usage"),
        // Over the limits.
        (vec!["--password-stdin"], too_long.clone(), 2, "usage"),
        (vec!["--totp-stdin"], too_long, 2, "usage"),
        (vec!["--notes-stdin"], notes_over, 2, "usage"),
    ];
    for (args, stdin, exit, code) in cases {
        let mut all = vec!["--name", NAME];
        all.extend_from_slice(&args);
        let out = world.create(&all, &stdin);
        assert_error(&out, code);
        assert_eq!(out.status.code(), Some(exit), "{args:?}");
        world.assert_untouched(&before);
    }
    // The limit itself is accepted.
    let out = world.create(&["--name", NAME, "--notes-stdin"], &notes_edge);
    assert_eq!(out.status.code(), Some(0), "{:?}", stderr_lines(&out));
}

#[test]
fn empty_field_values_and_value_taking_secret_flags_are_usage_errors() {
    let world = World::new(vectors::pbkdf2(), vec![Post::Echo]);
    let before = world.cache_text();
    let cases: Vec<Vec<&str>> = vec![
        vec!["--name", ""],
        vec!["--name", NAME, "--username", ""],
        vec!["--name", NAME, "--uri", ""],
        vec!["--name", NAME, "--folder", ""],
        // No flag takes a secret's value: the value is an unknown argument.
        vec!["--name", NAME, "--password", PASSWORD],
        vec!["--name", NAME, "--totp", TOTP],
        vec!["--name", NAME, "--notes", "some notes"],
        // Two sources for one field, a repeated flag, a missing name.
        vec!["--name", NAME, "--password", "--generate"],
        vec!["--name", NAME, "--password-stdin", "--generate"],
        vec!["--name", NAME, "--totp", "--totp-stdin"],
        vec!["--name", NAME, "--notes", "--notes-stdin"],
        vec!["--name", NAME, "--name", NAME],
        vec!["--username", "alice"],
        // `--stdin-json` excludes every other flag.
        vec!["--stdin-json", "--name", NAME],
        vec!["--stdin-json", "--password-stdin"],
        vec!["--stdin-json", "--generate"],
        vec!["--stdin-json", "--uri", "https://example.test"],
    ];
    for args in cases {
        let out = world.create(&args, "");
        assert_eq!(out.status.code(), Some(2), "{args:?}");
        assert_error(&out, "usage");
        let text = String::from_utf8_lossy(&out.stderr).into_owned();
        for typed in [NAME, PASSWORD, TOTP, "some notes"] {
            assert!(!text.contains(typed), "{text}");
        }
        world.assert_untouched(&before);
    }
}

#[test]
fn a_folder_is_selected_by_name_or_id_and_a_bad_one_sends_nothing_and_asks_no_secret() {
    let world = World::build(
        vectors::pbkdf2(),
        vec![Post::Echo],
        true,
        &Seed {
            second_folder: true,
            ..Seed::default()
        },
    );
    let before = world.cache_text();
    // Several folders have that name: 9, and the IDs are the candidates.
    let name = world.account.folder_plain.clone();
    let out = world.create(&["--name", NAME, "--folder", &name], "");
    assert_error(&out, "ambiguous_match");
    assert_eq!(out.status.code(), Some(9));
    let ids = error_of(&out)["error"]["candidates"].clone();
    assert_eq!(ids.as_array().unwrap().len(), 2);
    world.assert_untouched(&before);
    // No folder matches: 8. The password is on stdin and is never read: nothing was asked.
    let out = world.create(
        &[
            "--name",
            NAME,
            "--folder",
            "no such folder",
            "--password-stdin",
        ],
        "",
    );
    assert_error(&out, "no_match");
    assert_eq!(out.status.code(), Some(8));
    world.assert_untouched(&before);
    // By ID.
    let out = world.create(&["--name", NAME, "--folder", OTHER_FOLDER], "");
    assert_eq!(out.status.code(), Some(0), "{:?}", stderr_lines(&out));
    assert_eq!(body_of(&world)["folderId"], OTHER_FOLDER);
}

#[test]
fn a_totp_secret_the_agent_refuses_is_exit_15_and_nothing_reaches_the_server() {
    let world = World::new(vectors::pbkdf2(), vec![Post::Echo]);
    let before = world.cache_text();
    let out = world.create(&["--name", NAME, "--totp-stdin"], "not a base32 key!!\n");
    assert_error(&out, "totp_unsupported");
    assert_eq!(out.status.code(), Some(15));
    assert_eq!(
        error_of(&out)["error"]["message"],
        "the TOTP secret is in a format tyr does not support."
    );
    world.assert_untouched(&before);
    // The forms of contracts section 18 are accepted.
    for form in [
        "otpauth://totp/Example:alice?secret=JBSWY3DPEHPK3PXP&period=60",
        "steam://JBSWY3DPEHPK3PXP",
    ] {
        let out = world.create(&["--name", NAME, "--totp-stdin"], &format!("{form}\n"));
        assert_eq!(out.status.code(), Some(0), "{form}");
    }
}

#[test]
fn the_check_order_stops_at_each_step() {
    // Not logged in: exit 3, before any agent.
    let home = StateHome::new();
    let out = tyr_stdin(
        no_socket(),
        home.path(),
        &["--json", "item", "create", "--name", "x"],
        &[],
        b"",
    );
    assert_error(&out, "not_logged_in");
    // No cache, and a cache with no `user_id`: exit 14, before the agent.
    for seed in [
        Seed {
            cached: false,
            ..Seed::default()
        },
        Seed {
            user: false,
            ..Seed::default()
        },
    ] {
        let world = World::build(vectors::pbkdf2(), vec![Post::Echo], true, &seed);
        let out = world.create(&["--name", "x"], "");
        assert_error(&out, "not_synced");
        assert_eq!(out.status.code(), Some(14));
        assert!(world.mock.requests().is_empty());
    }
    // A locked vault with no prompt: exit 4. No agent: 11.
    let world = World::build(vectors::pbkdf2(), vec![Post::Echo], false, &Seed::default());
    let out = world.create(&["--name", "x"], "");
    assert_error(&out, "vault_locked");
    assert_eq!(out.status.code(), Some(4));
    let out = tyr_stdin(
        no_socket(),
        world.home.path(),
        &["--no-prompt", "--json", "item", "create", "--name", "x"],
        &[],
        b"",
    );
    assert_error(&out, "agent_unavailable");
    // An agent that does not announce `encrypt`: exit 12.
    let dir = scratch();
    let agent = fake_agent(&dir, 1);
    let out = tyr_stdin(
        &dir.join("agent.sock"),
        world.home.path(),
        &["--no-prompt", "--json", "item", "create", "--name", "x"],
        &[],
        b"",
    );
    assert_error(&out, "agent_version_mismatch");
    assert_eq!(out.status.code(), Some(12));
    drop(agent);
    assert!(world.mock.requests().is_empty());
}

#[test]
fn a_401_refreshes_once_and_repeats_once_and_a_second_401_is_session_expired() {
    let world = World::new(vectors::pbkdf2(), vec![Post::Fixed(html(401)), Post::Echo]);
    let out = world.create(&["--name", NAME], "");
    assert_eq!(out.status.code(), Some(0), "{:?}", stderr_lines(&out));
    let posts = world.requests("/api/ciphers");
    assert_eq!(posts.len(), 2);
    assert_eq!(posts[0].body, posts[1].body, "the same body, once more");
    let world = World::new(vectors::pbkdf2(), fixed(html(401)));
    let before = world.cache_text();
    let out = world.create(&["--name", NAME], "");
    assert_error(&out, "session_expired");
    assert_eq!(out.status.code(), Some(6));
    assert_eq!(world.requests("/api/ciphers").len(), 2);
    assert_eq!(world.cache_text(), before);
}

#[test]
fn a_json_400_is_write_rejected_after_one_sync_and_nothing_is_retried() {
    let world = World::new(
        vectors::pbkdf2(),
        fixed(Reply::json(400, r#"{"message":"x","object":"error"}"#)),
    );
    let out = world.create(&["--name", NAME], "");
    assert_error(&out, "write_rejected");
    assert_eq!(out.status.code(), Some(20));
    assert_eq!(world.requests("/api/ciphers").len(), 1);
    assert_eq!(world.requests("/api/sync").len(), 1);
    // A 422 of the same shape is the same; an HTML one is a bug of `tyr`: no sync.
    let world = World::new(vectors::pbkdf2(), fixed(html(422)));
    let out = world.create(&["--name", NAME], "");
    assert_error(&out, "internal");
    assert!(world.requests("/api/sync").is_empty());
}

#[test]
fn a_429_is_exit_7_and_an_unknown_outcome_is_exit_21_never_retried_and_syncs_nothing() {
    let world = World::new(vectors::pbkdf2(), fixed(Reply::json(429, "{}")));
    let out = world.create(&["--name", NAME], "");
    assert_error(&out, "rate_limited");
    assert_eq!(out.status.code(), Some(7));
    for reply in [
        Reply::json(500, "{}"),
        html(502),
        Reply::redirect(302, "/elsewhere"),
    ] {
        let status = reply.status;
        let world = World::new(vectors::pbkdf2(), fixed(reply));
        let before = world.cache_text();
        let out = world.create(&["--name", NAME], "");
        assert_error(&out, "outcome_unknown");
        assert_eq!(out.status.code(), Some(21), "{status}");
        assert_eq!(error_of(&out), example("error-exit-21-outcome_unknown"));
        assert_eq!(world.requests("/api/ciphers").len(), 1, "{status}");
        assert!(world.requests("/api/sync").is_empty(), "{status}");
        assert_eq!(world.cache_text(), before);
    }
}

#[test]
fn an_unparseable_2xx_is_a_success_with_a_null_id_that_runs_the_follow_up_sync() {
    let world = World::new(vectors::pbkdf2(), fixed(Reply::json(200, "{}")));
    let out = world.create(&["--name", NAME], "");
    assert_eq!(out.status.code(), Some(0), "{:?}", stderr_lines(&out));
    let document = json_of(&out.stdout);
    assert_valid("item_create", &document);
    assert_eq!(document, json!({"id": null}));
    assert_eq!(out.stderr, [] as [u8; 0]);
    assert_eq!(world.requests("/api/ciphers").len(), 1, "never repeated");
    assert_eq!(world.requests("/api/sync").len(), 1);
    // The warning only when that sync fails.
    let world = World::build(
        vectors::pbkdf2(),
        fixed(Reply::json(200, "not json")),
        true,
        &Seed {
            sync: Some(Reply::json(500, "{}")),
            ..Seed::default()
        },
    );
    let out = world.create(&["--name", NAME], "");
    assert_eq!(out.status.code(), Some(0));
    let warning: Value = json_of(stderr_lines(&out).last().unwrap().as_bytes());
    assert_eq!(
        warning["warning"]["message"],
        "the change was saved, but the local cache could not be updated. Run: tyr vault sync"
    );
}

#[test]
fn a_cache_that_cannot_be_updated_after_an_accepted_write_is_exit_0_with_the_warning() {
    let path = Arc::new(Mutex::new(None));
    let world = World::new(
        vectors::pbkdf2(),
        vec![Post::DamageCache(Arc::clone(&path))],
    );
    let cache = world.home.state_dir().join("vault.json");
    *path.lock().unwrap() = Some(cache.clone());
    let out = world.create(&["--name", NAME], "");
    assert_eq!(out.status.code(), Some(0), "{:?}", stderr_lines(&out));
    assert_eq!(json_of(&out.stdout), json!({"id": NEW_ID}));
    let warning: Value = json_of(stderr_lines(&out).last().unwrap().as_bytes());
    assert_eq!(
        warning["warning"]["message"],
        "the change was saved, but the local cache could not be updated. Run: tyr vault sync"
    );
    assert_eq!(fs::read(&cache).unwrap(), b"{}");
}

#[test]
fn typed_values_and_bodies_never_reach_the_output_or_the_log() {
    let world = World::new(vectors::pbkdf2(), vec![Post::Echo]);
    let out = world.run_with(
        &[
            "--no-prompt",
            "--json",
            "item",
            "create",
            "--name",
            NAME,
            "--username",
            "alice-typed",
            "--uri",
            "https://typed.example.test",
            "--password-stdin",
            "--totp-stdin",
            "--notes-stdin",
        ],
        &format!("{PASSWORD}\n{TOTP}\nsecret notes typed\n"),
        &[("TYR_LOG", "trace")],
    );
    assert_eq!(out.status.code(), Some(0), "{:?}", stderr_lines(&out));
    let sent = String::from_utf8_lossy(&world.requests("/api/ciphers")[0].body).into_owned();
    let key = body_of(&world)["key"].as_str().unwrap().to_owned();
    let everything = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    for typed in [
        NAME,
        "alice-typed",
        "typed.example.test",
        PASSWORD,
        TOTP,
        "secret notes typed",
        "SYNTHETIC-ACCESS",
        &key,
    ] {
        assert!(!everything.contains(typed), "{typed}");
    }
    assert!(!everything.contains(&sent), "no body is logged");
    // And in an error: the agent refuses the secret.
    let out = world.run_with(
        &[
            "--no-prompt",
            "--json",
            "item",
            "create",
            "--name",
            NAME,
            "--totp-stdin",
        ],
        "bad secret typed!!\n",
        &[("TYR_LOG", "trace")],
    );
    let text = String::from_utf8_lossy(&out.stderr).into_owned();
    assert!(!text.contains("bad secret typed"), "{text}");
    assert!(!text.contains(NAME), "{text}");
}

#[test]
fn a_create_against_a_held_lock_is_state_busy_with_nothing_sent() {
    let world = World::new(vectors::pbkdf2(), vec![Post::Echo]);
    let before = world.cache_text();
    let guard = world.home.hold_lock();
    let out = world.run_with(
        &["--no-prompt", "--json", "item", "create", "--name", NAME],
        "",
        &SHORT_LOCK_WAIT,
    );
    assert_error(&out, "state_busy");
    assert_eq!(out.status.code(), Some(18));
    world.assert_untouched(&before);
    drop(guard);
}

/// `item create` with a password asked through the fake pinentry, on another thread.
fn create_prompting(world: &World, config: &str, args: &[&str]) -> std::thread::JoinHandle<Output> {
    let sock = world.agent.sock();
    let home = world.home.path().to_owned();
    let config = config.to_owned();
    let args: Vec<String> = ["--json", "item", "create", "--name", NAME]
        .into_iter()
        .chain(args.iter().copied())
        .map(str::to_owned)
        .collect();
    std::thread::spawn(move || {
        let all: Vec<&str> = args.iter().map(String::as_str).collect();
        let mut env: Vec<(&str, &str)> = vec![("XDG_CONFIG_HOME", &config)];
        env.extend_from_slice(&LONG_LOCK_WAIT);
        tyr_stdin(&sock, &home, &all, &env, b"")
    })
}

#[test]
fn the_secrets_are_asked_with_no_state_lock_held() {
    let world = World::new(vectors::pbkdf2(), vec![Post::Echo]);
    let pinentry = FakePinentry::new();
    let fifo = pinentry.answer_when_written(1);
    let run = create_prompting(&world, &pinentry.config_home(), &["--password"]);
    pinentry.wait_for_prompt(1);
    // The prompt is open: the lock is free at once, and a `vault sync` run now is not delayed.
    drop(
        world
            .home
            .store()
            .lock(std::time::Duration::from_millis(300))
            .expect("no lock is held while the prompt is open"),
    );
    let started = std::time::Instant::now();
    let sync = world.run_with(&["vault", "sync", "--json"], "", &SHORT_LOCK_WAIT);
    assert_eq!(sync.status.code(), Some(0), "{:?}", stderr_lines(&sync));
    assert!(started.elapsed() < std::time::Duration::from_secs(10));
    let mut pipe = fs::OpenOptions::new().write(true).open(&fifo).unwrap();
    std::io::Write::write_all(&mut pipe, format!("{PASSWORD}\n").as_bytes()).unwrap();
    drop(pipe);
    let out = run.join().unwrap();
    assert_eq!(out.status.code(), Some(0), "{:?}", stderr_lines(&out));
    assert_eq!(json_of(&out.stdout), json!({"id": NEW_ID}));
}

#[test]
fn a_prompt_that_spans_a_logout_and_a_login_to_another_account_sends_nothing() {
    let account = vectors::pbkdf2();
    let world = World::new(account, vec![Post::Echo]);
    let pinentry = FakePinentry::new();
    let fifo = pinentry.answer_when_written(1);
    let run = create_prompting(&world, &pinentry.config_home(), &["--password"]);
    pinentry.wait_for_prompt(1);
    world
        .home
        .seed_vector_account_on(&vectors::argon2id(), &world.mock.http_url());
    let mut pipe = fs::OpenOptions::new().write(true).open(&fifo).unwrap();
    std::io::Write::write_all(&mut pipe, format!("{PASSWORD}\n").as_bytes()).unwrap();
    drop(pipe);
    let out = run.join().unwrap();
    assert_error(&out, "not_logged_in");
    assert_eq!(out.status.code(), Some(3));
    assert!(
        error_of(&out)["error"]["message"]
            .as_str()
            .unwrap()
            .contains("the account changed while the prompt was open")
    );
    assert!(
        world.requests("/api/ciphers").is_empty(),
        "nothing was sent"
    );
}

#[test]
fn the_folder_is_resolved_again_against_the_cache_read_under_the_lock() {
    // The first resolution passes; while the password prompt is open a sync removes the folder
    // (the mock's `/sync` has none), so the resolution under the lock is `no_match`.
    let world = World::new(vectors::pbkdf2(), vec![Post::Echo]);
    let folder_name = world.account.folder_plain.clone();
    let pinentry = FakePinentry::new();
    let fifo = pinentry.answer_when_written(1);
    let run = create_prompting(
        &world,
        &pinentry.config_home(),
        &["--folder", &folder_name, "--password"],
    );
    pinentry.wait_for_prompt(1);
    let sync = world.run_with(&["vault", "sync", "--json"], "", &SHORT_LOCK_WAIT);
    assert_eq!(sync.status.code(), Some(0), "{:?}", stderr_lines(&sync));
    let mut pipe = fs::OpenOptions::new().write(true).open(&fifo).unwrap();
    std::io::Write::write_all(&mut pipe, format!("{PASSWORD}\n").as_bytes()).unwrap();
    drop(pipe);
    let out = run.join().unwrap();
    assert_error(&out, "no_match");
    assert_eq!(out.status.code(), Some(8));
    assert!(
        world.requests("/api/ciphers").is_empty(),
        "nothing was sent"
    );
}

#[test]
fn a_locked_vault_unlocks_by_prompt_never_reading_stdin_for_the_master_password() {
    let account = vectors::pbkdf2();
    let world = World::build(account.clone(), vec![Post::Echo], false, &Seed::default());
    let pinentry = FakePinentry::new();
    pinentry.answer(1, &account.password);
    let out = world.run_with(
        &[
            "--json",
            "item",
            "create",
            "--name",
            NAME,
            "--password-stdin",
        ],
        &format!("{PASSWORD}\n"),
        &[("XDG_CONFIG_HOME", &pinentry.config_home())],
    );
    assert_eq!(out.status.code(), Some(0), "{:?}", stderr_lines(&out));
    // The one dialog was the unlock; the password came from stdin.
    assert_eq!(pinentry.runs(), 1);
    assert!(
        pinentry
            .record("in", 1)
            .contains("Enter the master password")
    );
    assert_eq!(world.get(NEW_ID)["password"], PASSWORD);
}

mod document {
    use super::*;

    fn run(world: &World, document: &str) -> Output {
        world.create(&["--stdin-json"], document)
    }

    #[test]
    fn a_document_makes_the_item_with_a_rule_per_uri() {
        let world = World::new(vectors::pbkdf2(), vec![Post::Echo]);
        let name = world.account.folder_plain.clone();
        let document = json!({
            "name": NAME, "username": "alice", "folder": name,
            "password": PASSWORD, "totp": TOTP, "notes": "first line\nsecond line",
            "uris": [{"uri": "https://example.test/login"},
                     {"uri": "https://app.example.test", "match": "host"},
                     {"uri": "https://x.example.test", "match": "starts_with"},
                     {"uri": "https://y.example.test", "match": "exact"},
                     {"uri": "https://z.example.test", "match": "never"},
                     {"uri": "https://w.example.test", "match": "domain"},
                     {"uri": "https://v.example.test", "match": null}]
        });
        let out = run(&world, &document.to_string());
        assert_eq!(out.status.code(), Some(0), "{:?}", stderr_lines(&out));
        assert_valid("item_create", &json_of(&out.stdout));
        let body = body_of(&world);
        let rules: Vec<&Value> = body["login"]["uris"]
            .as_array()
            .unwrap()
            .iter()
            .map(|uri| &uri["match"])
            .collect();
        assert_eq!(
            rules,
            [
                &Value::Null,
                &json!(1),
                &json!(2),
                &json!(3),
                &json!(5),
                &json!(0),
                &Value::Null
            ]
        );
        assert_eq!(body["folderId"], FOLDER_ID);
        let item = world.get(NEW_ID);
        assert_eq!(item["password"], PASSWORD);
        assert_eq!(item["notes"], "first line\nsecond line");
        assert_eq!(item["uris"].as_array().unwrap().len(), 7);
    }

    #[test]
    fn a_document_with_generate_makes_a_password() {
        let world = World::new(vectors::pbkdf2(), vec![Post::Echo]);
        let out = run(&world, r#"{"name": "n", "generate": true}"#);
        assert_eq!(out.status.code(), Some(0), "{:?}", stderr_lines(&out));
        assert_eq!(
            world.get(NEW_ID)["password"]
                .as_str()
                .unwrap()
                .chars()
                .count(),
            20
        );
    }

    #[test]
    fn the_shipped_examples_are_accepted() {
        let world = World::new(vectors::pbkdf2(), vec![Post::Echo]);
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../../docs/architecture/cli-input-examples");
        let mut ran = 0;
        for file in fs::read_dir(dir).unwrap() {
            let file = file.unwrap();
            let name = file.file_name().into_string().unwrap();
            if !name.starts_with("item-create-") {
                continue;
            }
            // The examples name a folder that the vector account does not have: drop it.
            let mut document: Value =
                serde_json::from_str(&fs::read_to_string(file.path()).unwrap()).unwrap();
            document.as_object_mut().unwrap().remove("folder");
            let out = run(&world, &document.to_string());
            assert_eq!(
                out.status.code(),
                Some(0),
                "{name}: {:?}",
                stderr_lines(&out)
            );
            ran += 1;
        }
        assert_eq!(ran, 3);
    }

    #[test]
    fn a_bad_document_is_a_usage_error_with_nothing_sent_and_nothing_echoed() {
        let world = World::new(vectors::pbkdf2(), vec![Post::Echo]);
        let before = world.cache_text();
        let huge = format!(r#"{{"name": "{}"}}"#, "a".repeat(64 * 1024));
        let notes_over = json!({"name": "n", "notes": "x".repeat(7440)}).to_string();
        let long_password = json!({"name": "n", "password": "x".repeat(1025)}).to_string();
        let cases = [
            String::new(),
            "not json".to_owned(),
            r#"[{"name": "n"}]"#.to_owned(),
            r#"{"name": "n"} trailing"#.to_owned(),
            r#"{"username": "u"}"#.to_owned(),
            r#"{"name": "n", "unknown_key": "leaky-typed-value"}"#.to_owned(),
            r#"{"name": "n", "name": "m"}"#.to_owned(),
            r#"{"name": null}"#.to_owned(),
            r#"{"name": "n", "username": null}"#.to_owned(),
            r#"{"name": "n", "uris": null}"#.to_owned(),
            r#"{"name": 5}"#.to_owned(),
            r#"{"name": ""}"#.to_owned(),
            r#"{"name": "n", "password": ""}"#.to_owned(),
            r#"{"name": "n", "totp": "  "}"#.to_owned(),
            r#"{"name": "n", "uris": [{"uri": ""}]}"#.to_owned(),
            r#"{"name": "n", "uris": [{"uri": "u", "extra": 1}]}"#.to_owned(),
            r#"{"name": "n", "uris": [{"uri": "u", "match": "regex"}]}"#.to_owned(),
            r#"{"name": "n", "uris": [{"uri": "u", "match": 0}]}"#.to_owned(),
            r#"{"name": "n", "password": "p", "generate": true}"#.to_owned(),
            r#"{"name": "n", "generate": false}"#.to_owned(),
            notes_over,
            long_password,
            huge,
        ];
        for document in cases {
            let out = run(&world, &document);
            assert_eq!(out.status.code(), Some(2), "{document:.60}");
            assert_error(&out, "usage");
            let text = String::from_utf8_lossy(&out.stderr).into_owned();
            assert!(!text.contains("leaky-typed-value"), "{text}");
            world.assert_untouched(&before);
        }
    }
}
