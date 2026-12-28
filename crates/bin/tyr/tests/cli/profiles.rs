//! Several profiles through the real binary and the real agent: the selection, the hints, the
//! commands that reach every profile and `auth list` (`cli-surface.md` section 14). Synthetic
//! values only (`TM-LEAK-7`).

use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixListener;
use std::path::Path;
use std::process::Output;
use std::thread;
use std::time::{Duration, Instant};

use serde_json::{Value, json};

use crate::auth_login::vectors;
use crate::harness::{
    OnUnlock, RealAgent, StateHome, assert_error, assert_valid, error_of, example,
    fake_agent_unlocking, json_of, no_socket, scratch, tyr, tyr_state, tyr_state_env, tyr_stdin,
};

/// `default` and `work`, both logged in, and an agent over them.
fn two() -> (StateHome, RealAgent) {
    let home = StateHome::new();
    home.seed_logged_in();
    home.seed_profile("work", "work@example.test", true);
    let agent = RealAgent::start(&home);
    (home, agent)
}

fn run(home: &StateHome, agent: &RealAgent, args: &[&str]) -> Output {
    tyr_state(&agent.sock(), home.path(), args)
}

fn with_env(home: &StateHome, agent: &RealAgent, args: &[&str], profile: &str) -> Output {
    tyr_state_env(
        &agent.sock(),
        home.path(),
        args,
        &[("TYR_PROFILE", profile)],
    )
}

fn email(output: &Output) -> Value {
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    json_of(&output.stdout)["email"].clone()
}

#[test]
fn the_flag_then_the_variable_then_default_select_the_profile() {
    let (home, agent) = two();
    let status = ["auth", "status", "--json"];
    assert_eq!(email(&run(&home, &agent, &status)), "user@example.test");
    assert_eq!(
        email(&with_env(&home, &agent, &status, "work")),
        "work@example.test"
    );
    assert_eq!(
        email(&with_env(&home, &agent, &status, "")),
        "user@example.test"
    );
    assert_eq!(
        email(&with_env(
            &home,
            &agent,
            &["--profile", "default", "auth", "status", "--json"],
            "work"
        )),
        "user@example.test"
    );
    assert_eq!(
        email(&run(
            &home,
            &agent,
            &["auth", "status", "--profile", "work", "--json"]
        )),
        "work@example.test"
    );
}

#[test]
fn an_invalid_name_is_exit_2_where_it_is_used_and_is_not_echoed() {
    let (home, agent) = two();
    for args in [
        &["auth", "status", "--profile", "SYNTHETIC NAME"][..],
        &["auth", "status", "--profile", ""],
        &["password", "generate", "--profile", "SYNTHETIC NAME"],
    ] {
        let out = run(&home, &agent, args);
        assert_eq!(out.status.code(), Some(2), "{args:?}");
        assert!(!String::from_utf8_lossy(&out.stderr).contains("SYNTHETIC"));
    }
    let out = with_env(&home, &agent, &["vault", "status"], "SYNTHETIC NAME");
    assert_eq!(out.status.code(), Some(2));
    assert!(!String::from_utf8_lossy(&out.stderr).contains("SYNTHETIC"));
    // These do not use the selection.
    for args in [
        &["password", "generate"][..],
        &["auth", "list"],
        &["config", "path"],
        &["vault", "lock", "--all"],
    ] {
        let out = with_env(&home, &agent, args, "SYNTHETIC NAME");
        assert_ne!(out.status.code(), Some(2), "{args:?}: {out:?}");
    }
}

#[test]
fn all_excludes_the_flag_and_wins_over_the_variable() {
    let (home, agent) = two();
    for args in [
        &["vault", "lock", "--all", "--profile", "work"][..],
        &["auth", "logout", "--all", "--profile", "work"],
    ] {
        assert_eq!(run(&home, &agent, args).status.code(), Some(2), "{args:?}");
    }
    let out = with_env(&home, &agent, &["vault", "lock", "--all", "--json"], "work");
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(json_of(&out.stdout), example("vault-lock"));

    let out = with_env(
        &home,
        &agent,
        &["auth", "logout", "--all", "--json"],
        "work",
    );
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    assert_eq!(json_of(&out.stdout), example("auth-logout"));
    assert!(!home.default_dir().join("session.json").exists());
    assert!(!home.state_dir().join("profiles/work/session.json").exists());

    let out = run(&home, &agent, &["auth", "logout", "--all", "--json"]);
    assert_eq!(out.status.code(), Some(3));
    assert_error(&out, "not_logged_in");
}

const SIGNED_OUT: &str = "not logged in. Run: tyr auth login --server <URL> --email <ADDR>";

/// The error document of `args`, which must be `not_logged_in` (exit 3).
fn signed_out(output: &Output) -> Value {
    assert_eq!(output.status.code(), Some(3), "{output:?}");
    assert_error(output, "not_logged_in");
    error_of(output)["error"].clone()
}

#[test]
fn an_error_of_a_selected_profile_names_it_and_its_hints_repeat_it() {
    let home = StateHome::new();
    let agent = RealAgent::start(&home);
    let hinted = "the profile home is not logged in. Run: tyr --profile home auth login --server <URL> --email <ADDR>";

    let out = run(
        &home,
        &agent,
        &["--profile", "home", "vault", "sync", "--json"],
    );
    let error = signed_out(&out);
    assert_eq!(error["message"], hinted);
    assert_eq!(error["profile"], "home");
    let out = with_env(&home, &agent, &["vault", "sync"], "home");
    assert_eq!(
        String::from_utf8_lossy(&out.stderr),
        format!("tyr: {hinted}\n")
    );
    // A lock that names a profile the agent does not hold never says `locked`.
    let out = run(
        &home,
        &agent,
        &["vault", "lock", "--profile", "wrok", "--json"],
    );
    assert_eq!(signed_out(&out)["profile"], "wrok");
}

#[test]
fn a_signed_out_default_names_the_profiles_that_are_logged_in() {
    let home = StateHome::new();
    home.seed_profile("work", "work@example.test", true);
    home.seed_profile("home", "home@example.test", true);
    home.seed_profile("old", "old@example.test", false);
    let agent = RealAgent::start(&home);
    let listed = "the profile default is not logged in; logged in: home, work. Select one with --profile <NAME>, or run: tyr auth login --server <URL> --email <ADDR>";

    let out = run(&home, &agent, &["vault", "sync", "--json"]);
    let error = signed_out(&out);
    assert_eq!(error["message"], listed);
    assert_eq!(error["profile"], "default");
    assert_eq!(error_of(&out), example("error-profile-not_logged_in"));
    assert_valid("error", &error_of(&out));

    let hinted = listed.replace("tyr auth", "tyr --profile default auth");
    for out in [
        run(
            &home,
            &agent,
            &["--profile", "default", "item", "list", "--json"],
        ),
        with_env(&home, &agent, &["vault", "sync", "--json"], "default"),
    ] {
        assert_eq!(signed_out(&out)["message"], hinted);
    }
    // Another profile gets no list.
    let out = run(
        &home,
        &agent,
        &["--profile", "old", "vault", "sync", "--json"],
    );
    assert_eq!(
        signed_out(&out)["message"],
        "the profile old is not logged in. Run: tyr --profile old auth login --server <URL> --email <ADDR>"
    );
    let out = run(&home, &agent, &["vault", "lock", "--profile", "work"]);
    assert_eq!(out.status.code(), Some(0));
}

#[test]
fn with_no_other_login_and_no_selector_the_error_is_unchanged() {
    let home = StateHome::new();
    home.seed_profile("work", "work@example.test", false);
    let agent = RealAgent::start(&home);
    let out = run(&home, &agent, &["vault", "sync", "--json"]);
    let error = signed_out(&out);
    assert_eq!(error["message"], SIGNED_OUT);
    assert_eq!(error.get("profile"), None);
    // `--all` is about no profile, whatever the variable says.
    let out = with_env(
        &home,
        &agent,
        &["auth", "logout", "--all", "--json"],
        "default",
    );
    let error = signed_out(&out);
    assert_eq!(error["message"], SIGNED_OUT);
    assert_eq!(error.get("profile"), None);
}

/// An agent that refuses `sync` with `not_logged_in` and, asked for `profiles`, answers an error
/// or, when `silent`, nothing.
#[allow(
    clippy::collection_is_never_read,
    reason = "the connections are held open"
)]
fn refusing_agent(dir: &Path, silent: bool) {
    let listener = UnixListener::bind(dir.join("agent.sock")).unwrap();
    thread::spawn(move || {
        let mut held = Vec::new();
        for stream in listener.incoming() {
            let stream = stream.unwrap();
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut writer = stream;
            let mut line = String::new();
            while reader.read_line(&mut line).unwrap_or(0) > 0 {
                let request: Value = serde_json::from_str(&line).unwrap();
                line.clear();
                let id = request["id"].clone();
                let refusal = |code| json!({"id": id, "error": {"code": code, "message": "m"}});
                let answer = match request["type"].as_str().unwrap() {
                    "hello" => json!({"id": id, "ok": {
                        "protocol": 2, "build": "0.0.0", "capabilities": []}}),
                    "profiles" if silent => break,
                    "profiles" => refusal("internal"),
                    _ => refusal("not_logged_in"),
                };
                writeln!(writer, "{answer}").unwrap();
            }
            // A silent agent keeps the connection open.
            held.push(writer);
        }
    });
}

#[test]
fn a_lookup_that_fails_or_hangs_leaves_the_error_as_it_is() {
    for silent in [false, true] {
        let dir = scratch();
        refusing_agent(&dir, silent);
        let sock = dir.join("agent.sock");
        let start = Instant::now();
        let out = tyr(&sock, &["vault", "sync", "--json"]);
        assert!(start.elapsed() < Duration::from_secs(2), "silent: {silent}");
        let error = signed_out(&out);
        assert_eq!(error["message"], SIGNED_OUT);
        assert_eq!(error.get("profile"), None);
        std::fs::remove_dir_all(dir).unwrap();
    }
}

#[test]
fn a_wrong_password_names_the_selected_profile_only() {
    let dir = scratch();
    let args = ["vault", "unlock", "--password-stdin"];
    for (selector, message) in [
        (
            &["--profile", "work"][..],
            "tyr: wrong master password for the profile work. Run the command again.\n",
        ),
        (
            &[][..],
            "tyr: wrong master password. Run the command again.\n",
        ),
    ] {
        let _agent = fake_agent_unlocking(&dir, OnUnlock::Error("wrong_password"));
        let args = [selector, &args].concat();
        let out = tyr_stdin(&dir.join("agent.sock"), &dir, &args, &[], b"x\n");
        assert_eq!(out.status.code(), Some(5), "{out:?}");
        assert_eq!(String::from_utf8_lossy(&out.stderr), message);
        std::fs::remove_file(dir.join("agent.sock")).unwrap();
    }
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn auth_list_shows_every_profile_and_matches_the_schema() {
    let home = StateHome::new();
    let agent = RealAgent::start(&home);
    let out = run(&home, &agent, &["auth", "list", "--json"]);
    assert_eq!(json_of(&out.stdout), json!([]));
    assert_eq!(run(&home, &agent, &["auth", "list"]).stdout, b"");
    drop(agent);

    home.seed_logged_in();
    home.seed_profile("work", "work@example.test", false);
    let agent = RealAgent::start(&home);
    let out = run(&home, &agent, &["auth", "list", "--json"]);
    assert_eq!(out.status.code(), Some(0));
    let document = json_of(&out.stdout);
    assert_valid("auth_list", &document);
    let mut expected = example("auth-list");
    // No sync and no channel run here, and `work` is logged out.
    expected[0]["state"] = json!("locked");
    expected[0]["notifications"] = json!("off");
    expected[1]["logged_in"] = json!(false);
    for key in ["sync_failure", "sync_stopped", "notifications"] {
        expected[1][key] = Value::Null;
    }
    assert_eq!(document, expected);
    let out = run(&home, &agent, &["auth", "list"]);
    assert_eq!(
        String::from_utf8(out.stdout).unwrap(),
        "default  logged in  locked  user@example.test  https://vault.example.test\n\
         work  logged out  locked  work@example.test  https://vault.example.test\n"
    );
    let out = tyr_state(no_socket(), home.path(), &["auth", "list", "--json"]);
    assert_eq!(out.status.code(), Some(11));
}

#[test]
fn auth_list_names_the_profile_whose_sync_fails() {
    let account = vectors::pbkdf2();
    let home = StateHome::new();
    // Nothing listens on the discard port: the sync at start cannot reach the server.
    home.seed_logged_in_for(
        "http://127.0.0.1:9",
        &account.protected_key,
        "SYNTHETIC-REFRESH-TOKEN",
    );
    home.seed_profile("work", "work@example.test", false);
    let agent = RealAgent::start_syncing(&home);
    let start = std::time::Instant::now();
    let document = loop {
        let out = run(&home, &agent, &["auth", "list", "--json"]);
        let document = json_of(&out.stdout);
        if document[0]["sync_failure"] != Value::Null {
            break document;
        }
        assert!(start.elapsed().as_secs() < 10, "{document}");
        std::thread::sleep(std::time::Duration::from_millis(20));
    };
    assert_valid("auth_list", &document);
    assert_eq!(document[0]["sync_failure"]["kind"], "server_unreachable");
    assert_eq!(document[1]["sync_failure"], Value::Null);
    let out = run(&home, &agent, &["auth", "list"]);
    let text = String::from_utf8(out.stdout).unwrap();
    let lines: Vec<&str> = text.lines().collect();
    assert!(
        lines[0].ends_with("  sync failed (server_unreachable)"),
        "{text}"
    );
    assert_eq!(
        lines[1],
        "work  logged out  locked  work@example.test  https://vault.example.test"
    );
}
