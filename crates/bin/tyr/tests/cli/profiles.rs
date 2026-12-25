//! Several profiles through the real binary and the real agent: the selection, the hints, the
//! commands that reach every profile and `auth list` (`cli-surface.md` section 14). Synthetic
//! values only (`TM-LEAK-7`).

use std::process::Output;

use serde_json::{Value, json};

use crate::harness::{
    RealAgent, StateHome, assert_error, assert_valid, error_of, example, json_of, no_socket,
    tyr_state, tyr_state_env,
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
    assert!(!home.state_dir().join("session.json").exists());
    assert!(!home.state_dir().join("profiles/work/session.json").exists());

    let out = run(&home, &agent, &["auth", "logout", "--all", "--json"]);
    assert_eq!(out.status.code(), Some(3));
    assert_error(&out, "not_logged_in");
}

#[test]
fn a_hint_repeats_the_selected_profile_and_is_unchanged_with_none() {
    let home = StateHome::new();
    home.seed_profile("work", "work@example.test", true);
    let agent = RealAgent::start(&home);

    // `default` is signed out although another profile is signed in (M5).
    let out = run(&home, &agent, &["vault", "sync", "--json"]);
    assert_eq!(out.status.code(), Some(3));
    assert_eq!(
        error_of(&out)["error"]["message"],
        "not logged in. Run: tyr auth login --server <URL> --email <ADDR>"
    );

    let hinted = "not logged in. Run: tyr --profile home auth login --server <URL> --email <ADDR>";
    let out = run(
        &home,
        &agent,
        &["--profile", "home", "vault", "sync", "--json"],
    );
    assert_eq!(error_of(&out)["error"]["message"], hinted);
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
    assert_eq!(out.status.code(), Some(3));
    assert_error(&out, "not_logged_in");
    let out = run(&home, &agent, &["vault", "lock", "--profile", "work"]);
    assert_eq!(out.status.code(), Some(0));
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
    expected[0]["state"] = json!("locked");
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
