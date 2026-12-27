//! `TM-LEAK-1`, `TM-LEAK-2`, `TM-LEAK-3`, `TM-LEAK-6`: nothing the user typed or the agent said
//! reaches stdout or stderr; errors never touch stdout.

use tyr_agent_client::ConnectError;
use tyr_cli::error::{CliError, ErrorCode, ItemId, from_connect_error, report};

use crate::harness::{
    OnUnlock, StateHome, fake_agent_unlocking, no_socket, scratch, tyr_env, tyr_stdin,
};

const SENTINEL: &str = "SYNTHETIC-SENTINEL-4f9a";

fn runs() -> Vec<Vec<&'static str>> {
    vec![
        vec![SENTINEL],
        vec!["vault", SENTINEL],
        vec!["vault", "status", SENTINEL],
        vec!["--bogus-flag", SENTINEL],
        vec!["vault", "status", "--bogus", SENTINEL],
        vec!["--json", SENTINEL],
        vec!["--json", "--bogus-flag=SYNTHETIC-SENTINEL-4f9a"],
        vec!["vault", "status", "--json", "--", SENTINEL],
        vec!["--help=SYNTHETIC-SENTINEL-4f9a"],
        vec!["--json=SYNTHETIC-SENTINEL-4f9a", "vault"],
    ]
}

#[test]
fn a_typed_sentinel_never_appears_in_any_output() {
    for log in [None, Some("trace")] {
        let env: Vec<(&str, &str)> = log.map(|l| ("TYR_LOG", l)).into_iter().collect();
        for args in runs() {
            let out = tyr_env(no_socket(), &args, &env);
            let all = [out.stdout.as_slice(), out.stderr.as_slice()].concat();
            let text = String::from_utf8_lossy(&all);
            assert!(!text.contains("SENTINEL"), "{args:?} {log:?}: {text}");
        }
    }
}

#[test]
fn debug_and_display_of_every_error_hold_no_sentinel() {
    let first = ItemId::parse("3f1c2a54-7b0e-4c1d-9a55-0d6b1e2f3a02").unwrap();
    let second = ItemId::parse("3f1c2a54-7b0e-4c1d-9a55-0d6b1e2f3a03").unwrap();
    let errors = [
        CliError::internal(),
        CliError::ambiguous_match(first, second, vec![]),
        from_connect_error(&ConnectError::Protocol("a static string")),
    ];
    for error in errors {
        for text in [
            format!("{error}"),
            format!("{error:?}"),
            error.human_line(),
            error.json_line(),
        ] {
            assert!(!text.contains("SENTINEL"), "{text}");
        }
    }
}

#[test]
fn an_agent_message_is_replaced_by_the_fixed_text() {
    use tyr_ipc::{ErrorBody, ErrorCode as Agent};
    for code in [
        Agent::Locked,
        Agent::WrongPassword,
        Agent::InvalidRequest,
        Agent::Unsupported,
        Agent::TooLarge,
        Agent::Internal,
    ] {
        let body = ErrorBody {
            code,
            message: SENTINEL.into(),
            detail: None,
            stamp: None,
            candidates: Box::default(),
            skipped: None,
            synced: None,
        };
        let error = tyr_cli::error::from_agent_error(
            tyr_cli::error::Answering::Request,
            body.code,
            body.detail.as_deref(),
        );
        assert!(!error.message().contains(SENTINEL));
        assert!(!error.human_line().contains(SENTINEL));
    }
}

#[test]
fn every_code_is_reported_on_stderr_in_one_line() {
    // `report` takes only a stderr writer: an error cannot reach stdout (`TM-LEAK-6`).
    let first = ItemId::parse("3f1c2a54-7b0e-4c1d-9a55-0d6b1e2f3a02").unwrap();
    let second = ItemId::parse("3f1c2a54-7b0e-4c1d-9a55-0d6b1e2f3a03").unwrap();
    let errors = [
        CliError::internal(),
        CliError::unsupported(),
        CliError::usage_default(),
        CliError::already_logged_in(),
        CliError::not_logged_in(),
        CliError::vault_locked(),
        CliError::wrong_password(),
        CliError::wrong_totp_code(),
        CliError::unsupported_two_factor(),
        CliError::session_expired(),
        CliError::server_unreachable(),
        CliError::sync_failed(),
        CliError::no_match(),
        CliError::ambiguous_match(first, second, vec![]),
        CliError::prompt_required(),
        CliError::agent_unavailable(),
        CliError::agent_version_mismatch(),
        CliError::agent_upgraded(),
        CliError::field_absent(),
        CliError::rate_limited(),
        CliError::cancelled(),
        CliError::not_synced(),
        CliError::totp_unsupported(),
        CliError::config_unsafe(),
        CliError::config_invalid(),
        CliError::pinentry_unsafe(),
        CliError::pinentry_failed(),
        CliError::state_busy(),
        CliError::organization_item(),
        CliError::not_a_login(),
        CliError::unreadable_format(),
        CliError::read_only_format(),
        CliError::item_trashed(),
        CliError::item_not_trashed(),
        CliError::unsupported_encryption(),
        CliError::no_match_unsynced(),
        CliError::folder_exists(),
        CliError::write_rejected_synced(),
        CliError::outcome_unknown(),
        CliError::write_rejected(),
        CliError::write_rate_limited(),
        CliError::no_folder_match(),
        CliError::write_unreachable(),
        CliError::account_changed(),
        CliError::config_unmanaged(),
        CliError::item_undecryptable(),
        CliError::client_version_refused(),
        CliError::state_unsafe(),
        CliError::state_unreadable(),
    ];
    assert_eq!(errors.len(), ErrorCode::ALL.len() + 9);
    for error in &errors {
        for json in [false, true] {
            let mut stderr = Vec::new();
            report(error, json, &mut stderr);
            let text = String::from_utf8(stderr).unwrap();
            assert_eq!(text.lines().count(), 1, "{text}");
            assert!(text.ends_with('\n'));
        }
    }
}

#[test]
fn a_seeded_refresh_token_never_reaches_any_output() {
    use crate::harness::{
        OnLock, REFRESH_SENTINEL, StateHome, fake_agent_locking, scratch, tyr_state_env,
    };
    let runs: [(&[&str], &[Option<OnLock>]); 4] = [
        (&["auth", "status"], &[None]),
        (&["auth", "status", "--json"], &[None]),
        (
            &["auth", "logout"],
            &[None, Some(OnLock::Ok), Some(OnLock::Close)],
        ),
        (
            &["auth", "logout", "--json"],
            &[None, Some(OnLock::Ok), Some(OnLock::Close)],
        ),
    ];
    for (args, locks) in runs {
        for &lock in locks {
            let home = StateHome::new();
            home.seed_logged_in();
            let dir = scratch();
            let agent = lock.map(|lock| fake_agent_locking(&dir, 2, lock));
            let out = tyr_state_env(
                &dir.join("agent.sock"),
                home.path(),
                args,
                &[("TYR_LOG", "trace")],
            );
            let all = [out.stdout.as_slice(), out.stderr.as_slice()].concat();
            let text = String::from_utf8_lossy(&all);
            assert!(
                !text.contains(REFRESH_SENTINEL),
                "{args:?} {lock:?}: {text}"
            );
            assert!(
                !text.contains("AAAAAAAAAAAAAAAAAAAAAA"),
                "{args:?} {lock:?}: {text}"
            );
            if let Some(agent) = agent {
                agent.join().unwrap();
            }
            std::fs::remove_dir_all(dir).unwrap();
        }
    }
}

#[test]
fn a_password_given_to_unlock_reaches_no_output_even_at_trace() {
    let password = "SYNTHETIC-PASSWORD-9d3e";
    let home = StateHome::new();
    home.seed_logged_in();
    for on_unlock in [
        Some(OnUnlock::Ok),
        Some(OnUnlock::Error("wrong_password")),
        None,
    ] {
        let dir = scratch();
        let agent = on_unlock.map(|on_unlock| fake_agent_unlocking(&dir, on_unlock));
        let out = tyr_stdin(
            &dir.join("agent.sock"),
            home.path(),
            &["vault", "unlock", "--password-stdin", "--json"],
            &[("TYR_LOG", "trace")],
            format!("{password}\n").as_bytes(),
        );
        let all = [out.stdout.as_slice(), out.stderr.as_slice()].concat();
        let text = String::from_utf8_lossy(&all);
        assert!(
            !text.contains("SYNTHETIC-PASSWORD"),
            "{on_unlock:?}: {text}"
        );
        assert!(
            !text.contains("AAAAAAAAAAAAAAAAAAAAAA"),
            "{on_unlock:?}: {text}"
        );
        assert!(!text.contains("user@example.test"), "{on_unlock:?}: {text}");
        if let Some((handle, _)) = agent {
            handle.join().unwrap();
        }
        std::fs::remove_dir_all(dir).unwrap();
    }
}

mod lists {
    //! `TM-LEAK-1`, `TM-LEAK-2`, `TM-LEAK-3`, `TM-LEAK-6` for `item list` and `folder list`: the
    //! master password, the TOTP seed, the password and every cipherstring of the cache appear
    //! on neither stream, and the decrypted names and usernames appear on stdout only.

    use std::process::Output;

    use crate::auth_login::vectors::{self, Account};
    use crate::harness::{
        OnRead, StateHome, fake_agent_read, plain, scratch, tyr_stdin, vector_snapshot,
    };
    use crate::item_list::World;

    fn text(bytes: &[u8]) -> String {
        String::from_utf8_lossy(bytes).into_owned()
    }

    /// What must never appear anywhere: the cache's ciphertext and the secrets of the item.
    fn forbidden(account: &Account) -> Vec<String> {
        let mut all = vec![
            account.password.clone(),
            plain(account, "password"),
            plain(account, "totp_secret"),
            plain(account, "notes"),
            plain(account, "uri"),
        ];
        all.extend(account.item_fields.iter().map(|f| f.1.clone()));
        all.push(account.folder_cipher.clone());
        all.push(account.wrapped_item_key.clone());
        all
    }

    fn assert_clean(out: &Output, account: &Account, names_on_stdout_only: bool) {
        let (stdout, stderr) = (text(&out.stdout), text(&out.stderr));
        for secret in forbidden(account) {
            assert!(!stdout.contains(&secret), "stdout holds a secret");
            assert!(!stderr.contains(&secret), "stderr holds a secret");
        }
        if names_on_stdout_only {
            for private in [
                plain(account, "name"),
                plain(account, "username"),
                account.folder_plain.clone(),
            ] {
                assert!(
                    !stderr.contains(&private),
                    "stderr holds a private value: {stderr}"
                );
            }
        }
    }

    #[test]
    fn nothing_secret_leaves_on_success_and_names_stay_on_stdout() {
        let account = vectors::pbkdf2();
        let world = World::new(account.clone(), true);
        for log in [None, Some("trace")] {
            for args in [
                &["item", "list"][..],
                &["item", "list", "--json"],
                &["folder", "list"],
                &["folder", "list", "--json"],
                &["item", "list", "--name", "SYNTHETIC-SENTINEL-4f9a"],
                &[
                    "item",
                    "list",
                    "--folder",
                    "SYNTHETIC-SENTINEL-4f9a",
                    "--json",
                ],
            ] {
                let mut all = vec!["--no-prompt"];
                all.extend(args);
                let env: Vec<(&str, &str)> = log.map(|l| ("TYR_LOG", l)).into_iter().collect();
                let out = tyr_stdin(&world.agent.sock(), world.home.path(), &all, &env, b"");
                assert_eq!(out.status.code(), Some(0), "{args:?}");
                assert_clean(&out, &account, true);
                // A flag value is never echoed (`TM-LEAK-2`).
                assert!(!text(&out.stderr).contains("SENTINEL"), "{args:?} {log:?}");
                assert!(!text(&out.stdout).contains("SENTINEL"), "{args:?} {log:?}");
            }
        }
    }

    #[test]
    fn nothing_secret_leaves_on_the_failures() {
        let account = vectors::pbkdf2();
        // Locked, with no prompt.
        let locked = World::new(account.clone(), false);
        // Another account's cache: nothing decrypted.
        let other = World::with_snapshot(
            account.clone(),
            &vector_snapshot(&vectors::argon2id()),
            true,
        );
        for world in [&locked, &other] {
            for json in [false, true] {
                let mut args = vec!["--no-prompt", "item", "list"];
                if json {
                    args.push("--json");
                }
                let out = tyr_stdin(
                    &world.agent.sock(),
                    world.home.path(),
                    &args,
                    &[("TYR_LOG", "trace")],
                    b"",
                );
                assert_ne!(out.status.code(), Some(0));
                assert_eq!(out.stdout, [] as [u8; 0]);
                assert_clean(&out, &account, true);
                assert_clean(&out, &vectors::argon2id(), true);
            }
        }
        // A scripted agent that fails the read, with a message that must not be forwarded.
        for answer in ["locked", "internal", "too_large"] {
            let home = StateHome::new();
            home.seed_vector_account(&account);
            home.seed_snapshot(&vector_snapshot(&account));
            let dir = scratch();
            let (agent, _) = fake_agent_read(&dir, "unlocked", OnRead::Error(answer));
            let out = tyr_stdin(
                &dir.join("agent.sock"),
                home.path(),
                &["--no-prompt", "folder", "list", "--json"],
                &[("TYR_LOG", "trace")],
                b"",
            );
            assert_eq!(out.stdout, [] as [u8; 0]);
            assert_clean(&out, &account, true);
            assert!(
                !text(&out.stderr).contains("\"m\""),
                "the agent's message is forwarded"
            );
            drop(agent);
            std::fs::remove_dir_all(dir).ok();
        }
    }
}

mod items {
    //! `TM-LEAK-1`, `TM-LEAK-2`, `TM-LEAK-3`, `TM-LEAK-6`, `TM-ASSET-1` for `item get` and
    //! `item totp`: the TOTP seed is on neither stream in any mode, the password, notes, URI and
    //! code are on stdout only and only in the modes that print them, and no flag value is
    //! echoed, at `TYR_LOG=trace` too.

    use std::process::Output;

    use crate::auth_login::vectors::{self, Account};
    use crate::harness::{ITEM_A_ID, plain, tyr_stdin, vector_snapshot};
    use crate::item_list::World;

    fn text(bytes: &[u8]) -> String {
        String::from_utf8_lossy(bytes).into_owned()
    }

    /// What appears on no stream in any mode: the master password, the seed, every ciphertext.
    fn never(account: &Account) -> Vec<String> {
        let mut all = vec![account.password.clone(), plain(account, "totp_secret")];
        all.extend(account.item_fields.iter().map(|f| f.1.clone()));
        all.push(account.folder_cipher.clone());
        all.push(account.wrapped_item_key.clone());
        all
    }

    /// What may reach stdout only: decrypted values of the item.
    fn stdout_only(account: &Account) -> Vec<String> {
        vec![
            plain(account, "password"),
            plain(account, "notes"),
            plain(account, "uri"),
            plain(account, "name"),
            plain(account, "username"),
            account.folder_plain.clone(),
        ]
    }

    fn run(world: &World, args: &[&str], log: Option<&str>) -> Output {
        let mut all = vec!["--no-prompt"];
        all.extend(args);
        let env: Vec<(&str, &str)> = log.map(|l| ("TYR_LOG", l)).into_iter().collect();
        tyr_stdin(&world.agent.sock(), world.home.path(), &all, &env, b"")
    }

    #[test]
    fn on_success_values_are_on_stdout_only_and_the_seed_nowhere() {
        let account = vectors::pbkdf2();
        let world = World::new(account.clone(), true);
        for log in [None, Some("trace")] {
            for (args, printed) in [
                (vec!["item", "get", ITEM_A_ID], vec!["name", "uri", "notes"]),
                (
                    vec!["item", "get", ITEM_A_ID, "--json"],
                    vec!["password", "name", "uri", "notes"],
                ),
                (
                    vec!["item", "get", ITEM_A_ID, "--field", "password"],
                    vec!["password"],
                ),
                (
                    vec!["item", "get", ITEM_A_ID, "--field", "notes"],
                    vec!["notes"],
                ),
                (vec!["item", "totp", ITEM_A_ID], vec![]),
                (vec!["item", "totp", ITEM_A_ID, "--json"], vec![]),
            ] {
                let out = run(&world, &args, log);
                assert_eq!(out.status.code(), Some(0), "{args:?}");
                let (stdout, stderr) = (text(&out.stdout), text(&out.stderr));
                for secret in never(&account) {
                    assert!(!stdout.contains(&secret), "{args:?}: stdout holds a secret");
                    assert!(!stderr.contains(&secret), "{args:?}: stderr holds a secret");
                }
                for value in stdout_only(&account) {
                    assert!(!stderr.contains(&value), "{args:?}: stderr holds a value");
                }
                // The password is on stdout only where it is printed.
                let password = plain(&account, "password");
                assert_eq!(
                    stdout.contains(&password),
                    printed.contains(&"password"),
                    "{args:?}"
                );
                if args[1] == "totp" {
                    // The code: on stdout only.
                    assert!(stdout.contains("324550"), "{args:?}");
                    assert!(!stderr.contains("324550"), "{args:?}");
                }
            }
        }
    }

    #[test]
    fn flag_values_are_never_echoed_on_success_or_on_failure() {
        let account = vectors::pbkdf2();
        let world = World::new(account.clone(), true);
        let sentinel = "SYNTHETIC-SENTINEL-4f9a";
        let username = plain(&account, "username");
        for log in [None, Some("trace")] {
            for args in [
                vec!["item", "get", ITEM_A_ID, "--username", &username],
                vec!["item", "get", ITEM_A_ID, "--username", sentinel],
                vec!["item", "get", sentinel],
                vec!["item", "get", sentinel, "--folder", sentinel],
                vec!["item", "totp", ITEM_A_ID, "--folder", sentinel],
                vec!["item", "totp", sentinel],
                vec!["--json", "item", "get", sentinel],
            ] {
                let out = run(&world, &args, log);
                let (stdout, stderr) = (text(&out.stdout), text(&out.stderr));
                assert!(!stderr.contains(sentinel), "{args:?}: {stderr}");
                assert!(!stdout.contains(sentinel), "{args:?}");
                assert!(!stderr.contains(&username), "{args:?}: {stderr}");
                for secret in never(&account) {
                    assert!(!stderr.contains(&secret) && !stdout.contains(&secret));
                }
            }
        }
    }

    #[test]
    fn nothing_secret_leaves_on_the_failures() {
        let account = vectors::pbkdf2();
        let locked = World::new(account.clone(), false);
        let other = World::with_snapshot(
            account.clone(),
            &vector_snapshot(&vectors::argon2id()),
            true,
        );
        for world in [&locked, &other] {
            for args in [
                vec!["item", "get", ITEM_A_ID, "--json"],
                vec!["item", "get", ITEM_A_ID, "--field", "password"],
                vec!["item", "totp", ITEM_A_ID],
                vec!["--json", "item", "totp", ITEM_A_ID],
            ] {
                let out = run(world, &args, Some("trace"));
                assert_ne!(out.status.code(), Some(0), "{args:?}");
                assert_eq!(out.stdout, [] as [u8; 0]);
                let stderr = text(&out.stderr);
                for secret in never(&account)
                    .into_iter()
                    .chain(never(&vectors::argon2id()))
                    .chain(stdout_only(&account))
                    .chain(stdout_only(&vectors::argon2id()))
                {
                    assert!(!stderr.contains(&secret), "{args:?}: stderr holds a value");
                }
            }
        }
    }
}
