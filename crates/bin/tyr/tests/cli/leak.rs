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
        };
        let error = tyr_cli::error::from_agent_code(body.code);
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
        CliError::field_absent(),
        CliError::rate_limited(),
        CliError::cancelled(),
    ];
    assert_eq!(errors.len(), ErrorCode::ALL.len());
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
            let agent = lock.map(|lock| fake_agent_locking(&dir, 1, lock));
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
