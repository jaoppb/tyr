//! The error contract: every `code` renders a valid `$defs/error` document that agrees with
//! `cli-examples/error-exit-*.json`, and the agent errors map as `cli-surface.md` section 8.

use serde_json::json;
use tyr_agent_client::{ConnectError, RequestError, Unavailable};
use tyr_cli::error::{
    CliError, ErrorCode, ItemId, from_agent_code, from_connect_error, from_get_error,
    from_list_error, from_load_error, from_request_error, from_select_error, from_totp_error,
    report,
};
use tyr_vault::{GetError, ListError, LoadError, SelectError, StoreError, TotpError};
use tyr_vault_domain::ItemId as VaultItemId;

use crate::harness::{assert_error, assert_valid, example, json_of, no_socket, tyr};

const FIRST: &str = "3f1c2a54-7b0e-4c1d-9a55-0d6b1e2f3a02";
const SECOND: &str = "3f1c2a54-7b0e-4c1d-9a55-0d6b1e2f3a03";

fn id(text: &str) -> ItemId {
    ItemId::parse(text).unwrap()
}

/// The default error of each code, in the order of `ErrorCode::ALL`.
fn defaults() -> Vec<CliError> {
    vec![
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
        CliError::ambiguous_match(id(FIRST), id(SECOND), vec![]),
        CliError::prompt_required(),
        CliError::agent_unavailable(),
        CliError::agent_version_mismatch(),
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
        CliError::item_trashed(),
        CliError::item_not_trashed(),
        CliError::unsupported_encryption(),
        CliError::folder_exists(),
        CliError::write_rejected_synced(),
        CliError::outcome_unknown(),
        CliError::client_version_refused(),
        CliError::state_unsafe(),
        CliError::state_unreadable(),
    ]
}

fn document(error: &CliError) -> serde_json::Value {
    let mut stderr = Vec::new();
    let exit = report(error, true, &mut stderr);
    assert_eq!(exit, error.exit_code());
    let text = String::from_utf8(stderr).unwrap();
    assert_eq!(text.lines().count(), 1, "{text}");
    json_of(text.as_bytes())
}

#[test]
fn every_code_renders_a_valid_document_with_its_exit_code() {
    let expected = [
        1, 1, 2, 2, 3, 4, 5, 5, 5, 6, 7, 7, 8, 9, 10, 11, 12, 13, 7, 130, 14, 15, 16, 16, 17, 17,
        18, 19, 19, 19, 19, 19, 19, 19, 20, 21, 1, 22, 22,
    ];
    let all = defaults();
    assert_eq!(all.len(), ErrorCode::ALL.len());
    for ((error, code), exit) in all.iter().zip(ErrorCode::ALL).zip(expected) {
        assert_eq!(error.code(), code);
        assert_eq!(error.exit_code(), exit, "{code:?}");
        let doc = document(error);
        assert_valid("error", &doc);
        assert_eq!(doc["error"]["exit_code"], exit);
    }
}

#[test]
fn the_default_documents_equal_their_examples() {
    const NOT_EMITTED_YET: [&str; 1] = ["unsupported_encryption"];
    let files = std::fs::read_dir(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../../docs/architecture/cli-examples"),
    )
    .unwrap();
    let mut names: Vec<String> = files
        .map(|f| f.unwrap().file_name().into_string().unwrap())
        .filter(|n| n.starts_with("error-exit-"))
        .map(|n| n.trim_end_matches(".json").to_owned())
        .collect();
    names.sort();
    assert_eq!(names.len(), 31);
    let all = defaults();
    for name in names {
        let expected = example(&name);
        assert_valid("error", &expected);
        let code = expected["error"]["code"].as_str().unwrap();
        // Codes the CLI does not emit yet (`v0.3.0` design, #131, #132): the example and the
        // schema exist, the code arrives with the state lock or with the write command that
        // emits it (#136 to #139), which removes it from this list.
        if NOT_EMITTED_YET.contains(&code) {
            continue;
        }
        let rendered = all
            .iter()
            .map(document)
            .find(|d| d["error"]["code"] == code)
            .unwrap();
        if code == "usage" {
            assert_eq!(
                rendered["error"]["exit_code"],
                expected["error"]["exit_code"]
            );
        } else {
            assert_eq!(rendered, expected, "{name}");
        }
    }
}

#[test]
fn the_human_line_has_one_prefix_and_ambiguous_lists_the_ids() {
    for error in defaults() {
        let line = error.human_line();
        assert!(line.starts_with("tyr: ") && !line.contains('\n'), "{line}");
        assert!(!error.message().starts_with("tyr:"));
    }
    let ambiguous = CliError::ambiguous_match(id(FIRST), id(SECOND), vec![]);
    assert_eq!(
        ambiguous.human_line(),
        format!(
            "tyr: 2 items match: {FIRST}, {SECOND}. Narrow with --username, --folder or --uri, or run: tyr item list --name <NAME> or tyr item list --uri <URL>"
        )
    );
    assert!(!ambiguous.message().contains(FIRST));
}

#[test]
fn a_human_report_is_one_line_on_stderr() {
    let mut stderr = Vec::new();
    assert_eq!(report(&CliError::no_match(), false, &mut stderr), 8);
    assert_eq!(
        String::from_utf8(stderr).unwrap(),
        "tyr: no item matches. Run: tyr item list\n"
    );
}

#[test]
fn item_ids_are_lower_case_uuids() {
    assert!(ItemId::parse(FIRST).is_ok());
    for bad in [
        "",
        "3F1C2A54-7B0E-4C1D-9A55-0D6B1E2F3A02",
        "not-a-uuid",
        "3f1c2a547b0e4c1d9a550d6b1e2f3a02",
    ] {
        assert!(ItemId::parse(bad).is_err(), "{bad}");
    }
}

#[test]
fn connect_errors_map_as_documented() {
    let unavailable = [
        Unavailable::NoAgent,
        Unavailable::Timeout,
        Unavailable::Closed,
    ];
    for cause in unavailable {
        let error = from_connect_error(&ConnectError::Unavailable(cause));
        assert_eq!(error.code(), ErrorCode::AgentUnavailable);
        assert_eq!(error.exit_code(), 11);
    }
    let mismatch = from_connect_error(&ConnectError::VersionMismatch { agent_protocol: 9 });
    assert_eq!(
        (mismatch.code(), mismatch.exit_code()),
        (ErrorCode::AgentVersionMismatch, 12)
    );
    let protocol = from_connect_error(&ConnectError::Protocol("sentinel"));
    assert_eq!(
        (protocol.code(), protocol.exit_code()),
        (ErrorCode::Internal, 1)
    );
}

#[test]
fn request_errors_map_as_documented() {
    for unreachable in [RequestError::Timeout, RequestError::Closed] {
        let error = from_request_error(&unreachable);
        assert_eq!(
            (error.code(), error.exit_code()),
            (ErrorCode::AgentUnavailable, 11)
        );
    }
    for internal in [RequestError::Protocol("sentinel"), RequestError::Oversized] {
        let error = from_request_error(&internal);
        assert_eq!((error.code(), error.exit_code()), (ErrorCode::Internal, 1));
    }
    let refused = from_request_error(&RequestError::Agent {
        code: tyr_ipc::ErrorCode::WrongPassword,
        message: "SENTINEL".into(),
    });
    assert_eq!(
        (refused.code(), refused.exit_code()),
        (ErrorCode::WrongPassword, 5)
    );
    assert!(!refused.human_line().contains("SENTINEL"));
}

#[test]
fn agent_codes_map_as_documented() {
    use tyr_ipc::ErrorCode as Agent;
    let table = [
        (Agent::Locked, ErrorCode::VaultLocked, 4),
        (Agent::WrongPassword, ErrorCode::WrongPassword, 5),
        (Agent::Unsupported, ErrorCode::Unsupported, 1),
        (Agent::InvalidRequest, ErrorCode::Internal, 1),
        (Agent::TooLarge, ErrorCode::Internal, 1),
        (Agent::Internal, ErrorCode::Internal, 1),
    ];
    for (agent, code, exit) in table {
        let error = from_agent_code(agent);
        assert_eq!((error.code(), error.exit_code()), (code, exit), "{agent:?}");
    }
}

#[test]
fn usage_errors_from_the_real_binary_are_valid_exit_2() {
    let cases: [&[&str]; 3] = [&[], &["bogus"], &["vault", "status", "--bogus"]];
    for args in cases {
        let human = tyr(no_socket(), args);
        assert_eq!(human.status.code(), Some(2), "{args:?}");
        assert_eq!(human.stdout, [] as [u8; 0]);
        let line = String::from_utf8(human.stderr).unwrap();
        assert!(
            line.starts_with("tyr: ") && line.lines().count() == 1,
            "{line}"
        );
        for position in 0..=args.len() {
            let mut with_json = args.to_vec();
            with_json.insert(position, "--json");
            let out = tyr(no_socket(), &with_json);
            assert_error(&out, "usage");
            assert_eq!(
                json_of(out.stderr.as_slice())["error"]["exit_code"],
                json!(2)
            );
        }
    }
}

#[test]
fn the_state_errors_have_their_own_codes_with_exit_22() {
    for (error, code, name, message) in [
        (
            CliError::state_unsafe(),
            ErrorCode::StateUnsafe,
            "state_unsafe",
            "the tyr state directory or a file in it has unsafe ownership or permissions. Fix them, or remove the directory and log in again.",
        ),
        (
            CliError::state_unreadable(),
            ErrorCode::StateUnreadable,
            "state_unreadable",
            "the tyr state is unreadable. Remove the state directory and log in again.",
        ),
    ] {
        assert_eq!(error.code(), code);
        assert_eq!(error.exit_code(), 22);
        assert_eq!(error.message(), message);
        assert_eq!(error.human_line(), format!("tyr: {message}"));
        let doc = document(&error);
        assert_valid("error", &doc);
        assert_eq!(doc["error"]["code"], name);
        assert_eq!(doc["error"]["exit_code"], 22);
    }
}

#[test]
fn state_and_custody_errors_map_to_fixed_errors() {
    use tyr_cli::error::{from_custody_error, from_sign_out_error, from_state_error};
    use tyr_identity::{CustodyError, SignOutError, StateError};

    assert_eq!(
        from_state_error(StateError::Unsafe),
        CliError::state_unsafe()
    );
    assert_eq!(
        from_state_error(StateError::Unreadable),
        CliError::state_unreadable()
    );
    assert_eq!(from_state_error(StateError::Io), CliError::internal());
    assert_eq!(
        from_custody_error(CustodyError::Unavailable),
        CliError::agent_unavailable()
    );
    assert_eq!(
        from_custody_error(CustodyError::WrongPassword),
        CliError::wrong_password()
    );
    assert_eq!(
        from_custody_error(CustodyError::Unsupported),
        CliError::unsupported()
    );
    assert_eq!(
        from_custody_error(CustodyError::Failed),
        CliError::internal()
    );
    assert_eq!(
        from_sign_out_error(SignOutError::NotSignedIn),
        CliError::not_logged_in()
    );
    assert_eq!(
        from_sign_out_error(SignOutError::State(StateError::Unsafe)),
        CliError::state_unsafe()
    );
    assert_eq!(
        from_sign_out_error(SignOutError::Custody(CustodyError::Unavailable)),
        CliError::agent_unavailable()
    );
}

#[test]
fn sync_errors_map_to_fixed_errors() {
    use tyr_cli::error::{from_store_error, from_sync_error};
    use tyr_vault::{StoreError, SyncError};

    for (error, expected) in [
        (SyncError::NotSignedIn, CliError::not_logged_in()),
        (SyncError::SessionExpired, CliError::session_expired()),
        (SyncError::RateLimited, CliError::sync_rate_limited()),
        (SyncError::Unreachable, CliError::server_unreachable()),
        (SyncError::Certificate, CliError::certificate_rejected()),
        (SyncError::Failed, CliError::sync_failed()),
        (
            SyncError::State(StoreError::Unsafe),
            CliError::state_unsafe(),
        ),
        (
            SyncError::State(StoreError::Unreadable),
            CliError::state_unreadable(),
        ),
        (SyncError::State(StoreError::Io), CliError::internal()),
    ] {
        assert_eq!(from_sync_error(error), expected, "{error:?}");
    }
    assert_eq!(from_store_error(StoreError::Io), CliError::internal());
}

#[test]
fn the_sync_rate_limit_has_its_own_message_under_the_same_code() {
    let sync = CliError::sync_rate_limited();
    assert_eq!(sync.code(), ErrorCode::RateLimited);
    assert_eq!(sync.exit_code(), 7);
    assert_eq!(
        sync.message(),
        "the server is limiting requests. Wait a minute, then run: tyr vault sync"
    );
    assert_ne!(sync.message(), CliError::rate_limited().message());
    let value = document(&sync);
    assert_valid("error", &value);
    assert_eq!(value["error"]["code"], "rate_limited");
}

#[test]
fn unlock_errors_map_to_fixed_errors() {
    use tyr_cli::error::from_unlock_error;
    use tyr_identity::{CustodyError, PromptError, StateError, UnlockError};

    for (error, expected) in [
        (UnlockError::NotSignedIn, CliError::not_logged_in()),
        (
            UnlockError::State(StateError::Unsafe),
            CliError::state_unsafe(),
        ),
        (
            UnlockError::State(StateError::Unreadable),
            CliError::state_unreadable(),
        ),
        (UnlockError::State(StateError::Io), CliError::internal()),
        (
            UnlockError::Prompt(PromptError::Unavailable),
            CliError::prompt_required(),
        ),
        (
            UnlockError::Prompt(PromptError::Cancelled),
            CliError::cancelled(),
        ),
        (
            UnlockError::Prompt(PromptError::TooLong),
            CliError::input_too_long(),
        ),
        (
            UnlockError::Prompt(PromptError::Failed),
            CliError::internal(),
        ),
        (
            UnlockError::Prompt(PromptError::PinentryUnsafe),
            CliError::pinentry_unsafe(),
        ),
        (
            UnlockError::Prompt(PromptError::PinentryFailed),
            CliError::pinentry_failed(),
        ),
        (
            UnlockError::Custody(CustodyError::Unavailable),
            CliError::agent_unavailable(),
        ),
        (
            UnlockError::Custody(CustodyError::WrongPassword),
            CliError::wrong_password(),
        ),
        (
            UnlockError::Custody(CustodyError::Unsupported),
            CliError::unsupported(),
        ),
        (
            UnlockError::Custody(CustodyError::Failed),
            CliError::internal(),
        ),
    ] {
        assert_eq!(from_unlock_error(error), expected);
    }
    assert_eq!(CliError::cancelled().exit_code(), 130);
    assert_eq!(CliError::input_too_long().exit_code(), 2);
}

#[test]
fn load_errors_map_to_fixed_errors() {
    assert_eq!(
        from_load_error(LoadError::NotSynced),
        CliError::not_synced()
    );
    for (error, expected) in [
        (StoreError::Unsafe, CliError::state_unsafe()),
        (StoreError::Unreadable, CliError::state_unreadable()),
        (StoreError::Io, CliError::internal()),
    ] {
        assert_eq!(from_load_error(LoadError::Store(error)), expected);
    }
    assert_eq!(CliError::not_synced().exit_code(), 14);
}

#[test]
fn list_errors_map_to_fixed_errors() {
    for (error, expected) in [
        (ListError::Locked, CliError::vault_locked()),
        (ListError::Unavailable, CliError::agent_unavailable()),
        (ListError::Failed, CliError::internal()),
        (ListError::Undecryptable, CliError::undecryptable()),
    ] {
        assert_eq!(from_list_error(error), expected);
    }
    let undecryptable = CliError::undecryptable();
    assert_eq!(undecryptable.code(), ErrorCode::Internal);
    assert_eq!(
        undecryptable.message(),
        "the vault could not be decrypted with the key the agent holds. Run: tyr vault lock, then tyr vault unlock"
    );
}

#[test]
fn selection_errors_map_to_fixed_errors() {
    let first = VaultItemId::parse(FIRST).unwrap();
    let second = VaultItemId::parse(SECOND).unwrap();
    for (error, expected) in [
        (SelectError::Locked, CliError::vault_locked()),
        (SelectError::Unavailable, CliError::agent_unavailable()),
        (SelectError::Failed, CliError::internal()),
        (SelectError::Undecryptable, CliError::undecryptable()),
        (
            SelectError::ItemUndecryptable {
                skipped_items: 1,
                skipped_folders: 0,
            },
            CliError::item_undecryptable(),
        ),
        (
            SelectError::NoMatch {
                skipped_items: 0,
                skipped_folders: 2,
                unchecked_uris: 1,
            },
            CliError::no_match(),
        ),
        (
            SelectError::Ambiguous {
                candidates: vec![first, second],
                skipped_items: 0,
                skipped_folders: 0,
                unchecked_uris: 0,
            },
            CliError::ambiguous_match(id(FIRST), id(SECOND), vec![]),
        ),
    ] {
        assert_eq!(from_select_error(error), expected);
    }
}

#[test]
fn get_and_totp_errors_map_to_fixed_errors() {
    for (error, expected) in [
        (GetError::Locked, CliError::vault_locked()),
        (GetError::Unavailable, CliError::agent_unavailable()),
        (GetError::Failed, CliError::internal()),
        (GetError::FieldAbsent, CliError::field_absent()),
        (GetError::ItemUndecryptable, CliError::item_undecryptable()),
    ] {
        assert_eq!(from_get_error(error), expected);
    }
    for (error, expected) in [
        (TotpError::FieldAbsent, CliError::field_absent()),
        (TotpError::Locked, CliError::vault_locked()),
        (TotpError::Unavailable, CliError::agent_unavailable()),
        (TotpError::Unsupported, CliError::totp_unsupported()),
        (TotpError::Undecryptable, CliError::item_undecryptable()),
        (TotpError::Failed, CliError::internal()),
    ] {
        assert_eq!(from_totp_error(error), expected);
    }
    assert_eq!(CliError::totp_unsupported().exit_code(), 15);
    let damaged = CliError::item_undecryptable();
    assert_eq!(damaged.code(), ErrorCode::Internal);
    assert_eq!(
        damaged.message(),
        "the item could not be decrypted. Run: tyr vault sync"
    );
}
