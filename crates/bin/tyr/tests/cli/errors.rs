//! The error contract: every `code` renders a valid `$defs/error` document that agrees with
//! `cli-examples/error-exit-*.json`, and the agent errors map as `cli-surface.md` section 8.

use serde_json::json;
use tyr_agent_client::{ConnectError, Refusal, RequestError, Unavailable};
use tyr_cli::error::from_write_error;
use tyr_cli::error::{
    Answering, CliError, ErrorCode, ItemId, from_agent_error, from_connect_error,
    from_request_error, report,
};
use tyr_ipc::ErrorCode as Code;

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
        CliError::read_only_format(),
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
        18, 19, 19, 19, 19, 19, 19, 19, 19, 20, 21, 1, 22, 22,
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
    assert_eq!(names.len(), 32);
    let all = defaults();
    for name in names {
        let expected = example(&name);
        assert_valid("error", &expected);
        let code = expected["error"]["code"].as_str().unwrap();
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
        detail: None,
        message: "SENTINEL".into(),
        refusal: None,
    });
    assert_eq!(
        (refused.code(), refused.exit_code()),
        (ErrorCode::WrongPassword, 5)
    );
    assert!(!refused.human_line().contains("SENTINEL"));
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

/// `ipc-contract.md` section 7: the identity, but for the rows it marks.
#[test]
#[allow(
    clippy::too_many_lines,
    reason = "one table, a row per code and detail"
)]
fn every_code_and_detail_of_the_agent_maps_to_one_error() {
    use Answering::{FirstSync, Request, SignIn, Sync, Unlock};
    use tyr_ipc::ErrorCode as Agent;

    for (answering, code, detail, expected) in [
        (Request, Agent::Locked, None, CliError::vault_locked()),
        (
            Unlock,
            Agent::WrongPassword,
            None,
            CliError::wrong_password(),
        ),
        (Request, Agent::InvalidRequest, None, CliError::internal()),
        (Request, Agent::NotSynced, None, CliError::not_synced()),
        (Request, Agent::NoMatch, None, CliError::no_match()),
        (
            Request,
            Agent::NoMatch,
            Some("id_not_cached"),
            CliError::no_match_unsynced(),
        ),
        (Request, Agent::FieldAbsent, None, CliError::field_absent()),
        (
            Request,
            Agent::TotpUnsupported,
            None,
            CliError::totp_unsupported(),
        ),
        (Request, Agent::TooLarge, None, CliError::internal()),
        (
            Request,
            Agent::Internal,
            Some("undecryptable"),
            CliError::undecryptable(),
        ),
        (
            Request,
            Agent::Unsupported,
            None,
            CliError::agent_version_mismatch(),
        ),
        (Unlock, Agent::Unsupported, None, CliError::unsupported()),
        (SignIn, Agent::Unsupported, None, CliError::unsupported()),
        (
            SignIn,
            Agent::Usage,
            Some("server_required"),
            CliError::server_required(),
        ),
        (
            SignIn,
            Agent::Usage,
            Some("server_invalid"),
            CliError::server_url_invalid(),
        ),
        (
            SignIn,
            Agent::Usage,
            Some("email_invalid"),
            CliError::email_invalid(),
        ),
        (
            SignIn,
            Agent::Usage,
            Some("ca_file_invalid"),
            CliError::ca_file_invalid(),
        ),
        (
            SignIn,
            Agent::Usage,
            Some("unknown"),
            CliError::usage_default(),
        ),
        (
            Unlock,
            Agent::NotLoggedIn,
            Some("account_changed"),
            CliError::account_changed(),
        ),
        (Unlock, Agent::NotLoggedIn, None, CliError::not_logged_in()),
        (
            SignIn,
            Agent::AlreadyLoggedIn,
            None,
            CliError::already_logged_in(),
        ),
        (
            SignIn,
            Agent::WrongTotpCode,
            None,
            CliError::wrong_totp_code(),
        ),
        (
            SignIn,
            Agent::UnsupportedTwoFactor,
            None,
            CliError::unsupported_two_factor(),
        ),
        (
            SignIn,
            Agent::ClientVersionRefused,
            None,
            CliError::client_version_refused(),
        ),
        (
            Sync,
            Agent::SessionExpired,
            None,
            CliError::session_expired(),
        ),
        (
            SignIn,
            Agent::ServerUnreachable,
            Some("network"),
            CliError::login_unreachable(),
        ),
        (
            SignIn,
            Agent::ServerUnreachable,
            Some("certificate"),
            CliError::certificate_rejected(),
        ),
        (
            SignIn,
            Agent::ServerUnreachable,
            Some("not_understood"),
            CliError::answer_not_understood(),
        ),
        (
            Sync,
            Agent::ServerUnreachable,
            Some("network"),
            CliError::server_unreachable(),
        ),
        (
            Sync,
            Agent::ServerUnreachable,
            Some("certificate"),
            CliError::certificate_rejected(),
        ),
        (
            FirstSync,
            Agent::ServerUnreachable,
            Some("certificate"),
            CliError::first_sync_unreachable(),
        ),
        (SignIn, Agent::RateLimited, None, CliError::rate_limited()),
        (
            Sync,
            Agent::RateLimited,
            None,
            CliError::sync_rate_limited(),
        ),
        (
            FirstSync,
            Agent::RateLimited,
            None,
            CliError::first_sync_rate_limited(),
        ),
        (Sync, Agent::SyncFailed, None, CliError::sync_failed()),
        (
            FirstSync,
            Agent::SyncFailed,
            None,
            CliError::first_sync_failed(),
        ),
        (Sync, Agent::StateBusy, None, CliError::state_busy()),
        (Request, Agent::StateUnsafe, None, CliError::state_unsafe()),
        (
            Request,
            Agent::StateUnreadable,
            None,
            CliError::state_unreadable(),
        ),
    ] {
        let error = from_agent_error(answering, code, detail);
        assert_eq!(error, expected, "{answering:?} {code:?} {detail:?}");
        assert_valid("error", &document(&error));
    }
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
fn prompt_errors_map_to_fixed_errors() {
    use tyr_cli::error::from_prompt_error;
    use tyr_prompt::PromptError;

    for (error, expected) in [
        (PromptError::Unavailable, CliError::prompt_required()),
        (PromptError::Cancelled, CliError::cancelled()),
        (PromptError::TooLong, CliError::input_too_long()),
        (PromptError::Failed, CliError::internal()),
        (PromptError::PinentryUnsafe, CliError::pinentry_unsafe()),
        (PromptError::PinentryFailed, CliError::pinentry_failed()),
    ] {
        assert_eq!(from_prompt_error(error), expected);
    }
    assert_eq!(CliError::cancelled().exit_code(), 130);
    assert_eq!(CliError::input_too_long().exit_code(), 2);
}

fn refused(code: Code, detail: Option<&str>, refusal: Refusal) -> CliError {
    from_write_error(&RequestError::Agent {
        code,
        detail: detail.map(str::to_owned),
        message: "m".to_owned(),
        refusal: Some(Box::new(refusal)),
    })
}

/// The messages of a refused write: `detail` and `synced` pick the sentence, never the code.
#[test]
fn a_refused_write_maps_to_the_sentence_of_the_write() {
    let none = Refusal::default;
    let synced = |synced| Refusal {
        synced: Some(synced),
        ..Refusal::default()
    };
    let two = || Refusal {
        candidates: [FIRST.to_owned(), SECOND.to_owned()].into(),
        ..Refusal::default()
    };
    for (error, expected) in [
        (
            refused(Code::WriteRejected, None, synced(true)),
            CliError::write_rejected_synced(),
        ),
        (
            refused(Code::WriteRejected, None, synced(false)),
            CliError::write_rejected(),
        ),
        (
            refused(Code::NoMatch, Some("folder"), none()),
            CliError::no_folder_match(),
        ),
        (
            refused(Code::NoMatch, Some("id_not_cached"), none()),
            CliError::no_match_unsynced(),
        ),
        (
            refused(Code::AmbiguousMatch, Some("folder"), two()),
            CliError::ambiguous_folders(id(FIRST), id(SECOND), vec![]),
        ),
        (
            refused(Code::AmbiguousMatch, None, two()),
            CliError::ambiguous_match(id(FIRST), id(SECOND), vec![]),
        ),
        (
            refused(Code::ServerUnreachable, Some("network"), none()),
            CliError::write_unreachable(),
        ),
        (
            refused(Code::ServerUnreachable, Some("certificate"), none()),
            CliError::certificate_rejected(),
        ),
        (
            refused(Code::RateLimited, None, none()),
            CliError::write_rate_limited(),
        ),
        (
            refused(Code::TotpUnsupported, None, none()),
            CliError::totp_unsupported_write(),
        ),
        (
            refused(Code::OutcomeUnknown, Some("signed_out"), none()),
            CliError::outcome_unknown(),
        ),
        (
            refused(Code::Usage, Some("empty"), none()),
            CliError::empty_value(),
        ),
        (
            refused(Code::FolderExists, None, none()),
            CliError::folder_exists(),
        ),
        (
            refused(Code::OrganizationItem, None, none()),
            CliError::organization_item(),
        ),
        (
            refused(Code::StateBusy, None, none()),
            CliError::state_busy(),
        ),
        (
            from_write_error(&RequestError::Unconfirmed),
            CliError::outcome_unknown(),
        ),
        (
            from_write_error(&RequestError::Closed),
            CliError::agent_unavailable(),
        ),
    ] {
        assert_eq!(error, expected);
    }
}
