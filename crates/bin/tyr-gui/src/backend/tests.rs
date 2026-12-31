//! Tests of what the pages are told of a failure, and of the profile the window opens.

use super::*;

#[test]
fn each_refusal_of_a_sign_in_field_names_the_field_and_says_what_is_wrong_with_it() {
    let mut sentences = Vec::new();
    for (detail, field) in [
        (Detail::ServerRequired, "server"),
        (Detail::EmailRequired, "email"),
        (Detail::ServerInvalid, "server"),
        (Detail::EmailInvalid, "email"),
        (Detail::CaFileInvalid, "CA file"),
        (Detail::TooManyProfiles, "profiles"),
    ] {
        let message = Failure::detailed(ErrorCode::Usage, detail).message();
        assert!(
            message.contains(field),
            "{detail:?} does not name the {field}"
        );
        assert!(
            !sentences.contains(&message),
            "{detail:?} repeats another sentence"
        );
        sentences.push(message);
    }
}

fn refused(answering: Answering, code: ErrorCode, detail: Option<&str>) -> Failure {
    Failure::of(
        answering,
        &RequestError::Agent {
            code,
            detail: detail.map(str::to_owned),
            message: "what the agent says, which no page shows".to_owned(),
            refusal: None,
        },
    )
}

#[test]
fn a_stamp_that_is_stale_is_an_account_that_changed_and_not_a_profile_logged_out() {
    let changed = refused(
        Answering::Unlock,
        ErrorCode::NotLoggedIn,
        Some("account_changed"),
    );
    let logged_out = refused(Answering::Unlock, ErrorCode::NotLoggedIn, None);
    assert!(changed.message().contains("changed"));
    assert!(logged_out.message().contains("not logged in"));
    assert_ne!(changed.message(), logged_out.message());
}

#[test]
fn unsupported_is_the_account_when_a_key_is_derived_and_an_old_agent_otherwise() {
    let of = |answering| refused(answering, ErrorCode::Unsupported, None).message();
    assert!(of(Answering::SignIn).contains("key derivation"));
    assert!(of(Answering::Unlock).contains("key derivation"));
    for request in [Answering::Request, Answering::Sync] {
        assert!(of(request).contains("tyr agent restart"), "{request:?}");
    }
}

#[test]
fn an_agent_upgraded_under_the_window_is_told_how_to_restart_it() {
    let message = Failure::refused(ErrorCode::AgentVersionMismatch).message();
    assert!(message.contains("tyr agent restart"));
}

#[test]
fn the_message_of_the_agent_and_a_detail_it_does_not_list_are_never_shown() {
    let failure = refused(
        Answering::Request,
        ErrorCode::Usage,
        Some("/home/example/typed"),
    );
    let message = failure.message();
    assert!(!message.contains("typed"));
    assert!(!message.contains("what the agent says"));
}

#[test]
fn an_agent_that_cannot_be_asked_is_told_without_the_text_of_the_error() {
    use tyr_agent_client::{ConnectError, Unavailable};
    let unsafe_location = tyr_ipc::SafetyError::Missing("/home/example/run".into());
    let text = "/home/example";
    let cases = [
        (
            ConnectError::Unavailable(Unavailable::UnsafeLocation(unsafe_location)),
            Unreachable::UnsafeLocation,
        ),
        (
            ConnectError::Unavailable(Unavailable::Timeout),
            Unreachable::Timeout,
        ),
        (
            ConnectError::Unavailable(Unavailable::Closed),
            Unreachable::Closed,
        ),
        (
            ConnectError::VersionMismatch { agent_protocol: 1 },
            Unreachable::OtherVersion,
        ),
        (ConnectError::Protocol("example"), Unreachable::Protocol),
    ];
    let mut sentences = Vec::new();
    for (error, why) in cases {
        let failure = Failure::from(error);
        assert_eq!(failure, Failure::Unreachable(why));
        let message = failure.message();
        assert!(!message.contains(text), "{why:?} repeats the path");
        assert!(!message.contains("the agent is unavailable"), "{why:?}");
        assert!(
            !sentences.contains(&message),
            "{why:?} repeats another sentence"
        );
        sentences.push(message);
    }
    assert_eq!(
        Failure::from(ConnectError::Unavailable(Unavailable::NoAgent)),
        Failure::NotRunning
    );
}

#[test]
fn a_code_with_no_sentence_is_told_by_its_name_on_the_wire() {
    let message = Failure::refused(ErrorCode::InvalidRequest).message();
    assert_eq!(
        message.as_ref(),
        "The agent refused the request (invalid_request)."
    );
}

#[test]
fn an_answer_that_never_came_is_not_a_refusal() {
    assert_eq!(Failure::from(RequestError::Timeout), Failure::NoAnswer);
    assert_eq!(Failure::from(RequestError::Unconfirmed), Failure::NoAnswer);
    assert_eq!(
        Failure::from(RequestError::Oversized),
        Failure::refused(ErrorCode::TooLarge)
    );
    // The agent refused nothing: the request was not sent.
    assert_eq!(
        Failure::from(RequestError::Oversized).message().as_ref(),
        "The request is too large for the agent."
    );
}
