//! Tests of what the pages are told of a failure, and of the profile the window opens.

use super::*;

#[test]
fn each_refusal_of_a_sign_in_field_names_the_field_and_says_what_is_wrong_with_it() {
    let mut sentences = Vec::new();
    for (detail, field) in [
        ("server_required", "server"),
        ("email_required", "email"),
        ("server_invalid", "server"),
        ("email_invalid", "email"),
        ("ca_file_invalid", "CA file"),
        ("too_many_profiles", "profiles"),
    ] {
        let message = Failure::Refused {
            code: ErrorCode::Usage,
            detail: Some(detail.to_owned()),
        }
        .message();
        assert!(
            message.contains(field),
            "{detail} does not name the {field}"
        );
        assert!(
            !sentences.contains(&message),
            "{detail} repeats another sentence"
        );
        sentences.push(message);
    }
}

#[test]
fn the_variable_names_a_profile_or_the_default_and_a_bad_name_opens_no_account() {
    let named = |value: &str| profile_named(Some(OsStr::new(value)));
    assert_eq!(profile_named(None), Ok(None));
    assert_eq!(named(""), Ok(None));
    assert_eq!(named("work"), Ok(Some("work".to_owned())));
    assert_eq!(named("Work"), Err(NotAProfileName));
    assert_eq!(named("-work"), Err(NotAProfileName));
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
}
