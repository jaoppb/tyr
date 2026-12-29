//! What the supervisor answers by itself: its errors, `hello`, and every request for a profile
//! with no worker, as the one agent answers for a name it does not hold
//! (`ipc-contract.md` sections 6.1 and 11.5).

use tyr_ipc::{
    AccountOk, BackgroundState, BackgroundSync, ErrorBody, ErrorCode, HelloOk, Id, LockState,
    NotificationState, Outcome, PROTOCOL_VERSION, Payload, Response, StatusOk,
};
use tyr_state_dir::Error;

use crate::BUILD;
use crate::launcher::Settings;

pub fn hello(id: Id) -> Response {
    let hello = HelloOk {
        protocol: PROTOCOL_VERSION,
        build: BUILD.to_owned(),
        capabilities: vec!["stop".to_owned()],
    };
    Response::ok(Some(id), Payload::Hello(hello))
}

pub const fn done(id: Id) -> Response {
    Response::ok(Some(id), Payload::Empty)
}

pub fn invalid(id: Option<Id>, message: &str) -> Response {
    Response::error(id, ErrorCode::InvalidRequest, message)
}

pub fn too_long() -> Response {
    Response::error(None, ErrorCode::TooLarge, "the line is too long")
}

pub fn internal(id: Id) -> Response {
    Response::error(Some(id), ErrorCode::Internal, "the request failed")
}

pub fn not_logged_in(id: Id) -> Response {
    Response::error(Some(id), ErrorCode::NotLoggedIn, "not signed in")
}

pub fn other_build(id: Id) -> Response {
    Response::error(
        Some(id),
        ErrorCode::AgentVersionMismatch,
        "the agent was upgraded while it was running",
    )
}

/// The answer to a ninth profile, as the one agent words it.
pub fn too_many(id: Id) -> Response {
    let mut body = ErrorBody::new(ErrorCode::Usage, "a field was refused");
    body.detail = Some("too_many_profiles".to_owned());
    failed(id, body)
}

pub const fn failed(id: Id, body: ErrorBody) -> Response {
    Response {
        id: Some(id),
        outcome: Outcome::Error(body),
    }
}

pub fn state(id: Id, error: Error) -> Response {
    failed(id, state_body(error))
}

pub fn state_body(error: Error) -> ErrorBody {
    let (code, message) = match error {
        Error::Unsafe => (ErrorCode::StateUnsafe, "the state is unsafe"),
        Error::Unreadable | Error::Io | Error::Busy => {
            (ErrorCode::StateUnreadable, "the state cannot be read")
        }
    };
    ErrorBody::new(code, message)
}

/// The request types of the protocol that act on one profile, besides `lock` and `sign-in`.
const NEEDS_ACCOUNT: [&str; 15] = [
    "unlock",
    "sign-out",
    "sync",
    "item-list",
    "item-get",
    "item-totp",
    "folder-list",
    "item-create",
    "item-edit",
    "item-delete",
    "item-restore",
    "item-repair",
    "folder-create",
    "folder-rename",
    "folder-delete",
];

/// Whether `kind` is a type of the protocol that needs the state of one profile.
pub fn needs_state(kind: &str) -> bool {
    matches!(kind, "status" | "account" | "sign-in") || NEEDS_ACCOUNT.contains(&kind)
}

/// The answer for a profile that has no worker; `lock` and `sign-in` are answered elsewhere.
pub fn absent(id: Id, kind: &str, settings: &Settings) -> Response {
    let payload = match kind {
        "status" => Payload::Status(StatusOk {
            logged_in: false,
            stamp: None,
            state: LockState::Locked,
            idle_timeout_secs: settings.idle_timeout.as_secs(),
            last_sync: None,
            background_sync: BackgroundSync {
                state: BackgroundState::Off,
                last_success: None,
                last_failure: None,
            },
            notifications: NotificationState::Off,
        }),
        "account" => Payload::Account(AccountOk {
            logged_in: false,
            server: None,
            email: None,
            stamp: None,
        }),
        _ if needs_state(kind) => return not_logged_in(id),
        _ => {
            return Response::error(
                Some(id),
                ErrorCode::Unsupported,
                "this request is not implemented",
            );
        }
    };
    Response::ok(Some(id), payload)
}
