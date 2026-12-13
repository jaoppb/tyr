//! Protocol types, framing and socket rules shared by the `tyr` CLI and the `tyr-agent`.
//!
//! Specified in `docs/architecture/ipc-contract.md`. This crate has no async runtime: the two
//! ends drive the byte streams themselves and use the pure helpers here.

#![forbid(unsafe_code)]

mod framing;
mod message;
mod socket;

pub use framing::{Fragment, MAX_LINE_BYTES, extend_line};
pub use message::{
    ErrorBody, ErrorCode, HelloOk, Id, InvalidRequest, LockState, MalformedResponse, Outcome,
    PROTOCOL_VERSION, Request, RequestKind, Response, StatusOk, decode_response, encode_request,
    encode_response, parse_request,
};
pub use socket::{
    SafetyError, check_socket_dir, check_socket_file, current_uid, resolve_socket_path, socket_dir,
    socket_path_from_env,
};
