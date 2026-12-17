//! Protocol types, framing and socket rules shared by the `tyr` CLI and the `tyr-agent`.
//!
//! Specified in `docs/architecture/ipc-contract.md`. This crate has no async runtime: the two
//! ends drive the byte streams themselves and use the pure helpers here. Secret payloads travel
//! in zeroizing types and zeroizing line buffers (`TM-MEM-12`, `TM-SOCK-7`).

mod answer;
mod duration;
mod framing;
mod message;
mod secret;
mod socket;

pub use answer::{
    DecryptOk, ErrorBody, ErrorCode, Expect, GroupAnswer, HelloOk, ItemAnswer, LockState,
    MalformedResponse, MatchAnswer, MatchUriOk, Outcome, Payload, Response, StatusOk, TotpOk,
    decode_response, encode_response,
};
pub use duration::{DurationSyntaxError, parse_duration};
pub use framing::{
    Fragment, LineBuffer, LineReader, LineTooLong, MAX_LINE_BYTES, Step, extend_line,
};
pub use message::{
    Decrypt, DecryptGroup, Id, InvalidRequest, KdfSpec, MatchEntry, MatchGroup, MatchUri,
    PROTOCOL_VERSION, PasswordHash, Request, RequestKind, Totp, Unlock, decrypt_overhead_len,
    encode_decrypt, encode_match_uri, encode_password_hash, encode_request, encode_totp,
    encode_unlock, group_frame_len, item_len, match_group_len, match_overhead_len, parse_request,
};
pub use secret::{SecretBytes, SecretText};
pub use socket::{
    SafetyError, check_socket_dir, check_socket_file, current_uid, resolve_socket_path, socket_dir,
    socket_path_from_env,
};
