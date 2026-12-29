//! Protocol types, framing and socket rules shared by the `tyr` CLI and the `tyr-agent`.
//!
//! Specified in `docs/architecture/ipc-contract.md`. This crate has no async runtime: the two
//! ends drive the byte streams themselves and use the pure helpers here. Secret payloads travel
//! in zeroizing types and zeroizing line buffers (`TM-MEM-12`, `TM-SOCK-7`).

mod answer;
mod duration;
mod framing;
mod listener;
mod message;
mod profile;
mod read;
mod secret;
mod socket;
mod write;

pub use answer::{
    AccountOk, BackgroundState, BackgroundSync, ErrorBody, ErrorCode, Expect, HelloOk, LockState,
    MalformedResponse, NotificationState, Outcome, Payload, ProfileRow, ProfilesOk, Response,
    SignInOk, SignedOutOk, StatusOk, SyncFailure, SyncOk, decode_response, encode_response,
    ends_answer,
};
pub use duration::{DurationSyntaxError, parse_duration};
pub use framing::{
    Fragment, LineBuffer, LineReader, LineTooLong, MAX_LINE_BYTES, Step, extend_line,
};
pub use listener::{
    ClaimError, InheritedError, PendingSocket, check_inherited, claim_socket_path,
    ensure_socket_dir,
};
pub use message::{
    Id, InvalidRequest, PROTOCOL_VERSION, Request, RequestKind, Route, SignIn, Unlock,
    encode_request, encode_sign_in, encode_unlock, is_profile_name, parse_request, parse_route,
};
pub use profile::{DEFAULT_PROFILE, NotAProfileName, PROFILE_VARIABLE, ProfileName};
pub use read::{
    CandidatesOk, EntryTooLarge, FieldName, FolderListOk, FolderRow, ItemContent, ItemGetOk,
    ItemGetRequest, ItemListOk, ItemListRequest, ItemTotpOk, ItemTotpRequest, MAX_CHUNK_LINES, Row,
    Secrecy, Selector, Skipped, View, split_folders, split_rows,
};
pub use secret::{SecretBytes, SecretText};
pub use socket::{
    SafetyError, check_socket_dir, check_socket_file, current_uid, resolve_socket_path, socket_dir,
    socket_path_from_env,
};
pub use write::{
    CacheState, CheckOk, ClearField, EditSet, FolderCreateBody, FolderDeleteBody, FolderRenameBody,
    ItemCreateBody, ItemDeleteBody, ItemEditBody, ItemRepairBody, ItemRestoreBody, RepairOk,
    RepairResult, RepairRow, SecretField, Secrets, UriEntry, WriteBody, WriteOk, WriteRequest,
    encode_write,
};
