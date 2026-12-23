//! Protocol types, framing and socket rules shared by the `tyr` CLI and the `tyr-agent`.
//!
//! Specified in `docs/architecture/ipc-contract.md`. This crate has no async runtime: the two
//! ends drive the byte streams themselves and use the pure helpers here. Secret payloads travel
//! in zeroizing types and zeroizing line buffers (`TM-MEM-12`, `TM-SOCK-7`).

mod answer;
mod duration;
mod framing;
mod message;
mod read;
mod secret;
mod socket;

pub use answer::{
    AccountOk, BackgroundState, BackgroundSync, BlobAnswer, BlobContent, BlobUri, CipherAnswer,
    DecryptOk, EncryptGroupAnswer, EncryptGroupShape, EncryptItemShape, EncryptOk, ErrorBody,
    ErrorCode, Expect, GroupAnswer, HelloOk, ItemAnswer, LockState, MalformedResponse, MatchAnswer,
    MatchUriOk, NotificationState, OpenBlobOk, Outcome, Payload, Response, SignInOk, StatusOk,
    SyncFailure, SyncOk, TotpOk, decode_response, encode_response, encrypt_answer_len,
};
pub use duration::{DurationSyntaxError, parse_duration};
pub use framing::{
    Fragment, LineBuffer, LineReader, LineTooLong, MAX_LINE_BYTES, Step, extend_line,
};
pub use message::{
    BlobItem, Decrypt, DecryptGroup, Encrypt, EncryptGroup, EncryptGroupRef, EncryptItem,
    EncryptItemRef, Id, InvalidRequest, MatchEntry, MatchGroup, MatchUri, OpenBlob,
    PROTOCOL_VERSION, Request, RequestKind, SealedBlob, SignIn, Totp, TotpSource, Unlock,
    blob_item_len, decrypt_overhead_len, encode_decrypt, encode_encrypt, encode_match_uri,
    encode_open_blob, encode_request, encode_sign_in, encode_totp, encode_unlock,
    encrypt_request_len, group_frame_len, item_len, match_group_len, match_overhead_len,
    open_blob_overhead_len, parse_request,
};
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
