//! One connection: peer check, then the protocol state machine.
//!
//! Nothing from a request is logged: no id and no field (`TM-LEAK-1`). The line of a request is
//! wiped as soon as it is parsed, the line of an answer once it is written (`TM-SOCK-7`).

use std::io;
use std::sync::Arc;

use tokio::io::AsyncWriteExt;
use tokio::net::UnixStream;
use tokio::net::unix::{OwnedReadHalf, OwnedWriteHalf};
use tyr_ipc::{
    BlobAnswer, BlobContent, BlobUri, CipherAnswer, DecryptGroup, DecryptOk, EncryptGroupAnswer,
    EncryptOk, ErrorBody, ErrorCode, GroupAnswer, HelloOk, Id, ItemAnswer, LineReader, MatchAnswer,
    MatchUriOk, OpenBlobOk, PROTOCOL_VERSION, Payload, Request, RequestKind, Response, SealedBlob,
    SecretBytes, SecretText, Step, TotpOk, TotpSource, encode_response, parse_request,
};
use tyr_keyring::{
    BlobParts, BlobRequest, Comparison, EncryptEntry, EncryptGroup, EncryptKey, EncryptOutcome,
    Group, GroupOutcome, OpenedBlob, Plaintext, RandomFailed,
};
use tyr_keyring_domain::{BlobItemError, ItemError, Locked, TotpError};

use crate::backend::Backend;
use crate::reads::{self, Lines};
use crate::state::Shared;
use crate::usecases::{self, Reply};

/// The capabilities this agent announces in `hello`: none; protocol 2 reset the list
/// (`ipc-contract.md` section 5).
const CAPABILITIES: [&str; 0] = [];

/// TM-SOCK-3: only a peer running as the agent's own user may talk to it.
#[must_use]
pub const fn peer_allowed(peer_uid: u32, own_uid: u32) -> bool {
    peer_uid == own_uid
}

enum Read {
    Line,
    TooLong,
    Eof,
}

/// Read one bounded line into the reader. Never buffers more than the protocol limit.
async fn read_line(reader: &mut LineReader, socket: &mut OwnedReadHalf) -> io::Result<Read> {
    use tokio::io::AsyncReadExt;
    loop {
        match reader.advance() {
            Step::Line => return Ok(Read::Line),
            Step::TooLong => return Ok(Read::TooLong),
            Step::NeedBytes => {
                let count = socket.read(reader.spare()).await?;
                if count == 0 {
                    return Ok(Read::Eof);
                }
                reader.filled(count);
            }
        }
    }
}

pub async fn handle<B: Backend>(stream: UnixStream, own_uid: u32, shared: Arc<Shared<B>>) {
    match stream.peer_cred() {
        Ok(cred) if peer_allowed(cred.uid(), own_uid) => {}
        Ok(_) => {
            tracing::warn!("rejected a connection from another user");
            return;
        }
        // Closing the connection is the handling; there is no caller to report to.
        // arch-lint: allow(no-error-swallowing)
        Err(error) => {
            tracing::warn!(%error, "cannot read the peer credentials; closing");
            return;
        }
    }
    // A connection that ends badly only affects its peer; the agent keeps serving.
    // arch-lint: allow(no-error-swallowing)
    if let Err(error) = converse(stream, &shared).await {
        tracing::debug!(%error, "connection ended");
    }
}

async fn write_closing(writer: &mut OwnedWriteHalf, response: &Response) -> io::Result<()> {
    // A short error line always fits.
    // arch-lint: allow(no-silent-result-drop)
    let line =
        encode_response(response).map_err(|_| io::Error::from(io::ErrorKind::InvalidData))?;
    writer.write_all(line.as_bytes()).await
}

async fn converse<B: Backend>(stream: UnixStream, shared: &Arc<Shared<B>>) -> io::Result<()> {
    let (mut read_half, mut writer) = stream.into_split();
    let mut reader = LineReader::new();
    let mut greeted = false;
    loop {
        match read_line(&mut reader, &mut read_half).await? {
            Read::Eof => return Ok(()),
            Read::TooLong => {
                let response = Response::error(None, ErrorCode::TooLarge, "the line is too long");
                return write_closing(&mut writer, &response).await;
            }
            Read::Line => {}
        }
        let parsed = parse_request(reader.line());
        // The request owns what it needs now; the raw line goes at once.
        reader.finish_line();
        let outcome = match parsed {
            Err(invalid) => Answer::reply(Response::error(
                invalid.id,
                ErrorCode::InvalidRequest,
                invalid.message,
            )),
            Ok(request) => answer(request, &mut greeted, shared).await,
        };
        let closes = outcome.close;
        let confirm = outcome.confirm;
        let mut responses = std::iter::once(outcome.response)
            .chain(outcome.rest)
            .peekable();
        // One line is encoded, written and wiped before the next: the socket paces them.
        while let Some(response) = responses.next() {
            let Ok(line) = encode_response(&response) else {
                let too_large = Response::error(
                    response.id.clone(),
                    ErrorCode::TooLarge,
                    "the answer is too large",
                );
                write_closing(&mut writer, &too_large).await?;
                return Ok(());
            };
            // The timer restarts once the final line fits.
            if responses.peek().is_none() {
                restart_timer(shared, confirm);
            }
            writer.write_all(line.as_bytes()).await?;
        }
        if closes {
            return Ok(());
        }
    }
}

/// Restart the idle timer after a request that used the key.
fn restart_timer<B: Backend>(shared: &Shared<B>, confirm: Confirm) {
    match confirm {
        Confirm::No => {}
        Confirm::Decrypt => {
            shared.with(tyr_keyring::Keyring::confirm_decrypt);
            shared.rearm();
        }
        Confirm::Totp => {
            shared.with(tyr_keyring::Keyring::confirm_totp);
            shared.rearm();
        }
        Confirm::OpenBlob => {
            shared.with(tyr_keyring::Keyring::confirm_open_blobs);
            shared.rearm();
        }
        Confirm::MatchUri => {
            shared.with(tyr_keyring::Keyring::confirm_match_uri);
            shared.rearm();
        }
        Confirm::Encrypt => {
            shared.with(tyr_keyring::Keyring::confirm_encrypt);
            shared.rearm();
        }
    }
}

/// Whether, and by which use case, the idle timer restarts once the response was encoded within
/// the limit.
#[derive(Clone, Copy)]
enum Confirm {
    No,
    Decrypt,
    Totp,
    MatchUri,
    OpenBlob,
    Encrypt,
}

/// What to do after one request: the response, whether the connection closes after it, and
/// whether the idle timer restarts.
struct Answer {
    response: Response,
    /// The lines of a chunked answer after the first.
    rest: Vec<Response>,
    close: bool,
    confirm: Confirm,
}

impl Answer {
    const fn reply(response: Response) -> Self {
        Self {
            response,
            rest: Vec::new(),
            close: false,
            confirm: Confirm::No,
        }
    }
}

const fn item_code(error: ItemError) -> ErrorCode {
    match error {
        ItemError::UnsupportedType | ItemError::UnknownType => ErrorCode::Unsupported,
        ItemError::Malformed
        | ItemError::MacMismatch
        | ItemError::InvalidPadding
        | ItemError::InvalidKeyLength => ErrorCode::InvalidRequest,
    }
}

fn item_body(error: ItemError, prefix: &str) -> ErrorBody {
    ErrorBody {
        code: item_code(error),
        message: format!("{prefix}{error}"),
        detail: None,
        stamp: None,
        candidates: Box::default(),
        skipped: None,
    }
}

fn answer_item(result: Result<Plaintext, ItemError>, decrypted: &mut bool) -> ItemAnswer {
    match result {
        Ok(plain) => {
            *decrypted = true;
            ItemAnswer::Value(SecretBytes::new(plain.expose_bytes().to_vec()))
        }
        Err(error) => ItemAnswer::Error(item_body(error, "")),
    }
}

fn do_decrypt(id: Option<Id>, groups: &[DecryptGroup], shared: &Shared<impl Backend>) -> Answer {
    let refs: Vec<Group<'_>> = groups
        .iter()
        .map(|group| Group {
            item_key: group.item_key.as_deref(),
            items: group.items.iter().map(String::as_str).collect(),
        })
        .collect();
    let outcomes = match shared.with(|keyring| keyring.decrypt(&refs)) {
        Ok(outcomes) => outcomes,
        Err(Locked) => {
            return Answer::reply(Response::error(
                id,
                ErrorCode::Locked,
                "the agent is locked",
            ));
        }
    };
    let mut decrypted = false;
    let answers = outcomes
        .into_iter()
        .zip(groups)
        .map(|(outcome, group)| GroupAnswer {
            results: match outcome {
                GroupOutcome::Items(results) => results
                    .into_iter()
                    .map(|result| answer_item(result, &mut decrypted))
                    .collect(),
                GroupOutcome::ItemKeyFailed(error) => group
                    .items
                    .iter()
                    .map(|_| ItemAnswer::Error(item_body(error, "item key: ")))
                    .collect(),
            },
        })
        .collect();
    Answer {
        response: Response::ok(id, Payload::Decrypt(DecryptOk { groups: answers })),
        rest: Vec::new(),
        close: false,
        confirm: if decrypted {
            Confirm::Decrypt
        } else {
            Confirm::No
        },
    }
}

const fn blob_code(error: BlobItemError) -> ErrorCode {
    match error {
        BlobItemError::ItemKey(error) | BlobItemError::WrappedKey(error) => item_code(error),
        BlobItemError::Unsupported => ErrorCode::Unsupported,
        BlobItemError::Malformed | BlobItemError::Rejected => ErrorCode::InvalidRequest,
    }
}

const fn blob_parts(blob: &SealedBlob) -> BlobParts<'_> {
    BlobParts {
        wrapped_cek: blob.wrapped_cek.as_str(),
        envelope: blob.envelope.as_str(),
    }
}

/// The bytes move into the wire type; nothing is copied.
fn blob_content(opened: OpenedBlob) -> BlobContent {
    let bytes = SecretBytes::from_zeroizing;
    BlobContent {
        name: bytes(opened.name),
        username: opened.username.map(bytes),
        has_password: opened.has_password,
        has_totp: opened.has_totp,
        password: opened.password.map(bytes),
        uris: opened.uris.map(|uris| {
            uris.into_iter()
                .map(|uri| BlobUri {
                    uri: bytes(uri.uri),
                    rule: uri.rule,
                })
                .collect()
        }),
        notes: opened.notes.map(bytes),
    }
}

/// Nothing of the request or of the answer is logged (`TM-LEAK-1`).
fn do_open_blob(
    id: Option<Id>,
    request: &tyr_ipc::OpenBlob,
    shared: &Shared<impl Backend>,
) -> Answer {
    let wanted: Vec<BlobRequest<'_>> = request
        .items
        .iter()
        .map(|item| BlobRequest {
            item_key: item.item_key.as_deref(),
            parts: blob_parts(&item.blob),
            password: item.password,
            uris: item.uris,
            notes: item.notes,
        })
        .collect();
    let Ok(opened) = shared.with(|keyring| keyring.open_blobs(&wanted)) else {
        return Answer::reply(Response::error(
            id,
            ErrorCode::Locked,
            "the agent is locked",
        ));
    };
    let confirm = if opened.opened > 0 {
        Confirm::OpenBlob
    } else {
        Confirm::No
    };
    let items = opened
        .outcomes
        .into_iter()
        .map(|outcome| match outcome {
            Ok(opened) => BlobAnswer::Content(Box::new(blob_content(opened))),
            Err(error) => BlobAnswer::Error(ErrorBody {
                code: blob_code(error),
                message: error.to_string(),
                detail: None,
                stamp: None,
                candidates: Box::default(),
                skipped: None,
            }),
        })
        .collect();
    Answer {
        response: Response::ok(id, Payload::OpenBlob(OpenBlobOk { items })),
        rest: Vec::new(),
        close: false,
        confirm,
    }
}

const fn totp_code(error: TotpError) -> ErrorCode {
    match error {
        TotpError::Secret(error) | TotpError::ItemKey(error) => item_code(error),
        TotpError::Blob(error) => blob_code(error),
        TotpError::Absent => ErrorCode::InvalidRequest,
        TotpError::Unsupported => ErrorCode::Unsupported,
        TotpError::Internal => ErrorCode::Internal,
    }
}

fn do_totp(id: Option<Id>, totp: &tyr_ipc::Totp, shared: &Shared<impl Backend>) -> Answer {
    let item_key = totp.item_key.as_deref();
    let computed = shared.with(|keyring| match &totp.source {
        TotpSource::Secret(secret) => keyring.totp(item_key, secret),
        TotpSource::Blob(blob) => keyring.totp_blob(item_key, blob_parts(blob)),
    });
    match computed {
        Err(Locked) => Answer::reply(Response::error(
            id,
            ErrorCode::Locked,
            "the agent is locked",
        )),
        Ok(Err(error)) => Answer::reply(Response::error(id, totp_code(error), &error.to_string())),
        Ok(Ok(computed)) => Answer {
            rest: Vec::new(),
            response: Response::ok(
                id,
                Payload::Totp(TotpOk {
                    code: SecretText::new(computed.code.expose_str().to_owned()),
                    period: computed.period,
                    remaining_secs: computed.remaining_secs,
                }),
            ),
            close: false,
            confirm: Confirm::Totp,
        },
    }
}

fn do_match_uri(
    id: Option<Id>,
    request: &tyr_ipc::MatchUri,
    shared: &Shared<impl Backend>,
) -> Answer {
    let groups: Vec<tyr_keyring::UriGroup<'_>> = request
        .groups
        .iter()
        .map(|group| tyr_keyring::UriGroup {
            item_key: group.item_key.as_deref(),
            uris: group
                .uris
                .iter()
                .map(|entry| tyr_keyring::UriEntry {
                    uri: &entry.uri,
                    rule: entry.rule,
                })
                .collect(),
            blob: group.blob.as_ref().map(blob_parts),
        })
        .collect();
    let outcome =
        shared.with(|keyring| keyring.match_uri(&request.target, request.default_match, &groups));
    match outcome {
        Err(Locked) => Answer::reply(Response::error(
            id,
            ErrorCode::Locked,
            "the agent is locked",
        )),
        Ok(found) => Answer {
            confirm: if found.decrypted > 0 {
                Confirm::MatchUri
            } else {
                Confirm::No
            },
            rest: Vec::new(),
            response: Response::ok(
                id,
                Payload::MatchUri(MatchUriOk {
                    groups: found
                        .outcomes
                        .iter()
                        .map(|outcome| {
                            // A count that does not fit a `u64` cannot happen; the largest is the
                            // safe answer.
                            // arch-lint: allow(no-silent-result-drop)
                            let unchecked = u64::try_from(outcome.unchecked).unwrap_or(u64::MAX);
                            MatchAnswer {
                                matched: outcome.matched,
                                unchecked,
                            }
                        })
                        .collect(),
                }),
            ),
            close: false,
        },
    }
}

fn encrypt_answer(outcome: EncryptOutcome, items: usize) -> EncryptGroupAnswer {
    match outcome {
        EncryptOutcome::ItemKeyFailed(error) => EncryptGroupAnswer {
            item_key: None,
            results: (0..items)
                .map(|_| CipherAnswer::Error(item_body(error, "item key: ")))
                .collect(),
        },
        EncryptOutcome::Encrypted {
            item_key,
            results,
            same,
        } => EncryptGroupAnswer {
            item_key: item_key.map(|wrapped| wrapped.to_wire()),
            results: results
                .into_iter()
                .zip(same)
                .map(|(result, same)| match result {
                    Ok(cipher) => {
                        let cipher = cipher.to_wire();
                        same.map_or_else(
                            || CipherAnswer::Cipher(cipher.clone()),
                            |same| CipherAnswer::Compared {
                                cipher: cipher.clone(),
                                same,
                            },
                        )
                    }
                    Err(error) => CipherAnswer::Error(ErrorBody {
                        code: ErrorCode::Unsupported,
                        message: error.to_string(),
                        detail: None,
                        stamp: None,
                        candidates: Box::default(),
                        skipped: None,
                    }),
                })
                .collect(),
        },
    }
}

/// Nothing of the request or of the answer is logged (`TM-LEAK-1`); the decoded plaintext is
/// wiped when `request` drops, after the answer was made (`TM-MEM-12`).
fn do_encrypt(id: Option<Id>, request: &tyr_ipc::Encrypt, shared: &Shared<impl Backend>) -> Answer {
    // Every `same_as` is read first: one that is not a type 2 cipherstring fails the request.
    let mut compared = Vec::new();
    for item in request.groups.iter().flat_map(|group| &group.items) {
        compared.push(match item.same_as.as_deref().map(Comparison::parse) {
            None => None,
            Some(Some(comparison)) => Some(comparison),
            Some(None) => {
                return Answer::reply(Response::error(
                    id,
                    ErrorCode::InvalidRequest,
                    "`same_as` is not a type 2 cipherstring",
                ));
            }
        });
    }
    let mut compared = compared.iter();
    let groups: Vec<EncryptGroup<'_>> = request
        .groups
        .iter()
        .map(|group| EncryptGroup {
            key: if group.new_item_key {
                EncryptKey::New
            } else {
                group
                    .item_key
                    .as_deref()
                    .map_or(EncryptKey::User, EncryptKey::Item)
            },
            entries: group
                .items
                .iter()
                .map(|item| EncryptEntry {
                    value: item.value.expose_bytes(),
                    totp: item.totp,
                    same_as: compared.next().and_then(Option::as_ref),
                })
                .collect(),
        })
        .collect();
    let encrypted = match shared.with(|keyring| keyring.encrypt(&groups)) {
        Ok(Ok(encrypted)) => encrypted,
        Ok(Err(RandomFailed)) => {
            return Answer::reply(Response::error(
                id,
                ErrorCode::Internal,
                "the random source failed",
            ));
        }
        Err(Locked) => {
            return Answer::reply(Response::error(
                id,
                ErrorCode::Locked,
                "the agent is locked",
            ));
        }
    };
    let confirm = if encrypted.encrypted > 0 {
        Confirm::Encrypt
    } else {
        Confirm::No
    };
    let answers = encrypted
        .outcomes
        .into_iter()
        .zip(&request.groups)
        .map(|(outcome, group)| encrypt_answer(outcome, group.items.len()))
        .collect();
    Answer {
        response: Response::ok(id, Payload::Encrypt(EncryptOk { groups: answers })),
        rest: Vec::new(),
        close: false,
        confirm,
    }
}

/// Answer one request.
async fn answer<B: Backend>(
    request: Request,
    greeted: &mut bool,
    shared: &Arc<Shared<B>>,
) -> Answer {
    let id = Some(request.id);
    match request.kind {
        RequestKind::Hello { protocol } => {
            let hello = HelloOk {
                protocol: PROTOCOL_VERSION,
                build: env!("CARGO_PKG_VERSION").to_owned(),
                capabilities: CAPABILITIES.iter().map(|name| (*name).to_owned()).collect(),
            };
            let matches = protocol == i64::from(PROTOCOL_VERSION);
            *greeted = matches;
            Answer {
                response: Response::ok(id, Payload::Hello(hello)),
                rest: Vec::new(),
                close: !matches,
                confirm: Confirm::No,
            }
        }
        _ if !*greeted => Answer::reply(Response::error(
            id,
            ErrorCode::InvalidRequest,
            "send `hello` first",
        )),
        kind if !served(request.profile.as_deref(), &kind) => Answer::reply(Response::error(
            id,
            ErrorCode::Unsupported,
            "this agent serves the default profile only",
        )),
        RequestKind::Status => reply(id, usecases::status(Arc::clone(shared)).await),
        RequestKind::Account => reply(id, usecases::account(Arc::clone(shared)).await),
        RequestKind::SignIn(request) => reply(
            id,
            usecases::sign_in_request(Arc::clone(shared), request).await,
        ),
        RequestKind::SignOut { .. } => {
            reply(id, usecases::sign_out_request(Arc::clone(shared)).await)
        }
        RequestKind::Sync => reply(id, usecases::sync(Arc::clone(shared)).await),
        RequestKind::ItemList(request) => {
            chunked(id, reads::item_list(Arc::clone(shared), request).await)
        }
        RequestKind::ItemGet(request) => {
            chunked(id, reads::item_get(Arc::clone(shared), request).await)
        }
        RequestKind::ItemTotp(request) => chunked(
            id,
            reads::item_totp_request(Arc::clone(shared), request).await,
        ),
        RequestKind::FolderList => chunked(id, reads::folder_list(Arc::clone(shared)).await),
        RequestKind::Unlock(unlock) => reply(
            id,
            usecases::unlock_request(Arc::clone(shared), unlock).await,
        ),
        RequestKind::Lock { .. } => {
            shared.with(tyr_keyring::Keyring::lock);
            shared.rearm();
            Answer::reply(Response::ok(id, Payload::Empty))
        }
        RequestKind::Decrypt(decrypt) => do_decrypt(id, &decrypt.groups, shared),
        RequestKind::Totp(totp) => do_totp(id, &totp, shared),
        RequestKind::MatchUri(request) => do_match_uri(id, &request, shared),
        RequestKind::OpenBlob(request) => do_open_blob(id, &request, shared),
        RequestKind::Encrypt(request) => do_encrypt(id, &request, shared),
        RequestKind::Other(_) => Answer::reply(Response::error(
            id,
            ErrorCode::Unsupported,
            "this request is not implemented",
        )),
    }
}

/// Whether the agent serves this request: the default profile only, and no `all`
/// (`ipc-contract.md` section 6.1, delivery).
fn served(profile: Option<&str>, kind: &RequestKind) -> bool {
    profile.is_none_or(|name| name == "default")
        && !matches!(
            kind,
            RequestKind::Lock { all: true } | RequestKind::SignOut { all: true }
        )
}

/// The answer of a read: its lines, or one error. A line that is too large closes the connection.
fn chunked(id: Option<Id>, outcome: Lines) -> Answer {
    let lines = match outcome {
        Ok(lines) => lines,
        Err(body) => {
            let close = body.code == ErrorCode::TooLarge;
            return Answer {
                close,
                ..reply(id, Err(body))
            };
        }
    };
    let mut responses = lines
        .into_iter()
        .map(|payload| Response::ok(id.clone(), payload));
    let Some(response) = responses.next() else {
        return reply(id, Err(usecases::internal()));
    };
    Answer {
        response,
        rest: responses.collect(),
        close: false,
        confirm: Confirm::Decrypt,
    }
}

/// The answer of a use-case request.
fn reply(id: Option<Id>, outcome: Reply) -> Answer {
    Answer::reply(match outcome {
        Ok(payload) => Response::ok(id, payload),
        Err(body) => {
            tracing::debug!(code = ?body.code, "request refused");
            Response {
                id,
                outcome: tyr_ipc::Outcome::Error(body),
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_agents_own_uid_is_allowed() {
        assert!(peer_allowed(1000, 1000));
        assert!(!peer_allowed(0, 1000));
        assert!(!peer_allowed(1001, 1000));
    }

    #[test]
    fn item_errors_map_to_the_codes_of_the_contract() {
        assert_eq!(item_code(ItemError::Malformed), ErrorCode::InvalidRequest);
        assert_eq!(
            item_code(ItemError::UnsupportedType),
            ErrorCode::Unsupported
        );
        assert_eq!(item_code(ItemError::UnknownType), ErrorCode::Unsupported);
        assert_eq!(item_code(ItemError::MacMismatch), ErrorCode::InvalidRequest);
        assert_eq!(
            item_code(ItemError::InvalidPadding),
            ErrorCode::InvalidRequest
        );
        assert_eq!(
            item_code(ItemError::InvalidKeyLength),
            ErrorCode::InvalidRequest
        );
    }

    #[test]
    fn totp_errors_map_to_the_codes_of_the_contract() {
        assert_eq!(
            totp_code(TotpError::Secret(ItemError::Malformed)),
            ErrorCode::InvalidRequest
        );
        assert_eq!(
            totp_code(TotpError::Secret(ItemError::UnknownType)),
            ErrorCode::Unsupported
        );
        assert_eq!(
            totp_code(TotpError::ItemKey(ItemError::MacMismatch)),
            ErrorCode::InvalidRequest
        );
        assert_eq!(totp_code(TotpError::Unsupported), ErrorCode::Unsupported);
        assert_eq!(totp_code(TotpError::Internal), ErrorCode::Internal);
    }
}
