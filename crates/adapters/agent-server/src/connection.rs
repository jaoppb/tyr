//! One connection: peer check, then the protocol state machine.
//!
//! Nothing from a request is logged: no id and no field (`TM-LEAK-1`). The line of a request is
//! wiped as soon as it is parsed, the line of an answer once it is written (`TM-SOCK-7`).

use std::io;
use std::os::fd::OwnedFd;
use std::sync::Arc;
use std::time::Duration;

use rustix::io::Errno;
use rustix::net::RecvFlags;

use tokio::io::AsyncWriteExt;
use tokio::net::UnixStream;
use tokio::net::unix::{OwnedReadHalf, OwnedWriteHalf};
use tyr_ipc::{
    ErrorCode, HelloOk, Id, LineReader, PROTOCOL_VERSION, Payload, Request, RequestKind, Response,
    Step, encode_response, parse_request,
};

use crate::backend::Backend;
use crate::reads::{self, Lines};
use crate::state::Shared;
use crate::usecases::{self, Reply};
use crate::writes;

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
    let peer = Peer::of(&stream);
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
            Ok(request) => answer(request, &mut greeted, shared, &peer).await,
        };
        let closes = outcome.close;
        let used_key = outcome.used_key;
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
                restart_timer(shared, used_key);
            }
            writer.write_all(line.as_bytes()).await?;
        }
        if closes {
            return Ok(());
        }
    }
}

/// Restart the idle timer after a request that used the key.
fn restart_timer<B: Backend>(shared: &Shared<B>, used_key: bool) {
    if used_key {
        shared.with(tyr_keyring::Keyring::confirm_decrypt);
        shared.rearm();
    }
}

/// What to do after one request: the response, whether the connection closes after it, and
/// whether the idle timer restarts.
struct Answer {
    response: Response,
    /// The lines of a chunked answer after the first.
    rest: Vec<Response>,
    close: bool,
    used_key: bool,
}

impl Answer {
    const fn reply(response: Response) -> Self {
        Self {
            response,
            rest: Vec::new(),
            close: false,
            used_key: false,
        }
    }
}

/// The other end of the connection, watched while a request waits: the CLI that gave up is told by
/// its closed socket (`ipc-contract.md` section 8.2).
pub struct Peer(Option<OwnedFd>);

/// How often a waiting request looks at its connection.
const WATCH: Duration = Duration::from_millis(50);

impl Peer {
    fn of(stream: &UnixStream) -> Self {
        // With no second descriptor the connection is not watched: its requests run.
        // arch-lint: allow(no-silent-result-drop)
        Self(rustix::io::dup(stream).ok())
    }

    /// Whether the other end closed. Nothing is consumed: a byte that waits is a next request.
    pub fn gone(&self) -> bool {
        let Some(socket) = &self.0 else {
            return false;
        };
        let mut byte = [0_u8; 1];
        let flags = RecvFlags::PEEK | RecvFlags::DONTWAIT;
        matches!(
            rustix::net::recv(socket, &mut byte, flags),
            Ok((0, _)) | Err(Errno::CONNRESET)
        )
    }

    /// Completes when the other end closed.
    pub async fn closed(&self) {
        while !self.gone() {
            tokio::time::sleep(WATCH).await;
        }
    }
}

/// Answer one request.
async fn answer<B: Backend>(
    request: Request,
    greeted: &mut bool,
    shared: &Arc<Shared<B>>,
    peer: &Peer,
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
                used_key: false,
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
        RequestKind::Sync => reply(id, usecases::sync(Arc::clone(shared), peer).await),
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
        RequestKind::Write(request) => {
            let (outcome, used_key) = writes::write(Arc::clone(shared), request, peer).await;
            Answer {
                used_key,
                ..reply(id, outcome)
            }
        }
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
        used_key: true,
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
}
