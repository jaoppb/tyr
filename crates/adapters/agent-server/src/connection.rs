//! One connection: peer check, then the protocol state machine.
//!
//! Nothing from a request is logged but its type and the name of its profile: no id and no field
//! (`TM-LEAK-1`). The line of a request is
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
use tracing::Instrument;
use tyr_ipc::{
    ErrorCode, HelloOk, Id, LineReader, PROTOCOL_VERSION, Payload, Request, RequestKind, Response,
    SignIn, Step, encode_response, parse_request,
};

use crate::backend::Backend;
use crate::reads::{self, Lines};
use crate::served::Served;
use crate::state::{DEFAULT, Entry};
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

pub async fn handle<B: Backend>(stream: UnixStream, own_uid: u32, served: Arc<Served<B>>) {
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
    if let Err(error) = converse(stream, &served).await {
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

async fn converse<B: Backend>(stream: UnixStream, served: &Arc<Served<B>>) -> io::Result<()> {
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
            Ok(request) => answer(request, &mut greeted, served, &peer).await,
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
                restart_timer(used_key.as_deref());
            }
            writer.write_all(line.as_bytes()).await?;
        }
        if closes {
            return Ok(());
        }
    }
}

/// Restart the idle timer of the profile whose key a request used.
fn restart_timer<B: Backend>(used_key: Option<&Entry<B>>) {
    if let Some(entry) = used_key {
        entry.with(tyr_keyring::Keyring::confirm_decrypt);
        entry.rearm();
    }
}

/// What to do after one request: the response, whether the connection closes after it, and
/// whether the idle timer restarts.
struct Answer<B> {
    response: Response,
    /// The lines of a chunked answer after the first.
    rest: Vec<Response>,
    close: bool,
    /// The profile whose key was used.
    used_key: Option<Arc<Entry<B>>>,
}

impl<B> Answer<B> {
    const fn reply(response: Response) -> Self {
        Self {
            response,
            rest: Vec::new(),
            close: false,
            used_key: None,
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
    served: &Arc<Served<B>>,
    peer: &Peer,
) -> Answer<B> {
    let id = Some(request.id);
    let name = request.profile;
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
                used_key: None,
            }
        }
        _ if !*greeted => Answer::reply(Response::error(
            id,
            ErrorCode::InvalidRequest,
            "send `hello` first",
        )),
        // A worker serves its own profile only. The requests for every profile name none.
        ref kind if misdirected(served, kind, name.as_deref()) => {
            tracing::warn!("a request for another profile");
            Answer::reply(Response::error(
                id,
                ErrorCode::Internal,
                "the agent could not complete the request",
            ))
        }
        // A lock reads nothing and waits for nothing (`TM-MEM-14`).
        RequestKind::Lock { all: true } => {
            lock_all(served);
            Answer::reply(Response::ok(id, Payload::Empty))
        }
        RequestKind::Lock { all: false } => lock(id, served),
        RequestKind::SignOut { all: true } => {
            // The key goes first, before anything is read.
            served.drop_key();
            reply(id, usecases::sign_out_all(served.existing()).await)
        }
        RequestKind::Profiles => reply(id, usecases::profiles(served.existing()).await),
        // `stop` is the supervisor's (6.26): a worker announces no capability for it.
        RequestKind::Stop | RequestKind::Other(_) => Answer::reply(Response::error(
            id,
            ErrorCode::Unsupported,
            "this request is not implemented",
        )),
        RequestKind::SignIn(sign_in) => sign_in_answer(id, served.entry(), sign_in).await,
        kind => {
            let entry = served.entry();
            let span = entry.span();
            profile_answer(id, kind, entry, peer).instrument(span).await
        }
    }
}

/// Whether a worker was asked about a profile that is not its own. No name is `default`.
fn misdirected<B: Backend>(served: &Served<B>, kind: &RequestKind, name: Option<&str>) -> bool {
    let every = matches!(
        kind,
        RequestKind::Lock { all: true }
            | RequestKind::SignOut { all: true }
            | RequestKind::Profiles
            | RequestKind::Stop
    );
    // No name is the default profile.
    // arch-lint: allow(no-silent-result-drop)
    !every && name.unwrap_or(DEFAULT) != served.name()
}

/// `lock` of one profile: one that does not exist is `not_logged_in`, so that a typo never reports
/// `locked`.
fn lock<B: Backend>(id: Option<Id>, served: &Served<B>) -> Answer<B> {
    let Some(entry) = served.held() else {
        return reply(id, Err(usecases::not_logged_in()));
    };
    let dropped = drop_key(&entry);
    entry.rearm();
    if dropped {
        log_locked(&entry);
    }
    Answer::reply(Response::ok(id, Payload::Empty))
}

/// Drop the key, and only then write the line: a log that blocks delays no lock (`TM-MEM-14`).
fn lock_all<B: Backend>(served: &Served<B>) {
    let locked = served.existing().filter(|entry| drop_key(entry));
    served.drop_key();
    if let Some(entry) = locked {
        log_locked(&entry);
    }
}

/// Lock the key of a profile; whether it held one.
fn drop_key<B: Backend>(entry: &Entry<B>) -> bool {
    entry.with(|keyring| {
        let held = keyring.holds_key();
        keyring.lock();
        held
    })
}

fn log_locked<B>(entry: &Entry<B>) {
    entry.span().in_scope(|| tracing::info!("locked"));
}

async fn sign_in_answer<B: Backend>(
    id: Option<Id>,
    entry: Arc<Entry<B>>,
    request: Box<SignIn>,
) -> Answer<B> {
    // A task of its own, so that it ends when the CLI is gone.
    let span = entry.span();
    let signed_in =
        tokio::spawn(usecases::sign_in_request(entry, request).instrument(span.clone()));
    // A task that panicked has no answer of its own.
    // arch-lint: allow(no-error-swallowing, no-silent-result-drop)
    let outcome = signed_in.await.unwrap_or_else(|error| {
        tracing::warn!(%error, "a sign-in did not finish");
        Err(usecases::internal())
    });
    if let Err(body) = &outcome {
        span.in_scope(|| usecases::log_failed("sign-in", body.code));
    }
    reply(id, outcome)
}

/// A request that acts on one profile.
async fn profile_answer<B: Backend>(
    id: Option<Id>,
    kind: RequestKind,
    entry: Arc<Entry<B>>,
    peer: &Peer,
) -> Answer<B> {
    let used = Arc::clone(&entry);
    match kind {
        RequestKind::Status => reply(id, usecases::status(entry).await),
        RequestKind::Account => reply(id, usecases::account(entry).await),
        RequestKind::SignOut { .. } => reply(id, usecases::sign_out_request(entry).await),
        RequestKind::Sync => reply(id, usecases::sync(entry, peer).await),
        RequestKind::ItemList(request) => chunked(id, reads::item_list(entry, request).await, used),
        RequestKind::ItemGet(request) => chunked(id, reads::item_get(entry, request).await, used),
        RequestKind::ItemTotp(request) => {
            chunked(id, reads::item_totp_request(entry, request).await, used)
        }
        RequestKind::FolderList => chunked(id, reads::folder_list(entry).await, used),
        RequestKind::Unlock(unlock) => reply(id, usecases::unlock_request(entry, unlock).await),
        RequestKind::Write(request) => {
            let name = request.body.type_name();
            let (outcome, used_key) = writes::write(entry, request, peer).await;
            // The error is the answer too, below.
            // arch-lint: allow(no-error-swallowing)
            if let Err(body) = &outcome {
                tracing::warn!(request = %name, code = %body.code.as_str(), "write failed");
            }
            Answer {
                used_key: used_key.then_some(used),
                ..reply(id, outcome)
            }
        }
        // Answered before a profile is looked up.
        RequestKind::Hello { .. }
        | RequestKind::Lock { .. }
        | RequestKind::SignIn(_)
        | RequestKind::Profiles
        | RequestKind::Stop
        | RequestKind::Other(_) => reply(id, Err(usecases::internal())),
    }
}

/// The answer of a read: its lines, or one error. A line that is too large closes the connection.
fn chunked<B>(id: Option<Id>, outcome: Lines, entry: Arc<Entry<B>>) -> Answer<B> {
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
        used_key: Some(entry),
    }
}

/// The answer of a use-case request.
fn reply<B>(id: Option<Id>, outcome: Reply) -> Answer<B> {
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
