//! Client side of the agent protocol: connect, `hello`, the account requests `status`, `account`,
//! `sign-in`, `sign-out`, `unlock`, `lock` and `sync`, and the interim requests of the read and
//! write commands: `decrypt`, `totp`, `match-uri`, `open-blob` and `encrypt`.
//!
//! Safety of the socket location is checked before connecting (`TM-SOCK-9`). Every request line
//! is wiped after it was written and every answer line after it was decoded (`TM-SOCK-7`); the
//! caller owns the password and drops it (`TM-MEM-12`).

mod blocking;
mod split;

use std::future::Future;
use std::path::Path;
use std::pin::pin;
use std::time::Duration;

use thiserror::Error;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;
use tokio::net::unix::{OwnedReadHalf, OwnedWriteHalf};
use tokio::time::timeout;
use tyr_ipc::{
    BlobItem, EncryptGroupShape, EncryptItemShape, Expect, Id, LineBuffer, LineReader, LineTooLong,
    MAX_CHUNK_LINES, MAX_LINE_BYTES, Outcome, PROTOCOL_VERSION, Payload, Request, RequestKind,
    Response, SafetyError, SignIn, Step, TotpSource, blob_item_len, check_socket_dir,
    check_socket_file, decode_response, encode_decrypt, encode_encrypt, encode_match_uri,
    encode_open_blob, encode_request, encode_sign_in, encode_totp, encode_unlock,
    encrypt_answer_len, encrypt_request_len, match_group_len, match_overhead_len,
    open_blob_overhead_len, socket_dir,
};

pub use blocking::BlockingAgent;
pub use tyr_ipc::{
    AccountOk, BackgroundState, BackgroundSync, BlobAnswer, BlobContent, BlobItem as OpenBlobItem,
    BlobUri, CandidatesOk, CipherAnswer, DecryptGroup, EncryptGroupAnswer, EncryptGroupRef,
    EncryptItemRef, EncryptOk, ErrorBody, ErrorCode, FieldName, FolderRow, ItemAnswer, ItemContent,
    ItemGetOk, ItemGetRequest, ItemListRequest, ItemTotpOk, ItemTotpRequest, LockState,
    MatchAnswer as UriMatchAnswer, MatchEntry, MatchGroup, NotificationState, Row, SealedBlob,
    Secrecy, SecretBytes, SecretText, Selector as ItemSelector, SignInOk, Skipped, StatusOk,
    SyncFailure, SyncOk, TotpOk as TotpCode, View,
};

/// Time allowed to connect, and for each response of a quick request and of the interim ones
/// (`ipc-contract.md` section 8.2).
pub const TIMEOUT: Duration = Duration::from_secs(2);

/// Time allowed for a local request: `sign-out` and the checks.
pub const LOCAL_TIMEOUT: Duration = Duration::from_secs(30);

/// Time allowed for `unlock`, which runs a KDF.
pub const KDF_TIMEOUT: Duration = Duration::from_secs(60);

/// Time allowed for a request that uses the network: `sign-in` and `sync`.
pub const NETWORK_TIMEOUT: Duration = Duration::from_secs(300);

/// The agent's answer to `status`.
pub type AgentStatus = StatusOk;

/// The plain fields of a `sign-in` (`ipc-contract.md` section 6.7), as typed. They are PRIVATE:
/// `Debug` shows none.
#[derive(Clone, Default)]
pub struct SignInFields {
    /// `--server`.
    pub server: Option<String>,
    /// `--email`, or what the person typed at the prompt.
    pub email: Option<String>,
    /// `--ca-file`, made absolute.
    pub ca_file: Option<String>,
}

impl std::fmt::Debug for SignInFields {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SignInFields(..)")
    }
}

/// Why there is no usable agent.
#[derive(Debug, Error)]
pub enum Unavailable {
    /// No socket file, or nothing accepted the connection.
    #[error("no agent is listening")]
    NoAgent,
    /// The agent did not answer within the time allowed.
    #[error("the agent did not answer in time")]
    Timeout,
    /// The agent closed the connection before answering.
    #[error("the agent closed the connection")]
    Closed,
    /// The socket location failed the safety check, so the client never connected.
    #[error("{0}")]
    UnsafeLocation(SafetyError),
}

/// Why connecting to the agent failed.
#[derive(Debug, Error)]
pub enum ConnectError {
    /// There is no usable agent.
    #[error("the agent is unavailable: {0}")]
    Unavailable(#[from] Unavailable),
    /// The agent speaks another protocol version.
    #[error("the agent speaks protocol {agent_protocol}, this client speaks {PROTOCOL_VERSION}")]
    VersionMismatch {
        /// The protocol version the agent reported.
        agent_protocol: u32,
    },
    /// The agent answered something the contract does not allow here.
    #[error("unexpected answer from the agent: {0}")]
    Protocol(&'static str),
}

/// Why a request on a connected agent failed.
#[derive(Debug, Error)]
pub enum RequestError {
    /// The agent did not answer within the time allowed. The handle is unusable afterwards.
    #[error("the agent did not answer in time")]
    Timeout,
    /// The agent closed the connection.
    #[error("the agent closed the connection")]
    Closed,
    /// The agent answered something the contract does not allow here.
    #[error("unexpected answer from the agent: {0}")]
    Protocol(&'static str),
    /// The agent refused the request.
    #[error("the agent answered {code:?}: {message}")]
    Agent {
        /// The stable error code.
        code: ErrorCode,
        /// What tells the cases of one code apart.
        detail: Option<String>,
        /// The agent's message.
        message: String,
        /// What a refusal of a read says besides.
        refusal: Option<Box<Refusal>>,
    },
    /// One cipherstring cannot fit in a request line, so nothing was sent.
    #[error("a value is too large to send to the agent")]
    Oversized,
}

/// The further fields of a refused read (`ipc-contract.md` section 7).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Refusal {
    /// On `locked`: the account stamp the unlock needs.
    pub stamp: Option<Box<str>>,
    /// On `ambiguous_match`: the IDs.
    pub candidates: Box<[String]>,
    /// What was left out of the cache.
    pub skipped: Option<Skipped>,
}

impl Refusal {
    fn of(body: &mut ErrorBody) -> Option<Box<Self>> {
        let refusal = Self {
            stamp: body.stamp.take(),
            candidates: std::mem::take(&mut body.candidates),
            skipped: body.skipped.take(),
        };
        (refusal != Self::default()).then(|| Box::new(refusal))
    }
}

/// How long a request of the network class goes unanswered before the caller is told.
pub const SLOW_AFTER: Duration = Duration::from_secs(5);

/// What tells the caller that the server is slow, and after how long.
struct Notice {
    after: Duration,
    tell: Box<dyn FnOnce() + Send>,
}

/// Add a line of candidates to the ones held; whether it was the last.
fn join(held: &mut CandidatesOk, line: CandidatesOk) -> bool {
    held.candidates.extend(line.candidates);
    held.exact = line.exact;
    held.skipped = line.skipped;
    held.last = line.last;
    line.last
}

/// A connected agent: one connection, `hello` done.
pub struct Agent {
    reader: LineReader,
    read_half: OwnedReadHalf,
    writer: OwnedWriteHalf,
    next_id: i64,
    broken: bool,
    notice: Option<Notice>,
}

/// What can go wrong with one exchange, before it is given the shape of a request or connect
/// error.
enum Exchange {
    Timeout,
    Closed,
    Protocol(&'static str),
    Agent(ErrorBody),
}

impl From<Exchange> for RequestError {
    fn from(exchange: Exchange) -> Self {
        match exchange {
            Exchange::Timeout => Self::Timeout,
            Exchange::Closed => Self::Closed,
            Exchange::Protocol(reason) => Self::Protocol(reason),
            Exchange::Agent(mut body) => Self::Agent {
                refusal: Refusal::of(&mut body),
                code: body.code,
                detail: body.detail,
                message: body.message,
            },
        }
    }
}

impl From<Exchange> for ConnectError {
    fn from(exchange: Exchange) -> Self {
        match exchange {
            Exchange::Timeout => Unavailable::Timeout.into(),
            Exchange::Closed => Unavailable::Closed.into(),
            Exchange::Protocol(reason) => Self::Protocol(reason),
            Exchange::Agent(_) => Self::Protocol("the agent answered with an error"),
        }
    }
}

async fn within<T>(limit: Duration, future: impl Future<Output = T>) -> Result<T, Exchange> {
    timeout(limit, future).await.map_err(|_| Exchange::Timeout)
}

impl Agent {
    /// Connect to the agent at `socket` and negotiate the protocol version.
    ///
    /// # Errors
    ///
    /// [`ConnectError`] when the agent is unavailable, speaks another protocol version or
    /// answers something the contract does not allow.
    pub async fn connect(socket: &Path) -> Result<Self, ConnectError> {
        match check_socket_dir(socket_dir(socket)) {
            Ok(()) => {}
            Err(SafetyError::Missing(_)) => return Err(Unavailable::NoAgent.into()),
            Err(other) => return Err(Unavailable::UnsafeLocation(other).into()),
        }
        match check_socket_file(socket) {
            Ok(()) => {}
            Err(SafetyError::Missing(_)) => return Err(Unavailable::NoAgent.into()),
            Err(other) => return Err(Unavailable::UnsafeLocation(other).into()),
        }
        let stream = match timeout(TIMEOUT, UnixStream::connect(socket)).await {
            Err(_) => return Err(Unavailable::Timeout.into()),
            Ok(Err(_)) => return Err(Unavailable::NoAgent.into()),
            Ok(Ok(stream)) => stream,
        };
        let (read_half, writer) = stream.into_split();
        let mut agent = Self {
            reader: LineReader::new(),
            read_half,
            writer,
            next_id: 1,
            broken: false,
            notice: None,
        };
        let line = agent
            .encode(RequestKind::Hello {
                protocol: PROTOCOL_VERSION.into(),
            })
            .map_err(|_| ConnectError::Protocol("the request does not fit a line"))?;
        let payload = agent.exchange(line, Expect::Hello, TIMEOUT).await?;
        let Payload::Hello(hello) = payload else {
            return Err(ConnectError::Protocol("unexpected `hello` payload"));
        };
        if hello.protocol != PROTOCOL_VERSION {
            return Err(ConnectError::VersionMismatch {
                agent_protocol: hello.protocol,
            });
        }
        Ok(agent)
    }

    /// Call `tell` once, when a request of the network class is still unanswered after `after`
    /// (`ipc-contract.md` section 8.2). The request goes on.
    pub fn on_slow(&mut self, after: Duration, tell: impl FnOnce() + Send + 'static) {
        self.notice = Some(Notice {
            after,
            tell: Box::new(tell),
        });
    }

    const fn take_id(&mut self) -> Id {
        let id = Id::Int(self.next_id);
        self.next_id += 1;
        id
    }

    fn encode(&mut self, kind: RequestKind) -> Result<(Id, LineBuffer), LineTooLong> {
        let id = self.take_id();
        let line = encode_request(&Request {
            id: id.clone(),
            kind,
            profile: None,
        })?;
        Ok((id, line))
    }

    async fn read_line(&mut self) -> Result<(), Exchange> {
        loop {
            match self.reader.advance() {
                Step::Line => return Ok(()),
                Step::TooLong => return Err(Exchange::Protocol("the answer line is too long")),
                Step::NeedBytes => {
                    let count = self
                        .read_half
                        .read(self.reader.spare())
                        .await
                        .map_err(|_| Exchange::Closed)?;
                    if count == 0 {
                        return Err(Exchange::Closed);
                    }
                    self.reader.filled(count);
                }
            }
        }
    }

    /// Send one line, read the answer, check its id and decode it. Wipes both lines. Any failure
    /// but an agent error leaves the connection in an unknown state and marks the handle broken.
    async fn exchange(
        &mut self,
        (id, line): (Id, LineBuffer),
        expect: Expect,
        limit: Duration,
    ) -> Result<Payload, Exchange> {
        if self.broken {
            return Err(Exchange::Closed);
        }
        let notice = if limit == NETWORK_TIMEOUT {
            self.notice.take()
        } else {
            None
        };
        let (result, unused) = {
            let mut request = pin!(self.exchange_inner(id, line, expect, limit));
            match notice {
                None => (request.await, None),
                Some(notice) => {
                    if let Ok(result) = timeout(notice.after, &mut request).await {
                        (result, Some(notice))
                    } else {
                        (notice.tell)();
                        (request.await, None)
                    }
                }
            }
        };
        if unused.is_some() {
            self.notice = unused;
        }
        match &result {
            Err(Exchange::Agent(_)) | Ok(_) => {}
            Err(_) => self.broken = true,
        }
        result
    }

    async fn exchange_inner(
        &mut self,
        id: Id,
        line: LineBuffer,
        expect: Expect,
        limit: Duration,
    ) -> Result<Payload, Exchange> {
        self.send(line, limit).await?;
        self.receive(&id, expect, limit).await
    }

    async fn send(&mut self, line: LineBuffer, limit: Duration) -> Result<(), Exchange> {
        let sent = within(limit, self.writer.write_all(line.as_bytes())).await?;
        // The request line is wiped as soon as it was written.
        drop(line);
        sent.map_err(|_| Exchange::Closed)
    }

    /// Read one answer line of the request `id`.
    async fn receive(
        &mut self,
        id: &Id,
        expect: Expect,
        limit: Duration,
    ) -> Result<Payload, Exchange> {
        within(limit, self.read_line()).await??;
        let decoded = decode_response(self.reader.line(), expect);
        self.reader.finish_line();
        let response: Response = decoded.map_err(|_| Exchange::Protocol("malformed response"))?;
        if response.id.as_ref() != Some(id) {
            return Err(Exchange::Protocol(
                "the response id does not match the request",
            ));
        }
        match response.outcome {
            Outcome::Ok(payload) => Ok(payload),
            Outcome::Error(body) => Err(Exchange::Agent(body)),
        }
    }

    /// Send a read request and take its answer lines, each within [`LOCAL_TIMEOUT`], until
    /// `take` says that a line was the last. An error line ends the request and what was taken is
    /// for the caller to drop. More than [`MAX_CHUNK_LINES`] lines close the connection
    /// (`ipc-contract.md` section 4.1).
    async fn chunked(
        &mut self,
        kind: RequestKind,
        expect: Expect,
        mut take: impl FnMut(Payload) -> Option<bool>,
    ) -> Result<(), RequestError> {
        if self.broken {
            return Err(RequestError::Closed);
        }
        let (id, line) = self.encode(kind).map_err(|_| RequestError::Oversized)?;
        let result = self.lines(&id, line, expect, &mut take).await;
        match &result {
            Err(Exchange::Agent(_)) | Ok(()) => {}
            Err(_) => self.broken = true,
        }
        Ok(result?)
    }

    async fn lines(
        &mut self,
        id: &Id,
        line: LineBuffer,
        expect: Expect,
        take: &mut impl FnMut(Payload) -> Option<bool>,
    ) -> Result<(), Exchange> {
        self.send(line, LOCAL_TIMEOUT).await?;
        for _ in 0..MAX_CHUNK_LINES {
            let payload = self.receive(id, expect, LOCAL_TIMEOUT).await?;
            if take(payload).ok_or(Exchange::Protocol("unexpected payload"))? {
                return Ok(());
            }
        }
        Err(Exchange::Protocol("the answer has too many lines"))
    }

    /// The items `item list` prints, and what was left out.
    ///
    /// # Errors
    ///
    /// [`RequestError`].
    pub async fn item_list(
        &mut self,
        request: ItemListRequest,
    ) -> Result<(Vec<Row>, Skipped), RequestError> {
        let mut rows = Vec::new();
        let mut skipped = Skipped::default();
        self.chunked(
            RequestKind::ItemList(request),
            Expect::ItemList,
            |payload| {
                let Payload::ItemList(line) = payload else {
                    return None;
                };
                rows.extend(line.items);
                skipped = line.skipped;
                Some(line.last)
            },
        )
        .await?;
        Ok((rows, skipped))
    }

    /// The folders `folder list` prints, and how many were left out.
    ///
    /// # Errors
    ///
    /// [`RequestError`].
    pub async fn folder_list(&mut self) -> Result<(Vec<FolderRow>, u64), RequestError> {
        let mut folders = Vec::new();
        let mut skipped = 0;
        self.chunked(RequestKind::FolderList, Expect::FolderList, |payload| {
            let Payload::FolderList(line) = payload else {
                return None;
            };
            folders.extend(line.folders);
            skipped = line.skipped;
            Some(line.last)
        })
        .await?;
        Ok((folders, skipped))
    }

    /// One item, or the candidates of the picker.
    ///
    /// # Errors
    ///
    /// [`RequestError`].
    pub async fn item_get(&mut self, request: ItemGetRequest) -> Result<ItemGetOk, RequestError> {
        let mut answer: Option<ItemGetOk> = None;
        self.chunked(
            RequestKind::ItemGet(Box::new(request)),
            Expect::ItemGet,
            |payload| {
                let Payload::ItemGet(line) = payload else {
                    return None;
                };
                match (&mut answer, line) {
                    (None, ItemGetOk::Candidates(line)) => {
                        let last = line.last;
                        answer = Some(ItemGetOk::Candidates(line));
                        Some(last)
                    }
                    (None, line) => {
                        answer = Some(line);
                        Some(true)
                    }
                    (Some(ItemGetOk::Candidates(held)), ItemGetOk::Candidates(line)) => {
                        Some(join(held, line))
                    }
                    (Some(_), _) => None,
                }
            },
        )
        .await?;
        answer.ok_or(RequestError::Protocol("no answer"))
    }

    /// The current code of one item, or the candidates of the picker.
    ///
    /// # Errors
    ///
    /// [`RequestError`].
    pub async fn item_totp(
        &mut self,
        request: ItemTotpRequest,
    ) -> Result<ItemTotpOk, RequestError> {
        let mut answer: Option<ItemTotpOk> = None;
        self.chunked(
            RequestKind::ItemTotp(Box::new(request)),
            Expect::ItemTotp,
            |payload| {
                let Payload::ItemTotp(line) = payload else {
                    return None;
                };
                match (&mut answer, line) {
                    (None, ItemTotpOk::Candidates(line)) => {
                        let last = line.last;
                        answer = Some(ItemTotpOk::Candidates(line));
                        Some(last)
                    }
                    (None, line) => {
                        answer = Some(line);
                        Some(true)
                    }
                    (Some(ItemTotpOk::Candidates(held)), ItemTotpOk::Candidates(line)) => {
                        Some(join(held, line))
                    }
                    (Some(_), _) => None,
                }
            },
        )
        .await?;
        answer.ok_or(RequestError::Protocol("no answer"))
    }

    /// Ask for the state of the profile.
    ///
    /// # Errors
    ///
    /// [`RequestError`].
    pub async fn status(&mut self) -> Result<AgentStatus, RequestError> {
        let line = self
            .encode(RequestKind::Status)
            .map_err(|_| RequestError::Oversized)?;
        match self.exchange(line, Expect::Status, TIMEOUT).await? {
            Payload::Status(status) => Ok(status),
            _ => Err(RequestError::Protocol("unexpected `status` payload")),
        }
    }

    /// The account the agent keeps: what `auth status` prints.
    ///
    /// # Errors
    ///
    /// [`RequestError`].
    pub async fn account(&mut self) -> Result<AccountOk, RequestError> {
        let line = self
            .encode(RequestKind::Account)
            .map_err(|_| RequestError::Oversized)?;
        match self.exchange(line, Expect::Account, TIMEOUT).await? {
            Payload::Account(account) => Ok(account),
            _ => Err(RequestError::Protocol("unexpected `account` payload")),
        }
    }

    fn sign_in_line(
        &mut self,
        fields: &SignInFields,
        password: Option<&SecretBytes>,
        code: Option<&SecretBytes>,
    ) -> Result<(Id, LineBuffer), RequestError> {
        let copy = |secret: &SecretBytes| SecretBytes::new(secret.expose_bytes().to_vec());
        let id = self.take_id();
        let request = SignIn {
            server: fields.server.clone(),
            email: fields.email.clone(),
            ca_file: fields.ca_file.clone(),
            password: password.map(copy),
            totp_code: code.map(copy),
            check: password.is_none(),
        };
        let line = encode_sign_in(&id, &request).map_err(|_| RequestError::Oversized)?;
        Ok((id, line))
    }

    /// Ask whether a sign-in with these fields would be accepted, before any secret is asked.
    ///
    /// # Errors
    ///
    /// [`RequestError`]; a refusal arrives as [`RequestError::Agent`].
    pub async fn check_sign_in(&mut self, fields: &SignInFields) -> Result<(), RequestError> {
        let line = self.sign_in_line(fields, None, None)?;
        match self.exchange(line, Expect::Empty, LOCAL_TIMEOUT).await? {
            Payload::Empty => Ok(()),
            _ => Err(RequestError::Protocol("unexpected `sign-in` payload")),
        }
    }

    /// Sign in. The secrets are borrowed; the caller owns them and drops them.
    ///
    /// # Errors
    ///
    /// [`RequestError`].
    pub async fn sign_in(
        &mut self,
        fields: &SignInFields,
        password: &SecretBytes,
        code: Option<&SecretBytes>,
    ) -> Result<SignInOk, RequestError> {
        let line = self.sign_in_line(fields, Some(password), code)?;
        match self.exchange(line, Expect::SignIn, NETWORK_TIMEOUT).await? {
            Payload::SignIn(answer) => Ok(*answer),
            _ => Err(RequestError::Protocol("unexpected `sign-in` payload")),
        }
    }

    /// Sign out.
    ///
    /// # Errors
    ///
    /// [`RequestError`].
    pub async fn sign_out(&mut self) -> Result<(), RequestError> {
        let line = self
            .encode(RequestKind::SignOut { all: false })
            .map_err(|_| RequestError::Oversized)?;
        match self.exchange(line, Expect::Empty, LOCAL_TIMEOUT).await? {
            Payload::Empty => Ok(()),
            _ => Err(RequestError::Protocol("unexpected `sign-out` payload")),
        }
    }

    /// Sync the vault.
    ///
    /// # Errors
    ///
    /// [`RequestError`].
    pub async fn sync(&mut self) -> Result<SyncOk, RequestError> {
        let line = self
            .encode(RequestKind::Sync)
            .map_err(|_| RequestError::Oversized)?;
        match self.exchange(line, Expect::Sync, NETWORK_TIMEOUT).await? {
            Payload::Sync(sync) => Ok(sync),
            _ => Err(RequestError::Protocol("unexpected `sync` payload")),
        }
    }

    /// Unlock the agent. The password is borrowed; the caller owns it and drops it. `stamp` is
    /// the one of the `status` that made the caller ask for it.
    ///
    /// # Errors
    ///
    /// [`RequestError`]; `wrong_password` arrives as [`RequestError::Agent`].
    pub async fn unlock(
        &mut self,
        password: &SecretBytes,
        stamp: Option<&str>,
    ) -> Result<(), RequestError> {
        let id = self.take_id();
        let line = encode_unlock(&id, password, stamp).map_err(|_| RequestError::Oversized)?;
        match self
            .exchange((id, line), Expect::Empty, KDF_TIMEOUT)
            .await?
        {
            Payload::Empty => Ok(()),
            _ => Err(RequestError::Protocol("unexpected `unlock` payload")),
        }
    }

    /// Drop the keys. Succeeds also when already locked.
    ///
    /// # Errors
    ///
    /// [`RequestError`].
    pub async fn lock(&mut self) -> Result<(), RequestError> {
        let line = self
            .encode(RequestKind::Lock { all: false })
            .map_err(|_| RequestError::Oversized)?;
        match self.exchange(line, Expect::Empty, TIMEOUT).await? {
            Payload::Empty => Ok(()),
            _ => Err(RequestError::Protocol("unexpected `lock` payload")),
        }
    }

    /// The current code of an item's TOTP secret, computed by the agent from the item's TOTP
    /// cipherstring and its wrapped item key (`None`: the user key). The seed never leaves the
    /// agent.
    ///
    /// # Errors
    ///
    /// [`RequestError`]; `locked`, `unsupported`, `invalid_request` and `internal` arrive as
    /// [`RequestError::Agent`].
    pub async fn totp(
        &mut self,
        item_key: Option<&str>,
        secret: &str,
    ) -> Result<TotpCode, RequestError> {
        self.totp_of(item_key, &TotpSource::Secret(secret.to_owned()))
            .await
    }

    /// As [`Agent::totp`], with the secret inside a blob cipher.
    ///
    /// # Errors
    ///
    /// [`RequestError`].
    pub async fn totp_blob(
        &mut self,
        item_key: Option<&str>,
        blob: SealedBlob,
    ) -> Result<TotpCode, RequestError> {
        self.totp_of(item_key, &TotpSource::Blob(blob)).await
    }

    async fn totp_of(
        &mut self,
        item_key: Option<&str>,
        source: &TotpSource,
    ) -> Result<TotpCode, RequestError> {
        let id = self.take_id();
        let line = encode_totp(&id, item_key, source).map_err(|_| RequestError::Oversized)?;
        match self.exchange((id, line), Expect::Totp, TIMEOUT).await? {
            Payload::Totp(code) => Ok(code),
            _ => Err(RequestError::Protocol("unexpected `totp` payload")),
        }
    }

    /// Ask which items have a URI that matches `target`. The groups are packed into requests that
    /// each fit one line, in order, on this connection; the answers come back one per group.
    ///
    /// # Errors
    ///
    /// [`RequestError::Oversized`] before anything is sent when one group cannot fit a line;
    /// otherwise [`RequestError`]. A request-level failure of any request fails the whole call.
    pub async fn match_uri(
        &mut self,
        target: &str,
        default_match: u8,
        groups: &[MatchGroup],
    ) -> Result<Vec<UriMatchAnswer>, RequestError> {
        let overhead = match_overhead_len(&Id::Int(i64::MAX), target, default_match);
        let mut requests: Vec<std::ops::Range<usize>> = Vec::new();
        let mut start = 0;
        let mut size = overhead;
        for (index, group) in groups.iter().enumerate() {
            let len = match_group_len(group);
            let separator = usize::from(index > start);
            if size + separator + len > MAX_LINE_BYTES {
                if index == start {
                    return Err(RequestError::Oversized);
                }
                requests.push(start..index);
                start = index;
                size = overhead + len;
            } else {
                size += separator + len;
            }
        }
        requests.push(start..groups.len());
        let mut answers = Vec::with_capacity(groups.len());
        for range in requests {
            let id = self.take_id();
            let line = encode_match_uri(&id, target, default_match, &groups[range.clone()])
                .map_err(|_| RequestError::Oversized)?;
            let Payload::MatchUri(answer) =
                self.exchange((id, line), Expect::MatchUri, TIMEOUT).await?
            else {
                return Err(RequestError::Protocol("unexpected `match-uri` payload"));
            };
            if answer.groups.len() != range.len() {
                return Err(RequestError::Protocol("the answer has the wrong shape"));
            }
            answers.extend(answer.groups);
        }
        Ok(answers)
    }

    /// Open any number of blobs. They are packed into requests of at most half a line, so that
    /// an answer, which is at most a little longer than its request, fits one too; a blob larger
    /// than that goes alone. The answers come back one per item, in order; a blob that cannot fit
    /// a line even alone fails alone, without being sent.
    ///
    /// # Errors
    ///
    /// [`RequestError`]; a request-level failure of any request fails the whole call.
    pub async fn open_blobs(
        &mut self,
        items: &[BlobItem],
    ) -> Result<Vec<BlobAnswer>, RequestError> {
        let overhead = open_blob_overhead_len(&Id::Int(i64::MAX));
        let mut answers: Vec<BlobAnswer> = Vec::with_capacity(items.len());
        let mut start = 0;
        while start < items.len() {
            let mut size = overhead;
            let mut end = start;
            while let Some(item) = items.get(end) {
                let next = size + usize::from(end > start) + blob_item_len(item);
                if next > MAX_LINE_BYTES / 2 && (end > start || next > MAX_LINE_BYTES) {
                    break;
                }
                size = next;
                end += 1;
            }
            if end == start {
                answers.push(BlobAnswer::Error(ErrorBody {
                    code: ErrorCode::TooLarge,
                    detail: None,
                    message: "the blob is too large to send to the agent".to_owned(),
                    stamp: None,
                    candidates: Box::default(),
                    skipped: None,
                }));
                start += 1;
                continue;
            }
            let id = self.take_id();
            let line =
                encode_open_blob(&id, &items[start..end]).map_err(|_| RequestError::Oversized)?;
            let Payload::OpenBlob(answer) =
                self.exchange((id, line), Expect::OpenBlob, TIMEOUT).await?
            else {
                return Err(RequestError::Protocol("unexpected `open-blob` payload"));
            };
            if answer.items.len() != end - start {
                return Err(RequestError::Protocol("the answer has the wrong shape"));
            }
            answers.extend(answer.items);
            start = end;
        }
        Ok(answers)
    }

    /// Decrypt any number of groups. The batch is split into requests that each fit one line, in
    /// order, on this connection; the results come back in the shape of `groups`. A request-level
    /// failure of any request fails the whole call.
    ///
    /// # Errors
    ///
    /// [`RequestError::Oversized`] before anything is sent when one cipherstring cannot fit a
    /// line; otherwise [`RequestError`].
    pub async fn decrypt(
        &mut self,
        groups: &[DecryptGroup],
    ) -> Result<Vec<Vec<ItemAnswer>>, RequestError> {
        let plan = split::plan(groups, &Id::Int(self.next_id)).ok_or(RequestError::Oversized)?;
        let mut results: Vec<Vec<ItemAnswer>> = groups.iter().map(|_| Vec::new()).collect();
        for request in &plan {
            let id = self.take_id();
            let parts: Vec<DecryptGroup> = request
                .iter()
                .map(|part| DecryptGroup {
                    item_key: groups[part.group].item_key.clone(),
                    items: groups[part.group].items[part.items.clone()].to_vec(),
                })
                .collect();
            let line = encode_decrypt(&id, &parts).map_err(|_| RequestError::Oversized)?;
            let Payload::Decrypt(answer) =
                self.exchange((id, line), Expect::Decrypt, TIMEOUT).await?
            else {
                return Err(RequestError::Protocol("unexpected `decrypt` payload"));
            };
            if answer.groups.len() != request.len() {
                return Err(RequestError::Protocol("the answer has the wrong shape"));
            }
            for (part, group_answer) in request.iter().zip(answer.groups) {
                if group_answer.results.len() != part.items.len() {
                    return Err(RequestError::Protocol("the answer has the wrong shape"));
                }
                results[part.group].extend(group_answer.results);
            }
        }
        Ok(results)
    }

    /// Encrypt the groups in one request: the agent makes the IVs and any new item key, and the
    /// answer has the shape of `groups`. The batch is never split. Before anything is written
    /// the exact length of the request line and of the answer line are computed; when either
    /// passes the 1 MiB limit nothing is sent. The request line is wiped after it was written
    /// and the plaintext is only ever borrowed.
    ///
    /// # Errors
    ///
    /// [`RequestError::Oversized`] before anything is sent when the request or its answer would
    /// not fit a line; otherwise [`RequestError`]. `locked`, `unsupported`, `invalid_request`,
    /// `too_large` and `internal` arrive as [`RequestError::Agent`].
    pub async fn encrypt(
        &mut self,
        groups: &[EncryptGroupRef<'_>],
    ) -> Result<EncryptOk, RequestError> {
        let id = Id::Int(self.next_id);
        if encrypt_request_len(&id, groups) > MAX_LINE_BYTES {
            return Err(RequestError::Oversized);
        }
        let shapes: Vec<EncryptGroupShape> = groups
            .iter()
            .map(|group| EncryptGroupShape {
                new_item_key: group.new_item_key,
                items: group
                    .items
                    .iter()
                    .map(|item| EncryptItemShape {
                        plaintext_len: item.value.len(),
                        totp: item.totp,
                        compared: item.same_as.is_some(),
                    })
                    .collect(),
            })
            .collect();
        if encrypt_answer_len(&id, &shapes) > MAX_LINE_BYTES {
            return Err(RequestError::Oversized);
        }
        let id = self.take_id();
        let line = encode_encrypt(&id, groups).map_err(|_| RequestError::Oversized)?;
        let Payload::Encrypt(answer) = self.exchange((id, line), Expect::Encrypt, TIMEOUT).await?
        else {
            return Err(RequestError::Protocol("unexpected `encrypt` payload"));
        };
        let as_asked = answer.groups.len() == groups.len()
            && answer.groups.iter().zip(groups).all(|(answered, asked)| {
                answered.results.len() == asked.items.len()
                    && answered.item_key.is_some() == asked.new_item_key
                    && answered.results.iter().zip(&asked.items).all(
                        |(result, item)| match result {
                            CipherAnswer::Cipher(_) => item.same_as.is_none(),
                            CipherAnswer::Compared { .. } => item.same_as.is_some(),
                            CipherAnswer::Error(_) => true,
                        },
                    )
            });
        if !as_asked {
            return Err(RequestError::Protocol("the answer has the wrong shape"));
        }
        Ok(answer)
    }
}
