//! Client side of the agent protocol: connect, `hello`, the account requests `status`, `account`,
//! `sign-in`, `sign-out`, `unlock`, `lock` and `sync`, the reads `item-list`, `item-get`,
//! `item-totp` and `folder-list`, and the writes, each a check and then the write.
//!
//! Safety of the socket location is checked before connecting (`TM-SOCK-9`). Every request line
//! is wiped after it was written and every answer line after it was decoded (`TM-SOCK-7`); the
//! caller owns the password and drops it (`TM-MEM-12`).

mod blocking;
mod ca_file;
mod refusal;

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
    Expect, Id, LineBuffer, LineReader, LineTooLong, MAX_CHUNK_LINES, Outcome, PROTOCOL_VERSION,
    Payload, ProfileName, Request, RequestKind, Response, SafetyError, SignIn, Step,
    check_socket_dir, check_socket_file, decode_response, encode_request, encode_sign_in,
    encode_unlock, encode_write, socket_dir,
};

pub use blocking::BlockingAgent;
pub use ca_file::{NotACaFilePath, ca_file_path};
pub use refusal::{Answering, Detail, Unsupported};
pub use tyr_ipc::{
    AccountOk, BackgroundState, BackgroundSync, CacheState, CandidatesOk, CheckOk, ClearField,
    EditSet, ErrorBody, ErrorCode, FieldName, FolderCreateBody, FolderDeleteBody, FolderRenameBody,
    FolderRow, ItemContent, ItemCreateBody, ItemDeleteBody, ItemEditBody, ItemGetOk,
    ItemGetRequest, ItemListRequest, ItemRepairBody, ItemRestoreBody, ItemTotpOk, ItemTotpRequest,
    LockState, NotificationState, ProfileRow, RepairOk, RepairResult, RepairRow, Row, Secrecy,
    SecretBytes, SecretField, SecretText, Secrets, Selector as ItemSelector, SignInOk, Skipped,
    StatusOk, SyncFailure, SyncOk, UriEntry, View, WriteBody, WriteOk, WriteRequest,
};

/// Time allowed to connect, and for each response of a quick request
/// (`ipc-contract.md` section 8.2).
pub const TIMEOUT: Duration = Duration::from_secs(2);

/// Time allowed for a local request: `sign-out` and the checks.
pub const LOCAL_TIMEOUT: Duration = Duration::from_secs(30);

/// Time allowed for `unlock`, which runs a KDF.
pub const KDF_TIMEOUT: Duration = Duration::from_secs(60);

/// Time allowed for a request that uses the network: `sign-in`, `sync` and every write.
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
    /// The request does not fit a line, so nothing was sent.
    #[error("a value is too large to send to the agent")]
    Oversized,
    /// A write was sent and no usable answer came.
    #[error("the write was sent and its answer did not arrive")]
    Unconfirmed,
}

impl RequestError {
    /// The detail of a refusal of the agent, when it is one the code has.
    #[must_use]
    pub fn detail(&self) -> Option<Detail> {
        match self {
            Self::Agent { code, detail, .. } => Detail::of(*code, detail.as_deref()),
            _ => None,
        }
    }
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
    /// On `write_rejected`: whether the sync that followed succeeded.
    pub synced: Option<bool>,
}

impl Refusal {
    fn of(body: &mut ErrorBody) -> Option<Box<Self>> {
        let refusal = Self {
            stamp: body.stamp.take(),
            candidates: std::mem::take(&mut body.candidates),
            skipped: body.skipped.take(),
            synced: body.synced.take(),
        };
        (refusal != Self::default()).then(|| Box::new(refusal))
    }
}

/// How long `item-repair` may take to answer: one update per item.
pub const REPAIR_TIMEOUT: Duration = Duration::from_secs(3600);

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
    /// The profile every request names; `None` for the default one.
    profile: Option<ProfileName>,
    /// The build the agent reported in `hello`.
    build: String,
    /// Whether the agent announced `stop`.
    can_stop: bool,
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
            profile: None,
            build: String::new(),
            can_stop: false,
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
        agent.can_stop = hello.capabilities.iter().any(|name| name == "stop");
        agent.build = hello.build;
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

    /// Name `profile` in every request from now on, but `profiles` and those with `all`.
    pub fn set_profile(&mut self, profile: Option<ProfileName>) {
        self.profile = profile;
    }

    const fn take_id(&mut self) -> Id {
        let id = Id::Int(self.next_id);
        self.next_id += 1;
        id
    }

    fn encode(&mut self, kind: RequestKind) -> Result<(Id, LineBuffer), LineTooLong> {
        let id = self.take_id();
        let profile = match &kind {
            RequestKind::Hello { .. }
            | RequestKind::Profiles
            | RequestKind::Stop
            | RequestKind::Lock { all: true }
            | RequestKind::SignOut { all: true } => None,
            _ => self.profile.as_ref().map(|name| name.as_str().to_owned()),
        };
        let line = encode_request(&Request {
            id: id.clone(),
            kind,
            profile,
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
        let line = encode_sign_in(
            &id,
            &request,
            self.profile.as_ref().map(ProfileName::as_str),
        )
        .map_err(|_| RequestError::Oversized)?;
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

    /// Sign every profile out: how many were.
    ///
    /// # Errors
    ///
    /// [`RequestError`].
    pub async fn sign_out_all(&mut self) -> Result<u64, RequestError> {
        let line = self
            .encode(RequestKind::SignOut { all: true })
            .map_err(|_| RequestError::Oversized)?;
        match self
            .exchange(line, Expect::SignedOut, LOCAL_TIMEOUT)
            .await?
        {
            Payload::SignedOut(answer) => Ok(answer.signed_out),
            _ => Err(RequestError::Protocol("unexpected `sign-out` payload")),
        }
    }

    /// The build version the agent reported.
    #[must_use]
    pub fn build(&self) -> &str {
        &self.build
    }

    /// Whether the agent has the `stop` request (`ipc-contract.md` section 6.26).
    #[must_use]
    pub const fn can_stop(&self) -> bool {
        self.can_stop
    }

    /// Ask the agent to exit.
    ///
    /// # Errors
    ///
    /// [`RequestError`].
    pub async fn stop(&mut self) -> Result<(), RequestError> {
        let line = self
            .encode(RequestKind::Stop)
            .map_err(|_| RequestError::Oversized)?;
        match self.exchange(line, Expect::Empty, TIMEOUT).await? {
            Payload::Empty => Ok(()),
            _ => Err(RequestError::Protocol("unexpected `stop` payload")),
        }
    }

    /// Every profile the agent knows, ordered by name.
    ///
    /// # Errors
    ///
    /// [`RequestError`].
    pub async fn profiles(&mut self) -> Result<Vec<ProfileRow>, RequestError> {
        let line = self
            .encode(RequestKind::Profiles)
            .map_err(|_| RequestError::Oversized)?;
        match self.exchange(line, Expect::Profiles, LOCAL_TIMEOUT).await? {
            Payload::Profiles(answer) if answer.last => Ok(answer.profiles),
            _ => Err(RequestError::Protocol("unexpected `profiles` payload")),
        }
    }

    /// Drop every key.
    ///
    /// # Errors
    ///
    /// [`RequestError`].
    pub async fn lock_all(&mut self) -> Result<(), RequestError> {
        let line = self
            .encode(RequestKind::Lock { all: true })
            .map_err(|_| RequestError::Oversized)?;
        match self.exchange(line, Expect::Empty, TIMEOUT).await? {
            Payload::Empty => Ok(()),
            _ => Err(RequestError::Protocol("unexpected `lock` payload")),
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
        let line = encode_unlock(
            &id,
            password,
            stamp,
            self.profile.as_ref().map(ProfileName::as_str),
        )
        .map_err(|_| RequestError::Oversized)?;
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

    /// The check of a write (`ipc-contract.md` section 6.17): what needs no secret, and the
    /// account stamp the write echoes. It changes nothing and is safe to ask again.
    ///
    /// # Errors
    ///
    /// [`RequestError`].
    pub async fn check_write(&mut self, request: &WriteRequest) -> Result<CheckOk, RequestError> {
        let id = self.take_id();
        let line = encode_write(&id, request, self.profile.as_ref().map(ProfileName::as_str))
            .map_err(|_| RequestError::Oversized)?;
        match self
            .exchange((id, line), Expect::Check, LOCAL_TIMEOUT)
            .await?
        {
            Payload::Check(check) => Ok(check),
            _ => Err(RequestError::Protocol("unexpected `check` payload")),
        }
    }

    /// The write itself. Once the request was written, an answer that does not come or cannot be
    /// read is [`RequestError::Unconfirmed`]: the change may have been made.
    ///
    /// # Errors
    ///
    /// [`RequestError`].
    pub async fn write(&mut self, request: &WriteRequest) -> Result<WriteOk, RequestError> {
        if self.broken {
            return Err(RequestError::Closed);
        }
        let id = self.take_id();
        let line = encode_write(&id, request, self.profile.as_ref().map(ProfileName::as_str))
            .map_err(|_| RequestError::Oversized)?;
        // A line that could not be written whole is not a request the agent reads.
        self.send(line, NETWORK_TIMEOUT).await.map_err(|error| {
            self.broken = true;
            RequestError::from(error)
        })?;
        let answer = {
            let notice = self.notice.take();
            let limit = match request.body {
                WriteBody::ItemRepair(_) => REPAIR_TIMEOUT,
                _ => NETWORK_TIMEOUT,
            };
            let mut answer = pin!(self.receive(&id, Expect::Write, limit));
            match notice {
                None => answer.await,
                Some(notice) => {
                    if let Ok(result) = timeout(notice.after, &mut answer).await {
                        result
                    } else {
                        (notice.tell)();
                        answer.await
                    }
                }
            }
        };
        match answer {
            Ok(Payload::Write(written)) => Ok(written),
            Err(error @ Exchange::Agent(_)) => Err(error.into()),
            Ok(_) | Err(_) => {
                self.broken = true;
                Err(RequestError::Unconfirmed)
            }
        }
    }
}
