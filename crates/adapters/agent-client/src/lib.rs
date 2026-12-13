//! Client side of the agent protocol: connect, `hello`, `status`.
//!
//! Safety of the socket location is checked before connecting (`TM-SOCK-9`).

use std::io;
use std::path::Path;
use std::time::Duration;

use thiserror::Error;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;
use tokio::net::unix::{OwnedReadHalf, OwnedWriteHalf};
use tokio::time::timeout;
use tyr_ipc::{
    Fragment, Id, LockState, Outcome, PROTOCOL_VERSION, Request, RequestKind, Response,
    SafetyError, check_socket_dir, check_socket_file, decode_response, encode_request, extend_line,
    socket_dir,
};

/// Time allowed to connect, and for each response.
pub const TIMEOUT: Duration = Duration::from_secs(2);

/// The agent's answer to `status`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AgentStatus {
    /// Whether the agent is locked.
    pub state: LockState,
    /// The idle timeout in seconds.
    pub idle_timeout_secs: u64,
}

/// Why there is no usable agent.
#[derive(Debug, Error)]
pub enum Unavailable {
    /// No socket file, or nothing accepted the connection.
    #[error("no agent is listening")]
    NoAgent,
    /// The agent did not answer within [`TIMEOUT`].
    #[error("the agent did not answer in time")]
    Timeout,
    /// The agent closed the connection before answering.
    #[error("the agent closed the connection")]
    Closed,
    /// The socket location failed the safety check, so the client never connected.
    #[error("{0}")]
    UnsafeLocation(SafetyError),
}

/// Why asking the agent for its status failed.
#[derive(Debug, Error)]
pub enum ClientError {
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

/// Connect to the agent at `socket`, negotiate the protocol version and ask for its status.
///
/// # Errors
///
/// Returns [`ClientError`] when the agent is unavailable, speaks another protocol version or
/// answers something the contract does not allow.
pub async fn fetch_status(socket: &Path) -> Result<AgentStatus, ClientError> {
    let mut connection = Connection::open(socket).await?;
    let hello = connection
        .request(
            1,
            RequestKind::Hello {
                protocol: PROTOCOL_VERSION.into(),
            },
        )
        .await?
        .into_hello()
        .map_err(|_| ClientError::Protocol("unexpected `hello` payload"))?;
    if hello.protocol != PROTOCOL_VERSION {
        return Err(ClientError::VersionMismatch {
            agent_protocol: hello.protocol,
        });
    }
    let status = connection
        .request(2, RequestKind::Status)
        .await?
        .into_status()
        .map_err(|_| ClientError::Protocol("unexpected `status` payload"))?;
    Ok(AgentStatus {
        state: status.state,
        idle_timeout_secs: status.idle_timeout_secs,
    })
}

struct Connection {
    reader: BufReader<OwnedReadHalf>,
    writer: OwnedWriteHalf,
}

impl Connection {
    async fn open(socket: &Path) -> Result<Self, Unavailable> {
        match check_socket_dir(socket_dir(socket)) {
            Ok(()) => {}
            Err(SafetyError::Missing(_)) => return Err(Unavailable::NoAgent),
            Err(other) => return Err(Unavailable::UnsafeLocation(other)),
        }
        match check_socket_file(socket) {
            Ok(()) => {}
            Err(SafetyError::Missing(_)) => return Err(Unavailable::NoAgent),
            Err(other) => return Err(Unavailable::UnsafeLocation(other)),
        }
        let stream = match timeout(TIMEOUT, UnixStream::connect(socket)).await {
            Err(_) => return Err(Unavailable::Timeout),
            Ok(Err(_)) => return Err(Unavailable::NoAgent),
            Ok(Ok(stream)) => stream,
        };
        let (read_half, writer) = stream.into_split();
        Ok(Self {
            reader: BufReader::new(read_half),
            writer,
        })
    }

    async fn request(&mut self, id: i64, kind: RequestKind) -> Result<Response, ClientError> {
        let request = Request {
            id: Id::Int(id),
            kind,
        };
        let sent = timeout(TIMEOUT, self.writer.write_all(&encode_request(&request))).await;
        match sent {
            Err(_) => return Err(Unavailable::Timeout.into()),
            Ok(Err(_)) => return Err(Unavailable::Closed.into()),
            Ok(Ok(())) => {}
        }
        let line = match timeout(TIMEOUT, self.read_line()).await {
            Err(_) => return Err(Unavailable::Timeout.into()),
            Ok(Err(_) | Ok(None)) => return Err(Unavailable::Closed.into()),
            Ok(Ok(Some(line))) => line,
        };
        let response =
            decode_response(&line).map_err(|_| ClientError::Protocol("malformed response"))?;
        if response.id != Some(Id::Int(id)) {
            return Err(ClientError::Protocol(
                "the response id does not match the request",
            ));
        }
        if matches!(response.outcome, Outcome::Error(_)) {
            return Err(ClientError::Protocol("the agent answered with an error"));
        }
        Ok(response)
    }

    async fn read_line(&mut self) -> io::Result<Option<Vec<u8>>> {
        let mut line = Vec::new();
        loop {
            let available = self.reader.fill_buf().await?;
            if available.is_empty() {
                return Ok(None);
            }
            let (used, fragment) = extend_line(&mut line, available);
            self.reader.consume(used);
            match fragment {
                Fragment::NeedMore => {}
                Fragment::Line => return Ok(Some(line)),
                Fragment::TooLong => return Err(io::ErrorKind::InvalidData.into()),
            }
        }
    }
}
