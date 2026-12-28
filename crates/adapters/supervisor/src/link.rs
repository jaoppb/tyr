//! One private connection to a worker (`ipc-contract.md` section 11.3): `hello`, the build check,
//! a line out, answer lines in. And the watch of a peer that hung up.

use std::io;
use std::os::fd::OwnedFd;
use std::time::Duration;

use rustix::io::Errno;
use rustix::net::RecvFlags;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;
use tyr_ipc::{
    Expect, Id, LineReader, Outcome, PROTOCOL_VERSION, Payload, Request, RequestKind, Step,
    decode_response, encode_request,
};

use crate::BUILD;
use crate::table::Slot;

/// How often a waiting request looks at a connection.
const WATCH: Duration = Duration::from_millis(50);
/// How long to wait before a connect that found the backlog full is tried again.
const AGAIN: Duration = Duration::from_millis(10);

/// The other end of a connection, looked at without consuming anything.
pub struct Peer(Option<OwnedFd>);

impl Peer {
    pub fn of(stream: &UnixStream) -> Self {
        // With no second descriptor the connection is not watched: its requests run.
        // arch-lint: allow(no-silent-result-drop)
        Self(rustix::io::dup(stream).ok())
    }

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

/// What the worker said to `hello`.
pub enum Greeting {
    Same(Box<Link>),
    OtherBuild,
}

/// A greeted private connection.
pub struct Link {
    stream: UnixStream,
    reader: LineReader,
    peer: Peer,
    /// The deaths of the profile when it was made: a later one makes it stale.
    pub deaths: u64,
    /// The place it was made for: another one of the same name makes it stale.
    pub slot: u64,
}

impl Link {
    pub async fn open(slot: &Slot, deaths: u64) -> io::Result<Greeting> {
        let stream = loop {
            match UnixStream::connect(&slot.path).await {
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    tokio::time::sleep(AGAIN).await;
                }
                connected => break connected?,
            }
        };
        let mut link = Self {
            peer: Peer::of(&stream),
            stream,
            reader: LineReader::new(),
            deaths,
            slot: slot.id,
        };
        let hello = Request {
            id: Id::Int(0),
            kind: RequestKind::Hello {
                protocol: i64::from(PROTOCOL_VERSION),
            },
            profile: None,
        };
        let greeting = encode_request(&hello).map_err(|_| invalid())?;
        link.stream.write_all(greeting.as_bytes()).await?;
        link.read().await?;
        let answer = decode_response(link.reader.line(), Expect::Hello).map_err(|_| invalid())?;
        link.reader.finish_line();
        match answer.outcome {
            Outcome::Ok(Payload::Hello(hello)) if hello.build == BUILD => {
                Ok(Greeting::Same(Box::new(link)))
            }
            Outcome::Ok(Payload::Hello(_)) => Ok(Greeting::OtherBuild),
            _ => Err(invalid()),
        }
    }

    /// Whether the worker has closed it.
    pub fn gone(&self) -> bool {
        self.peer.gone()
    }

    /// Write one request line, `line` without its newline, as it is.
    pub async fn send(&mut self, line: &[u8]) -> io::Result<()> {
        self.stream.write_all(line).await?;
        self.stream.write_all(b"\n").await
    }

    /// Read one answer line, which [`Link::line`] then holds until [`Link::wipe`].
    pub async fn read(&mut self) -> io::Result<()> {
        loop {
            match self.reader.advance() {
                Step::Line => return Ok(()),
                Step::TooLong => return Err(invalid()),
                Step::NeedBytes => {
                    let count = self.stream.read(self.reader.spare()).await?;
                    if count == 0 {
                        return Err(io::ErrorKind::UnexpectedEof.into());
                    }
                    self.reader.filled(count);
                }
            }
        }
    }

    pub fn line(&self) -> &[u8] {
        self.reader.line()
    }

    pub fn wipe(&mut self) {
        self.reader.finish_line();
    }
}

fn invalid() -> io::Error {
    io::ErrorKind::InvalidData.into()
}
