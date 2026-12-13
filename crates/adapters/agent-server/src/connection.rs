//! One connection: peer check, then the protocol state machine.

use std::io;
use std::sync::Arc;

use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;
use tyr_ipc::{
    ErrorCode, Fragment, HelloOk, LockState, PROTOCOL_VERSION, Request, RequestKind, Response,
    StatusOk, encode_response, extend_line, parse_request,
};
use tyr_keyring::Keyring;
use tyr_keyring_domain::LockState as DomainLockState;

/// TM-SOCK-3: only a peer running as the agent's own user may talk to it.
#[must_use]
pub const fn peer_allowed(peer_uid: u32, own_uid: u32) -> bool {
    peer_uid == own_uid
}

enum Read {
    Line(Vec<u8>),
    TooLong,
    Eof,
}

/// Read one bounded line. Never buffers more than the protocol limit.
async fn read_line(reader: &mut BufReader<tokio::net::unix::OwnedReadHalf>) -> io::Result<Read> {
    let mut line = Vec::new();
    loop {
        let available = reader.fill_buf().await?;
        if available.is_empty() {
            return Ok(Read::Eof);
        }
        let (used, fragment) = extend_line(&mut line, available);
        reader.consume(used);
        match fragment {
            Fragment::NeedMore => {}
            Fragment::Line => return Ok(Read::Line(line)),
            Fragment::TooLong => return Ok(Read::TooLong),
        }
    }
}

pub async fn handle(stream: UnixStream, own_uid: u32, keyring: Arc<Keyring>) {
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
    if let Err(error) = converse(stream, &keyring).await {
        tracing::debug!(%error, "connection ended");
    }
}

async fn converse(stream: UnixStream, keyring: &Keyring) -> io::Result<()> {
    let (read_half, mut writer) = stream.into_split();
    let mut reader = BufReader::new(read_half);
    let mut greeted = false;
    loop {
        let line = match read_line(&mut reader).await? {
            Read::Eof => return Ok(()),
            Read::TooLong => {
                let response = Response::error(None, ErrorCode::TooLarge, "the line is too long");
                writer.write_all(&encode_response(&response)).await?;
                return Ok(());
            }
            Read::Line(line) => line,
        };
        let (response, close) = match parse_request(&line) {
            Err(invalid) => (
                Response::error(invalid.id, ErrorCode::InvalidRequest, invalid.message),
                false,
            ),
            Ok(request) => answer(request, &mut greeted, keyring),
        };
        writer.write_all(&encode_response(&response)).await?;
        if close {
            return Ok(());
        }
    }
}

/// Answer one request. The flag says whether the connection closes after the answer.
fn answer(request: Request, greeted: &mut bool, keyring: &Keyring) -> (Response, bool) {
    let id = Some(request.id);
    match request.kind {
        RequestKind::Hello { protocol } => {
            let hello = HelloOk {
                protocol: PROTOCOL_VERSION,
                build: env!("CARGO_PKG_VERSION").to_owned(),
                capabilities: Vec::new(),
            };
            let matches = protocol == i64::from(PROTOCOL_VERSION);
            *greeted = matches;
            (Response::ok(id, &hello), !matches)
        }
        _ if !*greeted => (
            Response::error(id, ErrorCode::InvalidRequest, "send `hello` first"),
            false,
        ),
        RequestKind::Status => {
            let status = keyring.report_status();
            let state = match status.state {
                DomainLockState::Locked => LockState::Locked,
                DomainLockState::Unlocked => LockState::Unlocked,
            };
            let payload = StatusOk {
                state,
                idle_timeout_secs: status.idle_timeout.as_secs(),
            };
            (Response::ok(id, &payload), false)
        }
        RequestKind::Other(_) => (
            Response::error(
                id,
                ErrorCode::Unsupported,
                "this request is not implemented",
            ),
            false,
        ),
    }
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
