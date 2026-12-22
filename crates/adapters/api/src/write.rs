//! The write-request helper: one authenticated request for a vault write, and the classification
//! of its answer by status and structure, never by message text (`bitwarden-contracts.md`
//! sections 8.1, 21.8 and 21.9; `cli-surface.md` section 8).
//!
//! It is what every write of `v0.3.0` sends through: the client configuration of section 8.1
//! (the bundled roots, then the account's CA file after a certificate refusal; no redirect; no
//! proxy; the `User-Agent` and `Accept` of [`crate::client`]; one 30-second timeout), the
//! `Authorization` header built in a zeroizing buffer, and the answer read up to 1 MiB.
//! The leaf writes only choose a method, a path and a body.

use std::error::Error;
use std::io::Read;

use tyr_identity_domain::{AccessToken, CaFile, ServerUrl};
use tyr_vault::{Applied, Method, WriteFailure, WriteRequest, WriteServer};
use tyr_vault_domain::Folder;
use ureq::tls::Certificate;
use zeroize::Zeroizing;

use crate::client::{MAX_ANSWER, Roots, agent, read_ca_file};
use crate::sync_wire;

/// The HTTP client of Vault's write port.
#[derive(Debug, Clone)]
pub struct HttpWriter {
    server: ServerUrl,
    ca_file: Option<CaFile>,
}

impl HttpWriter {
    /// A client for `server`, trusting `ca_file` in addition to the bundled roots (`TM-NET-4`).
    #[must_use]
    pub const fn new(server: ServerUrl, ca_file: Option<CaFile>) -> Self {
        Self { server, ca_file }
    }
}

/// What the server said, before the classification.
struct Reply {
    status: u16,
    json: bool,
    body: Zeroizing<Vec<u8>>,
}

/// How a transport failure is classified for a write: certificate and connection failures happen
/// before the request left; anything else (a timeout, a reset, an early end) may come after.
fn classify(error: &ureq::Error) -> WriteFailure {
    use std::io::ErrorKind;
    match error {
        ureq::Error::Rustls(_) | ureq::Error::Tls(_) | ureq::Error::Pem(_) => {
            WriteFailure::Certificate
        }
        ureq::Error::Io(io)
            if io
                .get_ref()
                .is_some_and(<dyn Error + Send + Sync>::is::<rustls::Error>) =>
        {
            WriteFailure::Certificate
        }
        ureq::Error::HostNotFound | ureq::Error::ConnectionFailed => WriteFailure::Unreachable,
        ureq::Error::Timeout(ureq::Timeout::Resolve | ureq::Timeout::Connect) => {
            WriteFailure::Unreachable
        }
        ureq::Error::Io(io)
            if matches!(
                io.kind(),
                ErrorKind::ConnectionRefused
                    | ErrorKind::HostUnreachable
                    | ErrorKind::NetworkUnreachable
                    | ErrorKind::AddrNotAvailable
            ) =>
        {
            WriteFailure::Unreachable
        }
        _ => WriteFailure::OutcomeUnknown,
    }
}

fn attempt(
    roots: Roots,
    url: &str,
    method: Method,
    authorization: &str,
    body: Option<&str>,
) -> Result<Reply, WriteFailure> {
    let agent = agent(roots);
    let result = match (method, body) {
        (Method::Delete, None) => agent
            .delete(url)
            .header("Authorization", authorization)
            .call(),
        (Method::Delete, Some(body)) => agent
            .delete(url)
            .force_send_body()
            .header("Authorization", authorization)
            .header("Content-Type", "application/json")
            .send(body),
        (Method::Post, Some(body)) => agent
            .post(url)
            .header("Authorization", authorization)
            .header("Content-Type", "application/json")
            .send(body),
        (Method::Put, Some(body)) => agent
            .put(url)
            .header("Authorization", authorization)
            .header("Content-Type", "application/json")
            .send(body),
        (Method::Post, None) => agent
            .post(url)
            .header("Authorization", authorization)
            .send_empty(),
        (Method::Put, None) => agent
            .put(url)
            .header("Authorization", authorization)
            .send_empty(),
    };
    let mut response = result.map_err(|error| classify(&error))?;
    let status = response.status().as_u16();
    let json = response.headers().get("content-type").is_some_and(|value| {
        // A header that is not text is not JSON.
        let Ok(value) = value.to_str() else {
            return false;
        };
        value
            .trim_start()
            .to_ascii_lowercase()
            .starts_with("application/json")
    });
    let mut body = Zeroizing::new(Vec::with_capacity(MAX_ANSWER + 1));
    // The request left: a body that cannot be read is an answer that cannot be used.
    response
        .body_mut()
        .as_reader()
        .take(MAX_ANSWER as u64 + 1)
        .read_to_end(&mut body)
        .map_err(|_| WriteFailure::OutcomeUnknown)?;
    if body.len() > MAX_ANSWER {
        return Err(WriteFailure::OutcomeUnknown);
    }
    Ok(Reply { status, json, body })
}

/// A certificate refusal sends nothing, so the same request can go once more with the CA file.
fn send(
    url: &str,
    method: Method,
    authorization: &str,
    body: Option<&str>,
    ca: Option<Vec<Certificate<'static>>>,
) -> Result<Reply, WriteFailure> {
    let first = attempt(Roots::Bundled, url, method, authorization, body);
    match (first, ca) {
        (Err(WriteFailure::Certificate), Some(certificates)) => attempt(
            Roots::CaFile(certificates),
            url,
            method,
            authorization,
            body,
        ),
        (first, _) => first,
    }
}

/// The classification of an answer by status and structure (`bitwarden-contracts.md` 21.8).
fn classified(reply: &Reply) -> Result<Applied, WriteFailure> {
    match reply.status {
        200..=299 => Ok(Applied {
            body: reply.body.to_vec(),
        }),
        401 => Err(WriteFailure::Unauthorized),
        400 | 422 if reply.json => Err(WriteFailure::Rejected),
        400 | 422 => Err(WriteFailure::Unreadable),
        429 => Err(WriteFailure::RateLimited),
        _ => Err(WriteFailure::OutcomeUnknown),
    }
}

impl WriteServer<AccessToken> for HttpWriter {
    fn send(
        &mut self,
        token: &AccessToken,
        request: &WriteRequest,
    ) -> Result<Applied, WriteFailure> {
        let ca = self
            .ca_file
            .as_ref()
            .map(|file| read_ca_file(file.as_path()))
            .transpose()
            // An unusable CA file is the certificate error of a later command.
            .map_err(|_| WriteFailure::Certificate)?;
        let url = format!("{}{}", self.server.as_str(), request.path);
        // The header value holds the access token: it is built in a zeroizing buffer.
        let mut authorization = Zeroizing::new(String::with_capacity(
            "Bearer ".len() + token.expose_str().len(),
        ));
        authorization.push_str("Bearer ");
        authorization.push_str(token.expose_str());
        let reply = send(
            &url,
            request.method,
            &authorization,
            request.body.as_deref(),
            ca,
        )?;
        tracing::debug!(host = %self.server.as_str(), status = reply.status, "server answered a write");
        classified(&reply)
    }
}

/// Reads the folder object of a write's answer (`id`, `name`, `revisionDate`), as `/sync` has it.
#[derive(Debug, Default, Clone, Copy)]
pub struct JsonFolderReader;

impl tyr_vault::FolderReader for JsonFolderReader {
    fn folder(&self, body: &[u8]) -> Option<Folder> {
        sync_wire::folder_object(body)
    }
}
