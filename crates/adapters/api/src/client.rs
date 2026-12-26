//! The one place that builds the HTTP client (`TM-NET-1` to `TM-NET-6`, `TM-CRYPTO-6`).

use std::error::Error;
use std::io::Read;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use tyr_identity::ServerError;
use ureq::Agent;
use ureq::config::AutoHeaderValue;
use ureq::tls::{Certificate, PemItem, RootCerts, TlsConfig, TlsProvider, parse_pem};
use zeroize::Zeroizing;

/// The answer is read up to this many bytes; more is "not understood".
pub const MAX_ANSWER: usize = 1024 * 1024;

/// The `/sync` answer is read up to this many bytes (`bitwarden-contracts.md` section 9.1).
pub const MAX_SYNC_ANSWER: usize = 64 * 1024 * 1024;

/// The whole request, connect to last byte, may take this long.
const TIMEOUT: Duration = Duration::from_secs(30);

/// A CA file is read up to this many bytes.
const MAX_CA_FILE: u64 = 1024 * 1024;

/// A CA file that cannot be used. Carries no path.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the CA file is not a PEM file with at least one certificate")]
pub struct CaFileError;

/// Read the certificates of a PEM file; at least one.
pub fn read_ca_file(path: &Path) -> Result<Vec<Certificate<'static>>, CaFileError> {
    let mut bytes = Zeroizing::new(Vec::new());
    // The CLI is blocking; no async runtime runs while a CA file is read.
    // arch-lint: allow(no-sync-io) reason="blocking CLI adapter"
    std::fs::File::open(path)
        .and_then(|file| file.take(MAX_CA_FILE).read_to_end(&mut bytes))
        .map_err(|_| CaFileError)?;
    let mut certificates = Vec::new();
    for item in parse_pem(&bytes) {
        if let PemItem::Certificate(certificate) = item.map_err(|_| CaFileError)? {
            certificates.push(certificate);
        }
    }
    if certificates.is_empty() {
        return Err(CaFileError);
    }
    Ok(certificates)
}

/// The trust roots of one attempt.
#[derive(Clone)]
pub enum Roots {
    /// The bundled `webpki-roots` (`TM-NET-6`).
    Bundled,
    /// Only the certificates of the account's CA file (`TM-NET-4`).
    CaFile(Vec<Certificate<'static>>),
}

/// A client with the configuration of `bitwarden-contracts.md` section 8.1 and `roots`.
pub fn agent(roots: Roots) -> Agent {
    let roots = match roots {
        Roots::Bundled => RootCerts::WebPki,
        Roots::CaFile(certificates) => RootCerts::new_with_certs(&certificates),
    };
    let tls = TlsConfig::builder()
        .provider(TlsProvider::Rustls)
        .unversioned_rustls_crypto_provider(Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
        .root_certs(roots)
        .build();
    Agent::config_builder()
        .tls_config(tls)
        .http_status_as_error(false)
        .max_redirects(0)
        .max_redirects_will_error(false)
        .proxy(None)
        .timeout_global(Some(TIMEOUT))
        .user_agent(format!("tyr/{}", env!("CARGO_PKG_VERSION")))
        .accept("application/json")
        .accept_encoding(AutoHeaderValue::None)
        .build()
        .into()
}

/// A completed exchange: the status and the answer body in a zeroizing buffer.
pub struct Answer {
    /// The HTTP status.
    pub status: u16,
    /// The body, at most the limit of the request.
    pub body: Zeroizing<Vec<u8>>,
}

/// What one request sends.
#[derive(Clone, Copy)]
enum Request<'a> {
    /// `POST` with a body.
    Post {
        content_type: &'a str,
        extra_headers: &'a [(&'a str, &'a str)],
        body: &'a [u8],
    },
    /// `GET` with an `Authorization` header and no body.
    Get { authorization: &'a str },
}

/// Why one attempt failed.
fn classify(error: &ureq::Error) -> ServerError {
    match error {
        ureq::Error::Rustls(_) | ureq::Error::Tls(_) | ureq::Error::Pem(_) => {
            ServerError::Certificate
        }
        ureq::Error::Io(io)
            if io
                .get_ref()
                .is_some_and(<dyn Error + Send + Sync>::is::<rustls::Error>) =>
        {
            ServerError::Certificate
        }
        ureq::Error::Io(_)
        | ureq::Error::HostNotFound
        | ureq::Error::ConnectionFailed
        | ureq::Error::Timeout(_) => ServerError::Unreachable,
        _ => ServerError::NotUnderstood,
    }
}

fn attempt(
    roots: Roots,
    url: &str,
    request: Request<'_>,
    max_answer: usize,
) -> Result<Answer, ServerError> {
    let agent = agent(roots);
    let mut response = match request {
        Request::Post {
            content_type,
            extra_headers,
            body,
        } => {
            let mut post = agent.post(url).header("Content-Type", content_type);
            for (name, value) in extra_headers {
                post = post.header(*name, *value);
            }
            post.send(body)
        }
        Request::Get { authorization } => {
            agent.get(url).header("Authorization", authorization).call()
        }
    }
    .map_err(|error| classify(&error))?;
    let status = response.status().as_u16();
    // The buffer is sized up front, so it never reallocates and leaves no unwiped copy behind.
    // A `GET` answer may be large: it is sized from `Content-Length` when that is present and
    // within the limit, and grows otherwise.
    let capacity = match request {
        Request::Post { .. } => max_answer + 1,
        Request::Get { .. } => response
            .body()
            .content_length()
            .filter(|length| *length <= max_answer as u64)
            .map_or(0, |length| {
                usize::try_from(length).map_or(0, |length| length + 1)
            }),
    };
    let mut answer = Zeroizing::new(Vec::with_capacity(capacity));
    response
        .body_mut()
        .as_reader()
        .take(max_answer as u64 + 1)
        .read_to_end(&mut answer)
        .map_err(|_| ServerError::Unreachable)?;
    if answer.len() > max_answer {
        return Err(ServerError::NotUnderstood);
    }
    Ok(Answer {
        status,
        body: answer,
    })
}

/// Run `attempt` with the certificates of the account's CA file, when it has one, and with the
/// bundled roots when those were refused; without a CA file, with the bundled roots only. A
/// handshake that fails verification sends nothing, so the two attempts accept the union of both
/// sets. The CA file goes first, so that a private CA sees no refused handshake.
pub fn with_roots<T, E: PartialEq>(
    ca: Option<Vec<Certificate<'static>>>,
    refused: &E,
    attempt: impl Fn(Roots) -> Result<T, E>,
) -> Result<T, E> {
    if let Some(certificates) = ca {
        match attempt(Roots::CaFile(certificates)) {
            Err(error) if error == *refused => {}
            first => return first,
        }
    }
    attempt(Roots::Bundled)
}

fn send(
    url: &str,
    request: Request<'_>,
    max_answer: usize,
    ca: Option<Vec<Certificate<'static>>>,
) -> Result<Answer, ServerError> {
    with_roots(ca, &ServerError::Certificate, |roots| {
        attempt(roots, url, request, max_answer)
    })
}

/// `POST url` with `body`, with the roots of [`with_roots`].
pub fn post(
    url: &str,
    content_type: &str,
    extra_headers: &[(&str, &str)],
    body: &[u8],
    ca: Option<Vec<Certificate<'static>>>,
) -> Result<Answer, ServerError> {
    let request = Request::Post {
        content_type,
        extra_headers,
        body,
    };
    send(url, request, MAX_ANSWER, ca)
}

/// `GET url` with the `Authorization` header value, the same way, reading up to `max_answer`
/// bytes.
pub fn get(
    url: &str,
    authorization: &str,
    max_answer: usize,
    ca: Option<Vec<Certificate<'static>>>,
) -> Result<Answer, ServerError> {
    send(url, Request::Get { authorization }, max_answer, ca)
}
