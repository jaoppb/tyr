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

/// The trust roots of one attempt. The bundled roots and the extra CA file are tried one after
/// the other: a handshake that fails verification sends nothing, so trying the second set after
/// the first is the union of both.
#[derive(Clone)]
pub enum Roots {
    /// The bundled `webpki-roots` (`TM-NET-6`).
    Bundled,
    /// Only the certificates of the account's CA file (`TM-NET-4`).
    CaFile(Vec<Certificate<'static>>),
}

fn agent(roots: Roots) -> Agent {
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
    /// The body, at most [`MAX_ANSWER`] bytes.
    pub body: Zeroizing<Vec<u8>>,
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
    content_type: &str,
    body: &[u8],
) -> Result<Answer, ServerError> {
    let mut response = agent(roots)
        .post(url)
        .header("Content-Type", content_type)
        .send(body)
        .map_err(|error| classify(&error))?;
    let status = response.status().as_u16();
    // A buffer of fixed capacity: it never reallocates, so no unwiped copy is left behind.
    let mut answer = Zeroizing::new(Vec::with_capacity(MAX_ANSWER + 1));
    response
        .body_mut()
        .as_reader()
        .take(MAX_ANSWER as u64 + 1)
        .read_to_end(&mut answer)
        .map_err(|_| ServerError::Unreachable)?;
    if answer.len() > MAX_ANSWER {
        return Err(ServerError::NotUnderstood);
    }
    Ok(Answer {
        status,
        body: answer,
    })
}

/// `POST url` with `body`: with the bundled roots, and, when the account has a CA file and
/// the certificate was not accepted, once more with that file's certificates.
pub fn post(
    url: &str,
    content_type: &str,
    body: &[u8],
    ca: Option<Vec<Certificate<'static>>>,
) -> Result<Answer, ServerError> {
    let first = attempt(Roots::Bundled, url, content_type, body);
    match (first, ca) {
        (Err(ServerError::Certificate), Some(certificates)) => {
            attempt(Roots::CaFile(certificates), url, content_type, body)
        }
        (first, _) => first,
    }
}
