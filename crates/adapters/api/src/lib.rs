//! The Vaultwarden HTTP client: Identity's server-access port over `ureq` with rustls and the
//! `aws-lc-rs` provider (`TM-CRYPTO-6`).
//!
//! HTTPS with full validation, trust roots bundled plus the account's CA file, no redirect, no
//! proxy from the environment, one 30-second timeout, and no way to turn validation off
//! (`TM-NET-1` to `TM-NET-6`). Answers are classified by status and structure as
//! `bitwarden-contracts.md` section 8.1 says; the server's text is never read or shown.

mod channel;
mod client;
mod form;
mod sync_wire;
mod wire;
mod write;

use std::path::Path;

use serde::Serialize;
use tyr_identity::{Endpoint, GrantOutcome, ServerAccess, ServerError};
use tyr_identity_domain::{
    AccessToken, CaFile, DeviceId, Email, Kdf, MasterPasswordHash, RefreshToken, ServerUrl,
    TotpCode,
};
use tyr_vault::{FetchError, Fetched, ServerFailure, VaultServer};
use zeroize::Zeroizing;

pub use channel::{Channel, Deadlines, HttpNotifications};
pub use client::CaFileError;
use client::{Answer, MAX_SYNC_ANSWER, get, post, read_ca_file};
use form::Form;
pub use write::{HttpWriter, JsonFolderReader};

/// The device type of the command-line client class on this platform (`bitwarden-contracts.md`
/// section 4).
const DEVICE_TYPE: &str = if cfg!(target_os = "macos") {
    "24"
} else {
    "25"
};

const SCOPE: &str = "api offline_access";

/// The `Bitwarden-Client-Version` of the password grant: a protocol-compatibility claim, not
/// `tyr`'s own version (`0.x` is below the server's floor). It is the lowest value that clears the
/// floor of `bitwarden-contracts.md` section 4; raise it only after re-verifying that floor.
const CLIENT_VERSION: &str = "2026.10.1";

/// Check that `path` is a PEM file with at least one certificate.
///
/// # Errors
///
/// [`CaFileError`] when it is not readable or has no certificate.
pub fn check_ca_file(path: &Path) -> Result<(), CaFileError> {
    read_ca_file(path).map(|_| ())
}

/// The HTTP client of the Identity ports.
#[derive(Debug, Default, Clone, Copy)]
pub struct HttpServer;

impl HttpServer {
    /// A client. It holds nothing: every call builds its own agent from the endpoint.
    #[must_use]
    pub const fn new() -> Self {
        Self
    }
}

fn call(
    endpoint: &Endpoint<'_>,
    path: &str,
    content_type: &str,
    extra_headers: &[(&str, &str)],
    body: &[u8],
) -> Result<Answer, ServerError> {
    let ca = endpoint
        .ca_file
        .map(|file| read_ca_file(file.as_path()))
        .transpose()
        // An unusable CA file is the certificate error of a later command.
        .map_err(|_| ServerError::Certificate)?;
    let url = format!("{}{path}", endpoint.server.as_str());
    let answer = post(&url, content_type, extra_headers, body, ca)?;
    tracing::debug!(host = %endpoint.server.as_str(), path, status = answer.status, "server answered");
    Ok(answer)
}

#[derive(Serialize)]
struct PreloginRequest<'a> {
    email: &'a str,
}

/// The fields every token request carries, in the order they are sent.
fn token_form(fields: &[(&str, &str)]) -> Form {
    let capacity = fields
        .iter()
        .map(|(name, value)| Form::field_len(name, value))
        .sum();
    let mut form = Form::with_capacity(capacity);
    for (name, value) in fields {
        form.field(name, value);
    }
    form
}

impl ServerAccess for HttpServer {
    fn ca_file_usable(&self, ca_file: &CaFile) -> bool {
        check_ca_file(ca_file.as_path()).is_ok()
    }

    fn prelogin(&mut self, endpoint: &Endpoint<'_>, email: &Email) -> Result<Kdf, ServerError> {
        let body = serde_json::to_vec(&PreloginRequest {
            email: email.as_str(),
        })
        .map_err(|_| ServerError::NotUnderstood)?;
        let answer = call(
            endpoint,
            "/identity/accounts/prelogin",
            "application/json",
            &[],
            &body,
        )?;
        match answer.status {
            200 => wire::prelogin(&answer.body),
            other => Err(wire::other_status(other)),
        }
    }

    fn password_grant(
        &mut self,
        endpoint: &Endpoint<'_>,
        email: &Email,
        hash: &MasterPasswordHash,
        device: &DeviceId,
        code: Option<&TotpCode>,
    ) -> Result<GrantOutcome, ServerError> {
        let mut fields = vec![
            ("grant_type", "password"),
            ("username", email.as_str()),
            ("password", hash.expose_str()),
            ("client_id", "cli"),
            ("scope", SCOPE),
            ("deviceType", DEVICE_TYPE),
            ("deviceName", "tyr"),
            ("deviceIdentifier", device.as_str()),
        ];
        if let Some(code) = code {
            fields.push(("twoFactorProvider", "0"));
            fields.push(("twoFactorToken", code.expose_str()));
        }
        let form = token_form(&fields);
        let answer = call(
            endpoint,
            "/identity/connect/token",
            "application/x-www-form-urlencoded",
            &[("Bitwarden-Client-Version", CLIENT_VERSION)],
            form.as_bytes(),
        )?;
        match answer.status {
            200 => wire::signed_in(&answer.body),
            400 => match wire::second_factor(&answer.body) {
                Some(totp_offered) => Ok(GrantOutcome::SecondFactorRequired { totp_offered }),
                None if wire::client_version_refused(&answer.body) => {
                    Err(ServerError::ClientVersionRefused)
                }
                None => Err(ServerError::Rejected),
            },
            other => Err(wire::other_status(other)),
        }
    }

    fn refresh(
        &mut self,
        endpoint: &Endpoint<'_>,
        token: &RefreshToken,
    ) -> Result<(AccessToken, RefreshToken), ServerError> {
        let form = token_form(&[
            ("grant_type", "refresh_token"),
            ("refresh_token", token.expose_str()),
            ("client_id", "cli"),
        ]);
        let answer = call(
            endpoint,
            "/identity/connect/token",
            "application/x-www-form-urlencoded",
            &[],
            form.as_bytes(),
        )?;
        match answer.status {
            200 => wire::refreshed(&answer.body),
            400 => Err(ServerError::Rejected),
            other => Err(wire::other_status(other)),
        }
    }
}

/// The HTTP client of Vault's server port: `GET /api/sync`.
#[derive(Debug, Clone)]
pub struct HttpVault {
    server: ServerUrl,
    ca_file: Option<CaFile>,
    max_answer: usize,
}

impl HttpVault {
    /// A client for `server`, trusting `ca_file` in addition to the bundled roots (`TM-NET-4`).
    #[must_use]
    pub const fn new(server: ServerUrl, ca_file: Option<CaFile>) -> Self {
        Self {
            server,
            ca_file,
            max_answer: MAX_SYNC_ANSWER,
        }
    }

    /// The same client reading at most `max_answer` bytes (64 MiB otherwise), so a test can show
    /// the limit without sending that much.
    #[must_use]
    pub const fn with_max_answer(mut self, max_answer: usize) -> Self {
        self.max_answer = max_answer;
        self
    }
}

const fn failure_of(error: ServerError) -> ServerFailure {
    match error {
        ServerError::RateLimited => ServerFailure::RateLimited,
        ServerError::Unreachable => ServerFailure::Unreachable,
        ServerError::Certificate => ServerFailure::Certificate,
        ServerError::Rejected | ServerError::ClientVersionRefused | ServerError::NotUnderstood => {
            ServerFailure::NotUnderstood
        }
    }
}

impl VaultServer<AccessToken> for HttpVault {
    fn fetch(&mut self, token: &AccessToken) -> Result<Fetched, FetchError> {
        let failure = |error: ServerError| FetchError::Failure(failure_of(error));
        let ca = self
            .ca_file
            .as_ref()
            .map(|file| read_ca_file(file.as_path()))
            .transpose()
            // An unusable CA file is the certificate error of a later command.
            .map_err(|_| FetchError::Failure(ServerFailure::Certificate))?;
        let url = format!("{}/api/sync?excludeDomains=true", self.server.as_str());
        // The header value holds the access token: it is built in a zeroizing buffer.
        let mut authorization = Zeroizing::new(String::with_capacity(
            "Bearer ".len() + token.expose_str().len(),
        ));
        authorization.push_str("Bearer ");
        authorization.push_str(token.expose_str());
        let answer = get(&url, &authorization, self.max_answer, ca).map_err(failure)?;
        tracing::debug!(host = %self.server.as_str(), path = "/api/sync", status = answer.status, "server answered");
        match answer.status {
            200 => {
                let fetched = sync_wire::fetched(&answer.body).map_err(FetchError::Failure)?;
                tracing::debug!(
                    folders = fetched.folders.len(),
                    ciphers = fetched.ciphers.len(),
                    dropped = fetched.dropped,
                    "sync answer read"
                );
                Ok(fetched)
            }
            401 => Err(FetchError::Unauthorized),
            other => Err(failure(wire::other_status(other))),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::CLIENT_VERSION;

    #[test]
    fn the_client_version_is_a_dotted_number_that_clears_the_floor() {
        let parts: Vec<u32> = CLIENT_VERSION
            .split('.')
            .map(|part| part.parse().expect("a number"))
            .collect();
        assert_eq!(parts.len(), 3, "major.minor.patch");
        assert!(parts >= vec![2026, 10, 1], "at or above the floor");
    }
}
