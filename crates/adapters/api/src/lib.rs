//! The Vaultwarden HTTP client: Identity's server-access port over `ureq` with rustls and the
//! `aws-lc-rs` provider (`TM-CRYPTO-6`).
//!
//! HTTPS with full validation, trust roots bundled plus the account's CA file, no redirect, no
//! proxy from the environment, one 30-second timeout, and no way to turn validation off
//! (`TM-NET-1` to `TM-NET-6`). Answers are classified by status and structure as
//! `bitwarden-contracts.md` section 8.1 says; the server's text is never read or shown.

mod client;
mod form;
mod wire;

use std::path::Path;

use serde::Serialize;
use tyr_identity::{Endpoint, GrantOutcome, ServerAccess, ServerError};
use tyr_identity_domain::{
    AccessToken, DeviceId, Email, Kdf, MasterPasswordHash, RefreshToken, TotpCode,
};

pub use client::CaFileError;
use client::{Answer, post, read_ca_file};
use form::Form;

/// The device type of the command-line client class on this platform (`bitwarden-contracts.md`
/// section 4).
const DEVICE_TYPE: &str = if cfg!(target_os = "macos") {
    "24"
} else {
    "25"
};

const SCOPE: &str = "api offline_access";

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
    body: &[u8],
) -> Result<Answer, ServerError> {
    let ca = endpoint
        .ca_file
        .map(|file| read_ca_file(file.as_path()))
        .transpose()
        // An unusable CA file is the certificate error of a later command.
        .map_err(|_| ServerError::Certificate)?;
    let url = format!("{}{path}", endpoint.server.as_str());
    let answer = post(&url, content_type, body, ca)?;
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
    fn prelogin(&mut self, endpoint: &Endpoint<'_>, email: &Email) -> Result<Kdf, ServerError> {
        let body = serde_json::to_vec(&PreloginRequest {
            email: email.as_str(),
        })
        .map_err(|_| ServerError::NotUnderstood)?;
        let answer = call(
            endpoint,
            "/identity/accounts/prelogin",
            "application/json",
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
            form.as_bytes(),
        )?;
        match answer.status {
            200 => wire::signed_in(&answer.body),
            400 => Ok(wire::second_factor(&answer.body)
                .map_or(Err(ServerError::Rejected), |totp_offered| {
                    Ok(GrantOutcome::SecondFactorRequired { totp_offered })
                })?),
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
            form.as_bytes(),
        )?;
        match answer.status {
            200 => wire::refreshed(&answer.body),
            400 => Err(ServerError::Rejected),
            other => Err(wire::other_status(other)),
        }
    }
}
