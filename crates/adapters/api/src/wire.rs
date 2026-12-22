//! The server's answers, classified by status and structure (`bitwarden-contracts.md` section
//! 8.1). A secret field is borrowed from the answer buffer and copied once into a zeroizing
//! type (`TM-MEM-12`); no body with a secret passes through `serde_json::Value`.

use serde::Deserialize;
use tyr_identity::{GrantOutcome, ServerError};
use tyr_identity_domain::{AccessToken, Kdf, KdfParams, ProtectedUserKey, RefreshToken};

/// The status of an answer that is not a success this request knows.
pub const fn other_status(status: u16) -> ServerError {
    if status == 429 {
        ServerError::RateLimited
    } else {
        ServerError::NotUnderstood
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Prelogin {
    kdf: i64,
    kdf_iterations: Option<u32>,
    kdf_memory: Option<u32>,
    kdf_parallelism: Option<u32>,
}

/// The KDF of a `200` prelogin answer.
pub fn prelogin(body: &[u8]) -> Result<Kdf, ServerError> {
    let wire: Prelogin = serde_json::from_slice(body).map_err(|_| ServerError::NotUnderstood)?;
    match (
        wire.kdf,
        wire.kdf_iterations,
        wire.kdf_memory,
        wire.kdf_parallelism,
    ) {
        (0, Some(iterations), _, _) => Ok(Kdf::Known(KdfParams::Pbkdf2 { iterations })),
        (1, Some(iterations), Some(memory_mib), Some(parallelism)) => {
            Ok(Kdf::Known(KdfParams::Argon2id {
                iterations,
                memory_mib,
                parallelism,
            }))
        }
        (0 | 1, ..) => Err(ServerError::NotUnderstood),
        _ => Ok(Kdf::Unknown),
    }
}

#[derive(Deserialize)]
struct SignedIn<'a> {
    access_token: &'a str,
    refresh_token: &'a str,
    #[serde(rename = "Key")]
    key: &'a str,
}

/// The outcome of a `200` password-grant answer.
pub fn signed_in(body: &[u8]) -> Result<GrantOutcome, ServerError> {
    let wire: SignedIn<'_> =
        serde_json::from_slice(body).map_err(|_| ServerError::NotUnderstood)?;
    let protected_key = wire
        .key
        .parse::<ProtectedUserKey>()
        .map_err(|_| ServerError::NotUnderstood)?;
    Ok(GrantOutcome::SignedIn {
        access_token: AccessToken::new(wire.access_token.to_owned()),
        refresh_token: RefreshToken::new(wire.refresh_token.to_owned()),
        protected_key,
    })
}

#[derive(Deserialize)]
struct Refreshed<'a> {
    access_token: &'a str,
    refresh_token: &'a str,
}

/// The tokens of a `200` refresh answer.
pub fn refreshed(body: &[u8]) -> Result<(AccessToken, RefreshToken), ServerError> {
    let wire: Refreshed<'_> =
        serde_json::from_slice(body).map_err(|_| ServerError::NotUnderstood)?;
    Ok((
        AccessToken::new(wire.access_token.to_owned()),
        RefreshToken::new(wire.refresh_token.to_owned()),
    ))
}

#[derive(Deserialize)]
struct TwoFactor {
    #[serde(rename = "TwoFactorProviders")]
    providers: Option<Vec<serde_json::Value>>,
}

/// What a `400` password-grant answer means: `Some(totp_offered)` when it asks for a second
/// factor, `None` for any other `400`. The body carries no secret, so it may be parsed freely.
pub fn second_factor(body: &[u8]) -> Option<bool> {
    let Ok(TwoFactor {
        providers: Some(providers),
    }) = serde_json::from_slice(body)
    else {
        return None;
    };
    Some(providers.iter().any(|provider| match provider {
        serde_json::Value::String(text) => text == "0",
        serde_json::Value::Number(number) => number.as_u64() == Some(0),
        _ => false,
    }))
}

#[derive(Deserialize)]
struct Refusal {
    error: Option<serde_json::Value>,
}

/// Whether a `400` password-grant answer refuses the client version, told by the `error` string
/// alone (section 8.1); no text is read.
pub fn client_version_refused(body: &[u8]) -> bool {
    serde_json::from_slice::<Refusal>(body).is_ok_and(|answer| {
        matches!(
            answer.error.as_ref().and_then(serde_json::Value::as_str),
            Some("version_header_missing" | "invalid_client_version")
        )
    })
}
