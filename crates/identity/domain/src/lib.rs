//! Identity model: the server, the account and the session as `tyr` keeps them locally.
//!
//! Pure: no I/O and no serialization. What a value may reveal follows `threat-model.md` section
//! 7: the refresh token is SECRET (`TM-MEM-8`, `TM-LEAK-1`), the email, the device identifier and
//! the extra CA file path are PRIVATE (`TM-LEAK-2`), so their `Debug` prints no content.
//!
//! ```compile_fail
//! // A refresh token cannot be cloned.
//! fn needs_clone<T: Clone>() {}
//! needs_clone::<tyr_identity_domain::RefreshToken>();
//! ```
//!
//! ```compile_fail
//! // `MasterPassword` cannot be cloned.
//! fn needs_clone<T: Clone>() {}
//! needs_clone::<tyr_identity_domain::MasterPassword>();
//! ```
//!
//! ```compile_fail
//! // `MasterPassword` cannot be displayed.
//! fn needs_display<T: std::fmt::Display>() {}
//! needs_display::<tyr_identity_domain::MasterPassword>();
//! ```
//!
//! ```compile_fail
//! // `MasterPasswordHash` cannot be cloned.
//! fn needs_clone<T: Clone>() {}
//! needs_clone::<tyr_identity_domain::MasterPasswordHash>();
//! ```
//!
//! ```compile_fail
//! // `MasterPasswordHash` cannot be displayed.
//! fn needs_display<T: std::fmt::Display>() {}
//! needs_display::<tyr_identity_domain::MasterPasswordHash>();
//! ```
//!
//! ```compile_fail
//! // `TotpCode` cannot be cloned.
//! fn needs_clone<T: Clone>() {}
//! needs_clone::<tyr_identity_domain::TotpCode>();
//! ```
//!
//! ```compile_fail
//! // `TotpCode` cannot be displayed.
//! fn needs_display<T: std::fmt::Display>() {}
//! needs_display::<tyr_identity_domain::TotpCode>();
//! ```
//!
//! ```compile_fail
//! // `AccessToken` cannot be cloned.
//! fn needs_clone<T: Clone>() {}
//! needs_clone::<tyr_identity_domain::AccessToken>();
//! ```
//!
//! ```compile_fail
//! // `AccessToken` cannot be displayed.
//! fn needs_display<T: std::fmt::Display>() {}
//! needs_display::<tyr_identity_domain::AccessToken>();
//! ```
//!
//! ```compile_fail
//! // A refresh token cannot be displayed.
//! fn needs_display<T: std::fmt::Display>() {}
//! needs_display::<tyr_identity_domain::RefreshToken>();
//! ```

use core::fmt;
use std::path::{Path, PathBuf};
use std::str::FromStr;

use thiserror::Error;
use tyr_cipherstring::CipherString;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// The longest email accepted, in bytes (RFC 5321).
pub const EMAIL_MAX_LEN: usize = 320;

/// Why a server URL was refused. The message names the rule, never the input.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum ServerUrlError {
    /// The URL does not start with `https://` or `http://`.
    #[error("the server URL must start with https://")]
    Scheme,
    /// `http://` is allowed only for `localhost`, `127.0.0.1` and `[::1]` (`TM-NET-2`).
    #[error("plain http is allowed only for localhost, 127.0.0.1 and [::1]")]
    InsecureHost,
    /// The URL has no host.
    #[error("the server URL has no host")]
    NoHost,
    /// The host holds a character a host name does not.
    #[error("the server URL has an invalid host")]
    Host,
    /// The port is not made of digits, or does not fit.
    #[error("the server URL has an invalid port")]
    Port,
    /// The path holds a character outside letters, digits, `-`, `.`, `_`, `~` and `/`.
    #[error("the server URL has an invalid path")]
    Path,
    /// The URL has user information, a query, a fragment, a `%` or whitespace.
    #[error("the server URL must have no user information, query, fragment, % or whitespace")]
    Forbidden,
}

/// The base URL of a Vaultwarden server, in its normal form: lower-case scheme and host, no
/// trailing slash (`TM-NET-2`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerUrl(String);

impl ServerUrl {
    /// Parse `text`. The accepted grammar is `https://host[:port][/path]`, or `http://` with the
    /// host exactly `localhost`, `127.0.0.1` or `[::1]`.
    ///
    /// # Errors
    ///
    /// The [`ServerUrlError`] of the first rule the text breaks.
    pub fn parse(text: &str) -> Result<Self, ServerUrlError> {
        if text
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || matches!(c, '%' | '?' | '#' | '@'))
        {
            return Err(ServerUrlError::Forbidden);
        }
        let lower_scheme = |prefix: &str| {
            text.get(..prefix.len())
                .is_some_and(|head| head.eq_ignore_ascii_case(prefix))
        };
        let (scheme, rest) = if lower_scheme("https://") {
            ("https", &text["https://".len()..])
        } else if lower_scheme("http://") {
            ("http", &text["http://".len()..])
        } else {
            return Err(ServerUrlError::Scheme);
        };
        let (authority, path) = rest.find('/').map_or((rest, ""), |i| rest.split_at(i));
        let (host, port) = split_host_port(authority)?;
        let host = host.to_ascii_lowercase();
        if host.is_empty() {
            return Err(ServerUrlError::NoHost);
        }
        if !valid_host(&host) {
            return Err(ServerUrlError::Host);
        }
        if scheme == "http" && !matches!(host.as_str(), "localhost" | "127.0.0.1" | "[::1]") {
            return Err(ServerUrlError::InsecureHost);
        }
        if let Some(port) = port
            && (port.is_empty()
                || !port.bytes().all(|b| b.is_ascii_digit())
                || port.parse::<u16>().is_err())
        {
            return Err(ServerUrlError::Port);
        }
        if !path
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~' | b'/'))
        {
            return Err(ServerUrlError::Path);
        }
        let mut url = format!("{scheme}://{host}");
        if let Some(port) = port {
            url.push(':');
            url.push_str(port);
        }
        url.push_str(path.trim_end_matches('/'));
        Ok(Self(url))
    }

    /// The URL in its normal form.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

fn split_host_port(authority: &str) -> Result<(&str, Option<&str>), ServerUrlError> {
    if authority.starts_with('[') {
        let end = authority.find(']').ok_or(ServerUrlError::Host)?;
        let (host, rest) = authority.split_at(end + 1);
        return match rest {
            "" => Ok((host, None)),
            _ => rest
                .strip_prefix(':')
                .map(|port| (host, Some(port)))
                .ok_or(ServerUrlError::Host),
        };
    }
    Ok(authority
        .split_once(':')
        .map_or((authority, None), |(host, port)| (host, Some(port))))
}

fn valid_host(host: &str) -> bool {
    host.strip_prefix('[')
        .and_then(|inner| inner.strip_suffix(']'))
        .map_or_else(
            || {
                host.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'))
            },
            |literal| {
                !literal.is_empty()
                    && literal
                        .bytes()
                        .all(|b| b.is_ascii_hexdigit() || matches!(b, b':' | b'.'))
            },
        )
}

/// Why an email was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum EmailError {
    /// Empty after trimming.
    #[error("the email is empty")]
    Empty,
    /// No `@`.
    #[error("the email has no @")]
    NoAt,
    /// A control character.
    #[error("the email has a control character")]
    Control,
    /// More than 320 bytes.
    #[error("the email is too long")]
    TooLong,
}

/// The email of the account. PRIVATE: `Debug` prints no content (`TM-LEAK-2`).
#[derive(Clone, PartialEq, Eq)]
pub struct Email(String);

impl Email {
    /// Trim `text` and check it.
    ///
    /// # Errors
    ///
    /// The [`EmailError`] of the first rule the text breaks.
    pub fn parse(text: &str) -> Result<Self, EmailError> {
        let text = text.trim();
        if text.is_empty() {
            return Err(EmailError::Empty);
        }
        if text.chars().any(char::is_control) {
            return Err(EmailError::Control);
        }
        if !text.contains('@') {
            return Err(EmailError::NoAt);
        }
        if text.len() > EMAIL_MAX_LEN {
            return Err(EmailError::TooLong);
        }
        Ok(Self(text.to_owned()))
    }

    /// The email.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for Email {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Email(..)")
    }
}

/// The text is not a lower-case UUID.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[error("the device identifier is not a lower-case UUID")]
pub struct DeviceIdError;

/// The device identifier, a lower-case UUID. PRIVATE: `Debug` prints no content. Generating one
/// is not this crate's job.
#[derive(Clone, PartialEq, Eq)]
pub struct DeviceId(String);

impl DeviceId {
    /// Check `text` against the schema's `uuid` pattern.
    ///
    /// # Errors
    ///
    /// [`DeviceIdError`] when `text` is not a lower-case 8-4-4-4-12 UUID.
    pub fn parse(text: &str) -> Result<Self, DeviceIdError> {
        let groups: Vec<&str> = text.split('-').collect();
        let well_formed = groups.len() == 5
            && groups.iter().zip([8, 4, 4, 4, 12]).all(|(group, len)| {
                group.len() == len
                    && group
                        .bytes()
                        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            });
        if well_formed {
            Ok(Self(text.to_owned()))
        } else {
            Err(DeviceIdError)
        }
    }

    /// The identifier.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for DeviceId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("DeviceId(..)")
    }
}

/// The key derivation of the account, as the server reported it. Raw numbers: the agent owns
/// the bounds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KdfParams {
    /// PBKDF2-HMAC-SHA256.
    Pbkdf2 {
        /// Iteration count.
        iterations: u32,
    },
    /// Argon2id.
    Argon2id {
        /// Iteration count.
        iterations: u32,
        /// Memory in MiB.
        memory_mib: u32,
        /// Parallelism.
        parallelism: u32,
    },
}

/// The user key as the server delivered it, encrypted under the stretched master key: a type 2
/// cipherstring by construction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProtectedUserKey(CipherString);

impl ProtectedUserKey {
    /// Wrap a parsed cipherstring.
    #[must_use]
    pub const fn new(cipherstring: CipherString) -> Self {
        Self(cipherstring)
    }

    /// The wire form, `2.<iv>|<ciphertext>|<mac>`.
    #[must_use]
    pub fn to_wire(&self) -> String {
        self.0.to_wire()
    }
}

impl FromStr for ProtectedUserKey {
    type Err = tyr_cipherstring::ParseError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        text.parse().map(Self)
    }
}

/// The refresh token. SECRET: it is zeroized on drop, and has no `Clone`, `Display`, serde or
/// derived `Debug` (`TM-MEM-8`, `TM-LEAK-1`).
pub struct RefreshToken(String);

impl RefreshToken {
    /// Take ownership of `token`.
    #[must_use]
    pub const fn new(token: String) -> Self {
        Self(token)
    }

    /// The token, for the one place that stores or sends it.
    #[must_use]
    pub fn expose_str(&self) -> &str {
        &self.0
    }
}

impl Drop for RefreshToken {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl ZeroizeOnDrop for RefreshToken {}

impl fmt::Debug for RefreshToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RefreshToken(..)")
    }
}

/// The master password, as typed. SECRET: it is zeroized on drop, and has no `Clone`, `Display`,
/// serde or derived `Debug` (`TM-MEM-8`, `TM-MEM-12`).
pub struct MasterPassword(Vec<u8>);

impl MasterPassword {
    /// Take ownership of `bytes`.
    #[must_use]
    pub const fn new(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }

    /// The bytes, for the one place that hands them to the agent.
    #[must_use]
    pub fn expose_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl Drop for MasterPassword {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl ZeroizeOnDrop for MasterPassword {}

impl fmt::Debug for MasterPassword {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("MasterPassword(..)")
    }
}

macro_rules! secret_text {
    ($(#[$doc:meta])* $name:ident) => {
        $(#[$doc])*
        pub struct $name(String);

        impl $name {
            /// Take ownership of `text`.
            #[must_use]
            pub const fn new(text: String) -> Self {
                Self(text)
            }

            /// The text, for the one place that sends it.
            #[must_use]
            pub fn expose_str(&self) -> &str {
                &self.0
            }
        }

        impl Drop for $name {
            fn drop(&mut self) {
                self.0.zeroize();
            }
        }

        impl ZeroizeOnDrop for $name {}

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(concat!(stringify!($name), "(..)"))
            }
        }
    };
}

secret_text! {
    /// The master password hash sent to the server (base64). SECRET: zeroized on drop, no
    /// `Clone`, `Display`, serde or derived `Debug` (`TM-MEM-8`).
    MasterPasswordHash
}

secret_text! {
    /// A two-factor code, as typed. SECRET: zeroized on drop, no `Clone`, `Display`, serde or
    /// derived `Debug` (`TM-MEM-8`).
    TotpCode
}

secret_text! {
    /// The access token. SECRET: zeroized on drop, no `Clone`, `Display`, serde or derived `Debug`
    /// (`TM-MEM-8`). It is never stored (`TM-DISK-4`).
    AccessToken
}

/// The key derivation the server reported at prelogin: one `tyr` can store, or one it cannot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kdf {
    /// Parameters of a KDF type `tyr` knows.
    Known(KdfParams),
    /// Another KDF type: passed to the agent, which answers `unsupported`. It cannot be stored in
    /// a [`Session`].
    Unknown,
}

/// The path of an extra CA file was not absolute.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[error("the CA file path is not absolute")]
pub struct CaFileError;

/// The absolute path of an extra CA file. PRIVATE: `Debug` prints no content.
#[derive(Clone, PartialEq, Eq)]
pub struct CaFile(PathBuf);

impl CaFile {
    /// Check that `path` is absolute.
    ///
    /// # Errors
    ///
    /// [`CaFileError`] when it is not.
    pub fn new(path: PathBuf) -> Result<Self, CaFileError> {
        if path.is_absolute() {
            Ok(Self(path))
        } else {
            Err(CaFileError)
        }
    }

    /// The path.
    #[must_use]
    pub fn as_path(&self) -> &Path {
        &self.0
    }
}

impl fmt::Debug for CaFile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("CaFile(..)")
    }
}

/// The account: kept across logout.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Account {
    /// The server.
    pub server: ServerUrl,
    /// The email.
    pub email: Email,
    /// This installation's identifier.
    pub device_id: DeviceId,
    /// An extra CA file for TLS, when one was given.
    pub ca_file: Option<CaFile>,
}

/// The session: deleted by logout.
pub struct Session {
    /// The refresh token.
    pub refresh_token: RefreshToken,
    /// The KDF of the account.
    pub kdf: KdfParams,
    /// The protected user key.
    pub protected_key: ProtectedUserKey,
}

impl fmt::Debug for Session {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Session")
    }
}
