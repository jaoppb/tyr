//! Requests of the protocol, version 2 (`ipc-contract.md` sections 4 to 7).
//!
//! No line that carries a secret passes through `serde_json::Value`, an untagged enum or a
//! flattened struct: the secret fields are borrowed from the line, decoded into the zeroizing
//! types of this crate, and encoded straight into a [`LineBuffer`] (`TM-MEM-12`, `TM-SOCK-7`).

use std::fmt;
use std::io::{self, Write};

use base64ct::{Base64, Encoding};
use serde::de::IgnoredAny;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use thiserror::Error;
use zeroize::Zeroizing;

use crate::framing::{LineBuffer, LineTooLong};
use crate::read::{ItemGetRequest, ItemListRequest, ItemTotpRequest};
use crate::secret::SecretBytes;
use crate::write::{self, WriteRequest, encode_write};

/// The protocol version this crate speaks.
pub const PROTOCOL_VERSION: u32 = 2;

/// The `id` of a request: a string or an integer chosen by the CLI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum Id {
    /// An integer id.
    Int(i64),
    /// A string id.
    Str(String),
}

/// A well-formed request line.
pub struct Request {
    /// The request id, echoed in the response.
    pub id: Id,
    /// The request type.
    pub kind: RequestKind,
    /// The profile the request names, `None` for the default one. Never on `hello`.
    pub profile: Option<String>,
}

impl fmt::Debug for Request {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Request")
            .field("id", &self.id)
            .field("type", &self.kind.type_name())
            .finish_non_exhaustive()
    }
}

/// The `type` of a request.
pub enum RequestKind {
    /// The handshake.
    Hello {
        /// The protocol version the client speaks.
        protocol: i64,
    },
    /// The lock state query.
    Status,
    /// Unlock with the master password.
    Unlock(Unlock),
    /// Drop the keys.
    Lock {
        /// Every profile's key (`ipc-contract.md` section 6.10).
        all: bool,
    },
    /// What `auth status` prints.
    Account,
    /// Sign in, or only check that a sign-in would be accepted.
    SignIn(Box<SignIn>),
    /// Sign out.
    SignOut {
        /// Every signed-in profile (`ipc-contract.md` section 6.8).
        all: bool,
    },
    /// Sync the vault.
    Sync,
    /// What `auth list` prints: every profile. It names none.
    Profiles,
    /// Exit as on `SIGTERM` (`ipc-contract.md` section 6.26). It names no profile.
    Stop,
    /// The login items of the read view.
    ItemList(ItemListRequest),
    /// One item.
    ItemGet(Box<ItemGetRequest>),
    /// The current code of one item.
    ItemTotp(Box<ItemTotpRequest>),
    /// The folders.
    FolderList,
    /// One of the seven writes (`ipc-contract.md` section 6.17), its check included.
    Write(Box<WriteRequest>),
    /// Any other `type` string: well formed, answered by the agent according to what it implements.
    Other(String),
}

impl RequestKind {
    /// The `type` string of the request.
    #[must_use]
    pub fn type_name(&self) -> &str {
        match self {
            Self::Hello { .. } => "hello",
            Self::Status => "status",
            Self::Unlock(_) => "unlock",
            Self::Lock { .. } => "lock",
            Self::Account => "account",
            Self::SignIn(_) => "sign-in",
            Self::SignOut { .. } => "sign-out",
            Self::Sync => "sync",
            Self::Profiles => "profiles",
            Self::Stop => "stop",
            Self::ItemList(_) => "item-list",
            Self::ItemGet(_) => "item-get",
            Self::ItemTotp(_) => "item-totp",
            Self::FolderList => "folder-list",
            Self::Write(write) => write.body.type_name(),
            Self::Other(name) => name,
        }
    }
}

impl fmt::Debug for RequestKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Hello { protocol } => {
                f.debug_struct("Hello").field("protocol", protocol).finish()
            }
            Self::Status => f.write_str("Status"),
            Self::Unlock(_) => f.write_str("Unlock"),
            Self::Lock { all } => f.debug_struct("Lock").field("all", all).finish(),
            Self::Account => f.write_str("Account"),
            Self::SignIn(_) => f.write_str("SignIn"),
            Self::SignOut { all } => f.debug_struct("SignOut").field("all", all).finish(),
            Self::Sync => f.write_str("Sync"),
            Self::Profiles => f.write_str("Profiles"),
            Self::Stop => f.write_str("Stop"),
            Self::ItemList(_) => f.write_str("ItemList"),
            Self::ItemGet(_) => f.write_str("ItemGet"),
            Self::ItemTotp(_) => f.write_str("ItemTotp"),
            Self::FolderList => f.write_str("FolderList"),
            Self::Write(write) => write.fmt(f),
            Self::Other(name) => f.debug_tuple("Other").field(name).finish(),
        }
    }
}

/// The `unlock` request (`ipc-contract.md` section 6.9).
pub struct Unlock {
    /// The master password bytes.
    pub password: SecretBytes,
    /// The account stamp the CLI was given; a missing one is answered `not_logged_in`, not
    /// refused as a parse error.
    pub stamp: Option<String>,
}

/// The `sign-in` request (`ipc-contract.md` section 6.7). The server, the email and the path are
/// PRIVATE, the password and the code SECRET: no `Debug`.
pub struct SignIn {
    /// The server as typed on the command line.
    pub server: Option<String>,
    /// The email as typed.
    pub email: Option<String>,
    /// The CA file path, made absolute by the CLI.
    pub ca_file: Option<String>,
    /// The master password; present unless `check`.
    pub password: Option<SecretBytes>,
    /// The code of the second factor.
    pub totp_code: Option<SecretBytes>,
    /// Only check what needs no password.
    pub check: bool,
}

/// What the envelope of a request line says, without any field of its request type.
///
/// The supervisor routes on it (`ipc-contract.md` section 11.1), and [`parse_request`] starts from
/// it, so that the two never read one line two ways.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Route {
    /// The request id.
    pub id: Id,
    /// The `type` string.
    pub kind: String,
    /// The profile the request names, `None` for the default one. Never on `hello` or `profiles`.
    pub profile: Option<String>,
    /// `all` of a `lock` or a `sign-out`; `false` for every other request.
    pub all: bool,
    /// The protocol version of a `hello`; `None` for every other request.
    pub protocol: Option<i64>,
}

/// A line that is not a valid request. Answered with `invalid_request`.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("{message}")]
pub struct InvalidRequest {
    /// The request `id` when it could be read.
    pub id: Option<Id>,
    /// Why the line was rejected.
    pub message: &'static str,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum IdField {
    Int(i64),
    Str(String),
    Other(IgnoredAny),
}

#[derive(Deserialize)]
#[serde(untagged)]
enum TypeField {
    Str(String),
    Other(IgnoredAny),
}

#[derive(Deserialize)]
struct Envelope {
    id: Option<IdField>,
    #[serde(rename = "type")]
    kind: Option<TypeField>,
    protocol: Option<Value>,
    profile: Option<Value>,
    all: Option<Value>,
}

#[derive(Deserialize)]
struct UnlockWire<'a> {
    #[serde(borrow)]
    password: &'a str,
    stamp: Option<Value>,
}

#[derive(Deserialize)]
struct SignInWire<'a> {
    server: Option<String>,
    email: Option<String>,
    ca_file: Option<String>,
    #[serde(borrow)]
    password: Option<&'a str>,
    #[serde(borrow)]
    totp_code: Option<&'a str>,
    check: Option<bool>,
}

const BAD_FIELDS: &str = "a field is missing, has the wrong type, or is not valid base64";

/// Decode standard padded base64 into a zeroizing buffer of exact size. `None` when the text is
/// not valid base64.
pub fn decode_secret(text: &str) -> Option<SecretBytes> {
    if !text.len().is_multiple_of(4) {
        return None;
    }
    let mut buffer = Zeroizing::new(vec![0_u8; text.len() / 4 * 3]);
    let Ok(decoded) = Base64::decode(text, &mut buffer) else {
        return None;
    };
    let length = decoded.len();
    buffer.truncate(length);
    Some(SecretBytes::from_zeroizing(buffer))
}

/// Whether `name` is a profile name: 1 to 32 characters of `a-z`, `0-9`, `-` and `_`, starting with
/// a letter or a digit (`ipc-contract.md` section 6.1).
#[must_use]
pub fn is_profile_name(name: &str) -> bool {
    let lead = |byte: u8| byte.is_ascii_lowercase() || byte.is_ascii_digit();
    name.len() <= 32
        && name.bytes().next().is_some_and(lead)
        && name
            .bytes()
            .all(|byte| lead(byte) || byte == b'-' || byte == b'_')
}

/// A stamp that is missing or not a string reads as none: the agent answers it (`ipc-contract.md`
/// section 6.9).
fn parse_unlock(line: &[u8], id: &Id) -> Result<Unlock, InvalidRequest> {
    let bad = || InvalidRequest {
        id: Some(id.clone()),
        message: BAD_FIELDS,
    };
    let wire: UnlockWire<'_> = serde_json::from_slice(line).map_err(|_| bad())?;
    Ok(Unlock {
        password: decode_secret(wire.password).ok_or_else(bad)?,
        stamp: match wire.stamp {
            Some(Value::String(stamp)) => Some(stamp),
            _ => None,
        },
    })
}

/// The profile the request names: absent or `null` is the default. `hello` has none.
fn parse_profile(
    kind: &str,
    profile: Option<Value>,
    id: &Id,
) -> Result<Option<String>, InvalidRequest> {
    match (kind, profile) {
        ("hello" | "profiles" | "stop", _) | (_, None) => Ok(None),
        (_, Some(Value::String(name))) if is_profile_name(&name) => Ok(Some(name)),
        (_, Some(_)) => Err(InvalidRequest {
            id: Some(id.clone()),
            message: BAD_FIELDS,
        }),
    }
}

/// The `all` of `lock` or `sign-out`: an optional boolean, which a `profile` excludes.
fn parse_all(all: Option<&Value>, profile: Option<&str>, id: &Id) -> Result<bool, InvalidRequest> {
    match all {
        None => Ok(false),
        Some(Value::Bool(all)) if !(*all && profile.is_some()) => Ok(*all),
        Some(_) => Err(InvalidRequest {
            id: Some(id.clone()),
            message: BAD_FIELDS,
        }),
    }
}

/// Read a `sign-in` request. A check carries no secret; anything else carries the password.
fn parse_sign_in(line: &[u8], id: &Id) -> Result<SignIn, InvalidRequest> {
    let bad = || InvalidRequest {
        id: Some(id.clone()),
        message: BAD_FIELDS,
    };
    let wire: SignInWire<'_> = serde_json::from_slice(line).map_err(|_| bad())?;
    let secret = |text: Option<&str>| {
        text.map(|text| decode_secret(text).ok_or_else(bad))
            .transpose()
    };
    let check = wire.check == Some(true);
    let password = secret(wire.password)?;
    let totp_code = secret(wire.totp_code)?;
    if check && (password.is_some() || totp_code.is_some()) {
        return Err(bad());
    }
    if !check && password.is_none() {
        return Err(bad());
    }
    Ok(SignIn {
        server: wire.server,
        email: wire.email,
        ca_file: wire.ca_file,
        password,
        totp_code,
        check,
    })
}

/// A read request whose fields are well typed and follow its rules.
fn parse_read<T: serde::de::DeserializeOwned>(
    line: &[u8],
    is_valid: impl FnOnce(&T) -> bool,
) -> Option<T> {
    // What is wrong is not reported: the answer is one `invalid_request`.
    // arch-lint: allow(no-silent-result-drop)
    serde_json::from_slice(line).ok().filter(is_valid)
}

/// A request whose body is a plain object of PRIVATE strings.
#[derive(Serialize)]
struct ReadLine<'a, T> {
    id: &'a Id,
    #[serde(rename = "type")]
    kind: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    profile: Option<&'a str>,
    #[serde(flatten)]
    body: &'a T,
}

/// The end of a request line: the profile, when it is not the default, and the brace.
pub fn close_line(line: &mut LineBuffer, profile: Option<&str>) -> io::Result<()> {
    if let Some(profile) = profile {
        line.write_all(b",\"profile\":")?;
        json(line, profile)?;
    }
    line.write_all(b"}")
}

fn encode_read<T: Serialize>(
    id: &Id,
    kind: &str,
    body: &T,
    profile: Option<&str>,
) -> Result<LineBuffer, LineTooLong> {
    let mut line = LineBuffer::new();
    let result = json(
        &mut line,
        &ReadLine {
            id,
            kind,
            profile,
            body,
        },
    );
    finish(result, line)
}

/// Read the envelope of one request line (without its newline). Every other field is skipped
/// without being copied, a secret included, and is not checked.
///
/// # Errors
///
/// Returns [`InvalidRequest`] when the line is not a JSON object, `id`, `type`, `profile` or `all`
/// is wrong, or a `hello` has no protocol.
pub fn parse_route(line: &[u8]) -> Result<Route, InvalidRequest> {
    let invalid = |id: Option<Id>, message| InvalidRequest { id, message };
    let Ok(envelope) = serde_json::from_slice::<Envelope>(line) else {
        return Err(invalid(None, "the line is not a JSON object"));
    };
    let id = match envelope.id {
        Some(IdField::Int(n)) => Some(Id::Int(n)),
        Some(IdField::Str(s)) => Some(Id::Str(s)),
        Some(IdField::Other(_)) | None => None,
    }
    .ok_or_else(|| {
        invalid(
            None,
            "`id` is missing or is neither a string nor an integer",
        )
    })?;
    let Some(TypeField::Str(kind)) = envelope.kind else {
        return Err(invalid(Some(id), "`type` is missing or is not a string"));
    };
    let profile = parse_profile(&kind, envelope.profile, &id)?;
    let mut all = false;
    let mut protocol = None;
    match kind.as_str() {
        "hello" => match envelope.protocol.as_ref().and_then(Value::as_i64) {
            Some(version) => protocol = Some(version),
            None => {
                return Err(invalid(
                    Some(id),
                    "`protocol` is missing or is not an integer",
                ));
            }
        },
        "lock" | "sign-out" => all = parse_all(envelope.all.as_ref(), profile.as_deref(), &id)?,
        _ => {}
    }
    Ok(Route {
        id,
        kind,
        profile,
        all,
        protocol,
    })
}

/// Parse one request line (without its newline). Unknown fields are ignored.
///
/// # Errors
///
/// Returns [`InvalidRequest`] when the line is not a valid request.
pub fn parse_request(line: &[u8]) -> Result<Request, InvalidRequest> {
    let Route {
        id,
        kind,
        profile,
        all,
        protocol,
    } = parse_route(line)?;
    let bad = |id: &Id| InvalidRequest {
        id: Some(id.clone()),
        message: BAD_FIELDS,
    };
    let kind = match kind.as_str() {
        // `parse_route` refuses a `hello` without one.
        "hello" => RequestKind::Hello {
            protocol: protocol.ok_or_else(|| bad(&id))?,
        },
        "status" => RequestKind::Status,
        "account" => RequestKind::Account,
        "sync" => RequestKind::Sync,
        "profiles" => RequestKind::Profiles,
        "stop" => RequestKind::Stop,
        "folder-list" => RequestKind::FolderList,
        "item-list" => RequestKind::ItemList(
            parse_read(line, ItemListRequest::is_valid).ok_or_else(|| bad(&id))?,
        ),
        "item-get" => RequestKind::ItemGet(Box::new(
            parse_read(line, ItemGetRequest::is_valid).ok_or_else(|| bad(&id))?,
        )),
        "item-totp" => RequestKind::ItemTotp(Box::new(
            parse_read(line, ItemTotpRequest::is_valid).ok_or_else(|| bad(&id))?,
        )),
        "lock" => RequestKind::Lock { all },
        "sign-out" => RequestKind::SignOut { all },
        "sign-in" => RequestKind::SignIn(Box::new(parse_sign_in(line, &id)?)),
        "unlock" => RequestKind::Unlock(parse_unlock(line, &id)?),
        "item-create" | "item-edit" | "item-delete" | "item-restore" | "item-repair"
        | "folder-create" | "folder-rename" | "folder-delete" => {
            RequestKind::Write(Box::new(write::parse(&kind, line).ok_or_else(|| bad(&id))?))
        }
        other => RequestKind::Other(other.to_owned()),
    };
    Ok(Request { id, kind, profile })
}

fn json<W: Write, T: Serialize + ?Sized>(writer: &mut W, value: &T) -> io::Result<()> {
    serde_json::to_writer(writer, value).map_err(io::Error::from)
}

fn finish(result: io::Result<()>, mut line: LineBuffer) -> Result<LineBuffer, LineTooLong> {
    result.map_err(|_| LineTooLong)?;
    line.finish()?;
    Ok(line)
}

/// Encode a request as one line, newline included.
///
/// # Errors
///
/// [`LineTooLong`] when the line would pass the limit.
pub fn encode_request(request: &Request) -> Result<LineBuffer, LineTooLong> {
    let profile = request.profile.as_deref();
    match &request.kind {
        RequestKind::Unlock(unlock) => encode_unlock(
            &request.id,
            &unlock.password,
            unlock.stamp.as_deref(),
            profile,
        ),
        RequestKind::SignIn(sign_in) => encode_sign_in(&request.id, sign_in.as_ref(), profile),
        RequestKind::ItemList(body) => encode_read(&request.id, "item-list", body, profile),
        RequestKind::ItemGet(body) => encode_read(&request.id, "item-get", body.as_ref(), profile),
        RequestKind::ItemTotp(body) => {
            encode_read(&request.id, "item-totp", body.as_ref(), profile)
        }
        RequestKind::Write(write) => encode_write(&request.id, write, profile),
        kind => {
            let mut line = LineBuffer::new();
            let result = (|| {
                line.write_all(b"{\"id\":")?;
                json(&mut line, &request.id)?;
                line.write_all(b",\"type\":")?;
                json(&mut line, kind.type_name())?;
                if let RequestKind::Hello { protocol } = kind {
                    write!(line, ",\"protocol\":{protocol}")?;
                }
                if matches!(
                    kind,
                    RequestKind::Lock { all: true } | RequestKind::SignOut { all: true }
                ) {
                    line.write_all(b",\"all\":true")?;
                }
                close_line(&mut line, profile)
            })();
            finish(result, line)
        }
    }
}

/// A place the `encrypt` request is written to: the real line, or a counter that only measures
/// it. One code path writes both, so a measured length is the encoded length.
pub trait Sink: Write {
    /// Write the standard padded base64 of `data`.
    fn base64(&mut self, data: &[u8]) -> io::Result<()>;
}

impl Sink for LineBuffer {
    fn base64(&mut self, data: &[u8]) -> io::Result<()> {
        self.push_base64(data)
            .map_err(|_| io::Error::from(io::ErrorKind::OutOfMemory))
    }
}

impl Sink for Counter {
    fn base64(&mut self, data: &[u8]) -> io::Result<()> {
        self.0 += data.len().div_ceil(3) * 4;
        Ok(())
    }
}

/// Encode a `sign-in` request, borrowing the secrets.
///
/// # Errors
///
/// [`LineTooLong`] when the line would pass the limit.
pub fn encode_sign_in(
    id: &Id,
    sign_in: &SignIn,
    profile: Option<&str>,
) -> Result<LineBuffer, LineTooLong> {
    let mut line = LineBuffer::new();
    let result = (|| {
        line.write_all(b"{\"id\":")?;
        json(&mut line, id)?;
        line.write_all(b",\"type\":\"sign-in\"")?;
        for (name, value) in [
            ("server", &sign_in.server),
            ("email", &sign_in.email),
            ("ca_file", &sign_in.ca_file),
        ] {
            write!(line, ",\"{name}\":")?;
            json(&mut line, value)?;
        }
        for (name, secret) in [
            ("password", &sign_in.password),
            ("totp_code", &sign_in.totp_code),
        ] {
            if let Some(secret) = secret {
                write!(line, ",\"{name}\":\"")?;
                line.push_base64(secret.expose_bytes())
                    .map_err(|_| io::Error::from(io::ErrorKind::OutOfMemory))?;
                line.write_all(b"\"")?;
            }
        }
        if sign_in.check {
            line.write_all(b",\"check\":true")?;
        }
        close_line(&mut line, profile)
    })();
    finish(result, line)
}

/// Encode an `unlock` request, borrowing the password.
///
/// # Errors
///
/// [`LineTooLong`] when the line would pass the limit.
pub fn encode_unlock(
    id: &Id,
    password: &SecretBytes,
    stamp: Option<&str>,
    profile: Option<&str>,
) -> Result<LineBuffer, LineTooLong> {
    let mut line = LineBuffer::new();
    let result = (|| {
        line.write_all(b"{\"id\":")?;
        json(&mut line, id)?;
        line.write_all(b",\"type\":\"unlock\",\"password\":\"")?;
        line.push_base64(password.expose_bytes())
            .map_err(|_| io::Error::from(io::ErrorKind::OutOfMemory))?;
        line.write_all(b"\",\"stamp\":")?;
        json(&mut line, &stamp)?;
        close_line(&mut line, profile)
    })();
    finish(result, line)
}

pub struct Counter(pub usize);

impl Write for Counter {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.0 += data.len();
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// [`parse_request`], after checking that [`parse_route`] reads the line the same way. Every test
/// of a request in this crate parses with it.
#[cfg(test)]
pub fn agreeing(line: &[u8]) -> Result<Request, InvalidRequest> {
    let request = parse_request(line);
    match (parse_route(line), &request) {
        (Ok(route), Ok(request)) => {
            assert_eq!(route.id, request.id);
            assert_eq!(route.kind, request.kind.type_name());
            assert_eq!(route.profile, request.profile);
            let all = matches!(
                request.kind,
                RequestKind::Lock { all: true } | RequestKind::SignOut { all: true }
            );
            assert_eq!(route.all, all);
            let protocol = match request.kind {
                RequestKind::Hello { protocol } => Some(protocol),
                _ => None,
            };
            assert_eq!(route.protocol, protocol);
        }
        // A wrong field of the request type: only the full parse sees it.
        (Ok(route), Err(error)) => assert_eq!(Some(route.id), error.id),
        (Err(refused), Err(error)) => assert_eq!(&refused, error),
        (Err(_), Ok(_)) => panic!("parse_route refuses a line that parse_request accepts"),
    }
    request
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::message::agreeing as parse_request;

    fn text(line: &LineBuffer) -> &str {
        std::str::from_utf8(line.as_bytes()).unwrap().trim_end()
    }

    #[test]
    fn hello_request_matches_the_contract_example() {
        let request = parse_request(br#"{"id": 1, "type": "hello", "protocol": 1}"#).unwrap();
        assert_eq!(request.id, Id::Int(1));
        assert!(matches!(request.kind, RequestKind::Hello { protocol: 1 }));
        assert_eq!(
            text(&encode_request(&request).unwrap()),
            r#"{"id":1,"type":"hello","protocol":1}"#
        );
    }

    #[test]
    fn status_and_lock_requests() {
        let request = parse_request(br#"{"id": "a-1", "type": "status", "extra": [1]}"#).unwrap();
        assert_eq!(request.id, Id::Str("a-1".into()));
        assert!(matches!(request.kind, RequestKind::Status));
        let lock = parse_request(br#"{"id": 4, "type": "lock", "account": "x"}"#).unwrap();
        assert!(matches!(lock.kind, RequestKind::Lock { all: false }));
        assert_eq!(
            text(&encode_request(&lock).unwrap()),
            r#"{"id":4,"type":"lock"}"#
        );
    }

    #[test]
    fn unknown_types_are_well_formed() {
        let request = parse_request(br#"{"id": 3, "type": "profiles", "profile": 1}"#).unwrap();
        assert!(matches!(request.kind, RequestKind::Profiles));
        assert_eq!(request.profile, None);
        let request = parse_request(br#"{"id": 3, "type": "export", "x": "y"}"#).unwrap();
        assert!(matches!(request.kind, RequestKind::Other(ref name) if name == "export"));
    }

    #[test]
    fn unlock_matches_the_contract_example_and_round_trips() {
        let line = br#"{"id": 9, "type": "unlock", "password": "ZXhhbXBsZS1wYXNzd29yZA==",
 "stamp": "ZXhhbXBsZS1zdGFtcA", "account": "ignored"}"#;
        let request = parse_request(line).unwrap();
        let RequestKind::Unlock(unlock) = &request.kind else {
            panic!("not unlock")
        };
        assert_eq!(unlock.password.expose_bytes(), b"example-password");
        assert_eq!(unlock.stamp.as_deref(), Some("ZXhhbXBsZS1zdGFtcA"));
        let encoded = encode_request(&request).unwrap();
        assert_eq!(
            text(&encoded),
            r#"{"id":9,"type":"unlock","password":"ZXhhbXBsZS1wYXNzd29yZA==","stamp":"ZXhhbXBsZS1zdGFtcA"}"#
        );
    }

    #[test]
    fn a_missing_or_odd_stamp_is_not_a_parse_error() {
        for line in [
            r#"{"id":1,"type":"unlock","password":"YQ=="}"#,
            r#"{"id":1,"type":"unlock","password":"YQ==","stamp":null}"#,
            r#"{"id":1,"type":"unlock","password":"YQ==","stamp":7}"#,
        ] {
            let request = parse_request(line.as_bytes()).unwrap();
            assert!(
                matches!(request.kind, RequestKind::Unlock(ref unlock) if unlock.stamp.is_none()),
                "{line}"
            );
        }
    }

    #[test]
    fn the_removed_requests_of_protocol_1_are_unknown() {
        for name in [
            "decrypt",
            "encrypt",
            "encrypt-compare",
            "match-uri",
            "open-blob",
            "totp",
            "password-hash",
        ] {
            let line = format!(r#"{{"id":1,"type":"{name}","password":"YQ=="}}"#);
            let request = parse_request(line.as_bytes()).unwrap();
            assert!(matches!(request.kind, RequestKind::Other(ref kind) if kind == name));
        }
    }

    #[test]
    fn secret_field_errors_are_invalid_requests_with_the_id() {
        let cases: [&[u8]; 6] = [
            br#"{"id":9,"type":"unlock","stamp":"s"}"#,
            br#"{"id":9,"type":"unlock","password":5}"#,
            br#"{"id":9,"type":"unlock","password":"not base64!"}"#,
            br#"{"id":9,"type":"unlock","password":"YQ"}"#,
            br#"{"id":9,"type":"unlock","password":"YQ\/="}"#,
            br#"{"id":9,"type":"item-create","name":"n","password":5}"#,
        ];
        for line in cases {
            let error = parse_request(line)
                .err()
                .unwrap_or_else(|| panic!("valid: {}", String::from_utf8_lossy(line)));
            assert_eq!(
                error.id,
                Some(Id::Int(9)),
                "{}",
                String::from_utf8_lossy(line)
            );
        }
    }

    #[test]
    fn invalid_lines_are_reported_with_the_id_when_readable() {
        let cases: [(&[u8], Option<Id>); 7] = [
            (b"not json", None),
            (b"[1, 2]", None),
            (br#"{"type": "status"}"#, None),
            (br#"{"id": 1.5, "type": "status"}"#, None),
            (br#"{"id": 7}"#, Some(Id::Int(7))),
            (br#"{"id": 7, "type": 5}"#, Some(Id::Int(7))),
            (
                br#"{"id": 7, "type": "hello", "protocol": "1"}"#,
                Some(Id::Int(7)),
            ),
        ];
        for (line, id) in cases {
            assert_eq!(
                parse_request(line).unwrap_err().id,
                id,
                "{}",
                String::from_utf8_lossy(line)
            );
        }
    }

    #[test]
    fn a_route_reads_no_field_of_the_request_type() {
        let line = br#"{"id":2,"type":"unlock","password":"not base64!","profile":"work"}"#;
        assert_eq!(
            parse_route(line),
            Ok(Route {
                id: Id::Int(2),
                kind: "unlock".to_owned(),
                profile: Some("work".to_owned()),
                all: false,
                protocol: None,
            })
        );
        assert!(parse_request(line).is_err());
    }

    #[test]
    fn a_route_reads_every_request_type() {
        for name in [
            "hello",
            "status",
            "unlock",
            "lock",
            "account",
            "sign-in",
            "sign-out",
            "sync",
            "profiles",
            "item-list",
            "item-get",
            "item-totp",
            "folder-list",
            "item-create",
            "item-edit",
            "item-delete",
            "item-restore",
            "item-repair",
            "folder-create",
            "folder-rename",
            "folder-delete",
            "export",
        ] {
            for extra in ["", r#","profile":"work""#, r#","all":true"#, r#","all":1"#] {
                let line = format!(r#"{{"id":"a","type":"{name}","protocol":2{extra}}}"#);
                // What the two say is compared inside.
                let _request = parse_request(line.as_bytes());
            }
        }
    }

    #[test]
    fn debug_never_prints_a_secret() {
        let line = br#"{"id":1,"type":"unlock","password":"c2VjcmV0","stamp":"s"}"#;
        let request = parse_request(line).unwrap();
        let shown = format!("{request:?} {:?}", request.kind);
        assert!(
            !shown.contains("secret") && !shown.contains("c2VjcmV0"),
            "{shown}"
        );
    }
}

#[cfg(test)]
mod blob_tests {
    use super::*;
    use crate::message::agreeing as parse_request;

    fn parsed(line: &str) -> Result<RequestKind, InvalidRequest> {
        parse_request(line.as_bytes()).map(|request| request.kind)
    }

    #[test]
    fn a_profile_is_a_name_of_the_rule_or_absent() {
        for line in [
            r#"{"id":1,"type":"status"}"#,
            r#"{"id":1,"type":"status","profile":null}"#,
        ] {
            assert_eq!(parse_request(line.as_bytes()).unwrap().profile, None);
        }
        let named = parse_request(br#"{"id":1,"type":"sync","profile":"work-2_a"}"#).unwrap();
        assert_eq!(named.profile.as_deref(), Some("work-2_a"));
        for name in [r#""""#, r#""-a""#, r#""Work""#, "7", r#"["a"]"#] {
            let line = format!(r#"{{"id":1,"type":"status","profile":{name}}}"#);
            assert!(parse_request(line.as_bytes()).is_err(), "{name}");
        }
        let long = format!(
            r#"{{"id":1,"type":"status","profile":"{}"}}"#,
            "a".repeat(33)
        );
        assert!(parse_request(long.as_bytes()).is_err());
    }

    #[test]
    fn all_is_a_boolean_that_excludes_a_profile() {
        assert!(matches!(
            parsed(r#"{"id":1,"type":"sign-out","all":true}"#),
            Ok(RequestKind::SignOut { all: true })
        ));
        assert!(matches!(
            parsed(r#"{"id":1,"type":"lock","all":false,"profile":"default"}"#),
            Ok(RequestKind::Lock { all: false })
        ));
        assert!(parsed(r#"{"id":1,"type":"lock","all":true,"profile":"default"}"#).is_err());
        assert!(parsed(r#"{"id":1,"type":"lock","all":"yes"}"#).is_err());
    }

    #[test]
    fn a_sign_in_round_trips_and_a_check_carries_no_secret() {
        let sign_in = SignIn {
            server: Some("https://vault.example.test".to_owned()),
            email: None,
            ca_file: None,
            password: Some(SecretBytes::new(b"synthetic \"pass\"".to_vec())),
            totp_code: Some(SecretBytes::new(b"123456".to_vec())),
            check: false,
        };
        let line = encode_sign_in(&Id::Int(1), &sign_in, None).unwrap();
        let Ok(RequestKind::SignIn(back)) =
            parsed(std::str::from_utf8(line.as_bytes()).unwrap().trim_end())
        else {
            panic!("not a sign-in")
        };
        assert_eq!(back.server.as_deref(), Some("https://vault.example.test"));
        assert_eq!(back.password.unwrap().expose_bytes(), b"synthetic \"pass\"");
        assert_eq!(back.totp_code.unwrap().expose_bytes(), b"123456");
        assert!(!back.check);
        for refused in [
            r#"{"id":1,"type":"sign-in","check":true,"password":"eA=="}"#,
            r#"{"id":1,"type":"sign-in","check":true,"totp_code":"eA=="}"#,
            r#"{"id":1,"type":"sign-in"}"#,
            r#"{"id":1,"type":"sign-in","password":"not base64"}"#,
        ] {
            assert!(parsed(refused).is_err(), "{refused}");
        }
        assert!(matches!(
            parsed(r#"{"id":1,"type":"sign-in","check":true}"#),
            Ok(RequestKind::SignIn(check)) if check.check
        ));
    }
}
