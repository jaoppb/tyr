//! Requests and responses of the protocol, version 1 (`ipc-contract.md` sections 4 to 7).

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use thiserror::Error;

/// The protocol version this crate speaks.
pub const PROTOCOL_VERSION: u32 = 1;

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
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    /// The request id, echoed in the response.
    pub id: Id,
    /// The request type.
    pub kind: RequestKind,
}

/// The `type` of a request, as far as this slice interprets it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RequestKind {
    /// The handshake.
    Hello {
        /// The protocol version the client speaks.
        protocol: i64,
    },
    /// The lock state query.
    Status,
    /// Any other `type` string: well formed, answered by the agent according to what it implements.
    Other(String),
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

/// Parse one request line (without its newline). Unknown fields are ignored.
///
/// # Errors
///
/// Returns [`InvalidRequest`] when the line is not a valid request.
pub fn parse_request(line: &[u8]) -> Result<Request, InvalidRequest> {
    let invalid = |id: Option<Id>, message| InvalidRequest { id, message };
    let Ok(Value::Object(map)) = serde_json::from_slice::<Value>(line) else {
        return Err(invalid(None, "the line is not a JSON object"));
    };
    let id = match map.get("id") {
        Some(Value::String(s)) => Some(Id::Str(s.clone())),
        Some(Value::Number(n)) => n.as_i64().map(Id::Int),
        _ => None,
    }
    .ok_or_else(|| {
        invalid(
            None,
            "`id` is missing or is neither a string nor an integer",
        )
    })?;
    let Some(Value::String(kind)) = map.get("type") else {
        return Err(invalid(Some(id), "`type` is missing or is not a string"));
    };
    let kind = match kind.as_str() {
        "hello" => match map.get("protocol").and_then(Value::as_i64) {
            Some(protocol) => RequestKind::Hello { protocol },
            None => {
                return Err(invalid(
                    Some(id),
                    "`protocol` is missing or is not an integer",
                ));
            }
        },
        "status" => RequestKind::Status,
        other => RequestKind::Other(other.to_owned()),
    };
    Ok(Request { id, kind })
}

/// Encode a request as one line, newline included.
#[must_use]
pub fn encode_request(request: &Request) -> Vec<u8> {
    let mut object = Map::new();
    object.insert("id".into(), json!(request.id));
    match &request.kind {
        RequestKind::Hello { protocol } => {
            object.insert("type".into(), json!("hello"));
            object.insert("protocol".into(), json!(protocol));
        }
        RequestKind::Status => {
            object.insert("type".into(), json!("status"));
        }
        RequestKind::Other(name) => {
            object.insert("type".into(), json!(name));
        }
    }
    line(&Value::Object(object))
}

/// Stable error codes (`ipc-contract.md` section 7).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
    /// The agent is locked.
    Locked,
    /// The master password was wrong.
    WrongPassword,
    /// The request was malformed.
    InvalidRequest,
    /// The request type is not implemented.
    Unsupported,
    /// The request line exceeded the size bound.
    TooLarge,
    /// An unexpected failure in the agent.
    Internal,
}

/// The `error` object of a response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ErrorBody {
    /// The stable error code.
    pub code: ErrorCode,
    /// A human-readable message.
    pub message: String,
}

/// Success or failure of one request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// The request succeeded with this payload.
    Ok(Value),
    /// The request failed.
    Error(ErrorBody),
}

/// A response line. `id` is `None` (`null` on the wire) when the request's `id` was unreadable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Response {
    /// The id of the request answered.
    pub id: Option<Id>,
    /// The result.
    pub outcome: Outcome,
}

impl Response {
    /// A success carrying `payload`.
    pub fn ok<T: Serialize>(id: Option<Id>, payload: &T) -> Self {
        // Serializing the protocol's own payload types cannot fail; `null` is the safe fallback.
        // arch-lint: allow(no-silent-result-drop)
        let value = serde_json::to_value(payload).unwrap_or(Value::Null);
        Self {
            id,
            outcome: Outcome::Ok(value),
        }
    }

    /// A failure with a human message that never carries secret material.
    #[must_use]
    pub fn error(id: Option<Id>, code: ErrorCode, message: &str) -> Self {
        Self {
            id,
            outcome: Outcome::Error(ErrorBody {
                code,
                message: message.to_owned(),
            }),
        }
    }
}

impl Response {
    /// Read the payload of a `hello` answer. An `error` outcome or another shape is malformed.
    ///
    /// # Errors
    ///
    /// Returns [`MalformedResponse`] when the outcome is an error or has another shape.
    pub fn into_hello(self) -> Result<HelloOk, MalformedResponse> {
        self.into_payload()
    }

    /// Read the payload of a `status` answer.
    ///
    /// # Errors
    ///
    /// Returns [`MalformedResponse`] when the outcome is an error or has another shape.
    pub fn into_status(self) -> Result<StatusOk, MalformedResponse> {
        self.into_payload()
    }

    fn into_payload<T: for<'de> Deserialize<'de>>(self) -> Result<T, MalformedResponse> {
        match self.outcome {
            Outcome::Ok(value) => serde_json::from_value(value).map_err(|_| MalformedResponse),
            Outcome::Error(_) => Err(MalformedResponse),
        }
    }
}

/// Encode a response as one line, newline included.
#[must_use]
pub fn encode_response(response: &Response) -> Vec<u8> {
    let mut object = Map::new();
    object.insert("id".into(), json!(response.id));
    match &response.outcome {
        Outcome::Ok(value) => object.insert("ok".into(), value.clone()),
        Outcome::Error(body) => object.insert("error".into(), json!(body)),
    };
    line(&Value::Object(object))
}

/// A response line that does not follow the contract.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[error("the response is not a valid protocol response")]
pub struct MalformedResponse;

/// Parse one response line (without its newline).
///
/// # Errors
///
/// Returns [`MalformedResponse`] when the line is not a valid response.
pub fn decode_response(line: &[u8]) -> Result<Response, MalformedResponse> {
    #[derive(Deserialize)]
    struct Raw {
        id: Option<Id>,
        ok: Option<Value>,
        error: Option<ErrorBody>,
    }
    let raw: Raw = serde_json::from_slice(line).map_err(|_| MalformedResponse)?;
    let outcome = match (raw.ok, raw.error) {
        (Some(value), None) => Outcome::Ok(value),
        (None, Some(body)) => Outcome::Error(body),
        _ => return Err(MalformedResponse),
    };
    Ok(Response {
        id: raw.id,
        outcome,
    })
}

/// The `ok` payload of `hello`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HelloOk {
    /// The protocol version the agent speaks.
    pub protocol: u32,
    /// The agent build identifier.
    pub build: String,
    /// The request types the agent implements.
    pub capabilities: Vec<String>,
}

/// The lock state reported by `status`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LockState {
    /// The agent does not hold the user key.
    Locked,
    /// The agent holds the user key.
    Unlocked,
}

/// The `ok` payload of `status`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatusOk {
    /// Whether the agent is locked.
    pub state: LockState,
    /// The idle timeout in seconds.
    pub idle_timeout_secs: u64,
}

fn line(value: &Value) -> Vec<u8> {
    // Serializing a `Value` cannot fail.
    // arch-lint: allow(no-silent-result-drop)
    let mut bytes = serde_json::to_vec(value).unwrap_or_default();
    bytes.push(b'\n');
    bytes
}

#[cfg(test)]
mod tests {
    use super::*;

    fn text(bytes: &[u8]) -> &str {
        std::str::from_utf8(bytes).unwrap().trim_end()
    }

    #[test]
    fn hello_request_matches_the_contract_example() {
        let request = parse_request(br#"{"id": 1, "type": "hello", "protocol": 1}"#).unwrap();
        assert_eq!(
            request,
            Request {
                id: Id::Int(1),
                kind: RequestKind::Hello { protocol: 1 }
            }
        );
        assert_eq!(
            text(&encode_request(&request)),
            r#"{"id":1,"protocol":1,"type":"hello"}"#
        );
    }

    #[test]
    fn status_request_with_a_string_id() {
        let request = parse_request(br#"{"id": "a-1", "type": "status", "extra": [1]}"#).unwrap();
        assert_eq!(
            request,
            Request {
                id: Id::Str("a-1".into()),
                kind: RequestKind::Status
            }
        );
    }

    #[test]
    fn unknown_types_are_well_formed() {
        let request = parse_request(br#"{"id": 3, "type": "unlock", "password": "x"}"#).unwrap();
        assert_eq!(request.kind, RequestKind::Other("unlock".into()));
    }

    #[test]
    fn hello_responses_match_the_contract_example() {
        let hello = HelloOk {
            protocol: 1,
            build: "0.1.0".into(),
            capabilities: vec![],
        };
        let line = encode_response(&Response::ok(Some(Id::Int(1)), &hello));
        assert_eq!(
            text(&line),
            r#"{"id":1,"ok":{"build":"0.1.0","capabilities":[],"protocol":1}}"#
        );
    }

    #[test]
    fn status_response_round_trips() {
        let status = StatusOk {
            state: LockState::Locked,
            idle_timeout_secs: 900,
        };
        let line = encode_response(&Response::ok(Some(Id::Int(2)), &status));
        assert_eq!(
            text(&line),
            r#"{"id":2,"ok":{"idle_timeout_secs":900,"state":"locked"}}"#
        );
        let decoded = decode_response(line.trim_ascii_end()).unwrap();
        let Outcome::Ok(value) = decoded.outcome else {
            panic!("not ok")
        };
        assert_eq!(serde_json::from_value::<StatusOk>(value).unwrap(), status);
    }

    #[test]
    fn error_response_has_a_null_id_when_unreadable() {
        let line = encode_response(&Response::error(None, ErrorCode::TooLarge, "too long"));
        assert_eq!(
            text(&line),
            r#"{"error":{"code":"too_large","message":"too long"},"id":null}"#
        );
        let decoded = decode_response(line.trim_ascii_end()).unwrap();
        assert_eq!(decoded.id, None);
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
    fn malformed_responses_are_rejected() {
        for line in [
            &b"{}"[..],
            b"nope",
            br#"{"id":1,"ok":{},"error":{"code":"internal","message":"m"}}"#,
        ] {
            assert!(decode_response(line).is_err());
        }
    }
}
