//! The write-request helper over plain HTTP to a loopback mock: the headers, the methods and the
//! classification of every answer by status and structure (`bitwarden-contracts.md` section
//! 21.8). Synthetic values only (`TM-LEAK-7`).

mod support;

use std::io::Read;
use std::net::TcpListener;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use support::mock::{Mock, Reply};
use support::tls::{Ca, wrap};
use tyr_api::{HttpWriter, JsonFolderReader};
use tyr_identity_domain::{AccessToken, CaFile, ServerUrl};
use tyr_vault::{Applied, FolderReader, Method, WriteFailure, WriteRequest, WriteServer};

const NAME: &str = "2.AAAAAAAAAAAAAAAAAAAAAA==|AAAAAAAAAAAAAAAAAAAAAA==|AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
const ID: &str = "0b1c2d3e-4f50-4a61-8b72-93a4b5c6d7e8";

fn writer(url: &str) -> HttpWriter {
    HttpWriter::new(ServerUrl::parse(url).unwrap(), None)
}

fn token() -> AccessToken {
    AccessToken::new("access-token-1".to_owned())
}

fn create() -> WriteRequest {
    WriteRequest {
        method: Method::Post,
        path: "/api/folders".to_owned(),
        body: Some(format!(r#"{{"name":"{NAME}"}}"#)),
    }
}

fn send(mock: &Mock, request: &WriteRequest) -> Result<Applied, WriteFailure> {
    writer(&mock.http_url()).send(&token(), request)
}

fn folder_body() -> String {
    format!(
        r#"{{"id":"{ID}","name":"{NAME}","object":"folder","revisionDate":"2026-02-01T00:00:00Z"}}"#
    )
}

#[test]
fn a_create_sends_the_documented_request() {
    let mock = Mock::start(|_| Reply::json(200, &folder_body()));
    let applied = send(&mock, &create()).unwrap();
    assert_eq!(applied.body, folder_body().as_bytes());
    let requests = mock.requests();
    assert_eq!(requests.len(), 1);
    let request = &requests[0];
    assert_eq!(
        (request.method.as_str(), request.path.as_str()),
        ("POST", "/api/folders")
    );
    assert_eq!(
        request.header("authorization"),
        Some("Bearer access-token-1")
    );
    assert_eq!(request.header("content-type"), Some("application/json"));
    assert_eq!(request.header("accept"), Some("application/json"));
    assert_eq!(
        request.header("user-agent"),
        Some(concat!("tyr/", env!("CARGO_PKG_VERSION")))
    );
    assert!(request.header("accept-encoding").is_none());
    assert_eq!(request.body, format!(r#"{{"name":"{NAME}"}}"#).as_bytes());
}

#[test]
fn every_method_goes_out_as_itself() {
    for (method, name, body) in [
        (Method::Put, "PUT", Some("{}".to_owned())),
        (Method::Delete, "DELETE", None),
        (Method::Post, "POST", None),
    ] {
        let mock = Mock::start(|_| Reply::json(200, ""));
        let request = WriteRequest {
            method,
            path: format!("/api/folders/{ID}"),
            body,
        };
        send(&mock, &request).unwrap();
        let seen = &mock.requests()[0];
        assert_eq!(seen.method, name);
        assert_eq!(seen.path, format!("/api/folders/{ID}"));
        assert_eq!(seen.header("authorization"), Some("Bearer access-token-1"));
    }
}

#[test]
fn an_empty_2xx_is_applied_with_no_body() {
    let mock = Mock::start(|_| Reply::text(200, "text/plain", ""));
    assert_eq!(send(&mock, &create()).unwrap().body, b"");
}

#[test]
fn each_answer_is_classified_by_status_and_structure() {
    let html = |status: u16| Reply::text(status, "text/html", "<html></html>");
    let cases: Vec<(Reply, WriteFailure)> = vec![
        (html(401), WriteFailure::Unauthorized),
        (
            Reply::json(400, r#"{"message":"anything"}"#),
            WriteFailure::Rejected,
        ),
        (
            Reply::json(422, r#"{"message":"anything"}"#),
            WriteFailure::Rejected,
        ),
        (html(400), WriteFailure::Unreadable),
        (html(422), WriteFailure::Unreadable),
        (Reply::json(429, "{}"), WriteFailure::RateLimited),
        (Reply::json(500, "{}"), WriteFailure::OutcomeUnknown),
        (html(502), WriteFailure::OutcomeUnknown),
        (Reply::json(404, "{}"), WriteFailure::OutcomeUnknown),
    ];
    for (reply, expected) in cases {
        let status = reply.status;
        let mock = Mock::start(move |_| reply.clone());
        assert_eq!(send(&mock, &create()).unwrap_err(), expected, "{status}");
        assert_eq!(mock.requests().len(), 1, "{status} is sent once");
    }
}

#[test]
fn the_message_text_is_never_what_decides() {
    // The same status and structure with different text is the same answer.
    for message in [
        "Invalid folder",
        "Cipher doesn't exist",
        "something else",
        "",
    ] {
        let reply = Reply::json(400, &format!(r#"{{"message":"{message}"}}"#));
        let mock = Mock::start(move |_| reply.clone());
        assert_eq!(send(&mock, &create()).unwrap_err(), WriteFailure::Rejected);
    }
}

#[test]
fn a_redirect_is_not_followed_and_is_an_unknown_outcome() {
    let target = Mock::start(|_| Reply::json(200, "{}"));
    let location = format!("{}/api/folders", target.http_url());
    for status in [301, 302, 307, 308] {
        let location = location.clone();
        let source = Mock::start(move |_| Reply::redirect(status, &location));
        assert_eq!(
            send(&source, &create()).unwrap_err(),
            WriteFailure::OutcomeUnknown,
            "{status}"
        );
        assert_eq!(source.requests().len(), 1);
    }
    assert_eq!(target.connections(), 0);
}

#[test]
fn an_answer_over_one_mib_is_an_unknown_outcome() {
    let big = "x".repeat(1024 * 1024 + 1);
    let mock = Mock::start(move |_| Reply::json(200, &big));
    assert_eq!(
        send(&mock, &create()).unwrap_err(),
        WriteFailure::OutcomeUnknown
    );
}

#[test]
fn nothing_listening_is_unreachable_before_sending() {
    let port = {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.local_addr().unwrap().port()
    };
    let error = writer(&format!("http://127.0.0.1:{port}"))
        .send(&token(), &create())
        .unwrap_err();
    assert_eq!(error, WriteFailure::Unreachable);
}

#[test]
fn a_connection_dropped_after_the_request_was_sent_is_an_unknown_outcome_never_repeated() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let connections = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&connections);
    listener.set_nonblocking(false).unwrap();
    let handle = std::thread::spawn(move || {
        // Read the whole request, then close without answering.
        for stream in listener.incoming().take(2) {
            let mut stream = stream.unwrap();
            counter.fetch_add(1, Ordering::SeqCst);
            let mut buffer = [0_u8; 4096];
            let mut seen = Vec::new();
            while !seen.windows(4).any(|w| w == b"\r\n\r\n") {
                let read = stream.read(&mut buffer).unwrap_or(0);
                if read == 0 {
                    break;
                }
                seen.extend_from_slice(&buffer[..read]);
            }
            drop(stream);
            if counter.load(Ordering::SeqCst) >= 1 {
                break;
            }
        }
    });
    let error = writer(&url).send(&token(), &create()).unwrap_err();
    handle.join().unwrap();
    assert_eq!(error, WriteFailure::OutcomeUnknown);
    assert_eq!(connections.load(Ordering::SeqCst), 1, "never repeated");
}

#[test]
fn a_write_never_logs_or_forwards_the_token_in_a_body() {
    let mock = Mock::start(|_| Reply::json(200, &folder_body()));
    send(&mock, &create()).unwrap();
    let request = &mock.requests()[0];
    assert!(!String::from_utf8_lossy(&request.body).contains("access-token-1"));
}

#[test]
fn the_folder_reader_reads_the_folder_object_and_nothing_else() {
    let folder = JsonFolderReader.folder(folder_body().as_bytes()).unwrap();
    assert_eq!(folder.id.as_str(), ID);
    assert_eq!(folder.revision_date.as_str(), "2026-02-01T00:00:00Z");
    for bad in [
        "",
        "<html>",
        "[]",
        r#"{"id":"not-a-uuid","name":"2.AAAAAAAAAAAAAAAAAAAAAA==|AAAAAAAAAAAAAAAAAAAAAA==|AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=","revisionDate":"2026-02-01T00:00:00Z"}"#,
        &format!(r#"{{"id":"{ID}","name":null,"revisionDate":"x"}}"#),
        &format!(r#"{{"id":"{ID}","name":"{NAME}"}}"#),
    ] {
        assert!(JsonFolderReader.folder(bad.as_bytes()).is_none(), "{bad}");
    }
}

#[test]
fn a_certificate_refusal_sends_nothing_and_the_ca_file_makes_a_private_ca_work() {
    let ca = Ca::new();
    let mock = Mock::start_with(wrap(ca.server_config(&["127.0.0.1"])), |_| {
        Reply::json(200, "{}")
    });
    let url = format!("https://127.0.0.1:{}", mock.addr.port());
    let refused = writer(&url).send(&token(), &create()).unwrap_err();
    assert_eq!(refused, WriteFailure::Certificate);
    assert!(
        mock.requests().is_empty(),
        "no request over a failed handshake"
    );
    let path = std::env::temp_dir().join(format!("tyr-api-write-ca-{}.pem", std::process::id()));
    std::fs::write(&path, ca.pem()).unwrap();
    let file = CaFile::new(path.clone()).unwrap();
    let before = mock.connections();
    let accepted = HttpWriter::new(ServerUrl::parse(&url).unwrap(), Some(file))
        .send(&token(), &create())
        .unwrap();
    assert_eq!(accepted.body, b"{}");
    assert_eq!(mock.requests().len(), 1);
    assert_eq!(mock.connections() - before, 1, "no refused handshake");
    std::fs::remove_file(path).unwrap();
}
