//! `HttpVault` against a loopback mock: the request of `bitwarden-contracts.md` section 9.1, its
//! classification table, the skip and drop rules and the tolerated shapes. Synthetic values only
//! (`TM-LEAK-7`).

mod support;

#[path = "support/sync_fixture.rs"]
mod sync_fixture;

use serde_json::{Value, json};
use support::mock::{Mock, Reply};
use support::tls::{Ca, wrap};
use sync_fixture as fixture;
use tyr_api::HttpVault;
use tyr_identity_domain::{AccessToken, CaFile, ServerUrl};
use tyr_vault::{FetchError, Fetched, ServerFailure, VaultServer};

fn url(mock: &Mock) -> ServerUrl {
    ServerUrl::parse(&mock.http_url()).unwrap()
}

fn token() -> AccessToken {
    AccessToken::new("access-1".to_owned())
}

fn fetch_from(mock: &Mock) -> Result<Fetched, FetchError> {
    HttpVault::new(url(mock), None).fetch(&token())
}

fn serving(body: String) -> Mock {
    Mock::start(move |_| Reply::json(200, &body))
}

fn fetch(body: &Value) -> Result<Fetched, FetchError> {
    fetch_from(&serving(body.to_string()))
}

fn fetched(body: &Value) -> Fetched {
    fetch(body).expect("a fetched vault")
}

fn not_understood(body: &str) {
    let mock = serving(body.to_owned());
    assert_eq!(
        fetch_from(&mock).unwrap_err(),
        FetchError::Failure(ServerFailure::NotUnderstood),
        "{body}"
    );
}

#[test]
fn the_request_is_a_bearer_get_with_the_client_headers_and_no_body() {
    let mock = serving(fixture::body());
    fetch_from(&mock).unwrap();
    let requests = mock.requests();
    assert_eq!(requests.len(), 1);
    let request = &requests[0];
    assert_eq!(request.method, "GET");
    assert_eq!(request.path, "/api/sync?excludeDomains=true");
    assert_eq!(request.header("authorization"), Some("Bearer access-1"));
    assert_eq!(
        request.header("user-agent"),
        Some(concat!("tyr/", env!("CARGO_PKG_VERSION")))
    );
    assert_eq!(request.header("accept"), Some("application/json"));
    assert!(request.header("accept-encoding").is_none());
    assert!(request.header("content-type").is_none());
    assert_eq!(request.body, [] as [u8; 0]);
    assert!(
        request
            .headers
            .iter()
            .all(|(name, _)| !name.starts_with("bitwarden-client")),
        "no Bitwarden-Client-* header"
    );
}

#[test]
fn the_base_body_is_read_as_the_fixture_describes() {
    let vault = fetched(&fixture::document());
    assert_eq!(vault.dropped, 0);
    assert_eq!(vault.folders.len(), fixture::KEPT_FOLDERS);
    assert_eq!(vault.ciphers.len(), fixture::CIPHERS);
    assert_eq!(
        vault.user_id.as_ref().map(tyr_vault_domain::UserId::as_str),
        Some(fixture::USER_ID)
    );
    assert_eq!(vault.folders[0].id.as_str(), fixture::FOLDER_ID);
    assert_eq!(
        vault.folders[0].revision_date.as_str(),
        fixture::REVISION_DATE
    );
    assert_eq!(vault.folders[0].name.to_wire(), fixture::folder_name());
    assert_eq!(
        vault.account_key.map(|key| key.to_wire()),
        Some(fixture::profile_key())
    );
}

#[test]
fn the_classification_table() {
    let status = |status: u16, body: &'static str| {
        let mock = Mock::start(move |_| Reply::json(status, body));
        fetch_from(&mock).unwrap_err()
    };
    assert_eq!(status(401, "{}"), FetchError::Unauthorized);
    assert_eq!(
        status(429, "{}"),
        FetchError::Failure(ServerFailure::RateLimited)
    );
    for other in [400, 403, 404, 500, 502, 204] {
        assert_eq!(
            status(other, "{}"),
            FetchError::Failure(ServerFailure::NotUnderstood),
            "{other}"
        );
    }
    // A closed port is unreachable.
    let port = {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.local_addr().unwrap().port()
    };
    let closed = ServerUrl::parse(&format!("http://127.0.0.1:{port}")).unwrap();
    assert_eq!(
        HttpVault::new(closed, None).fetch(&token()).unwrap_err(),
        FetchError::Failure(ServerFailure::Unreachable)
    );
}

#[test]
fn an_answer_that_is_not_the_expected_structure_is_not_understood() {
    for body in [
        "not json",
        "",
        "[]",
        "null",
        "{}",
        r#"{"folders":[]}"#,
        r#"{"ciphers":[]}"#,
        r#"{"folders":null,"ciphers":[]}"#,
        r#"{"folders":[],"ciphers":null}"#,
        r#"{"folders":{},"ciphers":[]}"#,
        r#"{"folders":[],"ciphers":"x"}"#,
        r#"{"folders":[1],"ciphers":[]}"#,
        r#"{"folders":[],"ciphers":[7]}"#,
        "<html>an error page</html>",
    ] {
        not_understood(body);
    }
}

#[test]
fn each_cause_that_drops_a_folder_is_counted_and_the_others_are_kept() {
    let valid = fixture::folder("f0000000-0000-4000-8000-0000000000aa");
    let mut causes: Vec<Value> = Vec::new();
    let mut cause = |edit: &dyn Fn(&mut Value)| {
        let mut folder = valid.clone();
        edit(&mut folder);
        causes.push(folder);
    };
    cause(&|f| f["id"] = json!("nope"));
    cause(&|f| f["id"] = json!(null));
    cause(&|f| f["name"] = json!(null));
    cause(&|f| {
        f.as_object_mut().unwrap().remove("name");
    });
    cause(&|f| f["name"] = json!("plain text"));
    cause(&|f| f["revisionDate"] = json!(""));
    cause(&|f| {
        f.as_object_mut().unwrap().remove("revisionDate");
    });
    for folder in causes {
        let vault = fetched(&fixture::with_folder(&folder));
        assert_eq!(vault.dropped, 1, "{folder}");
        assert_eq!(vault.folders.len(), fixture::KEPT_FOLDERS, "{folder}");
        assert_eq!(vault.ciphers.len(), fixture::CIPHERS, "{folder}");
    }
}

#[test]
fn the_account_key_is_the_profile_key_when_it_parses() {
    assert_eq!(
        fetched(&fixture::document())
            .account_key
            .map(|key| key.to_wire()),
        Some(fixture::profile_key())
    );
    for key in [
        json!(null),
        json!("not a cipherstring"),
        json!(5),
        json!("0.x|y"),
    ] {
        let mut body = fixture::document();
        body["profile"]["key"] = key;
        assert!(fetched(&body).account_key.is_none());
    }
    let mut body = fixture::document();
    body["profile"].as_object_mut().unwrap().remove("key");
    assert!(fetched(&body).account_key.is_none());
    for profile in [json!(null), json!("x"), json!([1])] {
        let mut body = fixture::document();
        body["profile"] = profile;
        assert!(fetched(&body).account_key.is_none());
    }
    let mut body = fixture::document();
    body.as_object_mut().unwrap().remove("profile");
    assert!(fetched(&body).account_key.is_none());
}

#[test]
fn an_answer_over_the_limit_is_not_understood_and_one_at_the_limit_is_read() {
    let body = fixture::body();
    let mock = serving(body.clone());
    let mut at_limit = HttpVault::new(url(&mock), None).with_max_answer(body.len());
    assert!(at_limit.fetch(&token()).is_ok());
    let over = HttpVault::new(url(&mock), None).with_max_answer(body.len() - 1);
    assert_eq!(
        { over }.fetch(&token()).unwrap_err(),
        FetchError::Failure(ServerFailure::NotUnderstood)
    );
}

#[test]
fn a_redirect_is_not_followed_and_its_target_receives_no_request() {
    let target = Mock::start(|_| Reply::json(200, "{}"));
    let location = format!("{}/api/sync?excludeDomains=true", target.http_url());
    for status in [301, 302, 307, 308] {
        let location = location.clone();
        let mock = Mock::start(move |_| Reply::redirect(status, &location));
        assert_eq!(
            fetch_from(&mock).unwrap_err(),
            FetchError::Failure(ServerFailure::NotUnderstood),
            "{status}"
        );
    }
    assert!(target.requests().is_empty());
    assert_eq!(target.connections(), 0);
}

#[test]
fn an_unusable_ca_file_is_a_certificate_failure_and_sends_nothing() {
    let mock = serving(fixture::body());
    let path = std::env::temp_dir().join(format!("tyr-api-sync-ca-{}.pem", std::process::id()));
    std::fs::write(&path, "not a pem file").unwrap();
    let ca = CaFile::new(path.clone()).unwrap();
    let result = HttpVault::new(url(&mock), Some(ca)).fetch(&token());
    std::fs::remove_file(&path).ok();
    assert_eq!(
        result.unwrap_err(),
        FetchError::Failure(ServerFailure::Certificate)
    );
    assert!(mock.requests().is_empty());
}

#[test]
fn a_certificate_from_an_unknown_ca_is_a_certificate_failure_and_the_ca_file_fixes_it() {
    let ca = Ca::new();
    let body = fixture::body();
    let mock = Mock::start_with(wrap(ca.server_config(&["127.0.0.1"])), move |_| {
        Reply::json(200, &body)
    });
    let https = ServerUrl::parse(&format!("https://127.0.0.1:{}", mock.addr.port())).unwrap();
    assert_eq!(
        HttpVault::new(https.clone(), None)
            .fetch(&token())
            .unwrap_err(),
        FetchError::Failure(ServerFailure::Certificate)
    );
    assert!(mock.requests().is_empty());
    let path = std::env::temp_dir().join(format!("tyr-api-sync-tls-{}.pem", std::process::id()));
    std::fs::write(&path, ca.pem()).unwrap();
    let file = CaFile::new(path.clone()).unwrap();
    let before = mock.connections();
    let result = HttpVault::new(https, Some(file)).fetch(&token());
    std::fs::remove_file(&path).ok();
    assert_eq!(result.unwrap().ciphers.len(), fixture::CIPHERS);
    assert_eq!(mock.requests().len(), 1);
    assert_eq!(mock.connections() - before, 1, "no refused handshake");
}

#[test]
fn a_folder_field_of_the_wrong_type_is_not_understood() {
    let mut folder = fixture::folder("f0000000-0000-4000-8000-000000000002");
    folder["name"] = json!(false);
    assert_eq!(
        fetch(&fixture::with_folder(&folder)).unwrap_err(),
        FetchError::Failure(ServerFailure::NotUnderstood)
    );
}

#[test]
fn unknown_keys_and_a_folder_with_no_items_are_tolerated() {
    let mut body = fixture::document();
    body["folders"][0]["extra"] = json!({"a": [1, 2, {"b": null}]});
    body["extra"] = json!(["x"]);
    assert_eq!(fetched(&body).folders.len(), fixture::KEPT_FOLDERS);
}

/// The text of a cipher object inside a `/sync` body, with fields `tyr` has never heard of, odd
/// spacing, a key order the server could choose, unicode escapes and an inner string that looks
/// like JSON.
const ODD_CIPHERS: [&str; 3] = [
    r#"{ "zz":  [1,   2 ],"type":2 ,"id":"20000000-0000-4000-8000-0000000000a1", "future": {"k": "v\u00e9"} }"#,
    r#"{"data":"{\"format_version\":1}","name":null,"type":1,"id":"20000000-0000-4000-8000-0000000000a2","login":null,"organizationId":null}"#,
    "{\n\t\"id\":\"20000000-0000-4000-8000-0000000000a3\",\n\t\"type\":5\n}",
];

fn odd_body() -> String {
    let base = fixture::body();
    let at = base.find("\"ciphers\":[").expect("ciphers") + "\"ciphers\":[".len();
    format!("{}{},{}", &base[..at], ODD_CIPHERS.join(","), &base[at..])
}

#[test]
fn every_cipher_is_kept_as_the_exact_text_of_the_body() {
    let body = odd_body();
    let vault = fetch_from(&serving(body.clone())).unwrap();
    assert_eq!(vault.ciphers.len(), fixture::CIPHERS + ODD_CIPHERS.len());
    // The first ones are the odd ones, byte for byte: key order, spacing and unknown fields.
    for (kept, sent) in vault.ciphers.iter().zip(ODD_CIPHERS) {
        assert_eq!(kept.as_str(), sent);
        assert!(body.contains(kept.as_str()));
    }
    // Every other cipher is a slice of the body as well, whatever its type or owner.
    for kept in &vault.ciphers {
        assert!(body.contains(kept.as_str()), "{kept:?}");
    }
}

#[test]
fn the_user_id_is_the_profile_id_when_it_is_a_uuid() {
    for id in [json!(null), json!("not a uuid"), json!(5), json!("")] {
        let mut body = fixture::document();
        body["profile"]["id"] = id;
        assert!(fetched(&body).user_id.is_none());
    }
    let mut body = fixture::document();
    body["profile"]["id"] = json!(fixture::USER_ID.to_ascii_uppercase());
    assert_eq!(fetched(&body).user_id.unwrap().as_str(), fixture::USER_ID);
    let mut body = fixture::document();
    body["profile"].as_object_mut().unwrap().remove("id");
    assert!(fetched(&body).user_id.is_none());
}

#[test]
fn a_cipher_that_is_not_an_object_is_not_understood() {
    for element in ["7", "null", "\"x\"", "[]", "true"] {
        let base = fixture::body();
        let at = base.find("\"ciphers\":[").unwrap() + "\"ciphers\":[".len();
        let body = format!("{}{element},{}", &base[..at], &base[at..]);
        not_understood(&body);
    }
}
