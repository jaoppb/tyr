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
    assert_eq!(vault.items.len(), fixture::KEPT_ITEMS);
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
    let [first, second] = &vault.items[..] else {
        panic!("two items")
    };
    assert_eq!(first.id.as_str(), fixture::ITEM_WITH_KEY_ID);
    assert_eq!(
        first
            .folder_id
            .as_ref()
            .map(tyr_vault_domain::FolderId::as_str),
        Some(fixture::FOLDER_ID)
    );
    assert_eq!(
        first
            .item_key
            .as_ref()
            .map(tyr_cipherstring::CipherString::to_wire),
        Some(fixture::item_key())
    );
    assert!(first.notes.is_some() && first.username.is_some());
    assert!(first.password.is_some() && first.totp.is_some());
    assert_eq!(first.uris.len(), 1);
    assert_eq!(first.uris[0].match_rule, Some(3));
    assert_eq!(second.id.as_str(), fixture::ITEM_WITHOUT_KEY_ID);
    assert!(second.folder_id.is_none() && second.item_key.is_none());
    assert!(second.notes.is_none() && second.username.is_none());
    assert!(second.password.is_none() && second.totp.is_none() && second.uris.is_empty());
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
fn a_known_field_of_the_wrong_type_on_a_kept_entry_is_not_understood() {
    let item = fixture::login_item(fixture::ITEM_WITH_KEY_ID);
    for (field, wrong) in [
        ("id", json!(5)),
        ("folderId", json!(5)),
        ("revisionDate", json!(5)),
        ("key", json!([])),
        ("name", json!({})),
        ("notes", json!(true)),
        ("login", json!("text")),
    ] {
        let mut cipher = item.clone();
        cipher[field] = wrong;
        assert_eq!(
            fetch(&fixture::with_cipher(&cipher)).unwrap_err(),
            FetchError::Failure(ServerFailure::NotUnderstood),
            "{field}"
        );
    }
    for (field, wrong) in [
        ("username", json!(1)),
        ("password", json!(1.5)),
        ("totp", json!([1])),
        ("uris", json!("x")),
        ("uris", json!([5])),
        ("uris", json!([{"uri": 5}])),
        ("uris", json!([{"match": "3"}])),
        ("uris", json!([{"match": true}])),
        ("uris", json!([{"match": {}}])),
        ("uris", json!([{"match": [3]}])),
    ] {
        let mut cipher = item.clone();
        cipher["login"][field] = wrong;
        assert_eq!(
            fetch(&fixture::with_cipher(&cipher)).unwrap_err(),
            FetchError::Failure(ServerFailure::NotUnderstood),
            "login.{field}"
        );
    }
    let mut folder = fixture::folder("f0000000-0000-4000-8000-000000000002");
    folder["name"] = json!(false);
    assert_eq!(
        fetch(&fixture::with_folder(&folder)).unwrap_err(),
        FetchError::Failure(ServerFailure::NotUnderstood)
    );
}

#[test]
fn skipped_ciphers_are_neither_kept_nor_counted_nor_examined() {
    // The base body already holds one of each reason, with unusable fields.
    let vault = fetched(&fixture::document());
    assert_eq!(vault.dropped, 0);
    let ids: Vec<&str> = vault.items.iter().map(|item| item.id.as_str()).collect();
    assert_eq!(
        ids,
        [fixture::ITEM_WITH_KEY_ID, fixture::ITEM_WITHOUT_KEY_ID]
    );
    // A cipher without a `type` is skipped as well.
    let mut cipher = fixture::login_item("20000000-0000-4000-8000-000000000009");
    cipher.as_object_mut().unwrap().remove("type");
    cipher["name"] = json!(5);
    let vault = fetched(&fixture::with_cipher(&cipher));
    assert_eq!((vault.items.len(), vault.dropped), (fixture::KEPT_ITEMS, 0));
    // So is a type that is not the number 1.
    for kind in [json!("1"), json!(0), json!(null), json!([1]), json!(1.5)] {
        let mut cipher = fixture::login_item("20000000-0000-4000-8000-000000000009");
        cipher["type"] = kind;
        cipher["name"] = json!(5);
        let vault = fetched(&fixture::with_cipher(&cipher));
        assert_eq!((vault.items.len(), vault.dropped), (fixture::KEPT_ITEMS, 0));
    }
    // Any non-null `organizationId` or `deletedDate` skips, whatever its type.
    for (field, value) in [
        ("organizationId", json!("x")),
        ("organizationId", json!(0)),
        ("organizationId", json!(false)),
        ("deletedDate", json!({})),
        ("deletedDate", json!("")),
    ] {
        let mut cipher = fixture::login_item("20000000-0000-4000-8000-000000000009");
        cipher[field] = value;
        cipher["name"] = json!(5);
        let vault = fetched(&fixture::with_cipher(&cipher));
        assert_eq!((vault.items.len(), vault.dropped), (fixture::KEPT_ITEMS, 0));
    }
}

const BAD_CIPHERSTRINGS: [&str; 5] = [
    "not a cipherstring",
    "0.AAAAAAAAAAAAAAAAAAAAAA==|AAAAAAAAAAAAAAAAAAAAAA==",
    "4.AAAAAAAAAAAAAAAAAAAAAA==|AAAAAAAAAAAAAAAAAAAAAA==|AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
    "2.AAAA|AAAA|AAAA",
    "",
];

#[test]
fn each_cause_that_drops_an_item_is_counted_and_the_others_are_kept() {
    let valid = fixture::login_item("10000000-0000-4000-8000-0000000000aa");
    let mut causes: Vec<(String, Value)> = Vec::new();
    let mut cause = |name: &str, edit: &dyn Fn(&mut Value)| {
        let mut cipher = valid.clone();
        edit(&mut cipher);
        causes.push((name.to_owned(), cipher));
    };
    cause("id not a uuid", &|c| c["id"] = json!("not-a-uuid"));
    cause("id null", &|c| c["id"] = json!(null));
    cause("id missing", &|c| {
        c.as_object_mut().unwrap().remove("id");
    });
    cause("folderId not a uuid", &|c| c["folderId"] = json!("nope"));
    cause("name null", &|c| c["name"] = json!(null));
    cause("name missing", &|c| {
        c.as_object_mut().unwrap().remove("name");
    });
    cause("revisionDate null", &|c| c["revisionDate"] = json!(null));
    cause("revisionDate empty", &|c| c["revisionDate"] = json!(""));
    cause("revisionDate long", &|c| {
        c["revisionDate"] = json!("x".repeat(65));
    });
    cause("revisionDate control", &|c| {
        c["revisionDate"] = json!("a\u{1}b");
    });
    for bad in BAD_CIPHERSTRINGS {
        cause(&format!("key {bad:?}"), &|c| c["key"] = json!(bad));
        cause(&format!("name {bad:?}"), &|c| c["name"] = json!(bad));
        cause(&format!("notes {bad:?}"), &|c| c["notes"] = json!(bad));
        cause(&format!("username {bad:?}"), &|c| {
            c["login"]["username"] = json!(bad);
        });
        cause(&format!("password {bad:?}"), &|c| {
            c["login"]["password"] = json!(bad);
        });
        cause(&format!("totp {bad:?}"), &|c| {
            c["login"]["totp"] = json!(bad);
        });
        cause(&format!("uri {bad:?}"), &|c| {
            c["login"]["uris"][0]["uri"] = json!(bad);
        });
    }
    for (name, cipher) in causes {
        let vault = fetched(&fixture::with_cipher(&cipher));
        assert_eq!(vault.dropped, 1, "{name}");
        assert_eq!(vault.items.len(), fixture::KEPT_ITEMS, "{name}");
        assert_eq!(vault.folders.len(), fixture::KEPT_FOLDERS, "{name}");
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
        assert_eq!(vault.items.len(), fixture::KEPT_ITEMS, "{folder}");
    }
}

#[test]
fn several_dropped_entries_are_all_counted() {
    let mut body = fixture::document();
    for index in 0..3 {
        let mut cipher =
            fixture::login_item(&format!("10000000-0000-4000-8000-00000000010{index}"));
        cipher["name"] = json!("bad");
        body["ciphers"].as_array_mut().unwrap().push(cipher);
    }
    body["folders"]
        .as_array_mut()
        .unwrap()
        .push(json!({"id": "x"}));
    assert_eq!(fetched(&body).dropped, 4);
}

#[test]
fn the_tolerated_shapes_are_kept() {
    let valid = fixture::login_item("10000000-0000-4000-8000-0000000000bb");
    let keep = |edit: &dyn Fn(&mut Value)| {
        let mut cipher = valid.clone();
        edit(&mut cipher);
        let vault = fetched(&fixture::with_cipher(&cipher));
        assert_eq!(vault.dropped, 0, "{cipher}");
        assert_eq!(vault.items.len(), fixture::KEPT_ITEMS + 1, "{cipher}");
        vault.items.into_iter().last().unwrap()
    };
    let item = keep(&|c| c["login"] = json!(null));
    assert!(item.username.is_none() && item.uris.is_empty());
    let item = keep(&|c| {
        c.as_object_mut().unwrap().remove("login");
    });
    assert!(item.password.is_none() && item.uris.is_empty());
    let item = keep(&|c| c["login"]["uris"] = json!(null));
    assert!(item.uris.is_empty() && item.username.is_some());
    let item = keep(&|c| c["login"]["uris"][0]["uri"] = json!(null));
    assert_eq!(item.uris, [] as [tyr_vault_domain::LoginUri; 0]);
    let item = keep(&|c| c["login"]["uris"] = json!([{"match": null}, {}]));
    assert_eq!(item.uris, [] as [tyr_vault_domain::LoginUri; 0]);
    let item = keep(&|c| {
        let object = c.as_object_mut().unwrap();
        for field in ["key", "notes", "folderId", "favorite", "reprompt"] {
            object.remove(field);
        }
    });
    assert!(item.item_key.is_none() && item.notes.is_none() && item.folder_id.is_none());
    // A folder with no items and unknown keys everywhere is fine.
    let mut body = fixture::document();
    body["folders"][0]["extra"] = json!({"a": [1, 2, {"b": null}]});
    body["extra"] = json!(["x"]);
    assert_eq!(fetched(&body).folders.len(), fixture::KEPT_FOLDERS);
}

#[test]
fn an_identifier_in_upper_case_is_kept_lower_case() {
    let mut cipher = fixture::login_item("10000000-0000-4000-8000-0000000000ab");
    cipher["id"] = json!("10000000-0000-4000-8000-0000000000AB");
    let vault = fetched(&fixture::with_cipher(&cipher));
    assert_eq!(
        vault.items.last().unwrap().id.as_str(),
        "10000000-0000-4000-8000-0000000000ab"
    );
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
    let result = HttpVault::new(https, Some(file)).fetch(&token());
    std::fs::remove_file(&path).ok();
    assert_eq!(result.unwrap().items.len(), fixture::KEPT_ITEMS);
    assert_eq!(mock.requests().len(), 1);
}

#[test]
fn the_rule_of_a_uri_is_kept_as_the_server_sent_it() {
    let valid = fixture::login_item("10000000-0000-4000-8000-0000000000bb");
    let uri = valid["login"]["uris"][0]["uri"].clone();
    let rule_of = |rule: Option<Value>| {
        let mut cipher = valid.clone();
        let mut entry = json!({"uri": uri});
        if let Some(rule) = rule {
            entry["match"] = rule;
        }
        cipher["login"]["uris"] = json!([entry]);
        let vault = fetched(&fixture::with_cipher(&cipher));
        (vault.dropped, vault.items.into_iter().last().unwrap().uris)
    };
    for (given, kept) in [
        (None, None),
        (Some(json!(null)), None),
        (Some(json!(0)), Some(0)),
        (Some(json!(5)), Some(5)),
        (Some(json!(255)), Some(255)),
    ] {
        let (dropped, uris) = rule_of(given.clone());
        assert_eq!(dropped, 0, "{given:?}");
        assert_eq!(uris.len(), 1, "{given:?}");
        assert_eq!(uris[0].match_rule, kept, "{given:?}");
    }
    // A number the cache cannot hold drops the item, and counts it.
    for given in [json!(256), json!(-1), json!(1.5), json!(3.0)] {
        let (dropped, _) = rule_of(Some(given.clone()));
        assert_eq!(dropped, 1, "{given}");
    }
}
