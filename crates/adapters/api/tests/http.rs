//! `tyr-api` over plain HTTP to a loopback mock: the requests, the classification table of
//! `bitwarden-contracts.md` section 8.1 and the transport rules that need no TLS.
//! Synthetic values only (`TM-LEAK-7`).

mod support;

use std::process::Command;

use support::mock::{Mock, Reply, Request};
use tyr_api::HttpServer;
use tyr_identity::{Endpoint, GrantOutcome, ServerAccess, ServerError};
use tyr_identity_domain::{
    DeviceId, Email, Kdf, KdfParams, MasterPasswordHash, RefreshToken, ServerUrl, TotpCode,
};

const KEY: &str = "2.AAAAAAAAAAAAAAAAAAAAAA==|AAAAAAAAAAAAAAAAAAAAAA==|AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
const DEVICE: &str = "0a1b2c3d-0000-4000-8000-0123456789ab";
const HASH: &str = "Zm9v+/ya=";

fn url(mock: &Mock) -> ServerUrl {
    ServerUrl::parse(&mock.http_url()).unwrap()
}

fn email() -> Email {
    Email::parse("user@example.test").unwrap()
}

const fn endpoint(url: &ServerUrl) -> Endpoint<'_> {
    Endpoint {
        server: url,
        ca_file: None,
    }
}

fn grant(url: &ServerUrl, code: Option<&str>) -> Result<GrantOutcome, ServerError> {
    HttpServer::new().password_grant(
        &endpoint(url),
        &email(),
        &MasterPasswordHash::new(HASH.to_owned()),
        &DeviceId::parse(DEVICE).unwrap(),
        code.map(|code| TotpCode::new(code.to_owned())).as_ref(),
    )
}

fn prelogin(url: &ServerUrl) -> Result<Kdf, ServerError> {
    HttpServer::new().prelogin(&endpoint(url), &email())
}

fn refresh(url: &ServerUrl) -> Result<(String, String), ServerError> {
    HttpServer::new()
        .refresh(
            &endpoint(url),
            &RefreshToken::new("refresh-0 &=".to_owned()),
        )
        .map(|(access, refresh)| {
            (
                access.expose_str().to_owned(),
                refresh.expose_str().to_owned(),
            )
        })
}

fn signed_in_body() -> String {
    format!(
        r#"{{"access_token":"access-1","refresh_token":"refresh-1","Key":"{KEY}","Kdf":0,"expires_in":7200}}"#
    )
}

fn assert_common_headers(request: &Request) {
    assert_eq!(request.method, "POST");
    assert_eq!(
        request.header("user-agent"),
        Some(concat!("tyr/", env!("CARGO_PKG_VERSION")))
    );
    assert_eq!(request.header("accept"), Some("application/json"));
    assert!(request.header("accept-encoding").is_none());
    assert!(request.header("authorization").is_none());
    assert!(
        request
            .headers
            .iter()
            .all(|(name, _)| name != "bitwarden-client-name" && name != "device-type"),
        "no client name or device type header"
    );
}

/// Every request but the password grant carries no `Bitwarden-Client-*` header.
fn assert_standard_headers(request: &Request) {
    assert_common_headers(request);
    assert!(
        request
            .headers
            .iter()
            .all(|(name, _)| !name.starts_with("bitwarden-client")),
        "no Bitwarden-Client-* header"
    );
}

/// The password grant carries the version header (section 4) and nothing else of that family.
fn assert_grant_headers(request: &Request) {
    assert_common_headers(request);
    let versions: Vec<_> = request
        .headers
        .iter()
        .filter(|(name, _)| name == "bitwarden-client-version")
        .collect();
    assert_eq!(versions.len(), 1, "one version header");
    assert_eq!(versions[0].1, "2026.10.1");
}

#[test]
fn prelogin_sends_the_email_as_json() {
    let mock = Mock::start(|_| {
        Reply::json(
            200,
            r#"{"kdf":0,"kdfIterations":600000,"kdfMemory":null,"kdfParallelism":null}"#,
        )
    });
    let url = url(&mock);
    assert_eq!(
        prelogin(&url).unwrap(),
        Kdf::Known(KdfParams::Pbkdf2 {
            iterations: 600_000
        })
    );
    let requests = mock.requests();
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].path, "/identity/accounts/prelogin");
    assert_eq!(requests[0].header("content-type"), Some("application/json"));
    assert_eq!(requests[0].body, br#"{"email":"user@example.test"}"#);
    assert_standard_headers(&requests[0]);
}

#[test]
fn prelogin_rows() {
    let case = |body: &'static str| {
        let mock = Mock::start(move |_| Reply::json(200, body));
        prelogin(&url(&mock))
    };
    assert_eq!(
        case(r#"{"kdf":1,"kdfIterations":3,"kdfMemory":64,"kdfParallelism":4}"#).unwrap(),
        Kdf::Known(KdfParams::Argon2id {
            iterations: 3,
            memory_mib: 64,
            parallelism: 4
        })
    );
    assert_eq!(
        case(r#"{"kdf":7,"kdfIterations":3}"#).unwrap(),
        Kdf::Unknown
    );
    for bad in [
        r#"{"kdf":0}"#,
        r#"{"kdf":1,"kdfIterations":3,"kdfMemory":64}"#,
        r#"{"kdf":"0","kdfIterations":3}"#,
        r#"{"kdf":0,"kdfIterations":-1}"#,
        r#"{"kdf":0,"kdfIterations":"3"}"#,
        r#"{"kdfIterations":3}"#,
        "[]",
        "not json",
    ] {
        assert_eq!(case(bad).unwrap_err(), ServerError::NotUnderstood, "{bad}");
    }
}

#[test]
fn the_password_grant_sends_exactly_its_fields() {
    let mock = Mock::start(|_| Reply::json(200, &signed_in_body()));
    let url = url(&mock);
    let GrantOutcome::SignedIn {
        access_token,
        refresh_token,
        protected_key,
    } = grant(&url, None).unwrap()
    else {
        panic!("signed in");
    };
    assert_eq!(access_token.expose_str(), "access-1");
    assert_eq!(refresh_token.expose_str(), "refresh-1");
    assert_eq!(protected_key.to_wire(), KEY);
    let requests = mock.requests();
    let request = &requests[0];
    assert_eq!(request.path, "/identity/connect/token");
    assert_eq!(
        request.header("content-type"),
        Some("application/x-www-form-urlencoded")
    );
    assert_grant_headers(request);
    let device_type = if cfg!(target_os = "macos") {
        "24"
    } else {
        "25"
    };
    assert_eq!(
        request.form(),
        [
            ("grant_type", "password"),
            ("username", "user@example.test"),
            ("password", HASH),
            ("client_id", "cli"),
            ("scope", "api offline_access"),
            ("deviceType", device_type),
            ("deviceName", "tyr"),
            ("deviceIdentifier", DEVICE),
        ]
        .map(|(name, value)| (name.to_owned(), value.to_owned()))
    );
}

#[test]
fn the_second_factor_request_repeats_the_first_and_adds_the_code() {
    let mock = Mock::start(|_| Reply::json(200, &signed_in_body()));
    let url = url(&mock);
    grant(&url, None).unwrap();
    grant(&url, Some("123456")).unwrap();
    let requests = mock.requests();
    let first = requests[0].form();
    let second = requests[1].form();
    assert_eq!(&second[..first.len()], &first[..]);
    assert_eq!(
        &second[first.len()..],
        [
            ("twoFactorProvider".to_owned(), "0".to_owned()),
            ("twoFactorToken".to_owned(), "123456".to_owned())
        ]
    );
    assert!(second.iter().all(|(name, _)| name != "twoFactorRemember"));
    assert_grant_headers(&requests[0]);
    assert_grant_headers(&requests[1]);
}

#[test]
fn refresh_sends_only_its_three_fields() {
    let mock = Mock::start(|_| {
        Reply::json(
            200,
            r#"{"access_token":"access-2","refresh_token":"refresh-2","expires_in":7200}"#,
        )
    });
    let url = url(&mock);
    assert_eq!(
        refresh(&url).unwrap(),
        ("access-2".to_owned(), "refresh-2".to_owned())
    );
    let requests = mock.requests();
    assert_eq!(requests[0].path, "/identity/connect/token");
    assert_standard_headers(&requests[0]);
    assert_eq!(
        requests[0].form(),
        [
            ("grant_type", "refresh_token"),
            ("refresh_token", "refresh-0 &="),
            ("client_id", "cli"),
        ]
        .map(|(name, value)| (name.to_owned(), value.to_owned()))
    );
}

#[test]
fn password_grant_answers() {
    let case = |status: u16, body: &'static str| {
        let mock = Mock::start(move |_| Reply::text(status, "application/json", body));
        grant(&url(&mock), None)
    };
    let two_factor = |body: &'static str| match case(400, body) {
        Ok(GrantOutcome::SecondFactorRequired { totp_offered }) => totp_offered,
        other => panic!("{other:?}"),
    };
    assert!(two_factor(
        r#"{"error":"invalid_grant","TwoFactorProviders":["0"],"TwoFactorProviders2":{"0":null}}"#
    ));
    assert!(two_factor(r#"{"TwoFactorProviders":[0]}"#));
    assert!(two_factor(r#"{"TwoFactorProviders":["1","0","7"]}"#));
    assert!(!two_factor(r#"{"TwoFactorProviders":["1","7"]}"#));
    assert!(!two_factor(r#"{"TwoFactorProviders":[]}"#));
    for body in [
        r#"{"message":"Username or password is incorrect"}"#,
        r#"{"TwoFactorProviders":"0"}"#,
        r#"{"TwoFactorProviders":null}"#,
        "<html>",
        "",
    ] {
        assert_eq!(
            case(400, body).unwrap_err(),
            ServerError::Rejected,
            "{body}"
        );
    }
    assert_eq!(case(429, "").unwrap_err(), ServerError::RateLimited);
    for status in [301, 302, 401, 403, 404, 500, 503] {
        assert_eq!(
            case(status, "{}").unwrap_err(),
            ServerError::NotUnderstood,
            "{status}"
        );
    }
    for body in [
        "<html>ok</html>",
        "",
        r#"{"refresh_token":"r","Key":"k"}"#,
        r#"{"access_token":1,"refresh_token":"r","Key":"2.AAAAAAAAAAAAAAAAAAAAAA==|AAAAAAAAAAAAAAAAAAAAAA==|AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="}"#,
        r#"{"access_token":"a","refresh_token":"r","Key":"not a cipherstring"}"#,
        r#"{"access_token":"a","refresh_token":"r","Key":"0.AAAAAAAAAAAAAAAAAAAAAA==|AAAAAAAAAAAAAAAAAAAAAA=="}"#,
    ] {
        assert_eq!(
            case(200, body).unwrap_err(),
            ServerError::NotUnderstood,
            "{body}"
        );
    }
}

#[test]
fn a_floor_refusal_is_told_from_a_wrong_password_by_the_error_field() {
    let case = |body: &'static str, code: Option<&str>| {
        let mock = Mock::start(move |_| Reply::text(400, "application/json", body));
        grant(&url(&mock), code).unwrap_err()
    };
    for code in [None, Some("123456")] {
        for body in [
            r#"{"error":"version_header_missing"}"#,
            r#"{"error":"invalid_client_version","error_description":"x"}"#,
        ] {
            assert_eq!(
                case(body, code),
                ServerError::ClientVersionRefused,
                "{body}"
            );
        }
        for body in [
            // The wrong password of Vaultwarden (empty `error`) and of bitwarden.com.
            r#"{"error":"","error_description":"invalid_client_version"}"#,
            r#"{"error":"invalid_grant","error_description":"invalid_username_or_password"}"#,
            r#"{"message":"invalid_client_version"}"#,
            r#"{"error":7}"#,
        ] {
            assert_eq!(case(body, code), ServerError::Rejected, "{body}");
        }
    }
}

#[test]
fn a_secret_with_a_json_escape_is_not_understood() {
    let body = format!(r#"{{"access_token":"a\\nb","refresh_token":"r","Key":"{KEY}"}}"#);
    let mock = Mock::start(move |_| Reply::json(200, &body));
    assert_eq!(
        grant(&url(&mock), None).unwrap_err(),
        ServerError::NotUnderstood
    );
}

#[test]
fn an_answer_over_one_mib_is_not_understood() {
    let padding = "x".repeat(1024 * 1024 + 10);
    let body =
        format!(r#"{{"access_token":"a","refresh_token":"r","Key":"{KEY}","pad":"{padding}"}}"#);
    let mock = Mock::start(move |_| Reply::json(200, &body));
    assert_eq!(
        grant(&url(&mock), None).unwrap_err(),
        ServerError::NotUnderstood
    );
}

#[test]
fn refresh_answers() {
    let case = |status: u16, body: &'static str| {
        let mock = Mock::start(move |_| Reply::text(status, "application/json", body));
        refresh(&url(&mock))
    };
    assert_eq!(
        case(400, r#"{"error":"invalid_grant"}"#).unwrap_err(),
        ServerError::Rejected
    );
    assert_eq!(case(400, "").unwrap_err(), ServerError::Rejected);
    assert_eq!(case(429, "").unwrap_err(), ServerError::RateLimited);
    for status in [302, 401, 404, 500] {
        assert_eq!(case(status, "{}").unwrap_err(), ServerError::NotUnderstood);
    }
    for body in [
        "",
        "<html>",
        r#"{"access_token":"a"}"#,
        r#"{"access_token":"a","refresh_token":2}"#,
    ] {
        assert_eq!(
            case(200, body).unwrap_err(),
            ServerError::NotUnderstood,
            "{body}"
        );
    }
}

#[test]
fn prelogin_other_statuses() {
    for (status, expected) in [
        (429, ServerError::RateLimited),
        (400, ServerError::NotUnderstood),
        (404, ServerError::NotUnderstood),
        (500, ServerError::NotUnderstood),
        (302, ServerError::NotUnderstood),
    ] {
        let mock = Mock::start(move |_| Reply::json(status, "{}"));
        assert_eq!(prelogin(&url(&mock)).unwrap_err(), expected, "{status}");
    }
}

#[test]
fn nothing_listening_is_unreachable() {
    let port = {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.local_addr().unwrap().port()
    };
    let url = ServerUrl::parse(&format!("http://127.0.0.1:{port}")).unwrap();
    assert_eq!(prelogin(&url).unwrap_err(), ServerError::Unreachable);
    assert_eq!(grant(&url, None).unwrap_err(), ServerError::Unreachable);
    assert_eq!(refresh(&url).unwrap_err(), ServerError::Unreachable);
}

#[test]
fn redirects_are_never_followed() {
    let target = Mock::start(|_| Reply::json(200, "{}"));
    let other_origin = format!("{}/identity/accounts/prelogin", target.http_url());
    for location in ["/elsewhere", other_origin.as_str()] {
        for status in [301, 302, 303, 307, 308] {
            let location = location.to_owned();
            let source = Mock::start(move |_| Reply::redirect(status, &location));
            let url = url(&source);
            assert_eq!(
                prelogin(&url).unwrap_err(),
                ServerError::NotUnderstood,
                "{status}"
            );
            assert_eq!(
                grant(&url, None).unwrap_err(),
                ServerError::NotUnderstood,
                "{status}"
            );
            assert_eq!(
                refresh(&url).unwrap_err(),
                ServerError::NotUnderstood,
                "{status}"
            );
            assert_eq!(
                source.requests().len(),
                3,
                "each call sent exactly one request"
            );
        }
    }
    assert_eq!(
        target.connections(),
        0,
        "the redirect target received nothing"
    );
}

/// Proxy variables are ignored. Environment variables cannot be set without `unsafe` in this
/// workspace, so the test runs itself again in a child process that has them.
#[test]
fn proxy_variables_are_ignored() {
    if std::env::var_os("TYR_TEST_PROXY_CHILD").is_some() {
        let mock = Mock::start(|_| Reply::json(200, r#"{"kdf":0,"kdfIterations":1}"#));
        let url = ServerUrl::parse(&format!("http://localhost:{}", mock.addr.port())).unwrap();
        assert_eq!(
            prelogin(&url).unwrap(),
            Kdf::Known(KdfParams::Pbkdf2 { iterations: 1 })
        );
        assert_eq!(
            mock.requests().len(),
            1,
            "the request went straight to the server"
        );
        return;
    }
    let decoy = Mock::start(|_| Reply::json(200, "{}"));
    let proxy = decoy.http_url();
    let status = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "proxy_variables_are_ignored", "--test-threads=1"])
        .env("TYR_TEST_PROXY_CHILD", "1")
        .env("HTTP_PROXY", &proxy)
        .env("http_proxy", &proxy)
        .env("HTTPS_PROXY", &proxy)
        .env("https_proxy", &proxy)
        .env("ALL_PROXY", &proxy)
        .env("all_proxy", &proxy)
        .env_remove("NO_PROXY")
        .env_remove("no_proxy")
        .status()
        .unwrap();
    assert!(status.success(), "the child run failed");
    assert_eq!(decoy.connections(), 0, "the proxy received nothing");
}

#[test]
fn the_sources_have_no_way_to_skip_verification() {
    // TM-NET-3: nothing under any crate's `src/` names the switches that turn validation off.
    let crates = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let mut checked = 0;
    let mut stack = vec![crates];
    while let Some(dir) = stack.pop() {
        for entry in std::fs::read_dir(&dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                stack.push(path);
            } else if path.extension().is_some_and(|ext| ext == "rs")
                && path.components().any(|part| part.as_os_str() == "src")
            {
                let text = std::fs::read_to_string(&path).unwrap();
                for word in ["disable_verification", "dangerous"] {
                    assert!(!text.contains(word), "{} names {word}", path.display());
                }
                checked += 1;
            }
        }
    }
    assert!(checked > 20, "the walk found the sources ({checked})");
}
