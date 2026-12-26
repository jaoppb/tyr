//! `tyr-api` over TLS to a loopback mock with certificates generated at test time
//! (`TM-NET-1`, `TM-NET-4`, `TM-NET-5`, `TM-NET-6`). Synthetic values only (`TM-LEAK-7`).

mod support;

use std::path::PathBuf;

use support::mock::{Mock, Reply};
use support::tls::{Ca, wrap};
use tyr_api::{HttpServer, check_ca_file};
use tyr_identity::{Endpoint, ServerAccess, ServerError};
use tyr_identity_domain::{CaFile, Email, Kdf, KdfParams, ServerUrl};

const PRELOGIN: &str = r#"{"kdf":0,"kdfIterations":600000}"#;

fn email() -> Email {
    Email::parse("user@example.test").unwrap()
}

fn tls_mock(ca: &Ca, names: &[&str]) -> Mock {
    Mock::start_with(wrap(ca.server_config(names)), |_| {
        Reply::json(200, PRELOGIN)
    })
}

fn https_url(mock: &Mock) -> ServerUrl {
    ServerUrl::parse(&format!("https://127.0.0.1:{}", mock.addr.port())).unwrap()
}

fn ca_file(dir: &tempdir::Dir, pem: &str) -> CaFile {
    CaFile::new(dir.write("ca.pem", pem)).unwrap()
}

fn prelogin(url: &ServerUrl, ca: Option<&CaFile>) -> Result<Kdf, ServerError> {
    HttpServer::new().prelogin(
        &Endpoint {
            server: url,
            ca_file: ca,
        },
        &email(),
    )
}

/// A scratch directory without a dependency.
mod tempdir {
    use std::path::PathBuf;

    pub struct Dir(PathBuf);

    impl Dir {
        pub fn new(name: &str) -> Self {
            let path = std::env::temp_dir().join(format!("tyr-api-{name}-{}", std::process::id()));
            std::fs::create_dir_all(&path).unwrap();
            Self(path)
        }

        pub fn write(&self, name: &str, text: &str) -> PathBuf {
            let path = self.0.join(name);
            std::fs::write(&path, text).unwrap();
            path
        }
    }

    impl Drop for Dir {
        fn drop(&mut self) {
            std::fs::remove_dir_all(&self.0).ok();
        }
    }
}

#[test]
fn a_certificate_from_an_unknown_ca_is_refused() {
    let ca = Ca::new();
    let mock = tls_mock(&ca, &["127.0.0.1"]);
    assert_eq!(
        prelogin(&https_url(&mock), None).unwrap_err(),
        ServerError::Certificate
    );
    assert!(
        mock.requests().is_empty(),
        "no request was sent over the failed handshake"
    );
}

#[test]
fn another_cas_file_does_not_help() {
    let ca = Ca::new();
    let other = Ca::new();
    let dir = tempdir::Dir::new("other-ca");
    let file = ca_file(&dir, &other.pem());
    let mock = tls_mock(&ca, &["127.0.0.1"]);
    assert_eq!(
        prelogin(&https_url(&mock), Some(&file)).unwrap_err(),
        ServerError::Certificate
    );
    assert_eq!(
        mock.connections(),
        2,
        "the CA file, then the bundled roots"
    );
}

#[test]
fn the_right_ca_with_another_host_name_is_refused() {
    let ca = Ca::new();
    let dir = tempdir::Dir::new("other-name");
    let file = ca_file(&dir, &ca.pem());
    let mock = tls_mock(&ca, &["other.example.test"]);
    assert_eq!(
        prelogin(&https_url(&mock), Some(&file)).unwrap_err(),
        ServerError::Certificate
    );
}

#[test]
fn the_ca_file_makes_a_private_ca_succeed() {
    let ca = Ca::new();
    let dir = tempdir::Dir::new("right-ca");
    let file = ca_file(&dir, &ca.pem());
    let mock = tls_mock(&ca, &["127.0.0.1"]);
    assert_eq!(
        prelogin(&https_url(&mock), Some(&file)).unwrap(),
        Kdf::Known(KdfParams::Pbkdf2 {
            iterations: 600_000
        })
    );
    assert_eq!(mock.requests().len(), 1);
    assert_eq!(mock.connections(), 1, "no refused handshake");
}

#[test]
fn a_ca_file_with_extra_certificates_still_matches() {
    let ca = Ca::new();
    let other = Ca::new();
    let dir = tempdir::Dir::new("two-cas");
    let file = ca_file(&dir, &format!("{}\n{}", other.pem(), ca.pem()));
    let mock = tls_mock(&ca, &["127.0.0.1"]);
    assert!(prelogin(&https_url(&mock), Some(&file)).is_ok());
}

#[test]
fn an_unusable_ca_file_is_a_certificate_error_at_call_time() {
    let ca = Ca::new();
    let mock = tls_mock(&ca, &["127.0.0.1"]);
    let missing = CaFile::new(PathBuf::from("/nonexistent/tyr-ca.pem")).unwrap();
    assert_eq!(
        prelogin(&https_url(&mock), Some(&missing)).unwrap_err(),
        ServerError::Certificate
    );
}

#[test]
fn plain_http_to_a_tls_port_is_not_a_success() {
    let ca = Ca::new();
    let mock = tls_mock(&ca, &["127.0.0.1"]);
    let url = ServerUrl::parse(&format!("http://127.0.0.1:{}", mock.addr.port())).unwrap();
    assert!(prelogin(&url, None).is_err());
}

#[test]
fn a_redirect_from_https_to_http_is_not_followed() {
    let target = Mock::start(|_| Reply::json(200, PRELOGIN));
    let location = format!("{}/identity/accounts/prelogin", target.http_url());
    let ca = Ca::new();
    let dir = tempdir::Dir::new("downgrade");
    let file = ca_file(&dir, &ca.pem());
    let source = Mock::start_with(wrap(ca.server_config(&["127.0.0.1"])), move |_| {
        Reply::redirect(307, &location)
    });
    assert_eq!(
        prelogin(&https_url(&source), Some(&file)).unwrap_err(),
        ServerError::NotUnderstood
    );
    assert_eq!(source.requests().len(), 1);
    assert_eq!(
        target.connections(),
        0,
        "the downgrade target received nothing"
    );
}

#[test]
fn check_ca_file_wants_at_least_one_certificate() {
    let ca = Ca::new();
    let dir = tempdir::Dir::new("check");
    assert!(check_ca_file(&dir.write("ok.pem", &ca.pem())).is_ok());
    assert!(check_ca_file(&dir.write("empty.pem", "")).is_err());
    assert!(check_ca_file(&dir.write("text.pem", "not a pem file")).is_err());
    let key_only = "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n";
    assert!(check_ca_file(&dir.write("key.pem", key_only)).is_err());
    assert!(check_ca_file(&PathBuf::from("/nonexistent/tyr-ca.pem")).is_err());
    assert!(check_ca_file(&PathBuf::from("/")).is_err());
}
