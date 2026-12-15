//! The rules of the Identity model. Synthetic values only (`TM-LEAK-7`).

use std::path::PathBuf;

use tyr_identity_domain::{
    Account, CaFile, DeviceId, Email, KdfParams, ProtectedUserKey, RefreshToken, ServerUrl, Session,
};
use zeroize::ZeroizeOnDrop;

const SENTINEL: &str = "sentinel-refresh-token-0001";
const DEVICE: &str = "0a1b2c3d-0000-4000-8000-0123456789ab";
const KEY: &str = "2.AAAAAAAAAAAAAAAAAAAAAA==|AAAAAAAAAAAAAAAAAAAAAA==|AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";

#[test]
fn server_urls_are_normalized() {
    for (input, expected) in [
        ("https://vault.example.test", "https://vault.example.test"),
        (
            "https://vault.example.test:8443",
            "https://vault.example.test:8443",
        ),
        (
            "https://vault.example.test/bw/api",
            "https://vault.example.test/bw/api",
        ),
        ("https://vault.example.test/", "https://vault.example.test"),
        (
            "https://vault.example.test///",
            "https://vault.example.test",
        ),
        ("HTTPS://VAULT.Example.TEST", "https://vault.example.test"),
        ("http://localhost:8080", "http://localhost:8080"),
        ("http://127.0.0.1", "http://127.0.0.1"),
        ("http://[::1]:8080", "http://[::1]:8080"),
    ] {
        assert_eq!(
            ServerUrl::parse(input).unwrap().as_str(),
            expected,
            "{input}"
        );
    }
}

#[test]
fn server_urls_that_break_a_rule_are_refused() {
    for input in [
        "http://example.test",
        "http://192.0.2.1",
        "http://localhost.example.test",
        "http://127.0.0.1@example.test",
        "https://user@example.test",
        "https://example.test?x=1",
        "https://example.test#frag",
        "https://example.test/a%20b",
        "https://example.test/a b",
        "ftp://example.test",
        "",
        "https://",
        "https:///path",
        "https://example.test:",
        "https://example.test:99999",
        "https://example.test:80x",
        "https://exa_mple.test",
        "https://example.test/a;b",
    ] {
        assert!(ServerUrl::parse(input).is_err(), "{input:?} was accepted");
    }
}

#[test]
fn a_server_url_error_never_echoes_the_input() {
    let input = "ftp://secret-host.example.test";
    let message = ServerUrl::parse(input).unwrap_err().to_string();
    assert!(!message.contains("secret-host"), "{message}");
}

#[test]
fn email_rules() {
    assert_eq!(
        Email::parse("  user@example.test \n").unwrap().as_str(),
        "user@example.test"
    );
    assert!(Email::parse("   ").is_err());
    assert!(Email::parse("no-at-sign").is_err());
    assert!(Email::parse("a@b\u{7}c").is_err());
    assert!(Email::parse(&format!("{}@x", "a".repeat(320))).is_err());
    let longest = format!("{}@x", "a".repeat(318));
    assert_eq!(longest.len(), 320);
    assert!(Email::parse(&longest).is_ok());
}

#[test]
fn device_id_rules() {
    assert!(DeviceId::parse(DEVICE).is_ok());
    for bad in [
        "",
        "0A1B2C3D-0000-4000-8000-0123456789AB",
        "0a1b2c3d00004000800001234567 89ab",
        "0a1b2c3d-0000-4000-8000-0123456789a",
        "0a1b2c3d-0000-4000-8000-0123456789ag",
    ] {
        assert!(DeviceId::parse(bad).is_err(), "{bad:?}");
    }
}

#[test]
fn ca_file_must_be_absolute() {
    assert!(CaFile::new(PathBuf::from("/etc/tyr/ca.pem")).is_ok());
    assert!(CaFile::new(PathBuf::from("ca.pem")).is_err());
}

fn session() -> Session {
    Session {
        refresh_token: RefreshToken::new(SENTINEL.to_owned()),
        kdf: KdfParams::Pbkdf2 {
            iterations: 600_000,
        },
        protected_key: KEY.parse::<ProtectedUserKey>().unwrap(),
    }
}

#[test]
fn debug_prints_no_content() {
    let email = Email::parse("user@example.test").unwrap();
    let device = DeviceId::parse(DEVICE).unwrap();
    let ca = CaFile::new(PathBuf::from("/etc/tyr/private-ca.pem")).unwrap();
    let account = Account {
        server: ServerUrl::parse("https://vault.example.test").unwrap(),
        email: email.clone(),
        device_id: device.clone(),
        ca_file: Some(ca.clone()),
    };
    let texts = [
        format!("{email:?}"),
        format!("{device:?}"),
        format!("{ca:?}"),
        format!("{:?}", RefreshToken::new(SENTINEL.to_owned())),
        format!("{:?}", session()),
        format!("{account:?}"),
    ];
    for text in texts {
        for secret in [
            "user@example.test",
            DEVICE,
            "private-ca",
            SENTINEL,
            "AAAAAAAA",
        ] {
            assert!(!text.contains(secret), "{text} shows {secret}");
        }
    }
}

#[test]
fn the_refresh_token_zeroizes_on_drop() {
    const fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}
    assert_zeroize_on_drop::<RefreshToken>();
    assert_eq!(RefreshToken::new("abc".to_owned()).expose_str(), "abc");
}

#[test]
fn the_protected_key_is_type_2_and_round_trips() {
    assert_eq!(KEY.parse::<ProtectedUserKey>().unwrap().to_wire(), KEY);
    assert!(
        "0.AAAAAAAAAAAAAAAAAAAAAA==|AAAAAAAAAAAAAAAAAAAAAA=="
            .parse::<ProtectedUserKey>()
            .is_err()
    );
}
