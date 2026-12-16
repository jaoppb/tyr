//! Every parsing rule of `bitwarden-contracts.md` section 18.2, accepted and refused, with the
//! known answers of #92 joined through the digests of the independent script. Synthetic values
//! only (`TM-LEAK-7`).

use tyr_otp::{Algorithm, NotSupported, Output, TotpSecret, parse};

const KEY: &str = "JBSWY3DPEHPK3PXP";
// The bytes of `KEY`: "Hello!" followed by 0xDEADBEEF.
const KEY_BYTES: [u8; 10] = [0x48, 0x65, 0x6c, 0x6c, 0x6f, 0x21, 0xde, 0xad, 0xbe, 0xef];

fn ok(text: &str) -> TotpSecret {
    parse(text.as_bytes()).unwrap_or_else(|_| panic!("{text:?} should parse"))
}

fn refused(text: &str) {
    assert!(
        parse(text.as_bytes()).is_err(),
        "{text:?} should be refused"
    );
}

const fn shape(secret: &TotpSecret) -> (Algorithm, Output, u32) {
    (secret.algorithm(), secret.output(), secret.period())
}

#[test]
fn a_bare_key_is_sha1_six_digits_thirty_seconds() {
    let secret = ok(KEY);
    assert_eq!(secret.key(), KEY_BYTES);
    assert_eq!(shape(&secret), (Algorithm::Sha1, Output::Digits(6), 30));
}

#[test]
fn base32_accepts_case_spaces_dashes_padding_and_white_space() {
    for text in [
        "jbswy3dpehpk3pxp",
        "JbSwY3dPeHpK3pXp",
        "JBSW Y3DP EHPK 3PXP",
        "JBSW-Y3DP-EHPK-3PXP",
        "  JBSWY3DPEHPK3PXP\n",
        "\tJBSWY3DPEHPK3PXP \r\n",
    ] {
        assert_eq!(ok(text).key(), KEY_BYTES, "{text:?}");
    }
}

#[test]
fn base32_matches_the_rfc_4648_section_10_vectors() {
    for (text, bytes) in [
        ("MY======", "f"),
        ("MZXQ====", "fo"),
        ("MZXW6===", "foo"),
        ("MZXW6YQ=", "foob"),
        ("MZXW6YTB", "fooba"),
        ("MZXW6YTBOI======", "foobar"),
        ("MY", "f"),
        ("MZXW6YTBOI", "foobar"),
    ] {
        assert_eq!(ok(text).key(), bytes.as_bytes(), "{text}");
    }
}

#[test]
fn base32_refuses_what_it_cannot_decode() {
    for text in [
        "",
        "   ",
        "=",
        "========",
        "----",
        "A",                // one character cannot encode a byte
        "AAA",              // three
        "AAAAAA",           // six
        "JBSWY3DPEHPK3PX1", // '1' is outside the alphabet
        "JBSWY3DP!HPK3PXP",
        "JBSWY3DP=EHPK3PXP", // padding in the middle
        "JBSWY3DPEHPK3PXP=", // padding on a complete group
        "MY=====",           // padding of the wrong length
        "MY=======",
        "JBSWY3DPEHPK3PX\u{e9}",
        "JBSWY3DP\u{0}EHPK3PXP",
    ] {
        refused(text);
    }
}

#[test]
fn non_utf8_text_is_refused() {
    assert!(matches!(parse(&[0xff, 0xfe]), Err(NotSupported)));
    assert!(matches!(parse(b"JBSWY3DP\xffEHPK3PXP"), Err(NotSupported)));
}

#[test]
fn otpauth_reads_algorithm_digits_and_period() {
    let secret = ok("otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&algorithm=SHA256&digits=8&period=60");
    assert_eq!(secret.key(), KEY_BYTES);
    assert_eq!(shape(&secret), (Algorithm::Sha256, Output::Digits(8), 60));
    let secret = ok("otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&algorithm=SHA512&digits=7");
    assert_eq!(shape(&secret), (Algorithm::Sha512, Output::Digits(7), 30));
    let secret = ok("otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&algorithm=SHA1&digits=6&period=1");
    assert_eq!(shape(&secret), (Algorithm::Sha1, Output::Digits(6), 1));
    let secret = ok("otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&period=86400");
    assert_eq!(secret.period(), 86_400);
}

#[test]
fn otpauth_defaults_and_case() {
    let secret = ok("otpauth://totp/Example:me@example.com?secret=JBSWY3DPEHPK3PXP");
    assert_eq!(shape(&secret), (Algorithm::Sha1, Output::Digits(6), 30));
    let secret = ok("OTPAUTH://TOTP/x?SECRET=jbswy3dpehpk3pxp&Algorithm=sha256&DIGITS=8");
    assert_eq!(shape(&secret), (Algorithm::Sha256, Output::Digits(8), 30));
    assert_eq!(secret.key(), KEY_BYTES);
    ok("  otpauth://totp/x?secret=JBSWY3DPEHPK3PXP \n");
}

#[test]
fn otpauth_ignores_the_label_and_unknown_parameters() {
    let secret =
        ok("otpauth://totp/a%3Ab%20c?issuer=Example&secret=JBSWY3DPEHPK3PXP&image=x%zz&foo");
    assert_eq!(secret.key(), KEY_BYTES);
    assert_eq!(secret.period(), 30);
    ok("otpauth://totp/?secret=JBSWY3DPEHPK3PXP");
    ok("otpauth://totp/x?&secret=JBSWY3DPEHPK3PXP&");
}

#[test]
fn otpauth_percent_decodes_values() {
    let secret = ok("otpauth://totp/x?secret=JBSW%59%33DPEHPK3PXP&algorithm=SHA%32%35%36");
    assert_eq!(secret.key(), KEY_BYTES);
    assert_eq!(secret.algorithm(), Algorithm::Sha256);
    let secret = ok("otpauth://totp/x?secret=JBSW%20Y3DP%20EHPK%203PXP");
    assert_eq!(secret.key(), KEY_BYTES);
}

#[test]
fn otpauth_refuses_what_it_cannot_honour() {
    for text in [
        "otpauth://hotp/x?secret=JBSWY3DPEHPK3PXP&counter=1",
        "otpauth://totp?secret=JBSWY3DPEHPK3PXP",
        "otpauth://totpx/x?secret=JBSWY3DPEHPK3PXP",
        "otpauth://totp/x",
        "otpauth://totp/x?issuer=Example",
        "otpauth://totp/x?secret=",
        "otpauth://totp/x?secret",
        "otpauth://totp/x?secret=JBSWY3DPEHPK3PX1",
        "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&secret=JBSWY3DPEHPK3PXP",
        "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&algorithm=SHA1&algorithm=SHA1",
        "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&digits=6&DIGITS=6",
        "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&period=30&period=30",
        "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&algorithm=MD5",
        "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&algorithm=",
        "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&algorithm=SHA-1",
        "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&digits=5",
        "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&digits=9",
        "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&digits=0",
        "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&digits=",
        "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&digits=six",
        "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&digits=%2B6",
        "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&period=0",
        "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&period=86401",
        "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&period=-30",
        "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&period=3.5",
        "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&period=99999999999999999999",
        "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&period=",
        "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP%",
        "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP%4",
        "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP%zz",
    ] {
        refused(text);
    }
}

#[test]
fn steam_is_sha1_five_characters_thirty_seconds() {
    for text in [
        "steam://JBSWY3DPEHPK3PXP",
        "STEAM://jbswy3dpehpk3pxp",
        " Steam://JBSW Y3DP EHPK 3PXP ",
    ] {
        let secret = ok(text);
        assert_eq!(secret.key(), KEY_BYTES);
        assert_eq!(shape(&secret), (Algorithm::Sha1, Output::Steam, 30));
    }
    refused("steam://");
    refused("steam://A");
    refused("steam://JBSWY3DPEHPK3PX1");
    refused("steam://JBSWY3DPEHPK3PXP?period=60");
}

#[test]
fn another_scheme_is_refused() {
    for text in [
        "http://JBSWY3DPEHPK3PXP",
        "totp://JBSWY3DPEHPK3PXP",
        "JBSWY3DPEHPK3PXP://x",
        "x ://JBSWY3DPEHPK3PXP",
        "otpauth:/totp/x?secret=JBSWY3DPEHPK3PXP",
        "otpauth-migration://offline?data=AAAA",
    ] {
        refused(text);
    }
}

#[test]
fn the_counter_and_the_remaining_seconds_follow_the_period() {
    let secret = ok(KEY);
    assert_eq!(secret.counter(0), 0);
    assert_eq!(secret.counter(29), 0);
    assert_eq!(secret.counter(30), 1);
    assert_eq!(secret.counter(1_700_000_000), 56_666_666);
    assert_eq!(secret.message(30), [0, 0, 0, 0, 0, 0, 0, 1]);
    assert_eq!(secret.message(u64::MAX), (u64::MAX / 30).to_be_bytes());
    // A step boundary: the code is about to change, so the remainder is a whole period, never 0.
    assert_eq!(secret.remaining_secs(0), 30);
    assert_eq!(secret.remaining_secs(1), 29);
    assert_eq!(secret.remaining_secs(29), 1);
    assert_eq!(secret.remaining_secs(30), 30);
    assert_eq!(secret.remaining_secs(59), 1);
    assert_eq!(secret.remaining_secs(1_700_000_000), 10);

    let secret = ok("otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&period=60");
    assert_eq!(secret.counter(1_700_000_000), 28_333_333);
    assert_eq!(secret.remaining_secs(1_700_000_000), 40);
    let secret = ok("otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&period=1");
    assert_eq!(secret.remaining_secs(12_345), 1);
}
