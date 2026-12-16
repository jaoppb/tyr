//! RFC 4226 Appendix D (the truncation) and RFC 6238 Appendix B (all three algorithms, 8 digits).
//!
//! `tyr-otp` has no HMAC, so the digests below are the HMAC outputs for the RFC seeds, computed
//! once with an independent script and written out as a test-local table; `tyr-keyring` joins the
//! real HMAC of `tyr-crypto` with this crate end to end. Public RFC values only (`TM-LEAK-7`).

use tyr_otp::{Output, format_code};

fn hex(text: &str) -> Vec<u8> {
    text.as_bytes()
        .chunks(2)
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).expect("ascii"), 16).expect("hex"))
        .collect()
}

#[derive(Clone, Copy)]
#[allow(dead_code, reason = "the algorithm labels the table rows")]
enum Algorithm {
    Sha1,
    Sha256,
    Sha512,
}

/// RFC 4226 Appendix D: the HMAC-SHA-1 digest of `12345678901234567890` for counters 0 to 9, and
/// the 6 digit HOTP value.
const HOTP: [(&str, &str); 10] = [
    ("cc93cf18508d94934c64b65d8ba7667fb7cde4b0", "755224"),
    ("75a48a19d4cbe100644e8ac1397eea747a2d33ab", "287082"),
    ("0bacb7fa082fef30782211938bc1c5e70416ff44", "359152"),
    ("66c28227d03a2d5529262ff016a1e6ef76557ece", "969429"),
    ("a904c900a64b35909874b33e61c5938a8e15ed1c", "338314"),
    ("a37e783d7b7233c083d4f62926c7a25f238d0316", "254676"),
    ("bc9cd28561042c83f219324d3c607256c03272ae", "287922"),
    ("a4fb960c0bc06e1eabb804e5b397cdc4b45596fa", "162583"),
    ("1b3c89f65e6c9e883012052823443f048b4332db", "399871"),
    ("1637409809a679dc698207310c8c7fc07290d9e5", "520489"),
];

/// RFC 6238 Appendix B: algorithm, time, the HMAC digest of the counter `time / 30` under the RFC
/// seed of that algorithm, and the 8 digit code.
const TOTP: [(Algorithm, u64, &str, &str); 18] = [
    (
        Algorithm::Sha1,
        59,
        "75a48a19d4cbe100644e8ac1397eea747a2d33ab",
        "94287082",
    ),
    (
        Algorithm::Sha1,
        1_111_111_109,
        "278c02e53610f84c40bd9135acd4101012410a14",
        "07081804",
    ),
    (
        Algorithm::Sha1,
        1_111_111_111,
        "b0092b21d048af209da0a1ddd498ade8a79487ed",
        "14050471",
    ),
    (
        Algorithm::Sha1,
        1_234_567_890,
        "907cd1a9116564ecb9d5d1780325f246173fe703",
        "89005924",
    ),
    (
        Algorithm::Sha1,
        2_000_000_000,
        "25a326d31fc366244cad054976020c7b56b13d5f",
        "69279037",
    ),
    (
        Algorithm::Sha1,
        20_000_000_000,
        "ab07e97e2c1278769dbcd75783aabde75ed8550a",
        "65353130",
    ),
    (
        Algorithm::Sha256,
        59,
        "392514c9dd4165d4709456062c78e04e16e68718515951333bdb8b26caa3053c",
        "46119246",
    ),
    (
        Algorithm::Sha256,
        1_111_111_109,
        "4eed729864525d771326c6049bc885629fb8813ebb417e5704df02358793f056",
        "68084774",
    ),
    (
        Algorithm::Sha256,
        1_111_111_111,
        "cb48f7ef5cd98f6d7bfcb31ae7458ff692a015776205de7e1abfff29d6d48a9d",
        "67062674",
    ),
    (
        Algorithm::Sha256,
        1_234_567_890,
        "3befb8821caef9df4e05790da0966163f4e38feee7f71fcd289c3de48d3486d9",
        "91819424",
    ),
    (
        Algorithm::Sha256,
        2_000_000_000,
        "a4e8eabbe549adfa65408945a9282cb93f394f06c0d4f122260963641bc3abe2",
        "90698825",
    ),
    (
        Algorithm::Sha256,
        20_000_000_000,
        "1363cc0ee3557f092e5b55ea3ddb06bcd20f063ce393ccf670059e3ca44941f8",
        "77737706",
    ),
    (
        Algorithm::Sha512,
        59,
        "6f76f324230cefda1d3f65309a0badb36efce9528ada64967d71e4e9d74c4aa37fe7650f931ab86ddccc2d38962d720ee626a20feb311b485a92e3bb0796df28",
        "90693936",
    ),
    (
        Algorithm::Sha512,
        1_111_111_109,
        "b3381250260d6a9e811ae58dfa406705e38c804c97528d5a7ed8ee533331f8c43cc3454911ad1d2761f9380170c0b180a657e3a944c796e05d09f2d1630b7505",
        "25091201",
    ),
    (
        Algorithm::Sha512,
        1_111_111_111,
        "01713ed59e49948a4f0fffb7466baebac66362d90764a5a23df761636e1535c44b635339ec00a789b8ca45cd3d727acd6b995047547f6f68adc6f16a7436c331",
        "99943326",
    ),
    (
        Algorithm::Sha512,
        1_234_567_890,
        "87d0cfb5d4e968d7d9041a5cf21dd7d460705784004f0244edb98004e6cf9942ace539d621c97dc0fb75f6f10d64af1f09ecae83ea7f1213c7fa187dfaf6b938",
        "93441116",
    ),
    (
        Algorithm::Sha512,
        2_000_000_000,
        "129baa738cfa1565a24297237bce282671ff6e261754eb7011e1e75bd2555b326313142a1f9fe2f31d9ce6cc95d3b16a0dee56f2492f2f76885702d98bfadc93",
        "38618901",
    ),
    (
        Algorithm::Sha512,
        20_000_000_000,
        "562298a02af13e7522127adee3dc6678d53669ca2b7016186968f9a9c14f51d1e7098ba91293a01b5f3bab4207a2af5ce332a45f2c2ff2b9885aa42ff61cb426",
        "47863826",
    ),
];

#[test]
fn rfc_4226_truncation_matches_appendix_d() {
    for (digest, expected) in HOTP {
        let code = format_code(&hex(digest), Output::Digits(6)).expect("a code");
        assert_eq!(code.expose_str(), expected);
    }
}

#[test]
fn rfc_6238_matches_appendix_b_for_every_algorithm() {
    for (_algorithm, time, digest, expected) in TOTP {
        let code = format_code(&hex(digest), Output::Digits(8)).expect("a code");
        assert_eq!(code.expose_str(), expected, "time {time}");
    }
}

#[test]
fn a_digest_too_short_to_truncate_gives_no_code() {
    assert!(format_code(&[], Output::Digits(6)).is_none());
    assert!(format_code(&[0x0f; 5], Output::Digits(6)).is_none());
}
