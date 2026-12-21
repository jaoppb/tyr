//! The rejection classes of `bitwarden-contracts.md` section 11 beyond the vectors, and the
//! no-leak `Debug` of `TM-LEAK-1`.

use base64ct::{Base64, Encoding};
use tyr_cipherstring::{CipherString, ParseError};

const BLOCK: [u8; 16] = [7; 16];

fn b64(bytes: &[u8]) -> String {
    Base64::encode_string(bytes)
}

fn type_two(iv: &[u8], ciphertext: &[u8], mac: &[u8]) -> String {
    format!("2.{}|{}|{}", b64(iv), b64(ciphertext), b64(mac))
}

fn body(kind: &str) -> String {
    format!("{kind}.{}|{}|{}", b64(&BLOCK), b64(&BLOCK), b64(&[9; 32]))
}

fn parse(text: &str) -> Result<CipherString, ParseError> {
    text.parse()
}

#[test]
fn a_well_formed_type_two_round_trips() {
    let text = type_two(&BLOCK, &[1; 48], &[2; 32]);
    let parsed = parse(&text).expect("well formed");
    assert_eq!(parsed.iv(), &BLOCK);
    assert_eq!(parsed.ciphertext(), &[1; 48]);
    assert_eq!(parsed.mac(), &[2; 32]);
    assert_eq!(parsed.to_wire(), text);
}

#[test]
fn unsupported_types_are_refused_with_and_without_a_body() {
    for kind in ["0", "3", "4", "5", "6", "7"] {
        assert_eq!(
            parse(&body(kind)),
            Err(ParseError::UnsupportedType),
            "type {kind}"
        );
        assert_eq!(
            parse(&format!("{kind}.")),
            Err(ParseError::UnsupportedType),
            "type {kind}"
        );
        assert_eq!(
            parse(&format!("{kind}.%%%")),
            Err(ParseError::UnsupportedType),
            "type {kind}"
        );
    }
}

#[test]
fn unknown_types_are_refused() {
    for kind in ["1", "8", "99", "4294967296", "99999999999999999999999999"] {
        assert_eq!(
            parse(&body(kind)),
            Err(ParseError::UnknownType),
            "type {kind}"
        );
    }
}

#[test]
fn malformed_input_is_refused() {
    let iv = b64(&BLOCK);
    let ct = b64(&BLOCK);
    let mac = b64(&[9; 32]);
    let cases = [
        ("empty", String::new()),
        ("no dot", format!("{iv}|{ct}|{mac}")),
        ("empty type", format!(".{iv}|{ct}|{mac}")),
        ("non-digit type", format!("x.{iv}|{ct}|{mac}")),
        ("signed type", format!("+2.{iv}|{ct}|{mac}")),
        ("leading zero", format!("02.{iv}|{ct}|{mac}")),
        ("two parts", format!("2.{iv}|{ct}")),
        ("four parts", format!("2.{iv}|{ct}|{mac}|{mac}")),
        ("trailing separator", format!("2.{iv}|{ct}|{mac}|")),
        ("bad base64", format!("2.%%%|{ct}|{mac}")),
        (
            "unpadded base64",
            format!("2.{}|{ct}|{mac}", iv.trim_end_matches('=')),
        ),
        (
            "url-safe alphabet",
            format!("2.{}|{ct}|{mac}", b64(&[0xfb; 16]).replace('+', "-")),
        ),
        ("whitespace", format!("2. {iv}|{ct}|{mac}")),
        ("iv too short", type_two(&[7; 15], &[7; 16], &[9; 32])),
        ("iv too long", type_two(&[7; 17], &[7; 16], &[9; 32])),
        ("empty ciphertext", type_two(&BLOCK, &[], &[9; 32])),
        (
            "ciphertext not a block multiple",
            type_two(&BLOCK, &[7; 17], &[9; 32]),
        ),
        ("mac too short", type_two(&BLOCK, &[7; 16], &[9; 31])),
        ("mac too long", type_two(&BLOCK, &[7; 16], &[9; 33])),
    ];
    for (label, text) in cases {
        assert_eq!(parse(&text), Err(ParseError::Malformed), "{label}");
    }
}

#[test]
fn classes_match_the_vector_names() {
    assert_eq!(ParseError::UnsupportedType.class(), "unsupported_type");
    assert_eq!(ParseError::UnknownType.class(), "unknown_type");
    assert_eq!(ParseError::Malformed.class(), "malformed");
}

#[test]
fn errors_do_not_echo_the_input() {
    for text in ["2.SECRETBODY", "0.SECRETBODY", "99.SECRETBODY"] {
        let error = parse(text).expect_err("refused");
        assert!(!error.to_string().contains("SECRETBODY"));
        assert!(!format!("{error:?}").contains("SECRETBODY"));
    }
}

#[test]
fn debug_shows_no_part_of_the_body() {
    let text = type_two(&[0xAB; 16], &[0xCD; 32], &[0xEF; 32]);
    let parsed = parse(&text).expect("well formed");
    let shown = format!("{parsed:?}");
    assert!(shown.contains("ciphertext_len: 32"), "{shown}");
    for part in [b64(&[0xAB; 16]), b64(&[0xCD; 32]), b64(&[0xEF; 32])] {
        assert!(!shown.contains(&part), "{shown}");
    }
}

#[test]
fn from_parts_accepts_a_block_of_ciphertext_and_round_trips_the_wire_form() {
    let built = CipherString::from_parts([1; 16], vec![2; 16], [3; 32]).expect("one block");
    assert_eq!(built.iv(), &[1; 16]);
    assert_eq!(built.ciphertext(), &[2; 16]);
    assert_eq!(built.mac(), &[3; 32]);
    assert_eq!(parse(&built.to_wire()), Ok(built));
}

#[test]
fn from_parts_refuses_an_empty_or_ragged_ciphertext() {
    for ciphertext in [vec![], vec![2; 17], vec![2; 15]] {
        assert_eq!(
            CipherString::from_parts([1; 16], ciphertext, [3; 32]).expect_err("refused"),
            ParseError::Malformed
        );
    }
}
