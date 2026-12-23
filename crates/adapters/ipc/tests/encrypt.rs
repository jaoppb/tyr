//! The `encrypt` request and answer of `ipc-contract.md` section 6.9: parsing, encoding, exact
//! lengths and the redacted `Debug` of the new types. Synthetic values only (`TM-LEAK-7`).

use base64ct::{Base64, Encoding};
use tyr_ipc::{
    CipherAnswer, EncryptGroupAnswer, EncryptGroupRef, EncryptGroupShape, EncryptItemRef,
    EncryptItemShape, EncryptOk, ErrorBody, ErrorCode, Expect, Id, MAX_LINE_BYTES, Outcome,
    Payload, Request, RequestKind, Response, decode_response, encode_encrypt, encode_request,
    encode_response, encrypt_answer_len, encrypt_request_len, parse_request,
};

fn parse(line: &str) -> Result<tyr_ipc::Encrypt, String> {
    match parse_request(line.as_bytes()) {
        Ok(Request {
            kind: RequestKind::Encrypt(encrypt),
            ..
        }) => Ok(encrypt),
        Ok(other) => panic!("not an encrypt request: {other:?}"),
        Err(invalid) => Err(invalid.message.to_owned()),
    }
}

fn b64(text: &str) -> String {
    Base64::encode_string(text.as_bytes())
}

fn cipher(plaintext_len: usize) -> String {
    let ciphertext = vec![7_u8; (plaintext_len / 16 + 1) * 16];
    format!(
        "2.{}|{}|{}",
        Base64::encode_string(&[1_u8; 16]),
        Base64::encode_string(&ciphertext),
        Base64::encode_string(&[3_u8; 32])
    )
}

#[test]
fn the_example_of_the_contract_parses() {
    let line = format!(
        r#"{{"id": 9, "type": "encrypt", "groups": [{{"item_key": null, "new_item_key": true, "items": [{{"value": "{}"}}, {{"value": "{}", "kind": "totp"}}]}}]}}"#,
        b64("example"),
        b64("example-seed")
    );
    let encrypt = parse(&line).unwrap();
    let group = &encrypt.groups[0];
    assert!(group.item_key.is_none() && group.new_item_key);
    assert_eq!(group.items[0].value.expose_bytes(), b"example");
    assert!(!group.items[0].totp);
    assert_eq!(group.items[1].value.expose_bytes(), b"example-seed");
    assert!(group.items[1].totp);
}

#[test]
fn empty_batches_empty_groups_and_empty_values_are_valid_and_unknown_fields_are_ignored() {
    assert!(
        parse(r#"{"id": 1, "type": "encrypt", "groups": []}"#)
            .unwrap()
            .groups
            .is_empty()
    );
    let group =
        parse(r#"{"id": 1, "type": "encrypt", "extra": 1, "groups": [{"items": [], "x": 2}]}"#)
            .unwrap();
    assert!(group.groups[0].items.is_empty());
    let empty = parse(
        r#"{"id": 1, "type": "encrypt", "groups": [{"items": [{"value": "", "other": true}]}]}"#,
    )
    .unwrap();
    assert_eq!(empty.groups[0].items[0].value.expose_bytes(), b"");
    let supplied = parse(r#"{"id": 1, "type": "encrypt", "groups": [{"item_key": "2.k", "new_item_key": false, "items": []}]}"#).unwrap();
    assert_eq!(supplied.groups[0].item_key.as_deref(), Some("2.k"));
    assert!(!supplied.groups[0].new_item_key);
}

#[test]
fn every_invalid_shape_is_refused_with_the_id() {
    let cases = [
        ("groups missing", r#"{"id": 4, "type": "encrypt"}"#),
        (
            "groups not an array",
            r#"{"id": 4, "type": "encrypt", "groups": 1}"#,
        ),
        (
            "group not an object",
            r#"{"id": 4, "type": "encrypt", "groups": [1]}"#,
        ),
        (
            "item_key a number",
            r#"{"id": 4, "type": "encrypt", "groups": [{"item_key": 1, "items": []}]}"#,
        ),
        (
            "new_item_key a string",
            r#"{"id": 4, "type": "encrypt", "groups": [{"new_item_key": "true", "items": []}]}"#,
        ),
        (
            "new_item_key null",
            r#"{"id": 4, "type": "encrypt", "groups": [{"new_item_key": null, "items": []}]}"#,
        ),
        (
            "new key with a key",
            r#"{"id": 4, "type": "encrypt", "groups": [{"new_item_key": true, "item_key": "2.k", "items": []}]}"#,
        ),
        (
            "items missing",
            r#"{"id": 4, "type": "encrypt", "groups": [{}]}"#,
        ),
        (
            "items not an array",
            r#"{"id": 4, "type": "encrypt", "groups": [{"items": "x"}]}"#,
        ),
        (
            "entry not an object",
            r#"{"id": 4, "type": "encrypt", "groups": [{"items": ["x"]}]}"#,
        ),
        (
            "value missing",
            r#"{"id": 4, "type": "encrypt", "groups": [{"items": [{}]}]}"#,
        ),
        (
            "value not a string",
            r#"{"id": 4, "type": "encrypt", "groups": [{"items": [{"value": 1}]}]}"#,
        ),
        (
            "value not base64",
            r#"{"id": 4, "type": "encrypt", "groups": [{"items": [{"value": "%%%%"}]}]}"#,
        ),
        (
            "value unpadded",
            r#"{"id": 4, "type": "encrypt", "groups": [{"items": [{"value": "YQ"}]}]}"#,
        ),
        (
            "kind unknown",
            r#"{"id": 4, "type": "encrypt", "groups": [{"items": [{"value": "", "kind": "hotp"}]}]}"#,
        ),
        (
            "kind null",
            r#"{"id": 4, "type": "encrypt", "groups": [{"items": [{"value": "", "kind": null}]}]}"#,
        ),
        (
            "kind a number",
            r#"{"id": 4, "type": "encrypt", "groups": [{"items": [{"value": "", "kind": 2}]}]}"#,
        ),
    ];
    for (label, line) in cases {
        let invalid = parse_request(line.as_bytes())
            .err()
            .unwrap_or_else(|| panic!("{label}"));
        assert_eq!(invalid.id, Some(Id::Int(4)), "{label}");
    }
}

fn groups<'a>(
    values: &'a [&'a [u8]],
    key: Option<&'a str>,
    new: bool,
    totp_last: bool,
) -> Vec<EncryptGroupRef<'a>> {
    vec![EncryptGroupRef {
        item_key: key,
        new_item_key: new,
        items: values
            .iter()
            .enumerate()
            .map(|(index, value)| EncryptItemRef {
                value,
                totp: totp_last && index + 1 == values.len(),
                same_as: None,
            })
            .collect(),
    }]
}

#[test]
fn a_request_encodes_and_parses_back() {
    let values: [&[u8]; 3] = [b"", b"a", b"bcd\xff"];
    let sent = groups(&values, None, true, true);
    let line = encode_encrypt(&Id::Str("x".into()), &sent).unwrap();
    assert!(line.as_bytes().ends_with(b"\n"));
    let parsed = parse(std::str::from_utf8(line.as_bytes()).unwrap().trim_end()).unwrap();
    assert!(parsed.groups[0].new_item_key && parsed.groups[0].item_key.is_none());
    let back: Vec<(&[u8], bool)> = parsed.groups[0]
        .items
        .iter()
        .map(|item| (item.value.expose_bytes(), item.totp))
        .collect();
    assert_eq!(
        back,
        [
            (&b""[..], false),
            (&b"a"[..], false),
            (&b"bcd\xff"[..], true)
        ]
    );
    // The same line through `encode_request`.
    let again = encode_request(&Request {
        profile: None,
        id: Id::Str("x".into()),
        kind: RequestKind::Encrypt(parsed),
    })
    .unwrap();
    assert_eq!(again.as_bytes(), line.as_bytes());
}

#[test]
fn absent_fields_are_omitted_from_the_line() {
    let values: [&[u8]; 1] = [b"a"];
    let line = encode_encrypt(&Id::Int(1), &groups(&values, None, false, false)).unwrap();
    assert_eq!(
        std::str::from_utf8(line.as_bytes()).unwrap(),
        "{\"id\":1,\"type\":\"encrypt\",\"groups\":[{\"items\":[{\"value\":\"YQ==\"}]}]}\n"
    );
    let line = encode_encrypt(&Id::Int(1), &groups(&values, Some("2.k"), false, true)).unwrap();
    assert_eq!(
        std::str::from_utf8(line.as_bytes()).unwrap(),
        "{\"id\":1,\"type\":\"encrypt\",\"groups\":[{\"item_key\":\"2.k\",\"items\":[{\"value\":\"YQ==\",\"kind\":\"totp\"}]}]}\n"
    );
}

#[test]
fn the_request_length_helper_is_the_encoded_length() {
    let big = vec![9_u8; 1000];
    let values: [&[u8]; 4] = [b"", b"a", b"abcd", &big];
    for (key, new, totp) in [
        (None, false, false),
        (Some("2.some-key"), false, true),
        (None, true, true),
    ] {
        for id in [Id::Int(7), Id::Int(i64::MAX), Id::Str("a-long-id".into())] {
            let sent = groups(&values, key, new, totp);
            let line = encode_encrypt(&id, &sent).unwrap();
            assert_eq!(encrypt_request_len(&id, &sent), line.len());
        }
    }
    assert_eq!(
        encrypt_request_len(&Id::Int(1), &[]),
        encode_encrypt(&Id::Int(1), &[]).unwrap().len()
    );
}

#[test]
fn the_request_length_helper_reports_a_length_over_the_limit_that_the_encoder_refuses() {
    let big = vec![b'x'; 800_000];
    let values: [&[u8]; 1] = [&big];
    let sent = groups(&values, None, false, false);
    assert!(encrypt_request_len(&Id::Int(1), &sent) > MAX_LINE_BYTES);
    assert!(encode_encrypt(&Id::Int(1), &sent).is_err());
}

fn answer_for(shapes: &[EncryptGroupShape]) -> Response {
    let groups = shapes
        .iter()
        .map(|shape| EncryptGroupAnswer {
            item_key: shape.new_item_key.then(|| cipher(64)),
            results: shape
                .items
                .iter()
                .map(|item| CipherAnswer::Cipher(cipher(item.plaintext_len)))
                .collect(),
        })
        .collect();
    Response::ok(Some(Id::Int(9)), Payload::Encrypt(EncryptOk { groups }))
}

#[test]
fn the_answer_length_helper_is_the_encoded_length() {
    let item = |plaintext_len, totp| EncryptItemShape {
        plaintext_len,
        totp,
        compared: false,
    };
    let shapes = vec![
        EncryptGroupShape {
            new_item_key: false,
            items: [0, 1, 15, 16, 17, 31, 32, 300, 5000]
                .into_iter()
                .map(|n| item(n, false))
                .collect(),
        },
        EncryptGroupShape {
            new_item_key: true,
            items: vec![item(10, true), item(100, true)],
        },
        EncryptGroupShape {
            new_item_key: true,
            items: vec![],
        },
    ];
    let response = answer_for(&shapes);
    let line = encode_response(&response).unwrap();
    assert_eq!(encrypt_answer_len(&Id::Int(9), &shapes), line.len());
    assert_eq!(
        encrypt_answer_len(&Id::Int(9), &[]),
        encode_response(&answer_for(&[])).unwrap().len()
    );
}

#[test]
fn a_wrapped_key_has_a_known_length() {
    // The cipherstring of an 80-byte ciphertext: `2.` + 24 + `|` + 108 + `|` + 44.
    assert_eq!(cipher(64).len(), 2 + 24 + 1 + 108 + 1 + 44);
}

#[test]
fn the_answer_writes_item_key_only_when_present_and_round_trips() {
    let ok = EncryptOk {
        groups: vec![
            EncryptGroupAnswer {
                item_key: None,
                results: vec![CipherAnswer::Cipher("2.a|b|c".into())],
            },
            EncryptGroupAnswer {
                item_key: Some("2.k|k|k".into()),
                results: vec![CipherAnswer::Error(ErrorBody {
                    detail: None,
                    code: ErrorCode::Unsupported,
                    message: "unsupported TOTP secret".into(),
                    stamp: None,
                    candidates: Box::default(),
                    skipped: None,
                })],
            },
        ],
    };
    let line = encode_response(&Response::ok(
        Some(Id::Int(9)),
        Payload::Encrypt(ok.clone()),
    ))
    .unwrap();
    let text = std::str::from_utf8(line.as_bytes()).unwrap();
    assert_eq!(
        text,
        concat!(
            r#"{"id":9,"ok":{"groups":[{"results":[{"cipher":"2.a|b|c"}]},"#,
            r#"{"item_key":"2.k|k|k","results":[{"error":{"code":"unsupported","message":"unsupported TOTP secret"}}]}]}}"#,
            "\n"
        )
    );
    let decoded = decode_response(line.as_bytes().trim_ascii_end(), Expect::Encrypt).unwrap();
    let Outcome::Ok(Payload::Encrypt(back)) = decoded.outcome else {
        panic!("not an encrypt answer")
    };
    assert_eq!(back, ok);
}

#[test]
fn a_result_that_is_both_or_neither_is_malformed() {
    for body in [
        r#"{"groups":[{"results":[{}]}]}"#,
        r#"{"groups":[{"results":[{"cipher":"2.a|b|c","error":{"code":"internal","message":"m"}}]}]}"#,
        r#"{"groups":[{"results":"x"}]}"#,
        r#"{"groups":{}}"#,
    ] {
        let line = format!(r#"{{"id":9,"ok":{body}}}"#);
        assert!(
            decode_response(line.as_bytes(), Expect::Encrypt).is_err(),
            "{body}"
        );
    }
}

#[test]
fn debug_output_holds_counts_only_and_no_value_or_cipherstring() {
    let ok = EncryptOk {
        groups: vec![EncryptGroupAnswer {
            item_key: Some("2.SECRETKEY|SECRETKEY|SECRETKEY".into()),
            results: vec![CipherAnswer::Cipher("2.SECRETCIPHER|x|y".into())],
        }],
    };
    for shown in [
        format!("{ok:?}"),
        format!("{:?}", ok.groups[0]),
        format!("{:?}", ok.groups[0].results[0]),
        format!("{:?}", Payload::Encrypt(ok.clone())),
    ] {
        assert!(!shown.contains("SECRET"), "{shown}");
    }
    assert!(format!("{ok:?}").contains("groups: 1"));
    assert!(format!("{:?}", ok.groups[0]).contains("results: 1"));
    let request = parse_request(
        format!(
            r#"{{"id":1,"type":"encrypt","groups":[{{"items":[{{"value":"{}"}}]}}]}}"#,
            b64("SECRET")
        )
        .as_bytes(),
    )
    .unwrap();
    let shown = format!("{request:?}");
    assert!(
        !shown.contains("SECRET") && !shown.contains(&b64("SECRET")),
        "{shown}"
    );
    assert!(shown.contains("encrypt"), "{shown}");
}

#[test]
fn same_as_is_read_from_the_request_and_written_back() {
    let line = concat!(
        r#"{"id":9,"type":"encrypt","groups":[{"items":[{"value":"YQ==","same_as":"2.a|b|c"},"#,
        r#"{"value":"Yg=="}]}]}"#
    );
    let request = parse_request(line.as_bytes()).expect("a valid request");
    let RequestKind::Encrypt(encrypt) = &request.kind else {
        panic!("not an encrypt request")
    };
    assert_eq!(
        encrypt.groups[0].items[0].same_as.as_deref(),
        Some("2.a|b|c")
    );
    assert_eq!(encrypt.groups[0].items[1].same_as, None);
    let written = encode_request(&request).expect("fits");
    assert_eq!(written.as_bytes().trim_ascii_end(), line.as_bytes());
    let sent = [EncryptGroupRef {
        item_key: None,
        new_item_key: false,
        items: vec![EncryptItemRef {
            value: b"a",
            totp: false,
            same_as: Some("2.a|b|c"),
        }],
    }];
    assert_eq!(
        encrypt_request_len(&Id::Int(9), &sent),
        encode_encrypt(&Id::Int(9), &sent)
            .expect("fits")
            .as_bytes()
            .len()
    );
}

#[test]
fn a_same_as_that_is_not_a_string_or_comes_with_a_new_key_is_refused() {
    for groups in [
        r#"[{"items":[{"value":"YQ==","same_as":null}]}]"#,
        r#"[{"items":[{"value":"YQ==","same_as":2}]}]"#,
        r#"[{"new_item_key":true,"items":[{"value":"YQ==","same_as":"2.a|b|c"}]}]"#,
    ] {
        let line = format!(r#"{{"id":9,"type":"encrypt","groups":{groups}}}"#);
        assert!(parse_request(line.as_bytes()).is_err(), "{groups}");
    }
}

#[test]
fn a_compared_result_round_trips_and_same_without_a_cipher_is_malformed() {
    let ok = EncryptOk {
        groups: vec![EncryptGroupAnswer {
            item_key: None,
            results: vec![CipherAnswer::Compared {
                cipher: "2.a|b|c".into(),
                same: true,
            }],
        }],
    };
    let line = encode_response(&Response::ok(
        Some(Id::Int(9)),
        Payload::Encrypt(ok.clone()),
    ))
    .expect("fits");
    assert_eq!(
        std::str::from_utf8(line.as_bytes()).expect("text"),
        "{\"id\":9,\"ok\":{\"groups\":[{\"results\":[{\"cipher\":\"2.a|b|c\",\"same\":true}]}]}}\n"
    );
    let decoded =
        decode_response(line.as_bytes().trim_ascii_end(), Expect::Encrypt).expect("reads");
    let Outcome::Ok(Payload::Encrypt(back)) = decoded.outcome else {
        panic!("not an encrypt answer")
    };
    assert_eq!(back, ok);
    let bad = r#"{"id":9,"ok":{"groups":[{"results":[{"same":true}]}]}}"#;
    assert!(decode_response(bad.as_bytes(), Expect::Encrypt).is_err());
}

#[test]
fn the_answer_length_of_a_compared_value_is_that_of_the_longer_answer() {
    let shapes = [EncryptGroupShape {
        new_item_key: false,
        items: vec![EncryptItemShape {
            plaintext_len: 20,
            totp: false,
            compared: true,
        }],
    }];
    let line = encode_response(&Response::ok(
        Some(Id::Int(9)),
        Payload::Encrypt(EncryptOk {
            groups: vec![EncryptGroupAnswer {
                item_key: None,
                results: vec![CipherAnswer::Compared {
                    cipher: cipher(20),
                    same: false,
                }],
            }],
        }),
    ))
    .expect("fits");
    assert_eq!(encrypt_answer_len(&Id::Int(9), &shapes), line.len());
}
