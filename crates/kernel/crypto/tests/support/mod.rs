//! Shared helpers: the vectors file and hex decoding.

use serde_json::Value;

const VECTORS: &str =
    include_str!("../../../../../docs/architecture/bitwarden-contracts/vectors.json");

/// Every case of `vectors.json`.
pub fn cases() -> Vec<Value> {
    let file: Value = serde_json::from_str(VECTORS).expect("vectors.json is JSON");
    file["cases"].as_array().expect("cases is an array").clone()
}

/// A string field of a case's `inputs`.
pub fn input<'a>(case: &'a Value, field: &str) -> &'a str {
    case["inputs"][field]
        .as_str()
        .unwrap_or_else(|| panic!("input {field}"))
}

/// Decode lowercase hex.
pub fn hex(text: &str) -> Vec<u8> {
    assert!(text.len().is_multiple_of(2), "odd hex length");
    text.as_bytes()
        .chunks(2)
        .map(|pair| {
            let digits = std::str::from_utf8(pair).expect("ascii hex");
            u8::from_str_radix(digits, 16).expect("hex digit")
        })
        .collect()
}

/// Two hex strings joined: an encryption key then a MAC key.
pub fn pair(encryption_hex: &str, mac_hex: &str) -> Vec<u8> {
    let mut bytes = hex(encryption_hex);
    bytes.extend(hex(mac_hex));
    bytes
}
