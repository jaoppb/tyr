//! Runs the cipherstring cases of `bitwarden-contracts/vectors.json`: every case that is refused
//! at parse time returns its class, and every accepted cipherstring round-trips.

use serde_json::Value;
use tyr_cipherstring::CipherString;

const VECTORS: &str =
    include_str!("../../../../docs/architecture/bitwarden-contracts/vectors.json");
const PARSE_CLASSES: [&str; 3] = ["malformed", "unsupported_type", "unknown_type"];
const CIPHERSTRING_FIELDS: [&str; 2] = ["cipherstring", "protected_user_key"];

#[test]
fn vectors_parse_or_are_refused_with_their_class() {
    let file: Value = serde_json::from_str(VECTORS).expect("vectors.json is JSON");
    let cases = file["cases"].as_array().expect("cases is an array");
    let (mut refused, mut accepted) = (0, 0);
    for case in cases {
        let name = case["name"].as_str().expect("case name");
        let Some(text) = CIPHERSTRING_FIELDS
            .iter()
            .find_map(|field| case["inputs"][field].as_str())
        else {
            continue;
        };
        let parsed = text.parse::<CipherString>();
        match case["expected"]["rejection_class"].as_str() {
            Some(class) if PARSE_CLASSES.contains(&class) => {
                let error = parsed.expect_err(name);
                assert_eq!(error.class(), class, "{name}");
                refused += 1;
            }
            _ => {
                let parsed = parsed.expect(name);
                assert_eq!(parsed.to_wire(), text, "{name}: round trip");
                accepted += 1;
            }
        }
    }
    assert_eq!((refused, accepted), (28, 32), "cases seen by this test");
}
