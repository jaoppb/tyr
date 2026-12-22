//! The `blob_cases` of `vectors.json`, as far as the structures go (`bitwarden-contracts.md`
//! section 22.6): the COSE key, the envelope and its header checks, the associated data and the
//! content. The primitives are `tyr-crypto`'s. A case this test does not recognise fails it.

use base64ct::{Base64, Encoding};
use serde_json::Value;
use tyr_blob::{BlobError, parse_cek, parse_envelope, parse_login};

const CASES: usize = 19;

const VECTORS: &str =
    include_str!("../../../../docs/architecture/bitwarden-contracts/vectors.json");

fn hex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&text[at..at + 2], 16).expect("hex"))
        .collect()
}

fn part(case: &Value, field: &str) -> Vec<u8> {
    hex(case["parts"][field]
        .as_str()
        .unwrap_or_else(|| panic!("parts {field}")))
}

/// The structural work of the reader, in its order: header first, content last.
fn read(case: &Value) -> Result<(), BlobError> {
    let cek_plaintext = part(case, "cek_plaintext_hex");
    let key = parse_cek(&cek_plaintext)?;
    assert_eq!(key.bytes(), part(case, "cek_key_hex"));
    let envelope_bytes =
        Base64::decode_vec(case["inputs"]["envelope"].as_str().expect("envelope")).expect("base64");
    let envelope = parse_envelope(&envelope_bytes)?;
    envelope.check(&key)?;
    assert_eq!(envelope.associated_data(), part(case, "aad_hex"));
    assert_eq!(envelope.nonce(), part(case, "nonce_hex"));
    assert_eq!(envelope.ciphertext(), part(case, "ciphertext_hex"));
    if case["parts"]["padded_plaintext_hex"].is_null() {
        return Ok(());
    }
    let padded = part(case, "padded_plaintext_hex");
    let login = parse_login(&padded)?;
    let expected = &case["expected"]["content"];
    assert_eq!(Some(login.name), expected["name"].as_str());
    assert_eq!(login.notes, expected["notes"].as_str());
    assert_eq!(login.username, expected["username"].as_str());
    assert_eq!(login.password, expected["password"].as_str());
    assert_eq!(login.totp, expected["totp"].as_str());
    let uris: Vec<(&str, Option<i64>)> = expected["uris"]
        .as_array()
        .expect("uris")
        .iter()
        .map(|uri| (uri["uri"].as_str().expect("uri"), uri["match"].as_i64()))
        .collect();
    assert_eq!(
        login
            .uris
            .iter()
            .map(|uri| (uri.uri, uri.rule))
            .collect::<Vec<_>>(),
        uris
    );
    Ok(())
}

#[test]
fn every_blob_vector_reads_as_it_says() {
    let file: Value = serde_json::from_str(VECTORS).expect("vectors.json is JSON");
    let cases = file["blob_cases"].as_array().expect("blob_cases");
    for case in cases {
        let name = case["name"].as_str().expect("name");
        let expected = match case["expected"]["rejection_class"].as_str() {
            // Refused by the wrapping key, which this crate never sees.
            Some("mac_mismatch") => continue,
            // Authentic structures: only the primitive refuses them.
            None | Some("decrypt") => Ok(()),
            Some("key_id") => Err(BlobError::KeyId),
            Some("namespace") => Err(BlobError::Namespace),
            Some("content_type") => Err(BlobError::ContentType),
            Some("algorithm") => Err(BlobError::Algorithm),
            Some("padding") => Err(BlobError::Padding),
            Some("content_version") => Err(BlobError::ContentVersion),
            Some("not_a_login") => Err(BlobError::NotALogin),
            Some(other) => panic!("{name}: unknown class {other}"),
        };
        assert_eq!(read(case), expected, "{name}");
    }
    assert_eq!(
        cases.len(),
        CASES,
        "update CASES and handle the new vectors"
    );
}
