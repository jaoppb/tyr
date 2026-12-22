//! The two accounts of `bitwarden-contracts/vectors.json`, shared by the keyring, server and
//! client tests (`#[path]` includes this file). Synthetic values only (`TM-LEAK-7`).

#![allow(dead_code, reason = "each test crate uses a different part")]

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

use serde_json::Value;
use tyr_keyring::{RandomFailure, RandomSource};

const VECTORS: &str =
    include_str!("../../../../../docs/architecture/bitwarden-contracts/vectors.json");

/// The KDF of an account, with the numbers of the vector.
#[derive(Debug, Clone, Copy)]
pub enum Kdf {
    Pbkdf2 {
        iterations: u32,
    },
    Argon2id {
        iterations: u32,
        memory_mib: u32,
        parallelism: u32,
    },
}

/// A cipherstring that must be refused, with the class of `vectors.json`.
#[derive(Debug, Clone)]
pub struct Negative {
    pub name: String,
    pub cipherstring: String,
    pub class: String,
}

/// An encryption vector: the fixed IV and plaintext that produce `cipherstring`.
#[derive(Debug, Clone)]
pub struct EncryptVector {
    pub name: String,
    pub cipherstring: String,
    pub iv: Vec<u8>,
    pub plaintext: Vec<u8>,
}

/// The wrap vector: the fixed item key and IV that produce `cipherstring` under the user key.
#[derive(Debug, Clone)]
pub struct WrapVector {
    pub cipherstring: String,
    pub iv: Vec<u8>,
    pub item_key: Vec<u8>,
}

/// One account of the vectors.
#[derive(Debug, Clone)]
pub struct Account {
    pub suffix: &'static str,
    pub email: String,
    pub password: String,
    pub kdf: Kdf,
    pub protected_key: String,
    pub hash_base64: String,
    pub folder_cipher: String,
    pub folder_plain: String,
    pub wrapped_item_key: String,
    /// `(field, cipherstring, plaintext)` under the item key.
    pub item_fields: Vec<(String, String, String)>,
    /// An item-key field sent without the item key: a MAC mismatch.
    pub under_user_key_rejected: String,
    /// Fixed-IV encryptions under the user key (empty, 15, 16, 17 bytes and UTF-8).
    pub encrypt_user: Vec<EncryptVector>,
    /// Fixed-IV encryptions under the item key whose wrapped form is `wrapped_item_key`.
    pub encrypt_item: Vec<EncryptVector>,
    /// The fixed-IV wrap of a fixed item key under the user key.
    pub wrap: WrapVector,
    /// Refusals of cipherstrings that sit under the user key (also valid protected-key negatives).
    pub user_negatives: Vec<Negative>,
    /// Refusals of cipherstrings that sit under the item key.
    pub item_negatives: Vec<Negative>,
}

fn cases() -> Vec<Value> {
    let root: Value = serde_json::from_str(VECTORS).expect("vectors.json");
    root["cases"].as_array().expect("cases").clone()
}

fn find<'a>(cases: &'a [Value], name: &str) -> &'a Value {
    cases
        .iter()
        .find(|case| case["name"] == name)
        .unwrap_or_else(|| panic!("vector {name}"))
}

fn text(case: &Value, section: &str, field: &str) -> String {
    case[section][field]
        .as_str()
        .unwrap_or_else(|| panic!("{field}"))
        .to_owned()
}

fn number(case: &Value, field: &str) -> u32 {
    u32::try_from(case["inputs"][field].as_u64().expect(field)).expect(field)
}

fn negatives(cases: &[Value], prefix: &str) -> Vec<Negative> {
    let found: Vec<Negative> = cases
        .iter()
        .filter(|case| case["name"].as_str().is_some_and(|n| n.starts_with(prefix)))
        .map(|case| Negative {
            name: case["name"].as_str().expect("name").to_owned(),
            cipherstring: text(case, "inputs", "cipherstring"),
            class: text(case, "expected", "rejection_class"),
        })
        .collect();
    assert_eq!(found.len(), 10, "{prefix}");
    found
}

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&text[at..at + 2], 16).expect("hex"))
        .collect()
}

const ENCRYPT_KINDS: [&str; 5] = ["empty", "len15", "len16", "len17", "utf8"];

fn encrypt_vectors(cases: &[Value], prefix: &str, suffix: &str) -> Vec<EncryptVector> {
    ENCRYPT_KINDS
        .iter()
        .map(|kind| {
            let name = format!("{prefix}_{kind}_{suffix}");
            let case = find(cases, &name);
            EncryptVector {
                cipherstring: text(case, "inputs", "cipherstring"),
                iv: unhex(&text(case, "inputs", "iv_hex")),
                plaintext: text(case, "expected", "plaintext_utf8").into_bytes(),
                name,
            }
        })
        .collect()
}

fn wrap_vector(cases: &[Value], suffix: &str) -> WrapVector {
    let case = find(cases, &format!("item_key_unwrap_encrypt_fixed_{suffix}"));
    WrapVector {
        cipherstring: text(case, "inputs", "cipherstring"),
        iv: unhex(&text(case, "inputs", "iv_hex")),
        item_key: [
            unhex(&text(case, "expected", "item_encryption_key_hex")),
            unhex(&text(case, "expected", "item_mac_key_hex")),
        ]
        .concat(),
    }
}

fn account(cases: &[Value], suffix: &'static str) -> Account {
    let master = find(cases, &format!("master_key_{suffix}"));
    let kdf = if suffix == "pbkdf2" {
        Kdf::Pbkdf2 {
            iterations: number(master, "iterations"),
        }
    } else {
        Kdf::Argon2id {
            iterations: number(master, "iterations"),
            memory_mib: number(master, "memory_mib"),
            parallelism: number(master, "parallelism"),
        }
    };
    let item_fields = [
        "name",
        "username",
        "password",
        "totp_secret",
        "uri",
        "notes",
    ]
    .iter()
    .map(|field| {
        let case = find(cases, &format!("field_decrypt_item_key_{field}_{suffix}"));
        (
            (*field).to_owned(),
            text(case, "inputs", "cipherstring"),
            text(case, "expected", "plaintext_utf8"),
        )
    })
    .collect();
    let folder = find(
        cases,
        &format!("field_decrypt_user_key_folder_name_{suffix}"),
    );
    Account {
        suffix,
        email: text(master, "inputs", "email"),
        password: text(master, "inputs", "master_password"),
        kdf,
        protected_key: text(
            find(cases, &format!("user_key_unwrap_{suffix}")),
            "inputs",
            "protected_user_key",
        ),
        hash_base64: text(
            find(cases, &format!("master_password_hash_{suffix}")),
            "expected",
            "hash_base64",
        ),
        folder_cipher: text(folder, "inputs", "cipherstring"),
        folder_plain: text(folder, "expected", "plaintext_utf8"),
        wrapped_item_key: text(
            find(cases, &format!("item_key_unwrap_{suffix}")),
            "inputs",
            "cipherstring",
        ),
        item_fields,
        encrypt_user: encrypt_vectors(cases, "field_decrypt_user_key_encrypt", suffix),
        encrypt_item: encrypt_vectors(cases, "field_decrypt_item_key_encrypt", suffix),
        wrap: wrap_vector(cases, suffix),
        under_user_key_rejected: text(
            find(
                cases,
                &format!("item_field_under_user_key_rejected_{suffix}"),
            ),
            "inputs",
            "cipherstring",
        ),
        user_negatives: negatives(cases, &format!("negative_user_key_{suffix}_")),
        item_negatives: negatives(cases, &format!("negative_item_field_{suffix}_")),
    }
}

/// The PBKDF2 account.
pub fn pbkdf2() -> Account {
    account(&cases(), "pbkdf2")
}

/// The Argon2id account.
pub fn argon2id() -> Account {
    account(&cases(), "argon2id")
}

/// A type 2 cipherstring that unwraps under the PBKDF2 account's stretched master key
/// (`stretched_master_key_pbkdf2`) with a valid MAC, but holds a 32-byte plaintext (the bytes
/// `0x40..=0x5f`), not a 64-byte user key. IV `0xa0..=0xaf`. `tyr-crypto`'s `rules.rs` rebuilds
/// it from the vector and proves it.
pub const SHORT_PROTECTED_KEY: &str = "2.oKGio6SlpqeoqaqrrK2urw==|MrQWZJze0Df9fxdjGCNA0uO6lp+K9nDbRWeL8kyrHvpC2qeao0sIlTIKenA/xR2p|YkjMCCE2F9QsupG35SdZ54JXDFxQ+udIK0MpiC/aSzQ=";

/// TOTP secrets of #92, encrypted for the tests. The plaintext of each is in its comment. They
/// were produced with an independent script (OpenSSL AES-256-CBC and a Python HMAC) under the keys
/// of `vectors.json` (the item key of each account, and the user key through the folder-name
/// vectors) with fixed IVs, and checked by decrypting them again. Synthetic values only.
pub mod totp {
    /// `otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&algorithm=SHA256&digits=8&period=60`, PBKDF2
    /// account, item key.
    pub const PBKDF2_SHA256: &str = "2.erJtQiW6rTLmsMXvRix4ew==|HUuKAWzObq1QS9YJCbtJHPQCFp4tHWU3EzvuvXcg8eWnmRRhYencE0/lD4f7bN1LSXEiLGiV2olvGP4qk8DHo5qjzmyRkDPluXB9oNXaG8s=|hzOjjPHv57ZjhtsxabuvuqIep2Pnf21mt9SOqH5vp/g=";
    /// `otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&algorithm=SHA512&digits=7`, PBKDF2 account, item
    /// key.
    pub const PBKDF2_SHA512: &str = "2.LgYI9/sR7uZLMsan/hGIVg==|YRbnfuu8FXGGZC7vvjakglhvciSoRKiACnI8CvBtD7moQYGJbKpBTXluWkOIb4VgYDB7nas0tqcmJDa31gQOO1RNHQ1S8EUpZyywQSCNmK8=|OLEBKExCUrDs0E2OVk16J31DTc3UvUn1Sp7SMiONxzk=";
    /// `steam://JBSWY3DPEHPK3PXP`, PBKDF2 account, item key.
    pub const PBKDF2_STEAM: &str = "2.GKnzd0C3Yb6ghK5QpO3XbA==|9TtWSF51I0vJeLIZ9d/6IS/k612Na9IybM9jTPvPuSE=|zWgrFJizFIs3ULtukS5GRmZXy0W8ou6pie9Ay0oTHLA=";
    /// `otpauth://totp/x?secret=...` with the type `hotp`, which `tyr` does not support, PBKDF2
    /// account, item key.
    pub const PBKDF2_HOTP: &str = "2.YW7vZcvWETexPs0Zpi80MA==|kDr3zMsm7aU4xnxMsiY8TL0y7QQn+M61dhImtRSDH/gxKA3MqhTLqnITKCV3CeazGxSzxygZ98QaWev3usyzPA==|aRQHV1o+wtcBQOfksGSQ7OL6u+gTtk1JxR7Fz80eTyI=";
    /// `JBSWY3DPEHPK3PXP`, PBKDF2 account, under the user key (no item key).
    pub const PBKDF2_USER_KEY: &str = "2.dw/BFItroVRpF9zF/BuSTA==|ZITm9nPMFgcx2g35YVwPLTVUllGlDko/RwZqipxEHHM=|My3ar5cn8vDDl3RAGFltedFNP8YI7kbGD083QRajjKQ=";
    /// `steam://GEZDGNBVGY3TQOJQ`, Argon2id account, item key.
    pub const ARGON2ID_STEAM: &str = "2.cGM7zvIg/F1NdWWxmG0oSQ==|ulgERzlTmuf3/GWd5r2rIvgo0CAFRiRIe3QDCy7u4+8=|0a0QzHoJBUioMPioa2AhDgHtF5RdeN0EHMkJoCW8n6o=";
    /// `GEZDGNBVGY3TQOJQ`, Argon2id account, under the user key (no item key).
    pub const ARGON2ID_USER_KEY: &str = "2.+Zh6btnplZUT+4LrZFv2qQ==|eSf8K57EcpDpSK6G3HUA1XPu5VxtC8o6bTv6yodgdtA=|F6CYkRnDXw2yvsDOAVTVstsHfAdPbgHLFAFzpk844/M=";
}

/// A type 2 cipherstring that unwraps under the PBKDF2 account's user key with a valid MAC and a
/// 16-byte block whose last byte is 0, so the PKCS#7 padding is invalid. IV `0xc0..=0xcf`. Made
/// with an independent script (OpenSSL AES-256-CBC without padding and a Python HMAC); the
/// `tyr-crypto` test `a_valid_mac_with_an_invalid_pkcs7_block_under_the_vector_user_key` proves it.
pub const BAD_PADDING_UNDER_PBKDF2_USER_KEY: &str = "2.wMHCw8TFxsfIycrLzM3Ozw==|0zIRE6CaNFi6MiZw1U/O9g==|z4ljAnaxXzuoBJqdeiZT137ayZyS+gUCaQLQzkCvLaI=";

/// A random source that plays a script: every `fill` takes the next byte string, which must have
/// the length of the buffer. It records the length of every call, and can fail at one call.
pub struct ScriptedRandom {
    state: Mutex<Script>,
}

struct Script {
    draws: VecDeque<Vec<u8>>,
    calls: Vec<usize>,
    fail_at: Option<usize>,
}

impl ScriptedRandom {
    pub fn new(draws: Vec<Vec<u8>>) -> Arc<Self> {
        Self::with_failure(draws, None)
    }

    /// Fails at the call with this zero-based index (it takes no draw).
    pub fn failing_at(draws: Vec<Vec<u8>>, call: usize) -> Arc<Self> {
        Self::with_failure(draws, Some(call))
    }

    fn with_failure(draws: Vec<Vec<u8>>, fail_at: Option<usize>) -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(Script {
                draws: draws.into(),
                calls: Vec::new(),
                fail_at,
            }),
        })
    }

    /// The length of every `fill` call so far, in order.
    pub fn calls(&self) -> Vec<usize> {
        self.state.lock().unwrap().calls.clone()
    }

    /// Draws not taken yet.
    pub fn left(&self) -> usize {
        self.state.lock().unwrap().draws.len()
    }
}

impl RandomSource for ScriptedRandom {
    fn fill(&self, buffer: &mut [u8]) -> Result<(), RandomFailure> {
        let mut state = self.state.lock().unwrap();
        let call = state.calls.len();
        state.calls.push(buffer.len());
        if state.fail_at == Some(call) {
            return Err(RandomFailure);
        }
        let draw = state.draws.pop_front().expect("the script is exhausted");
        drop(state);
        assert_eq!(
            draw.len(),
            buffer.len(),
            "call {call} asks for another size"
        );
        buffer.copy_from_slice(&draw);
        Ok(())
    }
}
