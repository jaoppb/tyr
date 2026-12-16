//! HMAC for one-time codes against the published test cases: RFC 2202 (SHA-1) and RFC 4231
//! (SHA-256, SHA-512). Every value is a public RFC test case (`TM-LEAK-7`).

use tyr_crypto::{HmacAlgorithm, hmac};

fn hex(text: &str) -> Vec<u8> {
    text.as_bytes()
        .chunks(2)
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).expect("ascii"), 16).expect("hex"))
        .collect()
}

struct Case {
    key: Vec<u8>,
    data: Vec<u8>,
    sha1: &'static str,
    sha256: &'static str,
    sha512: &'static str,
}

const LONG_KEY_DATA: &[u8] = b"Test Using Larger Than Block-Size Key - Hash Key First";

fn cases() -> Vec<Case> {
    vec![
        // Case 1 of both RFCs.
        Case {
            key: vec![0x0b; 20],
            data: b"Hi There".to_vec(),
            sha1: "b617318655057264e28bc0b6fb378c8ef146be00",
            sha256: "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7",
            sha512: "87aa7cdea5ef619d4ff0b4241a1d6cb02379f4e2ce4ec2787ad0b30545e17cdedaa833b7d6b8a702038b274eaea3f4e4be9d914eeb61f1702e696c203a126854",
        },
        // Case 2: a key shorter than the digest.
        Case {
            key: b"Jefe".to_vec(),
            data: b"what do ya want for nothing?".to_vec(),
            sha1: "effcdf6ae5eb2fa2d27416d5f184df9c259a7c79",
            sha256: "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843",
            sha512: "164b7a7bfcf819e2e395fbe73b56e0a387bd64222e831fd610270cd7ea2505549758bf75c05a994a6d034f65f8f0e6fdcaeab1a34d4a6b4b636e070a38bce737",
        },
        // RFC 2202 case 6: an 80 byte key, longer than the 64 byte SHA-1 block. The SHA-256 and
        // SHA-512 values are the same inputs through the same construction (RFC 2104).
        Case {
            key: vec![0xaa; 80],
            data: LONG_KEY_DATA.to_vec(),
            sha1: "aa4ae5e15272d00e95705637ce8a3b55ed402112",
            sha256: "6953025ed96f0c09f80a96f78e6538dbe2e7b820e3dd970e7ddd39091b32352f",
            sha512: "132c9ebc32531071f6c4d9e8842291e9403e5940f813170a3ba3a0dd6c055c8b8ca587b24c56c47f3c1f2fb8ee8f9fbc8d92deed0f83426be3e8a2e9056778b3",
        },
        // RFC 4231 case 6: a 131 byte key, longer than every block size.
        Case {
            key: vec![0xaa; 131],
            data: LONG_KEY_DATA.to_vec(),
            sha1: "90d0dace1c1bdc957339307803160335bde6df2b",
            sha256: "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54",
            sha512: "80b24263c7c1a3ebb71493c1dd7be8b49b46d1f41b4aeec1121b013783f8f3526b56d037e05f2598bd0fd2215d6a1e5295e64f73f63f0aec8b915a985d786598",
        },
    ]
}

#[test]
fn hmac_matches_the_rfc_cases() {
    for case in cases() {
        for (algorithm, expected) in [
            (HmacAlgorithm::Sha1, case.sha1),
            (HmacAlgorithm::Sha256, case.sha256),
            (HmacAlgorithm::Sha512, case.sha512),
        ] {
            let digest = hmac(algorithm, &case.key, &case.data);
            assert_eq!(digest.expose_bytes(), hex(expected), "{algorithm:?}");
        }
    }
}

#[test]
fn an_empty_key_and_an_empty_message_are_accepted() {
    for (algorithm, length) in [
        (HmacAlgorithm::Sha1, 20),
        (HmacAlgorithm::Sha256, 32),
        (HmacAlgorithm::Sha512, 64),
    ] {
        assert_eq!(hmac(algorithm, &[], &[]).expose_bytes().len(), length);
    }
}
