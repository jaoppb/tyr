//! The strict CBOR reader on arbitrary and hostile input: no panic, and what the subset excludes
//! is refused.

use proptest::prelude::*;
use tyr_blob::{
    BlobError, MAX_DEPTH, MAX_INPUT_LEN, decode, parse_cek, parse_envelope, parse_login, unpad,
};

fn refused(bytes: &[u8]) -> bool {
    decode(bytes) == Err(BlobError::Malformed)
}

proptest! {
    #[test]
    fn nothing_panics_on_arbitrary_bytes(bytes in proptest::collection::vec(any::<u8>(), 0..512)) {
        // Only that each returns: any answer is fine here.
        let _returned = (
            decode(&bytes).is_ok(),
            unpad(&bytes).is_ok(),
            parse_cek(&bytes).is_ok(),
            parse_envelope(&bytes).is_ok(),
            parse_login(&bytes).is_ok(),
        );
    }

    #[test]
    fn a_truncated_value_is_refused(cut in 0_usize..12) {
        // {"a": [1, "bc"], "d": h'0102'}
        let whole = [0xa2, 0x61, b'a', 0x82, 0x01, 0x62, b'b', b'c', 0x61, b'd', 0x42, 1, 2];
        prop_assert!(decode(&whole).is_ok());
        prop_assert!(refused(&whole[..cut]));
    }

    #[test]
    fn a_tag_is_refused(tag in 0xc0_u8..=0xd7) {
        prop_assert!(refused(&[tag, 0x01]));
    }

    #[test]
    fn a_float_or_another_simple_value_is_refused(info in 0_u8..=31) {
        prop_assume!(!(20..=22).contains(&info));
        let mut bytes = vec![0xe0 | info];
        bytes.extend([0; 8]);
        prop_assert!(refused(&bytes));
    }

    #[test]
    fn an_indefinite_length_is_refused(major in 2_u8..=5) {
        prop_assert!(refused(&[(major << 5) | 31, 0xff]));
    }

    #[test]
    fn a_declared_length_past_the_input_is_refused(major in 2_u8..=5, length in 2_u64..) {
        let mut bytes = vec![(major << 5) | 0x1b];
        bytes.extend(length.to_be_bytes());
        bytes.push(0);
        prop_assert!(refused(&bytes));
    }
}

#[test]
fn nesting_is_bounded() {
    let nested = |depth: usize| {
        let mut bytes = vec![0x81; depth];
        bytes.push(0x00);
        bytes
    };
    assert!(decode(&nested(MAX_DEPTH)).is_ok());
    assert!(refused(&nested(MAX_DEPTH + 1)));
    assert!(refused(&nested(100_000)));
}

#[test]
fn input_is_bounded_and_nothing_trails_the_value() {
    assert!(refused(&vec![0; MAX_INPUT_LEN + 1]));
    assert!(refused(&[0x01, 0x01]));
    assert!(refused(&[]));
}
