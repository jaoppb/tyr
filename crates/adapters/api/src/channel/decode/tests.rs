//! The shapes of sections 23.2 and 23.3, the comparison of 23.4, the limits and a fuzz-style run.

use proptest::prelude::*;

use super::*;

const DEVICE: &str = "0a1b2c3d-0000-4000-8000-0123456789ab";

fn string(text: &str) -> Vec<u8> {
    let mut bytes = if text.len() < 32 {
        vec![0xa0 | u8::try_from(text.len()).unwrap()]
    } else {
        vec![0xd9, u8::try_from(text.len()).unwrap()]
    };
    bytes.extend_from_slice(text.as_bytes());
    bytes
}

/// A notification of `kind`, as the server frames it: a payload with a timestamp.
fn message(kind: u8, context: Option<&str>) -> Vec<u8> {
    let mut body = vec![0x95, 0x01, 0x80, 0xc0];
    body.extend(string("ReceiveMessage"));
    body.extend([0x91, 0x83]);
    body.extend(string("ContextId"));
    body.extend(context.map_or_else(|| vec![0xc0], string));
    body.extend(string("Type"));
    body.push(kind);
    body.extend(string("Payload"));
    body.push(0x82);
    body.extend(string("Id"));
    body.extend(string("11111111-2222-4333-8444-555555555555"));
    body.extend(string("RevisionDate"));
    body.extend([0xd6, 0xff, 1, 2, 3, 4]);
    body
}

fn framed(message: &[u8]) -> Vec<u8> {
    let mut length = message.len();
    let mut bytes = Vec::new();
    loop {
        let low = u8::try_from(length & 0x7f).unwrap();
        length >>= 7;
        if length == 0 {
            bytes.push(low);
            break;
        }
        bytes.push(low | 0x80);
    }
    bytes.extend_from_slice(message);
    bytes
}

fn said(kind: u8, context: Option<&str>) -> Outcome {
    read(&framed(&message(kind, context)), DEVICE)
}

#[test]
fn each_type_of_the_table_is_a_change_or_ignored() {
    for kind in 0..=30 {
        let expected = match kind {
            0..=5 | 7..=11 => Outcome::Changed,
            _ => Outcome::Nothing,
        };
        assert_eq!(said(kind, Some("another")), expected, "type {kind}");
    }
    assert_eq!(said(100, None), Outcome::Nothing);
}

#[test]
fn only_a_sync_type_of_this_device_is_an_own_change() {
    for kind in [0, 1, 2, 3, 4, 5, 7, 8, 9, 10] {
        assert_eq!(said(kind, Some(DEVICE)), Outcome::OwnChange, "type {kind}");
    }
    assert_eq!(said(11, Some(DEVICE)), Outcome::Changed, "never skipped");
    assert_eq!(said(0, None), Outcome::Changed);
    assert_eq!(said(0, Some("")), Outcome::Changed);
}

#[test]
fn several_messages_of_one_frame_are_all_read() {
    let mut bytes = framed(&message(0, Some(DEVICE)));
    bytes.extend(framed(&message(12, None)));
    assert_eq!(read(&bytes, DEVICE), Outcome::OwnChange);
    bytes.extend(framed(&message(1, None)));
    assert_eq!(read(&bytes, DEVICE), Outcome::Changed);
}

#[test]
fn a_well_framed_message_that_is_not_a_notification_is_ignored() {
    let other_target = {
        let mut bytes = vec![0x95, 0x01, 0x80, 0xc0];
        bytes.extend(string("Other"));
        bytes.extend([0x91, 0x81]);
        bytes.extend(string("Type"));
        bytes.push(0);
        bytes
    };
    let no_type = {
        let mut bytes = vec![0x95, 0x01, 0x80, 0xc0];
        bytes.extend(string("ReceiveMessage"));
        bytes.extend([0x91, 0x80]);
        bytes
    };
    let mut trailing = message(0, None);
    trailing.push(0);
    for body in [
        // Not an array, not an invocation, not MessagePack, truncated, trailing bytes.
        vec![0x80],
        vec![0x95, 0x06, 0x80, 0xc0, 0xc0, 0xc0],
        vec![0xc1],
        vec![0x95, 0x01],
        other_target,
        no_type,
        trailing,
        // A declared length far past the bytes allocates nothing.
        vec![0xdd, 0xff, 0xff, 0xff, 0xff],
    ] {
        assert_eq!(read(&framed(&body), DEVICE), Outcome::Nothing, "{body:?}");
    }
}

#[test]
fn a_prefix_that_does_not_fit_its_message_closes() {
    for bytes in [&[5, 0x90][..], &[0x80], &[0xff, 0xff, 0xff, 0xff, 0xff, 1]] {
        assert_eq!(read(bytes, DEVICE), Outcome::Close, "{bytes:?}");
    }
}

#[test]
fn nesting_past_the_depth_closes_and_at_the_depth_does_not() {
    let nested = |depth: usize| {
        let mut bytes = vec![0x91; depth];
        bytes.push(0);
        framed(&bytes)
    };
    assert_eq!(read(&nested(8), DEVICE), Outcome::Nothing);
    assert_eq!(read(&nested(9), DEVICE), Outcome::Close);
    assert_eq!(read(&framed(&vec![0x91; 60_000]), DEVICE), Outcome::Close);
}

proptest! {
    #[test]
    fn arbitrary_bytes_never_panic(bytes in prop::collection::vec(any::<u8>(), 0..512)) {
        read(&bytes, DEVICE);
        read(&framed(&bytes), DEVICE);
    }

    #[test]
    fn mutations_of_a_valid_message_never_panic(
        kind in any::<u8>(),
        changes in prop::collection::vec((any::<prop::sample::Index>(), any::<u8>()), 1..8),
        cut in any::<prop::sample::Index>(),
    ) {
        let mut bytes = framed(&message(kind % 128, Some(DEVICE)));
        for (at, byte) in changes {
            let at = at.index(bytes.len());
            bytes[at] = byte;
        }
        read(&bytes, DEVICE);
        bytes.truncate(cut.index(bytes.len()));
        read(&bytes, DEVICE);
    }
}
