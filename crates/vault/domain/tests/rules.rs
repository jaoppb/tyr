//! The rules of the Vault model: identifiers, revision dates, the time of a sync and `Debug`.

use tyr_cipherstring::CipherString;
use tyr_vault_domain::{
    Content, Fields, Folder, FolderId, ItemId, LoginItem, LoginUri, RawCipher, RevisionDate,
    Snapshot, SyncTime, VaultView,
};

const UUID: &str = "0b1c2d3e-4f50-4a61-8b72-93a4b5c6d7e8";
// A synthetic cipherstring (`TM-LEAK-7`): 16-byte IV, one block, 32-byte MAC.
const CIPHER: &str = "2.AAAAAAAAAAAAAAAAAAAAAA==|AAAAAAAAAAAAAAAAAAAAAA==|AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";

fn cipher() -> CipherString {
    CIPHER.parse().unwrap()
}

#[test]
fn identifiers_accept_a_uuid_of_either_case_and_store_it_lower_case() {
    let lower = ItemId::parse(UUID).unwrap();
    let upper = ItemId::parse(&UUID.to_ascii_uppercase()).unwrap();
    assert_eq!(lower, upper);
    assert_eq!(upper.as_str(), UUID);
    assert_eq!(
        FolderId::parse(&UUID.to_ascii_uppercase())
            .unwrap()
            .as_str(),
        UUID
    );
}

#[test]
fn identifiers_reject_everything_else() {
    for text in [
        "",
        "not-a-uuid",
        "0b1c2d3e4f504a618b7293a4b5c6d7e8",
        "0b1c2d3e-4f50-4a61-8b72-93a4b5c6d7e",
        "0b1c2d3e-4f50-4a61-8b72-93a4b5c6d7e8a",
        "0b1c2d3e-4f50-4a61-8b72-93a4b5c6d7eg",
        "0b1c2d3e-4f50-4a61-8b72-93a4b5c6d7e8\n",
        " 0b1c2d3e-4f50-4a61-8b72-93a4b5c6d7e8",
        "0b1c2d3e-4f50-4a61-8b72-93a4b5c6d7e8-",
        "0b1c2d3-e4f50-4a61-8b72-93a4b5c6d7e8",
        "0b1c2d3é-4f50-4a61-8b72-93a4b5c6d7e8",
    ] {
        assert!(ItemId::parse(text).is_err(), "{text:?}");
        assert!(FolderId::parse(text).is_err(), "{text:?}");
    }
}

#[test]
fn a_revision_date_is_kept_as_received() {
    for text in ["2026-01-15T10:30:00.123456Z", "x", &"a".repeat(64)] {
        assert_eq!(RevisionDate::parse(text).unwrap().as_str(), text);
    }
}

#[test]
fn a_revision_date_rejects_empty_long_and_odd_text() {
    for text in [
        "",
        &"a".repeat(65),
        "a\nb",
        "a\0b",
        "é",
        "tab\there",
        "\u{7f}",
    ] {
        assert!(RevisionDate::parse(text).is_err(), "{text:?}");
    }
}

#[test]
fn the_time_is_written_and_read_at_fixed_points() {
    for (secs, text) in [
        (0, "1970-01-01T00:00:00Z"),
        (951_782_400, "2000-02-29T00:00:00Z"),
        (1_709_210_096, "2024-02-29T12:34:56Z"),
        (1_767_225_599, "2025-12-31T23:59:59Z"),
        (1_768_473_000, "2026-01-15T10:30:00Z"),
        (253_402_300_799, "9999-12-31T23:59:59Z"),
    ] {
        let time = SyncTime::from_unix_secs(secs).unwrap();
        assert_eq!(time.to_rfc3339(), text);
        assert_eq!(SyncTime::parse(text).unwrap(), time);
        assert_eq!(time.unix_secs(), secs);
    }
}

#[test]
fn the_time_round_trips_across_every_day_of_a_leap_cycle() {
    for day in 0..(366 * 4 + 400 * 365) {
        let time = SyncTime::from_unix_secs(day * 86_400 + 3_661).unwrap();
        assert_eq!(SyncTime::parse(&time.to_rfc3339()).unwrap(), time);
    }
}

#[test]
fn the_time_rejects_other_forms_and_dates_that_do_not_exist() {
    for text in [
        "",
        "2026-01-15T10:30:00",
        "2026-01-15 10:30:00Z",
        "2026-01-15T10:30:00z",
        "2026-01-15T10:30:00+00:00",
        "2026-01-15T10:30:00.5Z",
        "2026-1-15T10:30:00Z",
        "+026-01-15T10:30:00Z",
        "2026-13-15T10:30:00Z",
        "2026-00-15T10:30:00Z",
        "2026-01-00T10:30:00Z",
        "2026-02-29T10:30:00Z",
        "1900-02-29T10:30:00Z",
        "2026-04-31T10:30:00Z",
        "2026-01-15T24:30:00Z",
        "2026-01-15T10:60:00Z",
        "2026-01-15T10:30:60Z",
        "1969-12-31T23:59:59Z",
        "2026-01-15T10:30:00Z ",
    ] {
        assert!(SyncTime::parse(text).is_err(), "{text:?}");
    }
    assert!(SyncTime::from_unix_secs(253_402_300_800).is_err());
}

#[test]
fn debug_shows_identifiers_and_counts_only() {
    let folder = Folder {
        id: FolderId::parse(UUID).unwrap(),
        name: cipher(),
        revision_date: RevisionDate::parse("2026-01-15T10:30:00Z").unwrap(),
    };
    let item = LoginItem {
        id: ItemId::parse(UUID).unwrap(),
        folder_id: None,
        revision_date: RevisionDate::parse("2026-01-15T10:30:00Z").unwrap(),
        item_key: None,
        content: Content::Fields(Fields {
            name: cipher(),
            notes: Some(cipher()),
            username: None,
            password: None,
            totp: None,
            uris: vec![LoginUri {
                uri: cipher(),
                match_rule: None,
            }],
        }),
    };
    let view = VaultView {
        synced_at: SyncTime::from_unix_secs(0).unwrap(),
        folders: vec![folder.clone()],
        items: vec![item.clone()],
        trashed: Vec::new(),
    };
    let raw = RawCipher::new(format!(r#"{{"name":"{CIPHER}"}}"#));
    let snapshot = Snapshot {
        synced_at: SyncTime::from_unix_secs(0).unwrap(),
        user_id: None,
        folders: vec![folder.clone()],
        ciphers: vec![raw.clone()],
    };
    assert_eq!((view.item_count(), view.folder_count()), (1, 1));
    assert_eq!((snapshot.cipher_count(), snapshot.folder_count()), (1, 1));
    let text = format!("{folder:?} {item:?} {view:?} {snapshot:?} {raw:?}");
    assert!(text.contains(UUID));
    assert!(text.contains("folders: 1") && text.contains("items: 1"));
    for part in CIPHER.trim_start_matches("2.").split('|') {
        assert!(!text.contains(part), "{text}");
    }
    assert!(!text.contains("CipherString"), "{text}");
}

mod plaintext {
    use core::fmt::{Debug, Display};
    use core::marker::PhantomData;

    use tyr_vault_domain::Plaintext;
    use zeroize::ZeroizeOnDrop;

    macro_rules! implements {
        ($type:ty, $trait:path) => {{
            #[allow(dead_code, reason = "the fallback is only read through its constant")]
            trait Fallback {
                const YES: bool = false;
            }
            impl<T> Fallback for T {}
            struct Probe<T>(PhantomData<T>);
            #[allow(dead_code, reason = "the probe is only read through its constant")]
            impl<T: $trait> Probe<T> {
                const YES: bool = true;
            }
            Probe::<$type>::YES
        }};
    }

    // `TM-MEM-8`, checked at compile time.
    const _: () = {
        assert!(implements!(Plaintext, ZeroizeOnDrop));
        assert!(!implements!(Plaintext, Clone));
        assert!(!implements!(Plaintext, Debug));
        assert!(!implements!(Plaintext, Display));
        assert!(implements!(String, Clone));
    };

    #[test]
    fn it_exposes_its_bytes() {
        let plain = Plaintext::new(b"example-value".to_vec());
        assert_eq!(plain.expose_bytes(), b"example-value");
        assert_eq!(plain.as_utf8(), Some("example-value"));
    }

    #[test]
    fn it_rejects_what_is_not_utf8() {
        let plain = Plaintext::new(vec![0xff, 0xfe, 0x41]);
        assert_eq!(plain.as_utf8(), None);
        assert_eq!(plain.expose_bytes(), &[0xff, 0xfe, 0x41]);
    }
}
