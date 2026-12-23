//! Reading a selected item: what each mode decrypts, the absent and damaged rules.

mod support;

use tyr_cipherstring::CipherString;
use tyr_vault::{DecryptError, Field, GetError, Selection, Selector, Want, get_item, select_item};
use tyr_vault_domain::VaultView;

use support::{Fake, Held, World, snapshot, uuid};

fn select<'a>(snap: &'a VaultView, w: &World, n: usize) -> Selection<'a> {
    let mut fake = Fake::new(w);
    select_item(
        snap,
        &mut fake,
        &Selector {
            item: uuid('1', n),
            username: None,
            folder: None,
            uri: None,
            default_match: tyr_vault::DefaultMatch::Domain,
        },
    )
    .unwrap()
}

fn sent(fake: &Fake<'_>) -> Vec<String> {
    assert_eq!(fake.calls.len(), 1);
    assert_eq!(fake.calls[0].len(), 1);
    fake.calls[0][0].1.clone()
}

fn wire(c: &CipherString) -> String {
    c.to_wire()
}

fn world() -> (World, VaultView) {
    let mut w = World::default();
    let f = w.folder(1, "Work");
    let mut item = w.item(1, "alpha", Some("alice"), Some(&f));
    item.held_mut().uris.push(w.uri(b"uri-1-2", None));
    (w, snapshot(vec![f], vec![item]))
}

#[test]
fn each_mode_sends_exactly_its_group_under_the_item_key() {
    let (w, snap) = world();
    let item = &snap.items[0];
    let sel = select(&snap, &w, 1);
    let cases: Vec<(Want, Vec<String>)> = vec![
        (
            Want::Human,
            vec![
                wire(&item.held().uris[0].uri),
                wire(&item.held().uris[1].uri),
                wire(item.held().notes.as_ref().unwrap()),
            ],
        ),
        (
            Want::Json,
            vec![
                wire(item.held().password.as_ref().unwrap()),
                wire(&item.held().uris[0].uri),
                wire(&item.held().uris[1].uri),
                wire(item.held().notes.as_ref().unwrap()),
            ],
        ),
        (
            Want::Field(Field::Password),
            vec![wire(item.held().password.as_ref().unwrap())],
        ),
        (
            Want::Field(Field::Notes),
            vec![wire(item.held().notes.as_ref().unwrap())],
        ),
        (
            Want::Field(Field::Uri),
            vec![wire(&item.held().uris[0].uri)],
        ),
    ];
    for (want, expected) in cases {
        let mut fake = Fake::new(&w);
        get_item(&sel, &mut fake, want).unwrap();
        assert_eq!(sent(&fake), expected, "{want:?}");
        assert_eq!(
            fake.calls[0][0].0,
            item.item_key.as_ref().map(CipherString::to_wire)
        );
        // Never the TOTP secret.
        assert!(!sent(&fake).contains(&wire(item.held().totp.as_ref().unwrap())));
    }
}

#[test]
fn the_human_mode_never_decrypts_the_password() {
    let (w, snap) = world();
    let sel = select(&snap, &w, 1);
    let mut fake = Fake::new(&w);
    let detail = get_item(&sel, &mut fake, Want::Human).unwrap();
    assert!(detail.password.is_none());
    assert!(detail.has_password);
    assert!(detail.has_totp);
    assert_eq!(detail.uris.len(), 2);
    assert_eq!(detail.notes.as_ref().unwrap().as_utf8(), Some("notes-1"));
}

#[test]
fn the_json_mode_returns_every_decrypted_value_in_order() {
    let (w, snap) = world();
    let sel = select(&snap, &w, 1);
    let mut fake = Fake::new(&w);
    let d = get_item(&sel, &mut fake, Want::Json).unwrap();
    assert_eq!(d.password.as_ref().unwrap().as_utf8(), Some("pw-1"));
    let uris: Vec<_> = d.uris.iter().map(|u| u.as_utf8().unwrap()).collect();
    assert_eq!(uris, ["uri-1-1", "uri-1-2"]);
    assert_eq!(d.notes.as_ref().unwrap().as_utf8(), Some("notes-1"));
    assert_eq!(d.summary.folder.as_ref().map(|f| f.as_str()), Some("Work"));
}

#[test]
fn each_field_has_its_value() {
    let (w, snap) = world();
    let sel = select(&snap, &w, 1);
    let expected: [(Field, &[u8]); 7] = [
        (Field::Id, uuid('1', 1).leak().as_bytes()),
        (Field::Name, b"alpha"),
        (Field::Username, b"alice"),
        (Field::Password, b"pw-1"),
        (Field::Uri, b"uri-1-1"),
        (Field::Notes, b"notes-1"),
        (Field::Folder, b"Work"),
    ];
    for (field, bytes) in expected {
        let mut fake = Fake::new(&w);
        let d = get_item(&sel, &mut fake, Want::Field(field)).unwrap();
        assert_eq!(d.value(field), Some(bytes), "{field:?}");
    }
}

#[test]
fn no_request_is_sent_for_the_fields_of_the_selection() {
    let (w, snap) = world();
    let sel = select(&snap, &w, 1);
    for field in [Field::Id, Field::Name, Field::Username, Field::Folder] {
        let mut fake = Fake::new(&w);
        get_item(&sel, &mut fake, Want::Field(field)).unwrap();
        assert_eq!(fake.calls.len(), 0, "{field:?}");
    }
}

#[test]
fn a_mode_with_nothing_to_decrypt_sends_no_request() {
    let mut w = World::default();
    let mut item = w.item(1, "bare", None, None);
    item.held_mut().password = None;
    item.held_mut().notes = None;
    item.held_mut().uris.clear();
    item.held_mut().totp = None;
    let snap = snapshot(vec![], vec![item]);
    let sel = select(&snap, &w, 1);
    for want in [Want::Human, Want::Json] {
        let mut fake = Fake::new(&w);
        let d = get_item(&sel, &mut fake, want).unwrap();
        assert_eq!(fake.calls.len(), 0);
        assert!(d.password.is_none() && d.uris.is_empty() && d.notes.is_none());
        assert!(!d.has_totp && !d.has_password);
    }
}

#[test]
fn every_absent_case_is_decided_before_any_request() {
    let mut w = World::default();
    let mut bare = w.item(1, "bare", None, None);
    bare.held_mut().password = None;
    bare.held_mut().notes = None;
    bare.held_mut().uris.clear();
    // Folder known by ID but missing from the cache.
    let mut orphan = w.item(2, "orphan", Some("o"), None);
    orphan.folder_id = Some(tyr_vault_domain::FolderId::parse(&uuid('f', 9)).unwrap());
    let bad_folder = w.broken_folder(3);
    let mut unnamed = w.item(3, "unnamed", Some("u"), Some(&bad_folder));
    unnamed.folder_id = Some(bad_folder.id.clone());
    let snap = snapshot(vec![bad_folder], vec![bare, orphan, unnamed]);
    for (n, field) in [
        (1, Field::Username),
        (1, Field::Password),
        (1, Field::Notes),
        (1, Field::Uri),
        (1, Field::Folder),
        (2, Field::Folder),
        (3, Field::Folder),
    ] {
        let sel = select(&snap, &w, n);
        let mut fake = Fake::new(&w);
        assert_eq!(
            get_item(&sel, &mut fake, Want::Field(field)).unwrap_err(),
            GetError::FieldAbsent,
            "{n} {field:?}"
        );
        assert_eq!(fake.calls.len(), 0);
    }
}

#[test]
fn a_damaged_or_non_utf8_field_fails_the_whole_read() {
    for make_bad in [true, false] {
        let mut w = World::default();
        let mut item = w.item(1, "alpha", None, None);
        item.held_mut().password = Some(if make_bad {
            w.broken()
        } else {
            w.text(&[0xff, 0xfe])
        });
        let snap = snapshot(vec![], vec![item]);
        let sel = select(&snap, &w, 1);
        for want in [Want::Json, Want::Field(Field::Password)] {
            let mut fake = Fake::new(&w);
            assert_eq!(
                get_item(&sel, &mut fake, want).unwrap_err(),
                GetError::ItemUndecryptable
            );
        }
        // The password is not decrypted in the human view.
        let mut fake = Fake::new(&w);
        assert!(get_item(&sel, &mut fake, Want::Human).is_ok());
    }
}

#[test]
fn a_damaged_note_or_uri_fails_the_human_view() {
    let mut w = World::default();
    let mut item = w.item(1, "alpha", None, None);
    item.held_mut().notes = Some(w.broken());
    let snap = snapshot(vec![], vec![item]);
    let sel = select(&snap, &w, 1);
    let mut fake = Fake::new(&w);
    assert_eq!(
        get_item(&sel, &mut fake, Want::Human).unwrap_err(),
        GetError::ItemUndecryptable
    );
}

#[test]
fn request_failures_are_passed_on() {
    let (w, snap) = world();
    let sel = select(&snap, &w, 1);
    for (failure, expected) in [
        (DecryptError::Locked, GetError::Locked),
        (DecryptError::Unavailable, GetError::Unavailable),
        (DecryptError::Failed, GetError::Failed),
    ] {
        let mut fake = Fake::new(&w);
        fake.fail = Some(failure);
        assert_eq!(get_item(&sel, &mut fake, Want::Json).unwrap_err(), expected);
    }
}

#[test]
fn debug_shows_the_id_and_no_value() {
    let (w, snap) = world();
    let sel = select(&snap, &w, 1);
    let mut fake = Fake::new(&w);
    let d = get_item(&sel, &mut fake, Want::Json).unwrap();
    let debug = format!("{d:?}");
    assert!(debug.contains(&uuid('1', 1)));
    for secret in ["pw-1", "notes-1", "uri-1-1", "alpha", "alice"] {
        assert!(!debug.contains(secret));
    }
}
