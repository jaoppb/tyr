//! Selecting one item by ID or name against a fake decryptor that records what it was asked.

mod support;

use tyr_vault::ItemFilter;
use tyr_vault::{DecryptError, SelectError, Selector, list_items, select_item};
use tyr_vault_domain::{ItemId, Snapshot};

use support::{Fake, World, item_id, snapshot, uuid};

fn sel(item: &str) -> Selector {
    Selector {
        item: item.to_owned(),
        username: None,
        folder: None,
    }
}

fn ids(list: &[ItemId]) -> Vec<&str> {
    list.iter().map(ItemId::as_str).collect()
}

fn chosen(snap: &Snapshot, w: &World, selector: &Selector) -> Result<String, SelectError> {
    let mut fake = Fake::new(w);
    select_item(snap, &mut fake, selector).map(|s| s.item.id.as_str().to_owned())
}

#[test]
fn it_selects_by_id_of_either_case() {
    let mut w = World::default();
    let a = w.item(1, "alpha", None, None);
    let b = w.item(2, "beta", None, None);
    let snap = snapshot(vec![], vec![a, b]);
    let lower = uuid('1', 2);
    assert_eq!(chosen(&snap, &w, &sel(&lower)).unwrap(), lower);
    assert_eq!(
        chosen(&snap, &w, &sel(&lower.to_uppercase())).unwrap(),
        lower
    );
}

#[test]
fn it_selects_by_name_in_another_case_and_with_non_ascii() {
    let mut w = World::default();
    let a = w.item(1, "Alpha", None, None);
    let b = w.item(2, "Ärger", None, None);
    let snap = snapshot(vec![], vec![a, b]);
    assert_eq!(chosen(&snap, &w, &sel("aLPHA")).unwrap(), uuid('1', 1));
    assert_eq!(chosen(&snap, &w, &sel("äRGER")).unwrap(), uuid('1', 2));
    assert!(matches!(
        chosen(&snap, &w, &sel("alph")),
        Err(SelectError::NoMatch { .. })
    ));
    assert!(matches!(
        chosen(&snap, &w, &sel(" alpha")),
        Err(SelectError::NoMatch { .. })
    ));
}

#[test]
fn a_uuid_shaped_name_is_a_name_when_no_item_has_that_id() {
    let mut w = World::default();
    let odd = uuid('9', 9);
    let a = w.item(1, &odd, None, None);
    let snap = snapshot(vec![], vec![a]);
    assert_eq!(chosen(&snap, &w, &sel(&odd)).unwrap(), uuid('1', 1));
}

#[test]
fn an_id_that_exists_wins_over_an_item_named_with_that_uuid() {
    let mut w = World::default();
    let a = w.item(1, "alpha", None, None);
    let b = w.item(2, &uuid('1', 1), None, None);
    let snap = snapshot(vec![], vec![a, b]);
    assert_eq!(
        chosen(&snap, &w, &sel(&uuid('1', 1))).unwrap(),
        uuid('1', 1)
    );
}

#[test]
fn username_and_folder_narrow_alone_and_together_and_after_an_id() {
    let mut world = World::default();
    let work = world.folder(1, "Work");
    let home = world.folder(2, "Home");
    let first = world.item(1, "same", Some("Alice"), Some(&work));
    let second = world.item(2, "same", Some("bob"), Some(&work));
    let third = world.item(3, "same", Some("alice"), Some(&home));
    let fourth = world.item(4, "same", None, None);
    let snap = snapshot(
        vec![work.clone(), home.clone()],
        vec![first, second, third, fourth],
    );

    let mut selector = sel("same");
    selector.username = Some("BOB".into());
    assert_eq!(chosen(&snap, &world, &selector).unwrap(), uuid('1', 2));

    let mut selector = sel("same");
    selector.folder = Some("home".into());
    assert_eq!(chosen(&snap, &world, &selector).unwrap(), uuid('1', 3));
    selector.folder = Some(work.id.as_str().to_owned());
    assert!(matches!(
        chosen(&snap, &world, &selector),
        Err(SelectError::Ambiguous { .. })
    ));

    let mut selector = sel("same");
    selector.username = Some("alice".into());
    selector.folder = Some("WORK".into());
    assert_eq!(chosen(&snap, &world, &selector).unwrap(), uuid('1', 1));

    // After an ID, narrowing still applies.
    let mut selector = sel(&uuid('1', 1));
    selector.username = Some("bob".into());
    assert!(matches!(
        chosen(&snap, &world, &selector),
        Err(SelectError::NoMatch { .. })
    ));
    selector.username = Some("alice".into());
    assert_eq!(chosen(&snap, &world, &selector).unwrap(), uuid('1', 1));

    // An item without a username never matches, an empty value matches nothing.
    let mut selector = sel(&uuid('1', 4));
    selector.username = Some(String::new());
    assert!(matches!(
        chosen(&snap, &world, &selector),
        Err(SelectError::NoMatch { .. })
    ));
    let mut selector = sel(&uuid('1', 4));
    selector.folder = Some("work".into());
    assert!(matches!(
        chosen(&snap, &world, &selector),
        Err(SelectError::NoMatch { .. })
    ));
}

#[test]
fn ambiguity_lists_the_candidates_in_the_order_of_item_list() {
    let mut world = World::default();
    let one = world.item(3, "Same", Some("zed"), None);
    let two = world.item(1, "same", Some("amy"), None);
    let three = world.item(2, "same", Some("amy"), None);
    let snap = snapshot(vec![], vec![one, two, three]);
    let error = chosen(&snap, &world, &sel("SAME")).unwrap_err();
    // "Same" sorts before "same" (stored name), then username, then ID.
    let SelectError::Ambiguous { candidates, .. } = error else {
        panic!("expected Ambiguous");
    };
    assert_eq!(ids(&candidates), [uuid('1', 3), uuid('1', 1), uuid('1', 2)]);
    let mut fake = Fake::new(&world);
    let listed = list_items(&snap, &mut fake, &ItemFilter::default()).unwrap();
    let listed: Vec<&str> = listed.items.iter().map(|i| i.id.as_str()).collect();
    assert_eq!(listed, ids(&candidates));

    // Two candidates.
    let mut selector = sel("same");
    selector.username = Some("amy".into());
    let SelectError::Ambiguous { candidates, .. } = chosen(&snap, &world, &selector).unwrap_err()
    else {
        panic!("expected Ambiguous");
    };
    assert_eq!(ids(&candidates), [uuid('1', 1), uuid('1', 2)]);
}

#[test]
fn skipped_entries_are_counted_in_every_outcome() {
    let mut w = World::default();
    let bad_folder = w.broken_folder(1);
    let mut bad_item = w.item(1, "x", None, None);
    bad_item.name = w.broken();
    let good = w.item(2, "good", None, Some(&bad_folder));
    let twin = w.item(3, "good", None, None);
    let snap = snapshot(vec![bad_folder], vec![bad_item, good, twin]);

    let mut fake = Fake::new(&w);
    let found = select_item(&snap, &mut fake, &sel(&uuid('1', 2))).unwrap();
    assert_eq!((found.skipped_items, found.skipped_folders), (1, 1));
    assert_eq!(found.summary.folder, None);
    assert_eq!(found.summary.name, "good");

    let mut fake = Fake::new(&w);
    match select_item(&snap, &mut fake, &sel("nothing")) {
        Err(SelectError::NoMatch {
            skipped_items,
            skipped_folders,
        }) => assert_eq!((skipped_items, skipped_folders), (1, 1)),
        _ => panic!("expected NoMatch"),
    }
    let mut fake = Fake::new(&w);
    match select_item(&snap, &mut fake, &sel("good")) {
        Err(SelectError::Ambiguous {
            skipped_items,
            skipped_folders,
            ..
        }) => assert_eq!((skipped_items, skipped_folders), (1, 1)),
        _ => panic!("expected Ambiguous"),
    }
}

#[test]
fn an_id_of_a_skipped_item_is_item_undecryptable_with_no_fallback_to_a_name() {
    let mut w = World::default();
    let mut bad = w.item(1, "x", None, None);
    bad.name = w.broken();
    // Another item is named with the skipped item's ID: no fallback.
    let namesake = w.item(2, &uuid('1', 1), None, None);
    let snap = snapshot(vec![], vec![bad, namesake]);
    match chosen(&snap, &w, &sel(&uuid('1', 1))) {
        Err(SelectError::ItemUndecryptable { skipped_items, .. }) => assert_eq!(skipped_items, 1),
        _ => panic!("expected ItemUndecryptable"),
    }
}

#[test]
fn a_damaged_item_key_skips_the_item() {
    let mut w = World::default();
    let bad = w.item(1, "alpha", None, None);
    w.bad_keys.insert(bad.item_key.as_ref().unwrap().to_wire());
    let ok = w.item(2, "alpha", None, None);
    let snap = snapshot(vec![], vec![bad, ok]);
    assert_eq!(chosen(&snap, &w, &sel("alpha")).unwrap(), uuid('1', 2));
}

#[test]
fn nothing_usable_is_undecryptable() {
    let mut w = World::default();
    let mut only = w.item(1, "x", None, None);
    only.name = w.broken();
    let snap = snapshot(vec![], vec![only]);
    assert!(matches!(
        chosen(&snap, &w, &sel("x")),
        Err(SelectError::Undecryptable)
    ));
}

#[test]
fn request_failures_are_passed_on() {
    let mut w = World::default();
    let a = w.item(1, "alpha", None, None);
    let snap = snapshot(vec![], vec![a]);
    for (failure, expected) in [
        (DecryptError::Locked, SelectError::Locked),
        (DecryptError::Unavailable, SelectError::Unavailable),
        (DecryptError::Failed, SelectError::Failed),
    ] {
        let mut fake = Fake::new(&w);
        fake.fail = Some(failure);
        assert_eq!(
            select_item(&snap, &mut fake, &sel("alpha")).unwrap_err(),
            expected
        );
    }
}

#[test]
fn the_groups_sent_are_those_of_item_list_and_never_a_secret() {
    let mut w = World::default();
    let f = w.folder(1, "Work");
    let a = w.item(1, "alpha", Some("alice"), Some(&f));
    let b = w.item(2, "beta", None, None);
    let snap = snapshot(vec![f], vec![a.clone(), b.clone()]);

    let mut listing = Fake::new(&w);
    list_items(&snap, &mut listing, &ItemFilter::default()).unwrap();
    let mut selecting = Fake::new(&w);
    select_item(&snap, &mut selecting, &sel("alpha")).unwrap();
    assert_eq!(selecting.calls, listing.calls);
    assert_eq!(selecting.calls.len(), 1);

    let sent: Vec<&String> = selecting.calls[0].iter().flat_map(|(_, f)| f).collect();
    for item in [&a, &b] {
        for secret in [&item.password, &item.totp, &item.notes]
            .into_iter()
            .flatten()
        {
            assert!(!sent.contains(&&secret.to_wire()));
        }
        for uri in &item.uris {
            assert!(!sent.contains(&&uri.to_wire()));
        }
    }
}

#[test]
fn the_selector_and_the_selection_debug_print_no_value() {
    let mut w = World::default();
    let a = w.item(1, "alpha-name", Some("alice-user"), None);
    let snap = snapshot(vec![], vec![a]);
    let mut s = sel("alpha-name");
    s.username = Some("alice-user".into());
    assert!(!format!("{s:?}").contains("alpha"));
    assert!(!format!("{s:?}").contains("alice"));
    let mut fake = Fake::new(&w);
    let found = select_item(&snap, &mut fake, &s).unwrap();
    let debug = format!("{found:?}");
    assert!(!debug.contains("alpha-name") && !debug.contains("alice-user"));
    assert!(debug.contains(&item_id(1).as_str().to_owned()));
}
