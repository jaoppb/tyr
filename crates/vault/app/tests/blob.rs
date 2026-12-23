//! The read use cases over blob items, against the fake of `support`: what is asked of the agent,
//! and what a blob that does not open does to each command.

mod support;

use support::{Fake, Inside, World, snapshot, uuid};
use tyr_vault::{
    DefaultMatch, Field, GetError, ItemFilter, ListError, Selector, Want, find_candidates,
    get_item, list_items, select_item,
};

fn inside(name: &str) -> Inside {
    Inside {
        name: name.into(),
        username: Some("alice".into()),
        password: Some("pw".into()),
        totp: true,
        uris: vec!["https://one.example".into()],
        notes: Some("note".into()),
    }
}

const fn selector(item: String) -> Selector {
    Selector {
        item,
        username: None,
        folder: None,
        uri: None,
        default_match: DefaultMatch::Domain,
    }
}

#[test]
fn a_blob_is_listed_beside_the_others_and_asked_for_no_optional_part() {
    let mut w = World::default();
    let field = w.item(1, "beta", None, None);
    let blob = w.blob_item(2, Some(inside("alpha")));
    let broken = w.blob_item(3, None);
    let snap = snapshot(vec![], vec![field, blob, broken]);
    let mut fake = Fake::new(&w);
    let list = list_items(&snap, &mut fake, &ItemFilter::default()).unwrap();
    let names: Vec<&str> = list.items.iter().map(|item| item.name.as_str()).collect();
    assert_eq!(names, ["alpha", "beta"]);
    assert_eq!(
        list.items[0].username.as_ref().map(|u| u.as_str()),
        Some("alice")
    );
    assert_eq!(list.skipped_items, 1);
    assert_eq!(fake.blob_calls.len(), 1);
    assert!(
        fake.blob_calls[0]
            .iter()
            .all(|(_, password, uris, notes)| !password && !uris && !notes)
    );
}

#[test]
fn only_broken_blobs_are_undecryptable_and_one_named_by_id_is_too() {
    let mut w = World::default();
    let broken = w.blob_item(1, None);
    let snap = snapshot(vec![], vec![broken]);
    assert_eq!(
        list_items(&snap, &mut Fake::new(&w), &ItemFilter::default()).unwrap_err(),
        ListError::Undecryptable
    );
    let good = w.blob_item(2, Some(inside("alpha")));
    let broken = w.blob_item(1, None);
    let snap = snapshot(vec![], vec![good, broken]);
    let error = select_item(&snap, &mut Fake::new(&w), &selector(uuid('1', 1))).unwrap_err();
    assert!(matches!(
        error,
        tyr_vault::SelectError::ItemUndecryptable { .. }
    ));
}

#[test]
fn each_mode_asks_a_blob_for_exactly_what_it_prints() {
    let mut w = World::default();
    let item = w.blob_item(1, Some(inside("alpha")));
    let snap = snapshot(vec![], vec![item]);
    let selection = select_item(&snap, &mut Fake::new(&w), &selector(uuid('1', 1))).unwrap();
    for (want, parts) in [
        (Want::Human, Some((false, true, true))),
        (Want::Json, Some((true, true, true))),
        (Want::Field(Field::Password), Some((true, false, false))),
        (Want::Field(Field::Notes), Some((false, false, true))),
        (Want::Field(Field::Uri), Some((false, true, false))),
        (Want::Field(Field::Name), None),
    ] {
        let mut fake = Fake::new(&w);
        get_item(&selection, &mut fake, want).unwrap();
        let asked: Vec<(bool, bool, bool)> = fake
            .blob_calls
            .iter()
            .flatten()
            .map(|(_, password, uris, notes)| (*password, *uris, *notes))
            .collect();
        assert_eq!(asked, parts.into_iter().collect::<Vec<_>>(), "{want:?}");
        assert_eq!(fake.calls.len(), 0);
    }
}

#[test]
fn what_a_blob_lacks_is_absent() {
    let mut w = World::default();
    let item = w.blob_item(
        1,
        Some(Inside {
            name: "bare".into(),
            ..Inside::default()
        }),
    );
    let snap = snapshot(vec![], vec![item]);
    let selection = select_item(&snap, &mut Fake::new(&w), &selector(uuid('1', 1))).unwrap();
    for field in [
        Field::Username,
        Field::Password,
        Field::Uri,
        Field::Notes,
        Field::Folder,
    ] {
        let mut fake = Fake::new(&w);
        assert_eq!(
            get_item(&selection, &mut fake, Want::Field(field)).unwrap_err(),
            GetError::FieldAbsent,
            "{field:?}"
        );
    }
}

#[test]
fn a_blob_is_matched_by_the_agent_and_selected_by_url() {
    let mut w = World::default();
    let item = w.blob_item(1, Some(inside("alpha")));
    let snap = snapshot(vec![], vec![item]);
    let mut fake = Fake::new(&w);
    let selection = select_item(
        &snap,
        &mut fake,
        &selector("https://one.example".to_owned()),
    )
    .unwrap();
    assert_eq!(selection.summary.name.as_str(), "alpha");
    assert_eq!(fake.uri_calls.len(), 1);
    assert_eq!(fake.uri_calls[0].2[0].len(), 0);
}

#[test]
fn a_blob_chosen_among_candidates_keeps_what_it_stores_and_is_matched_fuzzily() {
    let mut w = World::default();
    let full = w.blob_item(1, Some(inside("alpha")));
    let bare = w.blob_item(
        2,
        Some(Inside {
            name: "alpha".into(),
            ..Inside::default()
        }),
    );
    let snap = snapshot(vec![], vec![full, bare]);
    let found =
        find_candidates(&snap, &mut Fake::new(&w), &selector("alpha".into()), false).unwrap();
    let stored: Vec<(bool, bool)> = (0..2)
        .map(|at| found.choose(at).unwrap())
        .map(|chosen| (chosen.has_password, chosen.has_totp))
        .collect();
    // In the order of `item list`: no username first.
    assert_eq!(stored, [(false, false), (true, true)]);
    let found = find_candidates(&snap, &mut Fake::new(&w), &selector("apa".into()), true).unwrap();
    assert!(found.fuzzy);
    assert_eq!(found.summaries().len(), 2);
}
