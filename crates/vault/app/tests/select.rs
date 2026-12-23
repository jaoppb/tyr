//! Selecting one item by ID or name against a fake decryptor that records what it was asked.

mod support;

use tyr_vault::ItemFilter;
use tyr_vault::{
    DecryptError, SelectError, Selector, find_candidates, list_items, select_id, select_item,
};
use tyr_vault_domain::{ItemId, VaultView};

use support::{Fake, Held, World, item_id, snapshot, uuid};

fn sel(item: &str) -> Selector {
    Selector {
        item: item.to_owned(),
        username: None,
        folder: None,
        uri: None,
        default_match: tyr_vault::DefaultMatch::Domain,
    }
}

fn ids(list: &[ItemId]) -> Vec<&str> {
    list.iter().map(ItemId::as_str).collect()
}

fn chosen(snap: &VaultView, w: &World, selector: &Selector) -> Result<String, SelectError> {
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
    bad_item.held_mut().name = w.broken();
    let good = w.item(2, "good", None, Some(&bad_folder));
    let twin = w.item(3, "good", None, None);
    let snap = snapshot(vec![bad_folder], vec![bad_item, good, twin]);

    let mut fake = Fake::new(&w);
    let found = select_item(&snap, &mut fake, &sel(&uuid('1', 2))).unwrap();
    assert_eq!((found.skipped_items, found.skipped_folders), (1, 1));
    assert_eq!(found.summary.folder, None);
    assert_eq!(found.summary.name.as_str(), "good");

    let mut fake = Fake::new(&w);
    match select_item(&snap, &mut fake, &sel("nothing")) {
        Err(SelectError::NoMatch {
            skipped_items,
            skipped_folders,
            unchecked_uris,
        }) => assert_eq!((skipped_items, skipped_folders, unchecked_uris), (1, 1, 0)),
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
    bad.held_mut().name = w.broken();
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
    only.held_mut().name = w.broken();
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
        for secret in [&item.held().password, &item.held().totp, &item.held().notes]
            .into_iter()
            .flatten()
        {
            assert!(!sent.contains(&&secret.to_wire()));
        }
        for uri in &item.held().uris {
            assert!(!sent.contains(&&uri.uri.to_wire()));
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

fn url_sel(item: &str) -> Selector {
    Selector {
        item: item.to_owned(),
        ..sel("")
    }
}

/// Two items whose URIs are the URL `https://a.example/x`, one that has another URI, and one named
/// like the URL.
fn url_world() -> (World, VaultView) {
    let mut w = World::default();
    let mut alpha = w.item(1, "alpha", Some("alice"), None);
    alpha.held_mut().uris = vec![w.uri(b"https://a.example/x", None)];
    let mut beta = w.item(2, "beta", Some("bob"), None);
    beta.held_mut().uris = vec![
        w.uri(b"https://other.example", None),
        w.uri(b"https://a.example/x", Some(3)),
    ];
    let mut gamma = w.item(3, "gamma", None, None);
    gamma.held_mut().uris = vec![w.uri(b"https://c.example", None)];
    let named = w.item(4, "https://named.example", None, None);
    let snap = snapshot(vec![], vec![alpha, beta, gamma, named]);
    (w, snap)
}

#[test]
fn a_url_selects_the_items_with_a_matching_uri() {
    let (w, snap) = url_world();
    let mut selector = url_sel("https://a.example/x");
    selector.username = Some("BOB".to_owned());
    assert_eq!(chosen(&snap, &w, &selector).unwrap(), uuid('1', 2));
    match chosen(&snap, &w, &url_sel("https://a.example/x")) {
        Err(SelectError::Ambiguous { candidates, .. }) => {
            assert_eq!(ids(&candidates), [uuid('1', 1), uuid('1', 2)]);
        }
        other => panic!("expected Ambiguous, got {other:?}"),
    }
    assert!(matches!(
        chosen(&snap, &w, &url_sel("https://c.example")),
        Ok(id) if id == uuid('1', 3)
    ));
}

#[test]
fn a_url_that_matches_no_uri_is_tried_as_a_name() {
    let (w, snap) = url_world();
    assert_eq!(
        chosen(&snap, &w, &url_sel("https://named.example")).unwrap(),
        uuid('1', 4)
    );
    assert!(matches!(
        chosen(&snap, &w, &url_sel("https://nothing.example")),
        Err(SelectError::NoMatch { .. })
    ));
}

#[test]
fn a_value_without_a_scheme_separator_is_never_sent_as_a_url() {
    let (w, snap) = url_world();
    let mut fake = Fake::new(&w);
    let _ = select_item(&snap, &mut fake, &url_sel("alpha"));
    assert_eq!(fake.uri_calls.len(), 0);
}

#[test]
fn the_url_is_sent_with_every_uri_of_every_item_that_has_one_and_the_default_rule() {
    let (w, snap) = url_world();
    let mut fake = Fake::new(&w);
    let mut selector = url_sel("https://a.example/x");
    selector.default_match = tyr_vault::DefaultMatch::Host;
    let _ = select_item(&snap, &mut fake, &selector);
    assert_eq!(fake.uri_calls.len(), 1);
    let (target, default, groups) = &fake.uri_calls[0];
    assert_eq!(target, "https://a.example/x");
    assert_eq!(*default, tyr_vault::DefaultMatch::Host);
    assert_eq!(groups.len(), 4);
    assert_eq!(groups[1].len(), 2);
    assert_eq!(groups[1][1].1, Some(3));
}

#[test]
fn uri_narrows_what_is_left_and_sends_only_the_remaining_candidates() {
    let (w, snap) = url_world();
    let mut fake = Fake::new(&w);
    let mut selector = sel("beta");
    selector.uri = Some("https://a.example/x".to_owned());
    assert_eq!(
        select_item(&snap, &mut fake, &selector)
            .unwrap()
            .item
            .id
            .as_str(),
        uuid('1', 2)
    );
    assert_eq!(fake.uri_calls.len(), 1);
    assert_eq!(fake.uri_calls[0].2.len(), 1);

    let mut selector = sel("alpha");
    selector.uri = Some("https://c.example".to_owned());
    assert!(matches!(
        chosen(&snap, &w, &selector),
        Err(SelectError::NoMatch { .. })
    ));
}

#[test]
fn uri_applies_after_a_positional_url_and_both_must_match() {
    let (w, snap) = url_world();
    let mut selector = url_sel("https://a.example/x");
    selector.uri = Some("https://nothing.example".to_owned());
    assert!(matches!(
        chosen(&snap, &w, &selector),
        Err(SelectError::NoMatch { .. })
    ));
    selector.uri = Some("https://a.example/x".to_owned());
    selector.folder = None;
    assert!(matches!(
        chosen(&snap, &w, &selector),
        Err(SelectError::Ambiguous { .. })
    ));
}

#[test]
fn an_empty_uri_matches_nothing_and_sends_nothing() {
    let (w, snap) = url_world();
    let mut fake = Fake::new(&w);
    let mut selector = sel("alpha");
    selector.uri = Some(String::new());
    assert!(matches!(
        select_item(&snap, &mut fake, &selector),
        Err(SelectError::NoMatch { .. })
    ));
    assert_eq!(fake.uri_calls.len(), 0);
}

#[test]
fn unreadable_uris_are_counted_and_do_not_match() {
    let mut w = World::default();
    let mut a = w.item(1, "alpha", None, None);
    let broken = w.broken();
    a.held_mut().uris = vec![
        tyr_vault_domain::LoginUri {
            uri: broken,
            match_rule: None,
        },
        w.uri(b"https://a.example/x", None),
    ];
    let snap = snapshot(vec![], vec![a]);
    let mut fake = Fake::new(&w);
    let found = select_item(&snap, &mut fake, &url_sel("https://a.example/x")).unwrap();
    assert_eq!(found.unchecked_uris, 1);
    let mut fake = Fake::new(&w);
    match select_item(&snap, &mut fake, &url_sel("https://none.example")) {
        Err(SelectError::NoMatch { unchecked_uris, .. }) => assert_eq!(unchecked_uris, 1),
        _ => panic!("expected NoMatch"),
    }
}

#[test]
fn a_failed_match_request_is_the_error_of_the_selection() {
    let (w, snap) = url_world();
    for (given, expected) in [
        (tyr_vault::MatchError::Locked, SelectError::Locked),
        (tyr_vault::MatchError::Unavailable, SelectError::Unavailable),
        (tyr_vault::MatchError::Failed, SelectError::Failed),
    ] {
        let mut fake = Fake::new(&w);
        fake.fail_match = Some(given);
        assert_eq!(
            select_item(&snap, &mut fake, &url_sel("https://a.example/x")).unwrap_err(),
            expected
        );
    }
}

#[test]
fn an_id_never_goes_through_the_uri_match() {
    let (w, snap) = url_world();
    let mut fake = Fake::new(&w);
    let found = select_item(&snap, &mut fake, &sel(&uuid('1', 3))).unwrap();
    assert_eq!(found.item.id.as_str(), uuid('1', 3));
    assert_eq!(fake.uri_calls.len(), 0);
}

#[test]
fn list_uri_keeps_the_items_with_a_matching_uri_and_combines_with_the_other_filters() {
    let (w, snap) = url_world();
    let mut fake = Fake::new(&w);
    let filter = ItemFilter {
        uri: Some("https://a.example/x".to_owned()),
        ..ItemFilter::default()
    };
    let listed = list_items(&snap, &mut fake, &filter).unwrap();
    let names: Vec<&str> = listed.items.iter().map(|i| i.name.as_str()).collect();
    assert_eq!(names, ["alpha", "beta"]);
    let mut fake = Fake::new(&w);
    let filter = ItemFilter {
        uri: Some("https://a.example/x".to_owned()),
        name: Some("BETA".to_owned()),
        ..ItemFilter::default()
    };
    let listed = list_items(&snap, &mut fake, &filter).unwrap();
    assert_eq!(listed.items.len(), 1);
    assert_eq!(fake.uri_calls[0].2.len(), 1);
}

fn offered(snap: &VaultView, w: &World, selector: &Selector) -> (bool, Vec<String>) {
    let mut fake = Fake::new(w);
    let candidates = find_candidates(snap, &mut fake, selector, true).unwrap();
    let names = candidates.summaries().map(|s| s.name.to_string()).collect();
    (candidates.fuzzy, names)
}

fn named(names: &[&str]) -> (World, VaultView) {
    let mut w = World::default();
    let items = names
        .iter()
        .zip(1..)
        .map(|(name, n)| w.item(n, name, None, None))
        .collect();
    (w, snapshot(vec![], items))
}

#[test]
fn fuzzy_ranks_prefix_then_substring_then_the_tightest_subsequence() {
    let (w, snap) = named(&[
        "a g-i-t", "my git", "GitHub", "g i t", "gitea", "tig", "other",
    ]);
    let (fuzzy, names) = offered(&snap, &w, &sel("GIT"));
    assert!(fuzzy);
    // Ties keep the order of `item list`; "a g-i-t" and "g i t" have the same span.
    assert_eq!(names, ["gitea", "GitHub", "my git", "a g-i-t", "g i t"]);
}

#[test]
fn fuzzy_takes_the_tightest_of_several_subsequences() {
    let (w, snap) = named(&["a----b--ab-", "a-b", "a--b"]);
    let (_, names) = offered(&snap, &w, &sel("ab"));
    assert_eq!(names, ["a----b--ab-", "a-b", "a--b"]);
    let (_, names) = offered(&snap, &w, &sel("a-b"));
    assert_eq!(names, ["a-b"]);
}

#[test]
fn an_exact_name_wins_and_empty_text_matches_nothing() {
    let (w, snap) = named(&["git", "GitHub"]);
    assert_eq!(
        offered(&snap, &w, &sel("git")),
        (false, vec!["git".to_owned()])
    );
    assert_eq!(offered(&snap, &w, &sel("")), (false, vec![]));
    assert_eq!(offered(&snap, &w, &sel("zzz")), (false, vec![]));
}

#[test]
fn a_fuzzy_match_is_never_used_unattended() {
    let (w, snap) = named(&["GitHub", "other"]);
    let mut fake = Fake::new(&w);
    let candidates = find_candidates(&snap, &mut fake, &sel("ghb"), true).unwrap();
    assert!(candidates.fuzzy);
    assert!(matches!(
        candidates.unattended(),
        Err(SelectError::NoMatch { .. })
    ));
    assert_eq!(candidates.choose(0).unwrap().item.id.as_str(), uuid('1', 1));
    assert!(candidates.choose(1).is_none());
    assert!(matches!(
        chosen(&snap, &w, &sel("ghb")),
        Err(SelectError::NoMatch { .. })
    ));
}

#[test]
fn fuzzy_candidates_are_narrowed_and_offered_when_narrowing_removed_the_exact_ones() {
    let mut w = World::default();
    let exact = w.item(1, "git", Some("alice"), None);
    let near = w.item(2, "GitHub", Some("bob"), None);
    let other = w.item(3, "gitea", Some("carol"), None);
    let snap = snapshot(vec![], vec![exact, near, other]);
    let mut selector = sel("git");
    selector.username = Some("BOB".into());
    assert_eq!(
        offered(&snap, &w, &selector),
        (true, vec!["GitHub".to_owned()])
    );
}

#[test]
fn an_id_selects_exactly_that_item_and_never_falls_back_to_a_name() {
    let mut w = World::default();
    let named_like_it = w.item(1, &uuid('1', 2), None, None);
    let item = w.item(2, "good", None, None);
    let broken = w.item(3, "bad", None, None);
    let mut broken = broken;
    broken.item_key = Some(w.broken());
    let snap = snapshot(vec![], vec![named_like_it, item.clone(), broken]);

    let mut fake = Fake::new(&w);
    let chosen = select_id(&snap, &mut fake, &item.id).unwrap();
    assert_eq!(chosen.item.id, item.id);

    let gone = ItemId::parse(&uuid('1', 9)).unwrap();
    let mut fake = Fake::new(&w);
    assert!(matches!(
        select_id(&snap, &mut fake, &gone),
        Err(SelectError::NoMatch { .. })
    ));
}
