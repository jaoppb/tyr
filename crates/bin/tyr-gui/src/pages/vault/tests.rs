//! Tests of the vault page against the fake backend.

use gpui::{TestAppContext, VisualTestContext, px};

use super::*;
use crate::backend::fake::{FakeBackend, FakeItem};

fn open(cx: &mut TestAppContext) -> (Arc<FakeBackend>, Entity<VaultPage>, &mut VisualTestContext) {
    cx.update(crate::init);
    let backend = Arc::new(FakeBackend::unlocked());
    let agent: Arc<dyn Backend> = backend.clone();
    let session = backend.state(|state| state.session.clone());
    let (page, cx) =
        cx.add_window_view(|_, cx| VaultPage::new(agent, None, session, None, true, cx));
    cx.run_until_parked();
    (backend, page, cx)
}

fn names(page: &Entity<VaultPage>, cx: &VisualTestContext) -> Vec<String> {
    page.read_with(cx, |page, _| {
        page.rows().iter().map(|row| row.name.to_string()).collect()
    })
}

fn go(place: Place, page: &Entity<VaultPage>, cx: &mut VisualTestContext) {
    page.update(cx, |page, cx| page.go(place, cx));
    cx.run_until_parked();
}

fn choose(id: &str, page: &Entity<VaultPage>, cx: &mut VisualTestContext) {
    page.update(cx, |page, cx| page.choose(&ItemId::new(id), cx));
    cx.run_until_parked();
}

fn count(backend: &FakeBackend, request: &str) -> usize {
    backend
        .requests()
        .iter()
        .filter(|asked| **asked == request)
        .count()
}

#[gpui::test]
fn the_vault_opens_on_its_items_and_the_trash_is_another_list(cx: &mut TestAppContext) {
    let (_, page, cx) = open(cx);
    assert_eq!(names(&page, cx), ["example-bank", "example-mail"]);
    go(Place::Trash, &page, cx);
    assert_eq!(names(&page, cx), ["example-old"]);
    go(Place::All, &page, cx);
    assert_eq!(names(&page, cx), ["example-bank", "example-mail"]);
}

#[gpui::test]
fn a_folder_and_the_search_narrow_the_items_already_read_and_ask_the_agent_nothing(
    cx: &mut TestAppContext,
) {
    let (backend, page, cx) = open(cx);
    go(Place::Folder("Work".to_owned()), &page, cx);
    assert_eq!(names(&page, cx), ["example-bank"]);
    go(Place::Unfiled, &page, cx);
    assert_eq!(names(&page, cx), ["example-mail"]);
    go(Place::All, &page, cx);
    // By the username, and whatever the case.
    page.update(cx, |page, cx| {
        page.search
            .update(cx, |search, cx| search.set_text("ALI", cx));
    });
    assert_eq!(names(&page, cx), ["example-bank"]);
    assert_eq!(count(&backend, "item-list"), 1);
}

#[gpui::test]
fn a_folder_named_as_another_entry_of_the_sidebar_is_still_that_folder(cx: &mut TestAppContext) {
    let (backend, page, cx) = open(cx);
    backend.state(|state| {
        state.folders = vec!["trash"];
        state.items[0].folder = Some("trash");
    });
    page.update(cx, VaultPage::sync);
    cx.run_until_parked();
    go(Place::Folder("trash".to_owned()), &page, cx);
    assert_eq!(names(&page, cx), ["example-bank"]);
    go(Place::Trash, &page, cx);
    assert_eq!(names(&page, cx), ["example-old"]);
}

#[gpui::test]
fn the_password_of_an_item_is_asked_for_only_when_the_person_wants_to_see_it(
    cx: &mut TestAppContext,
) {
    let (backend, page, cx) = open(cx);
    choose("id-bank", &page, cx);
    assert!(page.read_with(cx, |page, _| page.item.is_some() && page.password.is_none()));
    assert_eq!(count(&backend, "item-get password"), 0);
    page.update(cx, VaultPage::toggle_password);
    cx.run_until_parked();
    let shown = page.read_with(cx, |page, _| page.password.clone());
    assert_eq!(
        shown.as_deref().map(String::as_str),
        Some("example-value-1")
    );
    page.update(cx, VaultPage::toggle_password);
    assert!(page.read_with(cx, |page, _| page.password.is_none()));
}

#[test]
fn a_narrower_window_has_room_for_fewer_columns() {
    assert_eq!(Layout::of(px(900.0)), Layout::Three);
    assert_eq!(Layout::of(px(899.0)), Layout::Two);
    assert_eq!(Layout::of(px(600.0)), Layout::Two);
    assert_eq!(Layout::of(px(599.0)), Layout::One);
}

fn drawn(layout: Layout, page: &Entity<VaultPage>, cx: &VisualTestContext) -> [bool; 3] {
    let columns = page.read_with(cx, |page, _| page.columns(layout));
    [columns.places, columns.items, columns.item]
}

#[gpui::test]
fn with_no_room_for_three_columns_the_item_takes_the_place_of_the_items(cx: &mut TestAppContext) {
    let (_, page, cx) = open(cx);
    assert_eq!(drawn(Layout::Three, &page, cx), [true, true, true]);
    assert_eq!(drawn(Layout::Two, &page, cx), [true, true, false]);
    assert_eq!(drawn(Layout::One, &page, cx), [false, true, false]);
    choose("id-bank", &page, cx);
    assert_eq!(drawn(Layout::Three, &page, cx), [true, true, true]);
    assert_eq!(drawn(Layout::Two, &page, cx), [true, false, true]);
    assert_eq!(drawn(Layout::One, &page, cx), [false, false, true]);
    page.update(cx, VaultPage::back);
    assert_eq!(drawn(Layout::One, &page, cx), [false, true, false]);
    assert!(page.read_with(cx, |page, _| page.item.is_none() && page.password.is_none()));
    assert_eq!(selectable(&page, cx), Vec::<String>::new());
}

#[gpui::test]
fn in_one_column_the_places_are_shown_when_asked_for_and_left_by_choosing_one(
    cx: &mut TestAppContext,
) {
    let (_, page, cx) = open(cx);
    page.update(cx, VaultPage::show_places);
    assert_eq!(drawn(Layout::One, &page, cx), [true, false, false]);
    // The other layouts always show the places: asking for them changes nothing there.
    assert_eq!(drawn(Layout::Two, &page, cx), [true, true, false]);
    go(Place::Trash, &page, cx);
    assert_eq!(drawn(Layout::One, &page, cx), [false, true, false]);
}

fn selectable(page: &Entity<VaultPage>, cx: &VisualTestContext) -> Vec<String> {
    page.read_with(cx, |page, cx| {
        let texts = &page.texts;
        texts
            .username
            .iter()
            .chain(&texts.password)
            .chain(&texts.uris)
            .chain(&texts.folder)
            .map(|text| text.read(cx).text().to_owned())
            .collect()
    })
}

#[gpui::test]
fn the_values_of_the_item_can_be_selected_and_the_password_only_while_it_is_shown(
    cx: &mut TestAppContext,
) {
    let (_, page, cx) = open(cx);
    choose("id-bank", &page, cx);
    let shown = selectable(&page, cx);
    assert!(shown.contains(&"alice".to_owned()), "{shown:?}");
    assert!(!shown.contains(&"example-value-1".to_owned()));
    page.update(cx, VaultPage::toggle_password);
    cx.run_until_parked();
    assert!(selectable(&page, cx).contains(&"example-value-1".to_owned()));
    page.update(cx, VaultPage::toggle_password);
    assert!(!selectable(&page, cx).contains(&"example-value-1".to_owned()));
    page.update(cx, VaultPage::toggle_password);
    cx.run_until_parked();
    choose("id-mail", &page, cx);
    let shown = selectable(&page, cx);
    assert!(!shown.contains(&"alice".to_owned()), "{shown:?}");
    assert!(!shown.contains(&"example-value-1".to_owned()));
}

fn on_clipboard(cx: &VisualTestContext) -> Option<String> {
    cx.read_from_clipboard().and_then(|item| item.text())
}

#[gpui::test]
fn the_username_is_copied_from_what_is_shown_and_the_agent_is_asked_nothing(
    cx: &mut TestAppContext,
) {
    let (backend, page, cx) = open(cx);
    choose("id-bank", &page, cx);
    let asked = backend.requests().len();
    page.update(cx, VaultPage::copy_username);
    cx.run_until_parked();
    assert_eq!(on_clipboard(cx).as_deref(), Some("alice"));
    assert_eq!(backend.requests().len(), asked);
    assert!(page.read_with(cx, |page, _| page.message.is_some()));
}

#[gpui::test]
fn the_password_is_copied_without_being_shown_and_leaves_the_clipboard_by_itself(
    cx: &mut TestAppContext,
) {
    let (backend, page, cx) = open(cx);
    choose("id-bank", &page, cx);
    page.update(cx, VaultPage::copy_password);
    cx.run_until_parked();
    assert_eq!(on_clipboard(cx).as_deref(), Some("example-value-1"));
    assert_eq!(count(&backend, "item-get password"), 1);
    assert!(page.read_with(cx, |page, _| page.password.is_none()));
    cx.executor().advance_clock(clipboard::HOLDS);
    cx.run_until_parked();
    assert_eq!(on_clipboard(cx), None);
}

#[gpui::test]
fn a_password_the_clipboard_may_not_have_taken_is_not_said_to_be_copied(cx: &mut TestAppContext) {
    let (_, page, cx) = open(cx);
    choose("id-bank", &page, cx);
    page.update(cx, VaultPage::copy_username);
    cx.update(|_, cx| cx.set_global(clipboard::tests::Behind));
    page.update(cx, VaultPage::copy_password);
    cx.run_until_parked();
    assert_eq!(on_clipboard(cx).as_deref(), Some("alice"));
    let message = page.read_with(cx, |page, _| page.message.clone());
    assert_eq!(
        message.as_deref(),
        Some("Password may not have been copied. Try again with this window in front.")
    );
}

#[gpui::test]
fn an_empty_username_or_password_is_not_said_to_be_copied(cx: &mut TestAppContext) {
    let (backend, page, cx) = open(cx);
    choose("id-bank", &page, cx);
    page.update(cx, VaultPage::copy_password);
    cx.run_until_parked();
    // Another client may store an empty text in either.
    backend.state(|state| {
        state.items[1].username = Some("");
        state.items[1].password = Some("");
    });
    choose("id-mail", &page, cx);
    let message = |cx: &VisualTestContext| {
        page.read_with(cx, |page, _| page.message.clone())
            .unwrap_or_default()
    };
    page.update(cx, VaultPage::copy_username);
    cx.run_until_parked();
    assert_eq!(message(cx), "Username is empty; nothing to copy.");
    page.update(cx, VaultPage::copy_password);
    cx.run_until_parked();
    assert_eq!(message(cx), "Password is empty; nothing to copy.");
    // What was copied before is still there, and is cleared at its own time.
    assert_eq!(on_clipboard(cx).as_deref(), Some("example-value-1"));
}

#[gpui::test]
fn a_password_that_is_shown_is_copied_without_asking_for_it_again(cx: &mut TestAppContext) {
    let (backend, page, cx) = open(cx);
    choose("id-bank", &page, cx);
    page.update(cx, VaultPage::toggle_password);
    cx.run_until_parked();
    page.update(cx, VaultPage::copy_password);
    cx.run_until_parked();
    assert_eq!(on_clipboard(cx).as_deref(), Some("example-value-1"));
    assert_eq!(count(&backend, "item-get password"), 1);
}

#[gpui::test]
fn a_password_asked_for_one_item_is_not_copied_once_another_is_chosen(cx: &mut TestAppContext) {
    let (_, page, cx) = open(cx);
    choose("id-bank", &page, cx);
    page.update(cx, |page, cx| {
        page.copy_password(cx);
        page.choose(&ItemId::new("id-mail"), cx);
    });
    cx.run_until_parked();
    assert_eq!(on_clipboard(cx), None);
}

type Leave = fn(&mut VaultPage, &mut Context<VaultPage>);

const LEAVES: [(&str, Leave); 2] = [("lock", VaultPage::lock), ("log-out", VaultPage::log_out)];

#[gpui::test]
fn leaving_the_vault_forgets_what_was_read_and_copied_before_the_agent_answers(
    cx: &mut TestAppContext,
) {
    for (name, leave) in LEAVES {
        let (_, page, cx) = open(cx);
        choose("id-bank", &page, cx);
        page.update(cx, VaultPage::copy_password);
        cx.run_until_parked();
        assert_eq!(on_clipboard(cx).as_deref(), Some("example-value-1"));
        // Nothing runs between the press and what is read here: the agent has not answered.
        page.update(cx, leave);
        assert_eq!(on_clipboard(cx), None, "after a {name}");
        page.read_with(cx, |page, _| {
            assert_eq!(page.waiting(), "Leaving the vault…", "after a {name}");
            assert!(page.item.is_none(), "after a {name}");
            assert!(page.listing.is_none(), "after a {name}");
            assert!(page.texts.username.is_none(), "after a {name}");
        });
    }
}

#[gpui::test(iterations = 10)]
fn a_password_asked_for_before_the_vault_was_left_is_not_copied_after(cx: &mut TestAppContext) {
    for (name, leave) in LEAVES {
        let (_, page, cx) = open(cx);
        choose("id-bank", &page, cx);
        page.update(cx, |page, cx| {
            page.copy_password(cx);
            leave(page, cx);
        });
        cx.run_until_parked();
        assert_eq!(on_clipboard(cx), None, "after a {name}");
    }
}

// The answers come in an order that changes with the seed: the list is the first in some.
#[gpui::test(iterations = 10)]
fn a_list_asked_for_before_the_vault_was_left_is_not_shown_after(cx: &mut TestAppContext) {
    let (_, page, cx) = open(cx);
    page.update(cx, |page, cx| {
        page.list(cx);
        page.lock(cx);
    });
    cx.run_until_parked();
    page.read_with(cx, |page, _| assert!(page.listing.is_none()));
}

#[gpui::test]
fn only_a_vault_that_was_left_offers_to_be_read_when_it_is_shown_again(cx: &mut TestAppContext) {
    let (_, page, cx) = open(cx);
    page.update(cx, |page, _| {
        page.shown_again();
        assert!(!page.unread);
    });
    page.update(cx, |page, cx| {
        page.lock(cx);
        page.shown_again();
        assert!(page.unread);
    });
}

#[gpui::test]
fn a_vault_whose_lock_failed_is_not_told_as_unlocked_from_elsewhere(cx: &mut TestAppContext) {
    let (backend, page, cx) = open(cx);
    backend.state(|state| state.lock_fails = Some(Failure::NoAnswer));
    page.update(cx, VaultPage::lock);
    cx.run_until_parked();
    page.update(cx, |page, _| {
        page.shown_again();
        assert!(page.error.is_some());
        assert!(!page.unread);
    });
}

// A sync asked for before the vault was left ends before the lock in some seeds and after it in
// others, and the lock is refused or not.
#[gpui::test(iterations = 20)]
fn a_sync_that_ends_after_the_vault_was_left_reads_nothing_of_it(cx: &mut TestAppContext) {
    for refused in [false, true] {
        let (backend, page, cx) = open(cx);
        if refused {
            backend.state(|state| state.lock_fails = Some(Failure::NoAnswer));
        }
        let lists = count(&backend, "item-list");
        page.update(cx, |page, cx| {
            page.sync(cx);
            page.lock(cx);
        });
        cx.run_until_parked();
        assert_eq!(count(&backend, "item-list"), lists);
        page.read_with(cx, |page, _| {
            assert!(page.listing.is_none());
            assert!(page.message.is_none());
            // What the lock answered is still told, whatever the sync answered after it.
            assert_eq!(page.error.is_some(), refused);
        });
        // A sync asked for after that is the person asking for the vault again.
        backend.state(|state| state.lock_fails = None);
        page.update(cx, VaultPage::sync);
        cx.run_until_parked();
        page.read_with(cx, |page, _| assert_eq!(page.listing.is_some(), refused));
    }
}

#[gpui::test]
fn a_vault_that_could_not_be_left_shows_nothing_until_it_is_read_again(cx: &mut TestAppContext) {
    let (backend, page, cx) = open(cx);
    backend.state(|state| state.lock_fails = Some(Failure::NoAnswer));
    page.update(cx, VaultPage::lock);
    cx.run_until_parked();
    page.read_with(cx, |page, _| {
        assert!(page.listing.is_none());
        assert!(page.error.is_some());
    });
    page.update(cx, VaultPage::list);
    page.read_with(cx, |page, _| {
        assert_eq!(page.waiting(), "Reading the vault…");
    });
    cx.run_until_parked();
    assert_eq!(names(&page, cx), ["example-bank", "example-mail"]);
}

#[gpui::test]
fn a_trash_that_could_not_be_left_with_a_lock_is_not_what_is_read_again(cx: &mut TestAppContext) {
    let (backend, page, cx) = open(cx);
    go(Place::Trash, &page, cx);
    backend.state(|state| state.lock_fails = Some(Failure::NoAnswer));
    page.update(cx, VaultPage::lock);
    cx.run_until_parked();
    page.update(cx, VaultPage::list);
    cx.run_until_parked();
    assert_eq!(names(&page, cx), ["example-bank", "example-mail"]);
}

#[gpui::test]
fn an_item_that_could_not_be_read_is_not_left_chosen_with_no_way_back(cx: &mut TestAppContext) {
    let (_, page, cx) = open(cx);
    choose("id-of-no-item", &page, cx);
    page.read_with(cx, |page, _| {
        assert!(page.error.is_some());
        assert!(page.chosen.is_none());
        // A window of one column shows the items again, and not an empty third column.
        assert!(page.columns(Layout::One).items);
    });
    // What an item that is shown has not is told, and the item stays.
    choose("id-mail", &page, cx);
    page.update(cx, VaultPage::show_code);
    cx.run_until_parked();
    page.read_with(cx, |page, _| {
        assert!(page.error.is_some());
        assert!(page.item.is_some());
    });
}

// The answers come in an order that changes with the seed: the earlier one is the last in some.
#[gpui::test(iterations = 10)]
fn what_was_asked_of_an_item_chosen_before_another_is_not_shown_for_the_other(
    cx: &mut TestAppContext,
) {
    let (_, page, cx) = open(cx);
    page.update(cx, |page, cx| {
        page.choose(&ItemId::new("id-bank"), cx);
        page.choose(&ItemId::new("id-mail"), cx);
    });
    cx.run_until_parked();
    let shown = |page: &VaultPage| page.item.as_ref().map(|item| item.name.clone());
    assert_eq!(
        page.read_with(cx, |page, _| shown(page)).as_deref(),
        Some("example-mail")
    );
    page.update(cx, |page, cx| {
        page.toggle_password(cx);
        page.choose(&ItemId::new("id-bank"), cx);
    });
    cx.run_until_parked();
    page.read_with(cx, |page, _| {
        assert_eq!(shown(page).as_deref(), Some("example-bank"));
        assert!(page.password.is_none());
        assert!(page.texts.password.is_none());
    });
}

#[gpui::test]
fn a_copied_password_leaves_the_clipboard_also_when_the_page_is_gone(cx: &mut TestAppContext) {
    let (_, page, cx) = open(cx);
    choose("id-bank", &page, cx);
    page.update(cx, VaultPage::copy_password);
    cx.run_until_parked();
    cx.update(|window, _| window.remove_window());
    drop(page);
    cx.run_until_parked();
    assert_eq!(on_clipboard(cx).as_deref(), Some("example-value-1"));
    cx.executor().advance_clock(clipboard::HOLDS);
    cx.run_until_parked();
    assert_eq!(on_clipboard(cx), None);
}

#[gpui::test]
fn choosing_another_item_takes_the_password_and_the_code_of_the_first_off_the_screen(
    cx: &mut TestAppContext,
) {
    let (_, page, cx) = open(cx);
    choose("id-bank", &page, cx);
    page.update(cx, |page, cx| {
        page.toggle_password(cx);
        page.show_code(cx);
    });
    cx.run_until_parked();
    assert!(page.read_with(cx, |page, _| page.password.is_some() && page.code.is_some()));
    choose("id-mail", &page, cx);
    assert!(page.read_with(cx, |page, _| page.password.is_none() && page.code.is_none()));
}

#[gpui::test]
fn a_one_time_code_counts_down_and_goes_away_with_no_other_asked_for(cx: &mut TestAppContext) {
    let (backend, page, cx) = open(cx);
    choose("id-bank", &page, cx);
    page.update(cx, VaultPage::show_code);
    cx.run_until_parked();
    let left = |cx: &VisualTestContext| {
        page.read_with(cx, |page, _| {
            page.code.as_ref().map(|code| code.remaining_secs)
        })
    };
    assert_eq!(left(cx), Some(3));
    cx.executor().advance_clock(Duration::from_secs(1));
    cx.run_until_parked();
    assert_eq!(left(cx), Some(2));
    cx.executor().advance_clock(Duration::from_secs(2));
    cx.run_until_parked();
    assert_eq!(left(cx), None);
    cx.executor().advance_clock(Duration::from_secs(60));
    cx.run_until_parked();
    assert_eq!(count(&backend, "item-totp"), 1);
}

#[gpui::test]
fn a_password_that_comes_after_another_item_was_chosen_is_not_shown_as_that_item_s(
    cx: &mut TestAppContext,
) {
    let (_, page, cx) = open(cx);
    choose("id-bank", &page, cx);
    page.update(cx, |page, cx| {
        page.toggle_password(cx);
        page.choose(&ItemId::new("id-mail"), cx);
    });
    cx.run_until_parked();
    let (shown, password) = page.read_with(cx, |page, _| {
        (
            page.item.as_ref().map(|item| item.name.clone()),
            page.password.clone(),
        )
    });
    assert_eq!(shown.as_deref(), Some("example-mail"));
    assert!(password.is_none());
}

#[gpui::test]
fn the_eye_pressed_twice_before_the_password_came_leaves_it_hidden(cx: &mut TestAppContext) {
    let (_, page, cx) = open(cx);
    choose("id-bank", &page, cx);
    let presses = |times: usize, cx: &mut VisualTestContext| {
        page.update(cx, |page, cx| {
            for _ in 0..times {
                page.toggle_password(cx);
            }
        });
        cx.run_until_parked();
        page.read_with(cx, |page, _| page.password.is_some())
    };
    assert!(!presses(2, cx));
    assert!(presses(3, cx));
    // The password is on the screen: one press hides it, and it is asked for again by the next.
    assert!(!presses(1, cx));
    assert!(presses(1, cx));
}

#[gpui::test]
fn a_password_asked_for_before_the_item_was_left_and_chosen_again_is_not_shown(
    cx: &mut TestAppContext,
) {
    let (_, page, cx) = open(cx);
    choose("id-bank", &page, cx);
    page.update(cx, |page, cx| {
        page.toggle_password(cx);
        page.show_code(cx);
        page.choose(&ItemId::new("id-mail"), cx);
        page.choose(&ItemId::new("id-bank"), cx);
    });
    cx.run_until_parked();
    assert!(page.read_with(cx, |page, _| {
        page.item.is_some() && page.password.is_none() && page.code.is_none()
    }));
}

#[gpui::test]
fn leaving_the_place_or_syncing_takes_the_item_and_its_password_off_the_screen(
    cx: &mut TestAppContext,
) {
    let (_, page, cx) = open(cx);
    let shown = |page: &Entity<VaultPage>, cx: &mut VisualTestContext| {
        choose("id-bank", page, cx);
        page.update(cx, VaultPage::toggle_password);
        cx.run_until_parked();
        assert!(page.read_with(cx, |page, _| page.password.is_some()));
    };
    shown(&page, cx);
    go(Place::Unfiled, &page, cx);
    assert!(page.read_with(cx, |page, _| page.item.is_none() && page.password.is_none()));
    shown(&page, cx);
    page.update(cx, VaultPage::sync);
    cx.run_until_parked();
    assert!(page.read_with(cx, |page, _| page.item.is_none() && page.password.is_none()));
}

#[gpui::test(iterations = 30)]
fn only_the_last_list_asked_for_is_shown_whatever_the_order_of_the_answers(
    cx: &mut TestAppContext,
) {
    let (_, page, cx) = open(cx);
    page.update(cx, |page, cx| {
        page.go(Place::Trash, cx);
        page.go(Place::All, cx);
    });
    cx.run_until_parked();
    assert_eq!(names(&page, cx), ["example-bank", "example-mail"]);
}

#[gpui::test]
fn a_list_that_did_not_come_for_another_place_is_asked_for_again_and_is_not_told_as_empty(
    cx: &mut TestAppContext,
) {
    let (backend, page, cx) = open(cx);
    let missing = |cx: &VisualTestContext| {
        page.read_with(cx, |page, _| {
            page.absent() == Some(Absent::Failed) && page.error.is_some()
        })
    };
    let fail = |failure| backend.state(|state| state.listing_fails = failure);
    for (place, there) in [
        (Place::Trash, vec!["example-old"]),
        (Place::Folder("Work".to_owned()), vec!["example-bank"]),
    ] {
        fail(Some(Failure::NoAnswer));
        go(place.clone(), &page, cx);
        assert!(missing(cx), "an empty {place:?} is shown");
        page.update(cx, VaultPage::list);
        cx.run_until_parked();
        assert!(missing(cx), "an empty {place:?} is shown the second time");
        fail(None);
        // The place chosen once more, as the button does.
        go(place, &page, cx);
        assert_eq!(names(&page, cx), there);
        assert!(!missing(cx));
    }
}

#[gpui::test]
fn a_trash_that_cannot_be_read_is_left_for_the_other_places(cx: &mut TestAppContext) {
    let (backend, page, cx) = open(cx);
    backend.state(|state| state.listing_fails = Some(Failure::NoAnswer));
    go(Place::Trash, &page, cx);
    assert_eq!(folders(&page, cx), [("Work".to_owned(), 0)]);
    backend.state(|state| state.listing_fails = None);
    go(Place::All, &page, cx);
    assert_eq!(names(&page, cx), ["example-bank", "example-mail"]);
}

#[gpui::test]
fn a_list_that_did_not_come_after_a_sync_leaves_the_one_of_the_same_place(cx: &mut TestAppContext) {
    let (backend, page, cx) = open(cx);
    go(Place::Trash, &page, cx);
    backend.state(|state| state.listing_fails = Some(Failure::NoAnswer));
    page.update(cx, VaultPage::sync);
    cx.run_until_parked();
    assert!(page.read_with(cx, |page, _| page.error.is_some()));
    assert_eq!(page.read_with(cx, |page, _| page.absent()), None);
    assert_eq!(names(&page, cx), ["example-old"]);
}

#[gpui::test]
fn a_list_on_its_way_is_not_asked_for_again_by_the_places_it_is_of(cx: &mut TestAppContext) {
    let (backend, page, cx) = open(cx);
    let lists = count(&backend, "item-list");
    // As a key held down on the place does.
    page.update(cx, |page, cx| {
        for _ in 0..3 {
            page.go(Place::Trash, cx);
        }
    });
    cx.run_until_parked();
    assert_eq!(count(&backend, "item-list"), lists + 1);
    page.update(cx, |page, cx| {
        page.go(Place::All, cx);
        page.go(Place::Folder("Work".to_owned()), cx);
    });
    cx.run_until_parked();
    assert_eq!(count(&backend, "item-list"), lists + 2);
    assert_eq!(names(&page, cx), ["example-bank"]);
}

#[gpui::test]
fn a_sync_does_not_change_what_is_told_of_a_list(cx: &mut TestAppContext) {
    let (backend, page, cx) = open(cx);
    backend.state(|state| state.listing_fails = Some(Failure::NoAnswer));
    go(Place::Trash, &page, cx);
    page.update(cx, |page, cx| {
        page.sync(cx);
        // It takes the error away, and brings no list until it ends.
        assert!(page.error.is_none());
        assert_eq!(page.absent(), Some(Absent::Failed));
        page.list(cx);
        page.failed(&Failure::NoAnswer, cx);
        assert_eq!(page.absent(), Some(Absent::Awaited));
    });
}

#[gpui::test]
fn a_vault_that_was_not_read_is_offered_during_a_sync_and_not_once_the_person_leaves(
    cx: &mut TestAppContext,
) {
    let (backend, page, cx) = open(cx);
    // A lock that is refused leaves the page with nothing read.
    backend.state(|state| state.lock_fails = Some(Failure::NoAnswer));
    page.update(cx, VaultPage::lock);
    assert!(cx.debug_bounds("waiting").is_some());
    assert_eq!(cx.debug_bounds("not-read"), None);
    cx.run_until_parked();
    assert!(cx.debug_bounds("not-read").is_some());
    page.update(cx, VaultPage::sync);
    assert!(cx.debug_bounds("not-read").is_some());
    assert_eq!(cx.debug_bounds("waiting"), None);
    // Not while it is being read, which is no offer to read it once more.
    page.update(cx, VaultPage::list);
    assert!(cx.debug_bounds("waiting").is_some());
    assert_eq!(cx.debug_bounds("not-read"), None);
}

#[gpui::test]
fn until_the_list_of_another_place_comes_nothing_is_told_of_the_one_that_was_left(
    cx: &mut TestAppContext,
) {
    let (backend, page, cx) = open(cx);
    backend.state(|state| state.unreadable = 3);
    page.update(cx, VaultPage::sync);
    cx.run_until_parked();
    let told = |page: &VaultPage| (page.absent(), page.left_out().is_some(), page.rows().len());
    assert_eq!(page.read_with(cx, |page, _| told(page)), (None, true, 2));
    let awaited = (Some(Absent::Awaited), false, 0);
    // The answer comes only once the test lets the page wait for it.
    page.update(cx, |page, cx| {
        page.go(Place::Trash, cx);
        assert_eq!(told(page), awaited);
    });
    assert!(cx.debug_bounds("Reading the vault…").is_some());
    assert_eq!(cx.debug_bounds("No items"), None);
    backend.state(|state| state.listing_fails = Some(Failure::NoAnswer));
    cx.run_until_parked();
    let failed = (Some(Absent::Failed), false, 0);
    assert_eq!(page.read_with(cx, |page, _| told(page)), failed);
    page.update(cx, |page, cx| {
        page.list(cx);
        assert_eq!(told(page), awaited, "the second time");
    });
}

#[gpui::test]
fn the_place_that_was_left_for_a_trash_that_did_not_come_is_still_there(cx: &mut TestAppContext) {
    let (backend, page, cx) = open(cx);
    backend.state(|state| state.listing_fails = Some(Failure::NoAnswer));
    go(Place::Trash, &page, cx);
    // It is asked for again, for it may have changed, and shown meanwhile and if that fails.
    go(Place::All, &page, cx);
    assert!(page.read_with(cx, |page, _| page.error.is_some()));
    assert_eq!(names(&page, cx), ["example-bank", "example-mail"]);
}

#[gpui::test]
fn two_folders_of_one_name_are_one_entry_of_the_sidebar(cx: &mut TestAppContext) {
    let (backend, page, cx) = open(cx);
    backend.state(|state| state.folders = vec!["Home", "Work", "Work"]);
    page.update(cx, VaultPage::sync);
    cx.run_until_parked();
    let places = page.read_with(cx, |page, _| {
        let entries = page.sections.iter().flat_map(|section| &section.entries);
        entries.map(|entry| entry.id.clone()).collect::<Vec<_>>()
    });
    assert_eq!(
        places,
        [
            Place::All,
            Place::Trash,
            Place::Folder("Home".to_owned()),
            Place::Folder("Work".to_owned()),
            Place::Unfiled
        ]
    );
}

fn folders(page: &Entity<VaultPage>, cx: &VisualTestContext) -> Vec<(String, u16)> {
    page.read_with(cx, |page, _| {
        let entries = page.sections.iter().flat_map(|section| &section.entries);
        entries
            .filter_map(|entry| match &entry.id {
                Place::Folder(name) => Some((name.clone(), entry.depth)),
                _ => None,
            })
            .collect()
    })
}

#[gpui::test]
fn a_slash_in_the_name_puts_a_folder_under_another_in_the_sidebar(cx: &mut TestAppContext) {
    let (backend, page, cx) = open(cx);
    // In the order of the agent, where `Work Stuff` comes between `Work` and `Work/Mail`.
    backend.state(|state| {
        state.folders = vec!["Home/Bills", "Work", "Work Stuff", "Work/Mail", "a//b"];
    });
    page.update(cx, VaultPage::sync);
    cx.run_until_parked();
    let expected = [
        ("a//b", 0),
        ("Home", 0),
        ("Home/Bills", 1),
        ("Work", 0),
        ("Work/Mail", 1),
        ("Work Stuff", 0),
    ];
    assert_eq!(
        folders(&page, cx),
        expected.map(|(id, depth)| (id.to_owned(), depth))
    );
}

#[gpui::test]
fn a_folder_shows_its_items_and_the_items_of_the_folders_under_it(cx: &mut TestAppContext) {
    let (backend, page, cx) = open(cx);
    backend.state(|state| {
        state.folders = vec!["Work", "Work/Mail", "Workshop"];
        state.items[0].folder = Some("Work");
        state.items[1].folder = Some("Work/Mail");
        state.items[2].folder = Some("Workshop");
        state.items[2].trashed = false;
    });
    page.update(cx, VaultPage::sync);
    cx.run_until_parked();
    go(Place::Folder("Work".to_owned()), &page, cx);
    assert_eq!(names(&page, cx), ["example-bank", "example-mail"]);
    go(Place::Folder("Work/Mail".to_owned()), &page, cx);
    assert_eq!(names(&page, cx), ["example-mail"]);
    go(Place::Folder("Workshop".to_owned()), &page, cx);
    assert_eq!(names(&page, cx), ["example-old"]);
}

#[gpui::test]
fn a_level_that_no_folder_is_named_after_is_kept_while_a_folder_is_under_it(
    cx: &mut TestAppContext,
) {
    let (backend, page, cx) = open(cx);
    backend.state(|state| state.folders = vec!["Work/Mail"]);
    go(Place::Folder("Work".to_owned()), &page, cx);
    page.update(cx, VaultPage::sync);
    cx.run_until_parked();
    assert_eq!(
        page.read_with(cx, |page, _| page.place.clone()),
        Place::Folder("Work".to_owned())
    );
}

#[gpui::test]
fn a_folder_that_a_sync_took_away_is_left_for_all_the_items(cx: &mut TestAppContext) {
    let (backend, page, cx) = open(cx);
    go(Place::Folder("Work".to_owned()), &page, cx);
    backend.state(|state| state.folders.clear());
    page.update(cx, VaultPage::sync);
    cx.run_until_parked();
    assert_eq!(page.read_with(cx, |page, _| page.place.clone()), Place::All);
}

#[gpui::test]
fn a_page_that_was_not_opened_by_the_person_reads_nothing_until_it_is_asked(
    cx: &mut TestAppContext,
) {
    cx.update(crate::init);
    let backend = Arc::new(FakeBackend::unlocked());
    let agent: Arc<dyn Backend> = backend.clone();
    let session = backend.state(|state| state.session.clone());
    let (page, cx) =
        cx.add_window_view(|_, cx| VaultPage::new(agent, None, session, None, false, cx));
    cx.run_until_parked();
    assert_eq!(backend.requests(), Vec::<&str>::new());
    page.update(cx, VaultPage::list);
    cx.run_until_parked();
    assert_eq!(names(&page, cx), ["example-bank", "example-mail"]);
}

#[gpui::test]
fn an_item_with_no_one_time_code_says_so_when_one_is_asked_for(cx: &mut TestAppContext) {
    let (_, page, cx) = open(cx);
    choose("id-mail", &page, cx);
    page.update(cx, VaultPage::show_code);
    cx.run_until_parked();
    let (code, error) = page.read_with(cx, |page, _| (page.code.is_some(), page.error.clone()));
    assert!(!code);
    assert_eq!(error.as_deref(), Some("This item has nothing there."));
}

#[gpui::test]
fn a_sync_from_the_window_reads_the_items_again(cx: &mut TestAppContext) {
    let (backend, page, cx) = open(cx);
    backend.state(|state| {
        state.items.push(FakeItem {
            id: "id-new",
            name: "example-new",
            ..FakeItem::default()
        });
    });
    assert_eq!(names(&page, cx), ["example-bank", "example-mail"]);
    page.update(cx, VaultPage::sync);
    cx.run_until_parked();
    assert_eq!(
        names(&page, cx),
        ["example-bank", "example-mail", "example-new"]
    );
    let message = page.read_with(cx, |page, _| page.message.clone());
    assert_eq!(message.as_deref(), Some("Synced: 3 items, 1 folder."));
}

#[gpui::test]
fn entries_that_cannot_be_decrypted_are_counted_for_the_person(cx: &mut TestAppContext) {
    let (backend, page, cx) = open(cx);
    assert_eq!(page.read_with(cx, |page, _| page.left_out()), None);
    backend.state(|state| state.unreadable = 2);
    page.update(cx, VaultPage::sync);
    cx.run_until_parked();
    let left_out = page.read_with(cx, |page, _| page.left_out());
    assert!(left_out.is_some_and(|text| text.starts_with("2 entries")));
}
