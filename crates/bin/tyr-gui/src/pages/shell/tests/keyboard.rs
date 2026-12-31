//! Tests of the shell with the keyboard and the pointer: where the focus is, what a key does
//! there, and what a press does.

use gpui::{KeyDownEvent, Modifiers, PlatformInput, ScrollDelta, ScrollEvent, point, size};

use super::*;

#[gpui::test]
fn the_list_of_the_accounts_is_used_and_left_with_the_keyboard(cx: &mut TestAppContext) {
    let (_, shell, cx) = open(two_accounts(), cx);
    let is_open =
        |cx: &VisualTestContext| shell.read_with(cx, |shell, _| shell.accounts == Accounts::Open);
    press("tab space", cx);
    assert!(is_open(cx));
    press("escape", cx);
    assert!(!is_open(cx), "Escape did not close the list");
    // The focus is back on the select, which Space opens again.
    press("space", cx);
    assert!(is_open(cx), "the focus did not go back to the select");
    // The keyboard is on the account in use. Choosing it changes nothing and closes the list,
    // and the focus goes back to the select all the same.
    press("enter", cx);
    assert!(!is_open(cx));
    press("space", cx);
    assert!(is_open(cx), "the focus did not go back after a choice");
    // Tab does not leave the list open behind the focus.
    press("tab", cx);
    assert!(!is_open(cx), "Tab left the list open");
    // The row after the account in use is the other one, and Down goes no further than it.
    press("space down down down enter", cx);
    let profile = shell.read_with(cx, |shell, _| shell.profile.clone());
    assert_eq!(profile, Some(named("work")));
    assert!(!is_open(cx));
    // The row above the accounts is the way to one more, and closes the list as well. The page
    // of the account that was chosen has the focus in its field, one Tab after the select.
    press("shift-tab space up up up enter", cx);
    assert_eq!(screen(&shell, cx), "adding");
    assert!(!is_open(cx));
}

#[gpui::test]
fn the_list_of_the_accounts_is_opened_and_closed_with_the_pointer(cx: &mut TestAppContext) {
    let (_, shell, cx) = open(two_accounts(), cx);
    let is_open =
        |cx: &VisualTestContext| shell.read_with(cx, |shell, _| shell.accounts == Accounts::Open);
    let select = cx.debug_bounds("select").expect("the select").center();
    cx.simulate_click(select, Modifiers::none());
    assert!(is_open(cx));
    cx.simulate_click(select, Modifiers::none());
    assert!(
        !is_open(cx),
        "a click on the select of an open list opened it again"
    );
    cx.simulate_click(select, Modifiers::none());
    let elsewhere = cx.update(|window, _| window.viewport_size());
    let elsewhere = point(elsewhere.width - px(5.0), elsewhere.height - px(5.0));
    cx.simulate_click(elsewhere, Modifiers::none());
    assert!(!is_open(cx), "a click outside the list left it open");
    // A list opened with the pointer has the focus, as one opened with the keyboard.
    cx.simulate_click(select, Modifiers::none());
    press("down enter", cx);
    let profile = shell.read_with(cx, |shell, _| shell.profile.clone());
    assert_eq!(profile, Some(named("work")));
}

#[gpui::test]
fn a_list_of_the_accounts_left_open_is_closed_when_its_page_goes_away(cx: &mut TestAppContext) {
    let (backend, shell, cx) = open(two_accounts(), cx);
    press("tab space", cx);
    backend.state(|state| state.down = true);
    wait_for_the_poll(cx);
    assert_eq!(screen(&shell, cx), "unknown");
    backend.state(|state| state.down = false);
    wait_for_the_poll(cx);
    assert_eq!(screen(&shell, cx), "vault");
    let is_open =
        |cx: &VisualTestContext| shell.read_with(cx, |shell, _| shell.accounts == Accounts::Open);
    assert!(!is_open(cx));
    // A page that offers the accounts too, and takes the focus for its own field.
    press("tab space", cx);
    assert!(is_open(cx));
    backend.state(|state| state.session.unlocked = false);
    wait_for_the_poll(cx);
    assert_eq!(screen(&shell, cx), "unlock");
    assert!(
        !is_open(cx),
        "the list stayed open over the page that took the focus"
    );
    // A page that stays while the accounts stop being offered, and are offered again.
    press("shift-tab space", cx);
    assert!(is_open(cx));
    shell.update(cx, |shell, cx| {
        shell.profiles.clear();
        cx.notify();
    });
    wait_for_the_poll(cx);
    assert_eq!(offered(&shell, cx).len(), 2);
    assert!(!is_open(cx), "the list came back open");
}

#[gpui::test]
fn the_question_before_a_log_out_is_answered_with_the_keyboard(cx: &mut TestAppContext) {
    let (backend, shell, cx) = open(FakeBackend::unlocked(), cx);
    let page = vault(&shell, cx);
    let ask = |cx: &mut VisualTestContext| {
        page.update_in(cx, |page, window, cx| page.ask_log_out(true, window, cx));
        cx.run_until_parked();
    };
    let asking = |cx: &VisualTestContext| page.read_with(cx, |page, _| page.confirming_log_out);
    // The focus is on `Cancel`: Enter, pressed for whatever came before, logs nobody out. Tab
    // goes to the other answer and back.
    for keys in ["enter", "escape", "tab shift-tab enter"] {
        ask(cx);
        press(keys, cx);
        assert!(!asking(cx), "{keys} did not cancel");
        assert!(
            !backend.requests().contains(&"sign-out"),
            "{keys} logged out"
        );
    }
    // A question that is cancelled gives the focus back to `Log out`, which asks it again.
    press("enter", cx);
    assert!(asking(cx), "the focus did not go back to Log out");
    press("tab enter", cx);
    assert!(backend.requests().contains(&"sign-out"));
}

#[gpui::test]
fn the_way_to_the_places_is_not_drawn_over_the_question_before_a_log_out(cx: &mut TestAppContext) {
    let (_, shell, cx) = open(FakeBackend::unlocked(), cx);
    let page = vault(&shell, cx);
    cx.simulate_resize(size(px(500.0), px(800.0)));
    cx.run_until_parked();
    page.update_in(cx, |page, window, cx| page.ask_log_out(true, window, cx));
    cx.run_until_parked();
    // What comes before `Cancel` is `Log out`, which asks what is already asked.
    press("shift-tab enter", cx);
    page.read_with(cx, |page, _| {
        assert!(page.confirming_log_out);
        assert!(!page.columns(Layout::One).places);
    });
    press("escape", cx);
    page.read_with(cx, |page, _| assert!(!page.confirming_log_out));
}

#[gpui::test]
fn a_vault_that_was_not_read_is_asked_for_again_with_its_button(cx: &mut TestAppContext) {
    let (backend, shell, cx) = open(FakeBackend::unlocked(), cx);
    let page = vault(&shell, cx);
    backend.state(|state| state.lock_fails = Some(Failure::NoAnswer));
    page.update(cx, VaultPage::lock);
    cx.run_until_parked();
    page.read_with(cx, |page, _| assert!(page.rows().is_empty()));
    // The last button of the page.
    press("shift-tab enter", cx);
    page.read_with(cx, |page, _| assert!(!page.rows().is_empty()));
}

#[gpui::test]
fn a_place_that_was_not_read_is_asked_for_again_with_the_keyboard(cx: &mut TestAppContext) {
    let (backend, shell, cx) = open(FakeBackend::unlocked(), cx);
    let page = vault(&shell, cx);
    let fail = |failure| backend.state(|state| state.listing_fails = failure);
    let names = |cx: &VisualTestContext| -> Vec<String> {
        page.read_with(cx, |page, _| {
            let rows = page.rows();
            rows.iter().map(|row| row.name.to_string()).collect()
        })
    };
    fail(Some(Failure::NoAnswer));
    // The places are the fifth stop of Tab, and keep the focus. After them come the search field
    // and the button that stands in for the items.
    press("tab tab tab tab tab down enter", cx);
    fail(None);
    press("tab tab enter", cx);
    assert_eq!(names(cx), ["example-old"]);
    // In one column the items take the place of the places, and the button has their focus.
    cx.simulate_resize(size(px(500.0), px(800.0)));
    cx.run_until_parked();
    fail(Some(Failure::NoAnswer));
    press("shift-tab shift-tab enter up enter", cx);
    fail(None);
    press("enter", cx);
    assert_eq!(names(cx), ["example-bank", "example-mail"]);
}

#[gpui::test]
fn the_button_that_asks_again_is_not_pressed_twice_for_one_answer(cx: &mut TestAppContext) {
    let (backend, shell, cx) = with_no_agent(cx);
    // The agent is back, and nobody has asked yet. The last button of the page asks.
    backend.state(|state| state.down = false);
    press("shift-tab", cx);
    let enter = || Keystroke::parse("enter").expect("a key");
    // Nothing runs between the two presses: the answer to the first has not come.
    for _ in 0..2 {
        cx.update(|window, cx| {
            let down = KeyDownEvent {
                keystroke: enter(),
                is_held: false,
                prefer_character_input: false,
            };
            window.dispatch_event(PlatformInput::KeyDown(down), cx);
            window.dispatch_event(PlatformInput::KeyUp(KeyUpEvent { keystroke: enter() }), cx);
        });
    }
    cx.run_until_parked();
    assert_eq!(backend.requests(), ["session"]);
    assert_eq!(screen(&shell, cx), "unlock");
}

#[gpui::test]
fn the_button_that_asks_again_is_free_after_an_answer_that_changes_nothing(
    cx: &mut TestAppContext,
) {
    let (backend, shell, cx) = with_no_agent(cx);
    press("shift-tab enter", cx);
    assert_eq!(screen(&shell, cx), "unknown");
    // The agent is back. The last button of the page is the one that asks, once more.
    backend.state(|state| state.down = false);
    press("shift-tab enter", cx);
    assert_eq!(backend.requests(), ["session"]);
    assert_eq!(screen(&shell, cx), "unlock");
}

#[gpui::test]
fn the_keyboard_reaches_a_page_in_which_nothing_had_the_focus(cx: &mut TestAppContext) {
    let (backend, shell, cx) = open(FakeBackend::unlocked(), cx);
    // The accounts, then `Sync`.
    press("tab tab space", cx);
    assert!(backend.requests().contains(&"sync"));
    // The field that had the focus is gone with the unlock page.
    vault(&shell, cx).update(cx, VaultPage::lock);
    cx.run_until_parked();
    type_and_enter(PASSWORD, cx);
    assert_eq!(screen(&shell, cx), "vault");
    // The accounts, `Sync`, then `Lock`.
    press("tab tab tab space", cx);
    assert_eq!(screen(&shell, cx), "unlock");
}

#[gpui::test]
fn the_places_and_the_items_are_reached_and_chosen_with_the_keyboard(cx: &mut TestAppContext) {
    let (_, shell, cx) = open(FakeBackend::unlocked(), cx);
    let page = vault(&shell, cx);
    let names = |cx: &VisualTestContext| -> Vec<String> {
        page.read_with(cx, |page, _| {
            let rows = page.rows();
            rows.iter().map(|row| row.name.to_string()).collect()
        })
    };
    let shown = |cx: &VisualTestContext| {
        page.read_with(cx, |page, _| {
            page.item.as_ref().map(|item| item.name.clone())
        })
    };
    // The accounts, Sync, Lock and Log out, then the places, which are one stop of Tab.
    press("tab tab tab tab tab", cx);
    press("down enter", cx);
    assert_eq!(names(cx), ["example-old"], "Down did not reach the trash");
    press("up space", cx);
    assert_eq!(names(cx), ["example-bank", "example-mail"]);
    // Up from the first place stays on it.
    press("down enter up up up enter", cx);
    assert_eq!(names(cx), ["example-bank", "example-mail"]);
    // The search field, then the items, which are one stop too.
    press("tab tab enter", cx);
    assert_eq!(shown(cx).as_deref(), Some("example-bank"));
    press("down enter", cx);
    assert_eq!(shown(cx).as_deref(), Some("example-mail"));
    // Down from the last item stays on it.
    press("down down up enter", cx);
    assert_eq!(shown(cx).as_deref(), Some("example-bank"));
}

/// A vault of more items and more folders than a window shows at a time.
fn long_vault() -> FakeBackend {
    let named = |kind: &str, number: usize| -> &'static str {
        Box::leak(format!("{kind}-{number:03}").into_boxed_str())
    };
    let backend = FakeBackend::unlocked();
    backend.state(|state| {
        state.items = (0..120)
            .map(|number| FakeItem {
                id: named("id", number),
                name: named("item", number),
                ..FakeItem::default()
            })
            .collect();
        state.folders = (0..60).map(|number| named("folder", number)).collect();
    });
    backend
}

#[gpui::test]
fn the_keyboard_reaches_the_items_and_the_places_that_are_out_of_view(cx: &mut TestAppContext) {
    let (_, shell, cx) = open(long_vault(), cx);
    let page = vault(&shell, cx);
    let shown = |cx: &VisualTestContext| {
        page.read_with(cx, |page, _| {
            page.item.as_ref().map(|item| item.name.clone())
        })
    };
    let down = |times: usize, cx: &mut VisualTestContext| {
        for _ in 0..times {
            press("down", cx);
        }
    };
    // The row the keyboard is on is drawn as such, inside the window.
    let in_view = |cx: &mut VisualTestContext| {
        let height = cx.update(|window, _| window.viewport_size().height);
        cx.debug_bounds("cursor")
            .is_some_and(|row| row.top() >= px(0.0) && row.bottom() <= height)
    };
    press("tab tab tab tab tab", cx);
    // All the items, the trash and the sixty folders: the last place is the items in no folder.
    down(70, cx);
    assert!(in_view(cx), "the last place was not brought into view");
    press("enter", cx);
    page.read_with(cx, |page, _| assert_eq!(page.place, Place::Unfiled));
    press("tab tab", cx);
    down(119, cx);
    assert!(in_view(cx), "the last item was not brought into view");
    press("enter", cx);
    assert_eq!(shown(cx).as_deref(), Some("item-119"));
    // A place chosen again lists its items anew, from the top, and the keyboard starts at the
    // first of them.
    press("shift-tab shift-tab enter", cx);
    page.read_with(cx, |page, _| {
        let scroll = page.items.scroll.0.borrow().base_handle.clone();
        assert_eq!(
            scroll.offset().y,
            px(0.0),
            "the list is not shown from its top"
        );
    });
    press("tab tab", cx);
    assert!(in_view(cx), "the first item is not the row of the keyboard");
    press("enter", cx);
    assert_eq!(shown(cx).as_deref(), Some("item-000"));
    // The pointer scrolls the row away. The keyboard brings it back when it comes to the list,
    // and when it chooses.
    let row = cx.debug_bounds("cursor").expect("the row of the cursor");
    let wheel = |cx: &mut VisualTestContext| {
        cx.simulate_event(ScrollEvent {
            position: row.center(),
            delta: ScrollDelta::Pixels(point(px(0.0), px(-3000.0))),
            ..ScrollEvent::default()
        });
        assert!(!in_view(cx), "the wheel did not scroll the list");
    };
    wheel(cx);
    press("shift-tab tab", cx);
    assert!(
        in_view(cx),
        "the row was not in view when the keyboard came back"
    );
    wheel(cx);
    press("down down up enter", cx);
    assert_eq!(shown(cx).as_deref(), Some("item-001"));
    wheel(cx);
    press("enter", cx);
    assert!(in_view(cx), "the row chosen was not in view");
}

#[gpui::test]
fn a_row_clicked_is_where_the_keyboard_goes_on_from(cx: &mut TestAppContext) {
    let (_, shell, cx) = open(long_vault(), cx);
    let page = vault(&shell, cx);
    let shown = |cx: &VisualTestContext| {
        page.read_with(cx, |page, _| {
            page.item.as_ref().map(|item| item.name.clone())
        })
    };
    press("tab tab tab tab tab tab tab", cx);
    let first = cx.debug_bounds("cursor").expect("the row of the cursor");
    let fourth = first.center() + point(px(0.0), first.size.height * 3.0);
    // The focus is elsewhere and the wheel moved the list by ten rows. The click that brings
    // the focus to the list chooses the row under it: the list does not go back to the row of
    // the cursor under the pointer.
    press("shift-tab", cx);
    cx.simulate_event(ScrollEvent {
        position: first.center(),
        delta: ScrollDelta::Pixels(point(px(0.0), first.size.height * -10.0)),
        ..ScrollEvent::default()
    });
    cx.simulate_click(fourth, Modifiers::none());
    cx.run_until_parked();
    assert_eq!(shown(cx).as_deref(), Some("item-013"));
    // The pointer is in use: no row is drawn as the one of the keyboard.
    assert_eq!(cx.debug_bounds("cursor"), None);
    press("down", cx);
    assert!(cx.debug_bounds("cursor").is_some());
    press("enter", cx);
    assert_eq!(shown(cx).as_deref(), Some("item-014"));
    // The places: the trash is the row under the first, with the gap between two rows.
    press("shift-tab shift-tab", cx);
    let first = cx.debug_bounds("cursor").expect("the row of the cursor");
    let second = first.center() + point(px(0.0), first.size.height + px(4.0));
    cx.simulate_click(second, Modifiers::none());
    cx.run_until_parked();
    page.read_with(cx, |page, _| assert_eq!(page.place, Place::Trash));
    press("down enter", cx);
    page.read_with(cx, |page, _| {
        assert_eq!(page.place, Place::Folder("folder-000".into()));
    });
}

#[gpui::test]
fn the_cursor_of_a_list_that_got_shorter_is_on_its_last_row(cx: &mut TestAppContext) {
    let (backend, shell, cx) = open(long_vault(), cx);
    let page = vault(&shell, cx);
    press("tab tab tab tab tab", cx);
    for _ in 0..70 {
        press("down", cx);
    }
    backend.state(|state| state.folders = vec!["folder-000"]);
    page.update(cx, VaultPage::list);
    cx.run_until_parked();
    // All the items, the trash, the folder and the items in none: one row up is the folder.
    press("up enter", cx);
    page.read_with(cx, |page, _| {
        assert_eq!(page.place, Place::Folder("folder-000".into()));
    });
}

#[gpui::test]
fn a_column_that_takes_the_place_of_the_one_in_focus_takes_the_focus(cx: &mut TestAppContext) {
    let backend = FakeBackend::unlocked();
    backend.state(|state| state.folders.push("Empty"));
    let (_, shell, cx) = open(backend, cx);
    let page = vault(&shell, cx);
    let shown = |cx: &VisualTestContext| {
        page.read_with(cx, |page, _| {
            page.item.as_ref().map(|item| item.name.clone())
        })
    };
    // Two columns: the item takes the place of the items, and `Back` the focus they had.
    cx.simulate_resize(size(px(700.0), px(800.0)));
    cx.run_until_parked();
    press("tab tab tab tab tab tab tab enter", cx);
    assert_eq!(shown(cx).as_deref(), Some("example-bank"));
    press("enter", cx);
    assert_eq!(shown(cx), None, "Back did not have the focus");
    // The items are back with the focus, and the row of the keyboard is drawn.
    assert!(cx.debug_bounds("cursor").is_some());
    // There and back again: each step leaves the keys somewhere that is drawn.
    press("enter", cx);
    assert_eq!(shown(cx).as_deref(), Some("example-bank"));
    press("enter", cx);
    assert_eq!(
        shown(cx),
        None,
        "Back did not have the focus the second time"
    );
    press("down enter", cx);
    assert_eq!(shown(cx).as_deref(), Some("example-mail"));
    press("enter", cx);
    // One column: the places take the place of the items, and the items of the places.
    cx.simulate_resize(size(px(500.0), px(800.0)));
    cx.run_until_parked();
    press("shift-tab shift-tab enter", cx);
    page.read_with(cx, |page, _| assert!(page.columns(Layout::One).places));
    press("enter enter", cx);
    assert_eq!(shown(cx).as_deref(), Some("example-bank"));
    press("enter shift-tab shift-tab enter down enter", cx);
    page.read_with(cx, |page, _| assert_eq!(page.place, Place::Trash));
    press("enter", cx);
    assert_eq!(shown(cx).as_deref(), Some("example-old"));
    // A place with no items: the empty list has the focus, and Tab still leaves it.
    press("enter shift-tab shift-tab enter down enter", cx);
    page.read_with(cx, |page, _| {
        assert_eq!(page.place, Place::Folder("Empty".into()));
        assert!(page.rows().is_empty());
    });
    press("shift-tab shift-tab enter", cx);
    page.read_with(cx, |page, _| assert!(page.columns(Layout::One).places));
}

#[gpui::test]
fn the_list_of_the_accounts_stays_open_over_a_profile_the_agent_cannot_tell_of(
    cx: &mut TestAppContext,
) {
    let backend = two_accounts();
    let unreadable = Failure::refused(ErrorCode::StateUnreadable);
    backend.state(|state| state.other_unusable = Some(unreadable));
    let (_, shell, cx) = open(backend, cx);
    shell.update(cx, |shell, cx| shell.switch(&named("work"), cx));
    cx.run_until_parked();
    assert_eq!(screen(&shell, cx), "unknown");
    press("tab space", cx);
    // Each poll is refused again while the person chooses.
    for _ in 0..2 {
        wait_for_the_poll(cx);
        shell.read_with(cx, |shell, _| assert!(shell.accounts == Accounts::Open));
    }
    press("up enter", cx);
    assert_eq!(screen(&shell, cx), "vault");
}
