//! Tests of the shell against the fake backend: which page is shown, and what is asked.

use gpui::{
    KeyDownEvent, KeyUpEvent, Keystroke, Modifiers, PlatformInput, ScrollDelta, ScrollEvent,
    TestAppContext, VisualTestContext, point, px, size,
};

use super::*;
use crate::backend::fake::{CODE, FakeBackend, FakeItem, PASSWORD, named};
use crate::backend::{AccountStamp, ErrorCode, ItemId, Unreachable};
use crate::pages::vault::{Layout, Place};

fn open(
    backend: FakeBackend,
    cx: &mut TestAppContext,
) -> (Arc<FakeBackend>, Entity<Shell>, &mut VisualTestContext) {
    cx.update(crate::init);
    let backend = Arc::new(backend);
    let agent: Arc<dyn Backend> = backend.clone();
    let (shell, cx) = cx.add_window_view(|window, cx| Shell::new(agent, None, window, cx));
    cx.run_until_parked();
    (backend, shell, cx)
}

fn screen(shell: &Entity<Shell>, cx: &VisualTestContext) -> &'static str {
    shell.read_with(cx, |shell, _| match shell.screen {
        Screen::Asking => "asking",
        Screen::Unknown { .. } => "unknown",
        Screen::SignIn(_) => "sign-in",
        Screen::Adding(_) => "adding",
        Screen::Unlock(_) => "unlock",
        Screen::Vault(_) => "vault",
    })
}

fn vault(shell: &Entity<Shell>, cx: &VisualTestContext) -> Entity<VaultPage> {
    shell.read_with(cx, |shell, _| match &shell.screen {
        Screen::Vault(page) => page.clone(),
        _ => panic!("the vault page is not on screen"),
    })
}

fn sign_in(shell: &Entity<Shell>, cx: &VisualTestContext) -> Entity<SignInPage> {
    shell.read_with(cx, |shell, _| match &shell.screen {
        Screen::SignIn(page) | Screen::Adding(page) => page.clone(),
        _ => panic!("no sign-in page is on screen"),
    })
}

fn type_and_enter(text: &str, cx: &mut VisualTestContext) {
    cx.simulate_input(text);
    cx.simulate_keystrokes("enter");
    cx.run_until_parked();
}

/// Presses and releases each key: a focused button is clicked by the release.
fn press(keys: &'static str, cx: &mut VisualTestContext) {
    for key in keys.split(' ') {
        cx.simulate_keystrokes(key);
        let keystroke = Keystroke::parse(key).expect("a key");
        cx.simulate_event(KeyUpEvent { keystroke });
    }
    cx.run_until_parked();
}

fn wait_for_the_poll(cx: &VisualTestContext) {
    cx.executor().advance_clock(POLL);
    cx.run_until_parked();
}

#[gpui::test]
fn the_page_shown_is_the_one_the_state_of_the_profile_calls_for(cx: &mut TestAppContext) {
    let (_, shell, cx) = open(FakeBackend::logged_out(), cx);
    assert_eq!(screen(&shell, cx), "sign-in");
}

#[gpui::test]
fn a_locked_profile_is_asked_its_password_and_an_unlocked_one_is_not(cx: &mut TestAppContext) {
    let (_, shell, cx) = open(FakeBackend::locked(), cx);
    assert_eq!(screen(&shell, cx), "unlock");
}

#[gpui::test]
fn an_unlocked_profile_goes_straight_to_its_vault(cx: &mut TestAppContext) {
    let (_, shell, cx) = open(FakeBackend::unlocked(), cx);
    assert_eq!(screen(&shell, cx), "vault");
}

#[gpui::test]
fn with_no_agent_the_window_says_so_and_recovers_when_one_starts(cx: &mut TestAppContext) {
    let backend = FakeBackend::locked();
    backend.state(|state| state.down = true);
    let (backend, shell, cx) = open(backend, cx);
    assert_eq!(screen(&shell, cx), "unknown");
    backend.state(|state| state.down = false);
    wait_for_the_poll(cx);
    assert_eq!(screen(&shell, cx), "unlock");
}

fn startable(shell: &Entity<Shell>, cx: &VisualTestContext) -> bool {
    shell.read_with(cx, |shell, _| {
        matches!(
            shell.screen,
            Screen::Unknown {
                startable: true,
                ..
            }
        )
    })
}

fn with_no_agent(
    cx: &mut TestAppContext,
) -> (Arc<FakeBackend>, Entity<Shell>, &mut VisualTestContext) {
    let backend = FakeBackend::locked();
    backend.state(|state| state.down = true);
    open(backend, cx)
}

#[gpui::test]
fn with_no_agent_the_window_starts_one_when_its_button_is_pressed_and_not_before(
    cx: &mut TestAppContext,
) {
    let (backend, shell, cx) = with_no_agent(cx);
    wait_for_the_poll(cx);
    assert!(startable(&shell, cx));
    assert!(!backend.requests().contains(&"agent-start"));
    // The button is the first stop of Tab.
    press("tab enter", cx);
    assert_eq!(backend.requests().first(), Some(&"agent-start"));
    assert_eq!(screen(&shell, cx), "unlock");
}

#[gpui::test]
fn why_the_agent_was_not_started_stays_through_the_polls_that_find_none(cx: &mut TestAppContext) {
    let (backend, shell, cx) = with_no_agent(cx);
    backend.state(|state| state.start_fails = Some("made-up reason"));
    shell.update(cx, Shell::start);
    cx.run_until_parked();
    wait_for_the_poll(cx);
    assert!(shell.read_with(cx, |shell, _| {
        shell.start == Start::Failed("made-up reason".into())
    }));
    assert!(startable(&shell, cx));
    backend.state(|state| state.start_fails = None);
    shell.update(cx, Shell::start);
    cx.run_until_parked();
    assert_eq!(screen(&shell, cx), "unlock");
    assert!(shell.read_with(cx, |shell, _| shell.start == Start::NotAsked));
}

#[gpui::test]
fn an_agent_that_runs_and_cannot_be_asked_is_not_started_again(cx: &mut TestAppContext) {
    let (_, shell, cx) = open(FakeBackend::locked(), cx);
    let other_version = Failure::Unreachable(Unreachable::OtherVersion);
    shell.update(cx, |shell, cx| shell.answered(Err(other_version), cx));
    assert_eq!(screen(&shell, cx), "unlock");
    let (_, shell, cx) = open(FakeBackend::unlocked(), cx);
    shell.update(cx, |shell, cx| shell.answered(Err(Failure::NoAnswer), cx));
    assert_eq!(screen(&shell, cx), "unknown");
    assert!(!startable(&shell, cx));
}

#[gpui::test]
fn logging_in_again_names_no_server_so_that_the_agent_keeps_the_ca_file_of_the_stored_one(
    cx: &mut TestAppContext,
) {
    let (backend, shell, cx) = open(FakeBackend::logged_out_again(), cx);
    type_and_enter(PASSWORD, cx);
    assert_eq!(screen(&shell, cx), "vault");
    let fields = backend
        .state(|state| state.signed_in_with.clone())
        .expect("the sign-in was accepted");
    assert_eq!(fields.server, None);
    assert_eq!(fields.email.as_deref(), Some("user@example.test"));
    assert_eq!(fields.ca_file, None);
}

#[gpui::test]
fn a_ca_file_typed_as_a_relative_path_crosses_absolute_since_the_agent_reads_it_from_elsewhere(
    cx: &mut TestAppContext,
) {
    let (backend, shell, cx) = open(FakeBackend::logged_out_again(), cx);
    // From the master password back to the CA file: email, CA file.
    cx.simulate_keystrokes("shift-tab shift-tab");
    cx.simulate_input("certs/example-ca.pem");
    cx.simulate_keystrokes("tab tab");
    type_and_enter(PASSWORD, cx);
    assert_eq!(screen(&shell, cx), "vault");
    let ca_file = backend.state(|state| state.signed_in_with.clone()?.ca_file);
    let here = std::env::current_dir().expect("a working directory");
    let absolute = here.join("certs/example-ca.pem");
    assert_eq!(ca_file.as_deref(), absolute.to_str());
}

#[gpui::test]
fn a_poll_during_the_first_sync_of_a_sign_in_leaves_the_page_that_waits_for_its_answer(
    cx: &mut TestAppContext,
) {
    let (backend, shell, cx) = open(FakeBackend::logged_out_again(), cx);
    let page = sign_in(&shell, cx);
    let busy = |busy, cx: &mut VisualTestContext| {
        page.update(cx, |page, cx| {
            page.form.update(cx, |form, cx| form.set_busy(busy, cx));
        });
    };
    // The agent holds the session while it syncs, before it answers the sign-in.
    busy(true, cx);
    let held = FakeBackend::unlocked().state(|state| state.session.clone());
    backend.state(|state| state.session = held);
    wait_for_the_poll(cx);
    assert_eq!(screen(&shell, cx), "sign-in");
    assert_eq!(sign_in(&shell, cx), page);
    busy(false, cx);
    wait_for_the_poll(cx);
    assert_eq!(screen(&shell, cx), "vault");
}

#[gpui::test]
fn a_server_that_was_changed_in_the_form_is_named(cx: &mut TestAppContext) {
    let (backend, shell, cx) = open(FakeBackend::logged_out_again(), cx);
    // From the master password back to the server: email, CA file, server.
    cx.simulate_keystrokes("shift-tab shift-tab shift-tab");
    cx.simulate_input(":8443");
    cx.simulate_keystrokes("tab tab tab");
    type_and_enter(PASSWORD, cx);
    assert_eq!(screen(&shell, cx), "vault");
    let server = backend.state(|state| state.signed_in_with.clone()?.server);
    assert!(server.is_some_and(|server| server != "https://vault.example.test"));
}

#[gpui::test]
fn a_name_that_is_no_profile_name_is_refused_before_anything_is_sent(cx: &mut TestAppContext) {
    let (backend, shell, cx) = open(FakeBackend::logged_out_again(), cx);
    cx.simulate_keystrokes("shift-tab shift-tab shift-tab shift-tab");
    cx.simulate_input("Work");
    cx.simulate_keystrokes("tab tab tab tab");
    type_and_enter(PASSWORD, cx);
    assert_eq!(screen(&shell, cx), "sign-in");
    assert!(!backend.requests().contains(&"sign-in"));
}

#[gpui::test]
fn a_profile_that_is_already_logged_in_is_shown_instead_of_being_logged_in_again(
    cx: &mut TestAppContext,
) {
    let backend = FakeBackend::logged_out_again();
    let work = FakeBackend::locked().state(|state| state.session.clone());
    backend.state(|state| state.other = Some(("work".to_owned(), work)));
    let (backend, shell, cx) = open(backend, cx);
    cx.simulate_keystrokes("shift-tab shift-tab shift-tab shift-tab");
    cx.simulate_input("work");
    cx.simulate_keystrokes("tab tab tab tab");
    type_and_enter(PASSWORD, cx);
    assert_eq!(screen(&shell, cx), "unlock");
    type_and_enter(PASSWORD, cx);
    assert_eq!(screen(&shell, cx), "vault");
    // The vault that opens is read under that profile.
    let last = backend.state(|state| state.asked.last().cloned());
    assert_eq!(last, Some(("item-list", Some("work".to_owned()))));
}

#[gpui::test]
fn a_wrong_password_logs_nobody_in_and_is_wiped_from_its_field(cx: &mut TestAppContext) {
    let (_, shell, cx) = open(FakeBackend::logged_out_again(), cx);
    type_and_enter("not-the-password", cx);
    assert_eq!(screen(&shell, cx), "sign-in");
    // Typed after the refusal: it is accepted only if the field was emptied.
    type_and_enter(PASSWORD, cx);
    assert_eq!(screen(&shell, cx), "vault");
}

#[gpui::test]
fn an_account_with_a_second_factor_is_asked_its_code_and_keeps_its_password(
    cx: &mut TestAppContext,
) {
    let backend = FakeBackend::logged_out_again();
    backend.state(|state| state.two_factor = true);
    let (backend, shell, cx) = open(backend, cx);
    type_and_enter(PASSWORD, cx);
    assert_eq!(screen(&shell, cx), "sign-in");
    // The field of the code took the focus; a wrong code empties it and nothing else.
    type_and_enter("000000", cx);
    assert_eq!(screen(&shell, cx), "sign-in");
    type_and_enter(CODE, cx);
    assert_eq!(screen(&shell, cx), "vault");
    assert_eq!(
        backend
            .requests()
            .iter()
            .filter(|request| **request == "sign-in")
            .count(),
        3
    );
}

#[gpui::test]
fn a_first_sync_that_fails_keeps_the_log_in_and_is_told_in_the_vault(cx: &mut TestAppContext) {
    let backend = FakeBackend::logged_out_again();
    backend.state(|state| state.first_sync_fails = true);
    let (_, shell, cx) = open(backend, cx);
    type_and_enter(PASSWORD, cx);
    assert_eq!(screen(&shell, cx), "vault");
    let warning = vault(&shell, cx).read_with(cx, |page, _| page.warning.clone());
    assert!(warning.is_some_and(|warning| warning.contains("first sync failed")));
}

#[gpui::test]
fn a_profile_typed_in_the_log_in_is_the_one_every_later_request_names(cx: &mut TestAppContext) {
    let (backend, shell, cx) = open(FakeBackend::logged_out_again(), cx);
    // From the master password back to the profile: email, CA file, server, profile.
    cx.simulate_keystrokes("shift-tab shift-tab shift-tab shift-tab");
    cx.simulate_input("work");
    cx.simulate_keystrokes("tab tab tab tab");
    type_and_enter(PASSWORD, cx);
    assert_eq!(screen(&shell, cx), "vault");
    // Nothing is kept for a profile the form was not filled for: its server is named.
    let server = backend.state(|state| state.signed_in_with.clone()?.server);
    assert_eq!(server.as_deref(), Some("https://vault.example.test"));
    let asked = backend.state(|state| state.asked.clone());
    let after: Vec<_> = asked
        .iter()
        .skip_while(|(request, _)| *request != "sign-in")
        .collect();
    assert!(after.len() >= 2, "the session was not asked again");
    for (request, profile) in after {
        assert_eq!(
            profile.as_deref(),
            Some("work"),
            "{request} named another profile"
        );
    }
}

#[gpui::test]
fn unlocking_sends_the_stamp_of_the_session_and_a_wrong_password_changes_nothing(
    cx: &mut TestAppContext,
) {
    let (backend, shell, cx) = open(FakeBackend::locked(), cx);
    type_and_enter("not-the-password", cx);
    assert_eq!(screen(&shell, cx), "unlock");
    assert!(!backend.state(|state| state.session.unlocked));
    type_and_enter(PASSWORD, cx);
    assert_eq!(screen(&shell, cx), "vault");
}

#[gpui::test]
fn a_password_for_an_account_that_changed_is_refused_and_the_page_is_made_again(
    cx: &mut TestAppContext,
) {
    let (backend, shell, cx) = open(FakeBackend::locked(), cx);
    backend.state(|state| state.session.stamp = Some(AccountStamp::new("stamp-of-another-log-in")));
    type_and_enter(PASSWORD, cx);
    assert_eq!(screen(&shell, cx), "unlock");
    assert!(!backend.state(|state| state.session.unlocked));
    // The new page holds the new stamp.
    type_and_enter(PASSWORD, cx);
    assert_eq!(screen(&shell, cx), "vault");
}

#[gpui::test]
fn what_is_being_typed_survives_a_poll_that_found_nothing_new(cx: &mut TestAppContext) {
    let (_, shell, cx) = open(FakeBackend::locked(), cx);
    let (first, rest) = PASSWORD.split_at(4);
    cx.simulate_input(first);
    wait_for_the_poll(cx);
    type_and_enter(rest, cx);
    assert_eq!(screen(&shell, cx), "vault");
}

#[gpui::test]
fn a_poll_the_agent_does_not_answer_keeps_the_form_and_what_was_typed_in_it(
    cx: &mut TestAppContext,
) {
    let (backend, shell, cx) = open(FakeBackend::locked(), cx);
    let (first, rest) = PASSWORD.split_at(4);
    cx.simulate_input(first);
    backend.state(|state| state.down = true);
    wait_for_the_poll(cx);
    assert_eq!(screen(&shell, cx), "unlock");
    assert!(shell.read_with(cx, |shell, _| shell.trouble.is_some()));
    backend.state(|state| state.down = false);
    wait_for_the_poll(cx);
    assert!(shell.read_with(cx, |shell, _| shell.trouble.is_none()));
    type_and_enter(rest, cx);
    assert_eq!(screen(&shell, cx), "vault");
}

#[gpui::test]
fn a_vault_whose_agent_is_gone_is_no_longer_shown_as_open(cx: &mut TestAppContext) {
    let (backend, shell, cx) = open(FakeBackend::unlocked(), cx);
    backend.state(|state| state.down = true);
    wait_for_the_poll(cx);
    assert_eq!(screen(&shell, cx), "unknown");
}

#[gpui::test]
fn an_answer_asked_for_before_the_account_changed_is_not_taken_for_the_new_one(
    cx: &mut TestAppContext,
) {
    let (backend, shell, cx) = open(two_accounts(), cx);
    assert_eq!(screen(&shell, cx), "vault");
    shell.update(cx, |shell, cx| {
        shell.poll(cx);
        shell.switch(&named("work"), cx);
    });
    cx.run_until_parked();
    // The answer on its way said `unlocked`, of the account that was left.
    assert_eq!(screen(&shell, cx), "unlock");
    let sessions: Vec<Option<String>> = backend.state(|state| {
        let asked = state.asked.iter();
        asked
            .filter(|(request, _)| *request == "session")
            .map(|(_, profile)| profile.clone())
            .collect()
    });
    assert_eq!(
        sessions[sessions.len() - 2..],
        [None, Some("work".to_owned())]
    );
}

fn two_accounts() -> FakeBackend {
    let backend = FakeBackend::unlocked();
    let mut work = FakeBackend::locked().state(|state| state.session.clone());
    work.email = Some("work@example.test".to_owned());
    work.stamp = Some(AccountStamp::new("stamp-work"));
    backend.state(|state| state.other = Some(("work".to_owned(), work)));
    backend
}

fn offered(shell: &Entity<Shell>, cx: &VisualTestContext) -> Vec<String> {
    shell.read_with(cx, |shell, _| {
        assert!(shell.offers_accounts());
        shell.profiles.iter().map(|p| told(p).to_string()).collect()
    })
}

#[gpui::test]
fn a_list_of_the_accounts_that_did_not_come_is_told_while_the_profile_answers(
    cx: &mut TestAppContext,
) {
    let (backend, shell, cx) = open(two_accounts(), cx);
    let told =
        |cx: &VisualTestContext| shell.read_with(cx, |shell, _| shell.accounts_trouble.clone());
    assert_eq!(cx.debug_bounds("trouble"), None);
    backend.state(|state| state.list_fails = Some(Failure::NoAnswer));
    wait_for_the_poll(cx);
    assert_eq!(told(cx), Some(Failure::NoAnswer.message()));
    // It is drawn over the vault, which is what is on screen while the profile answers.
    assert!(cx.debug_bounds("trouble").is_some());
    // The vault and the accounts that were listed stay.
    assert_eq!(screen(&shell, cx), "vault");
    assert_eq!(offered(&shell, cx).len(), 2);
    backend.state(|state| state.list_fails = None);
    wait_for_the_poll(cx);
    assert_eq!(told(cx), None);
    assert_eq!(cx.debug_bounds("trouble"), None);
}

#[gpui::test]
fn with_no_agent_the_accounts_are_asked_of_nobody(cx: &mut TestAppContext) {
    let (backend, shell, cx) = open(two_accounts(), cx);
    let lists = backend.state(|state| {
        state.down = true;
        state.lists
    });
    wait_for_the_poll(cx);
    assert_eq!(screen(&shell, cx), "unknown");
    assert_eq!(backend.state(|state| state.lists), lists);
    // What is wrong is told once, by the page.
    assert!(shell.read_with(cx, |shell, _| shell.accounts_trouble.is_none()));
    // The button that asks again is busy while the answer the person asked for is on its way,
    // and not while the timer asks.
    shell.update(cx, |shell, cx| {
        shell.refresh(cx);
        assert!(shell.is_asked_by_person());
    });
    cx.run_until_parked();
    shell.update(cx, |shell, cx| {
        assert!(!shell.is_asked_by_person());
        shell.ask(cx);
        assert!(!shell.is_asked_by_person());
    });
    cx.run_until_parked();
}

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
fn the_accounts_the_agent_knows_are_told_with_what_each_is(cx: &mut TestAppContext) {
    let (_, shell, cx) = open(two_accounts(), cx);
    assert_eq!(
        offered(&shell, cx),
        [
            "default · user@example.test · unlocked",
            "work · work@example.test · locked"
        ]
    );
}

#[gpui::test]
fn a_profile_the_agent_cannot_tell_of_is_left_for_another(cx: &mut TestAppContext) {
    let backend = two_accounts();
    let unreadable = Failure::refused(ErrorCode::StateUnreadable);
    backend.state(|state| state.other_unusable = Some(unreadable));
    let (_, shell, cx) = open(backend, cx);
    assert_eq!(
        offered(&shell, cx),
        [
            "default · user@example.test · unlocked",
            "work · cannot be read"
        ]
    );
    shell.update(cx, |shell, cx| shell.switch(&named("work"), cx));
    cx.run_until_parked();
    assert_eq!(screen(&shell, cx), "unknown");
    // The accounts are still offered: the other profile is one choice away.
    assert_eq!(offered(&shell, cx).len(), 2);
    shell.update(cx, |shell, cx| shell.switch(&named("default"), cx));
    cx.run_until_parked();
    assert_eq!(screen(&shell, cx), "vault");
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
fn before_the_agent_knows_an_account_none_is_offered(cx: &mut TestAppContext) {
    let (_, shell, cx) = open(FakeBackend::logged_out(), cx);
    assert_eq!(screen(&shell, cx), "sign-in");
    assert!(!shell.read_with(cx, |shell, _| shell.offers_accounts()));
}

#[gpui::test]
fn choosing_an_account_shows_its_page_and_names_it_in_what_is_asked_next(cx: &mut TestAppContext) {
    let (backend, shell, cx) = open(two_accounts(), cx);
    assert_eq!(screen(&shell, cx), "vault");
    shell.update(cx, |shell, cx| shell.switch(&named("work"), cx));
    cx.run_until_parked();
    assert_eq!(screen(&shell, cx), "unlock");
    type_and_enter(PASSWORD, cx);
    assert_eq!(screen(&shell, cx), "vault");
    let last = backend.state(|state| state.asked.last().cloned());
    assert_eq!(last, Some(("item-list", Some("work".to_owned()))));
    // And back: the vault of the first account is read under no name.
    shell.update(cx, |shell, cx| shell.switch(&named("default"), cx));
    cx.run_until_parked();
    assert_eq!(screen(&shell, cx), "vault");
    let last = backend.state(|state| state.asked.last().cloned());
    assert_eq!(last, Some(("item-list", None)));
}

#[gpui::test]
fn the_vault_of_one_account_is_not_kept_for_another(cx: &mut TestAppContext) {
    let backend = two_accounts();
    backend.state(|state| {
        if let Some((_, work)) = &mut state.other {
            work.unlocked = true;
        }
    });
    let (_, shell, cx) = open(backend, cx);
    let first = vault(&shell, cx);
    first.update(cx, |page, cx| page.choose(&ItemId::new("id-bank"), cx));
    cx.run_until_parked();
    shell.update(cx, |shell, cx| shell.switch(&named("work"), cx));
    cx.run_until_parked();
    let second = vault(&shell, cx);
    assert_ne!(first, second);
    assert!(second.read_with(cx, |page, _| page.item.is_none()));
}

#[gpui::test]
fn one_more_account_is_logged_in_from_a_form_the_poll_does_not_take_away(cx: &mut TestAppContext) {
    let backend = FakeBackend::unlocked();
    let work = FakeBackend::logged_out_again().state(|state| state.session.clone());
    backend.state(|state| state.other = Some(("work".to_owned(), work)));
    let (backend, shell, cx) = open(backend, cx);
    shell.update(cx, Shell::add_account);
    cx.run_until_parked();
    assert_eq!(screen(&shell, cx), "adding");
    wait_for_the_poll(cx);
    assert_eq!(screen(&shell, cx), "adding");
    // An empty form starts at the server: the profile is the field before it.
    cx.simulate_keystrokes("shift-tab");
    cx.simulate_input("work");
    cx.simulate_keystrokes("tab");
    cx.simulate_input("https://vault.example.test");
    cx.simulate_keystrokes("tab tab");
    cx.simulate_input("user@example.test");
    cx.simulate_keystrokes("tab");
    type_and_enter(PASSWORD, cx);
    assert_eq!(screen(&shell, cx), "vault");
    let last = backend.state(|state| state.asked.last().cloned());
    assert_eq!(last, Some(("item-list", Some("work".to_owned()))));
}

#[gpui::test]
fn one_more_account_asked_for_under_the_profile_in_use_is_refused_in_its_form(
    cx: &mut TestAppContext,
) {
    for name in ["", "default"] {
        let (backend, shell, cx) = open(FakeBackend::unlocked(), cx);
        shell.update(cx, Shell::add_account);
        cx.run_until_parked();
        cx.simulate_keystrokes("shift-tab");
        cx.simulate_input(name);
        cx.simulate_keystrokes("tab");
        cx.simulate_input("https://vault.example.test");
        cx.simulate_keystrokes("tab tab");
        cx.simulate_input("user@example.test");
        cx.simulate_keystrokes("tab");
        type_and_enter(PASSWORD, cx);
        assert!(backend.requests().contains(&"sign-in"));
        assert_eq!(screen(&shell, cx), "adding", "with the name {name:?}");
        let form = sign_in(&shell, cx).read_with(cx, |page, _| page.form.clone());
        form.read_with(cx, |form, cx| {
            assert!(form.error().is_some_and(|error| error.contains("already")));
            // The password the agent refused is not left in its field.
            assert!(form.password(cx).is_empty());
        });
    }
}

#[gpui::test]
fn an_account_chosen_instead_of_adding_one_leaves_the_form(cx: &mut TestAppContext) {
    let (_, shell, cx) = open(two_accounts(), cx);
    shell.update(cx, Shell::add_account);
    cx.run_until_parked();
    assert_eq!(screen(&shell, cx), "adding");
    shell.update(cx, |shell, cx| shell.switch(&named("default"), cx));
    cx.run_until_parked();
    assert_eq!(screen(&shell, cx), "vault");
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
fn a_sync_on_its_way_holds_back_no_lock(cx: &mut TestAppContext) {
    let (backend, shell, cx) = open(FakeBackend::unlocked(), cx);
    let page = vault(&shell, cx);
    page.update(cx, |page, cx| {
        page.sync(cx);
        page.lock(cx);
    });
    cx.run_until_parked();
    assert!(backend.requests().contains(&"lock"));
    assert_eq!(screen(&shell, cx), "unlock");
}

fn reads(backend: &FakeBackend) -> Vec<&'static str> {
    backend
        .requests()
        .into_iter()
        .filter(|request| *request != "session")
        .collect()
}

#[gpui::test]
fn no_poll_reads_the_vault_so_a_window_left_open_keeps_no_vault_unlocked(cx: &mut TestAppContext) {
    let (backend, shell, cx) = open(FakeBackend::unlocked(), cx);
    for sync in ["2026-01-15T12:00:00Z", "2026-01-15T13:00:00Z"] {
        // A sync the agent ran by its own timer.
        backend.state(|state| state.session.last_sync = Some(sync.to_owned()));
        wait_for_the_poll(cx);
    }
    assert_eq!(screen(&shell, cx), "vault");
    assert_eq!(reads(&backend), ["item-list"]);
}

#[gpui::test]
fn a_vault_page_comes_back_as_it_was_after_polls_the_agent_did_not_answer(cx: &mut TestAppContext) {
    let (backend, shell, cx) = open(FakeBackend::unlocked(), cx);
    let page = vault(&shell, cx);
    for _ in 0..3 {
        backend.state(|state| state.down = true);
        wait_for_the_poll(cx);
        assert_eq!(screen(&shell, cx), "unknown");
        backend.state(|state| state.down = false);
        wait_for_the_poll(cx);
    }
    assert_eq!(vault(&shell, cx), page);
    assert_eq!(reads(&backend), ["item-list"]);
}

fn on_clipboard(cx: &VisualTestContext) -> Option<String> {
    cx.read_from_clipboard().and_then(|item| item.text())
}

/// The vault of the first account, with the password of an item copied from it.
fn with_a_copied_password(
    backend: FakeBackend,
    cx: &mut TestAppContext,
) -> (Arc<FakeBackend>, Entity<Shell>, &mut VisualTestContext) {
    let (backend, shell, cx) = open(backend, cx);
    let page = vault(&shell, cx);
    page.update(cx, |page, cx| page.choose(&ItemId::new("id-bank"), cx));
    cx.run_until_parked();
    page.update(cx, VaultPage::copy_password);
    cx.run_until_parked();
    assert_eq!(on_clipboard(cx).as_deref(), Some("example-value-1"));
    (backend, shell, cx)
}

#[gpui::test]
fn a_vault_locked_or_logged_out_elsewhere_keeps_nothing_on_the_clipboard(cx: &mut TestAppContext) {
    for logged_in in [true, false] {
        let (backend, shell, cx) = with_a_copied_password(FakeBackend::unlocked(), cx);
        backend.state(|state| {
            state.session.unlocked = false;
            state.session.logged_in = logged_in;
        });
        wait_for_the_poll(cx);
        assert_ne!(screen(&shell, cx), "vault");
        assert_eq!(on_clipboard(cx), None);
    }
}

#[gpui::test]
fn what_was_copied_from_one_account_does_not_stay_on_the_clipboard_under_another(
    cx: &mut TestAppContext,
) {
    let (_, shell, cx) = with_a_copied_password(two_accounts(), cx);
    shell.update(cx, |shell, cx| shell.switch(&named("work"), cx));
    assert_eq!(on_clipboard(cx), None);
}

#[gpui::test]
fn what_was_copied_does_not_stay_on_the_clipboard_under_the_form_of_one_more_account(
    cx: &mut TestAppContext,
) {
    let (_, shell, cx) = with_a_copied_password(two_accounts(), cx);
    shell.update(cx, Shell::add_account);
    assert_eq!(screen(&shell, cx), "adding");
    assert_eq!(on_clipboard(cx), None);
}

#[gpui::test]
fn closing_the_window_takes_what_was_copied_off_the_clipboard(cx: &mut TestAppContext) {
    let (_, _shell, cx) = with_a_copied_password(FakeBackend::unlocked(), cx);
    assert!(cx.simulate_close());
    assert_eq!(on_clipboard(cx), None);
}

#[gpui::test]
fn a_vault_kept_for_an_agent_that_does_not_answer_keeps_its_list_and_no_item(
    cx: &mut TestAppContext,
) {
    let (backend, shell, cx) = with_a_copied_password(FakeBackend::unlocked(), cx);
    let page = vault(&shell, cx);
    backend.state(|state| state.down = true);
    wait_for_the_poll(cx);
    assert_eq!(screen(&shell, cx), "unknown");
    page.read_with(cx, |page, _| assert!(page.item.is_none()));
    // The vault may be as it was: what was copied is left to its own time.
    assert_eq!(on_clipboard(cx).as_deref(), Some("example-value-1"));
    backend.state(|state| state.down = false);
    wait_for_the_poll(cx);
    assert_eq!(vault(&shell, cx), page);
    assert_eq!(
        reads(&backend),
        ["item-list", "item-get", "item-get password"]
    );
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
        let scroll = page.items.uniform.0.borrow().base_handle.clone();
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
fn a_vault_unlocked_from_elsewhere_is_not_read_until_the_person_asks(cx: &mut TestAppContext) {
    let (backend, shell, cx) = open(FakeBackend::locked(), cx);
    backend.state(|state| state.session.unlocked = true);
    wait_for_the_poll(cx);
    assert_eq!(screen(&shell, cx), "vault");
    assert_eq!(reads(&backend), Vec::<&str>::new());
    vault(&shell, cx).update(cx, VaultPage::list);
    cx.run_until_parked();
    assert_eq!(reads(&backend), ["item-list"]);
}

#[gpui::test]
fn another_account_under_the_profile_gets_another_page_and_none_of_what_was_shown(
    cx: &mut TestAppContext,
) {
    let (backend, shell, cx) = open(FakeBackend::unlocked(), cx);
    let page = vault(&shell, cx);
    page.update(cx, |page, cx| {
        page.choose(&ItemId::new("id-bank"), cx);
        page.toggle_password(cx);
    });
    cx.run_until_parked();
    // Logged out and in again as someone else, between two polls.
    backend.state(|state| state.session.stamp = Some(AccountStamp::new("stamp-of-another-log-in")));
    wait_for_the_poll(cx);
    let other = vault(&shell, cx);
    assert_ne!(other, page);
    assert!(other.read_with(cx, |page, _| {
        page.rows().is_empty() && page.item.is_none() && page.password.is_none()
    }));
}

#[gpui::test]
fn a_read_refused_because_the_vault_locked_brings_the_unlock_page_at_once(cx: &mut TestAppContext) {
    let (backend, shell, cx) = open(FakeBackend::unlocked(), cx);
    backend.state(|state| state.session.unlocked = false);
    vault(&shell, cx).update(cx, |page, cx| page.choose(&ItemId::new("id-bank"), cx));
    cx.run_until_parked();
    assert_eq!(screen(&shell, cx), "unlock");
}

#[gpui::test]
fn a_lock_from_elsewhere_is_seen_at_the_next_poll(cx: &mut TestAppContext) {
    let (backend, shell, cx) = open(FakeBackend::unlocked(), cx);
    backend.state(|state| state.session.unlocked = false);
    wait_for_the_poll(cx);
    assert_eq!(screen(&shell, cx), "unlock");
}

#[gpui::test]
fn the_vault_page_locks_syncs_and_logs_out_through_the_agent(cx: &mut TestAppContext) {
    let (backend, shell, cx) = open(FakeBackend::unlocked(), cx);
    let page = vault(&shell, cx);
    page.update(cx, VaultPage::sync);
    cx.run_until_parked();
    assert_eq!(screen(&shell, cx), "vault");
    let message = page.read_with(cx, |page, _| page.message.clone());
    assert_eq!(message.as_deref(), Some("Synced: 3 items, 1 folder."));
    page.update(cx, VaultPage::lock);
    cx.run_until_parked();
    assert_eq!(screen(&shell, cx), "unlock");
    type_and_enter(PASSWORD, cx);
    vault(&shell, cx).update(cx, VaultPage::log_out);
    cx.run_until_parked();
    assert_eq!(screen(&shell, cx), "sign-in");
    assert!(!backend.state(|state| state.session.logged_in));
}

#[gpui::test]
fn a_request_the_agent_refuses_is_told_on_the_vault_page_which_stays(cx: &mut TestAppContext) {
    let (backend, shell, cx) = open(FakeBackend::unlocked(), cx);
    let page = vault(&shell, cx);
    backend.state(|state| state.down = true);
    page.update(cx, VaultPage::sync);
    cx.run_until_parked();
    let error = page.read_with(cx, |page, _| page.error.clone());
    assert!(error.is_some_and(|error| error.contains("is not running")));
}
