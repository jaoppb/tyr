//! What a form tells of an agent that is not there.

use super::*;

#[gpui::test]
fn a_form_kept_with_no_agent_offers_to_start_one_and_keeps_what_was_typed(cx: &mut TestAppContext) {
    let (backend, shell, cx) = open(FakeBackend::locked(), cx);
    let (first, rest) = PASSWORD.split_at(4);
    cx.simulate_input(first);
    assert_eq!(cx.debug_bounds("start-agent"), None);
    backend.state(|state| {
        state.down = true;
        state.start_fails = Some("made-up reason");
    });
    wait_for_the_poll(cx);
    assert!(!backend.requests().contains(&"agent-start"));
    // The button is over the form: the stop of Tab before its field. The first start fails, and
    // why is told through the polls that still find no agent.
    press("shift-tab enter", cx);
    wait_for_the_poll(cx);
    assert_eq!(screen(&shell, cx), "unlock");
    assert!(cx.debug_bounds("start-failed").is_some());
    // A press gives the focus back to the form, which goes on where it was.
    backend.state(|state| state.start_fails = None);
    press("shift-tab enter", cx);
    assert_eq!(count(&backend, "agent-start"), 2);
    assert_eq!(cx.debug_bounds("start-agent"), None);
    assert_eq!(cx.debug_bounds("start-failed"), None);
    type_and_enter(rest, cx);
    assert_eq!(screen(&shell, cx), "vault");
}

#[gpui::test]
fn a_form_kept_through_an_agent_that_runs_and_does_not_answer_offers_no_start(
    cx: &mut TestAppContext,
) {
    let (backend, shell, cx) = open(FakeBackend::logged_out(), cx);
    backend.state(|state| state.session_fails = Some(Failure::NoAnswer));
    wait_for_the_poll(cx);
    assert_eq!(screen(&shell, cx), "sign-in");
    assert!(cx.debug_bounds("trouble").is_some());
    assert_eq!(cx.debug_bounds("start-agent"), None);
}

#[gpui::test]
fn a_log_in_sent_with_no_agent_offers_to_start_one_and_says_nothing_of_it_after(
    cx: &mut TestAppContext,
) {
    let (backend, shell, cx) = open(FakeBackend::logged_out(), cx);
    let form = sign_in(&shell, cx).read_with(cx, |page, _| page.form.clone());
    form.update(cx, |form, cx| {
        let server = Some("https://vault.example.test");
        form.prefill(None, server, Some("user@example.test"), cx);
    });
    backend.state(|state| state.down = true);
    // From the server, which was empty and has the focus.
    press("tab tab tab", cx);
    type_and_enter(PASSWORD, cx);
    // At once, with no poll, and told by the shell alone.
    assert!(cx.debug_bounds("start-agent").is_some());
    assert!(form.read_with(cx, |form, _| form.error().is_none()));
    shell.update(cx, Shell::start);
    cx.run_until_parked();
    assert_eq!(cx.debug_bounds("trouble"), None);
    assert!(form.read_with(cx, |form, _| form.error().is_none()));
}

#[gpui::test]
fn an_unlock_sent_with_no_agent_offers_to_start_one_and_says_nothing_of_it_after(
    cx: &mut TestAppContext,
) {
    let (backend, shell, cx) = open(FakeBackend::locked(), cx);
    let form = shell.read_with(cx, |shell, cx| match &shell.screen {
        Screen::Unlock(page) => page.read(cx).form.clone(),
        _ => panic!("the unlock is not on screen"),
    });
    backend.state(|state| state.down = true);
    type_and_enter(PASSWORD, cx);
    assert!(cx.debug_bounds("start-agent").is_some());
    assert!(form.read_with(cx, |form, _| form.error().is_none()));
    shell.update(cx, Shell::start);
    cx.run_until_parked();
    assert_eq!(cx.debug_bounds("trouble"), None);
    assert!(form.read_with(cx, |form, _| form.error().is_none()));
}

#[gpui::test]
fn a_vault_asked_for_something_with_no_agent_gives_way_to_the_button_that_starts_one(
    cx: &mut TestAppContext,
) {
    let (backend, shell, cx) = open(FakeBackend::unlocked(), cx);
    let page = vault(&shell, cx);
    backend.state(|state| state.down = true);
    page.update(cx, VaultPage::sync);
    cx.run_until_parked();
    // At once, with no poll.
    assert_eq!(screen(&shell, cx), "unknown");
    assert!(cx.debug_bounds("start-agent").is_some());
    // A vault that comes back does not say it any more.
    assert!(page.read_with(cx, |page, _| page.error.is_none()));
}
