//! The root of the window: it asks the agent what the profile is and shows the page for it.

use std::sync::Arc;
use std::time::Duration;

use gpui::{
    AppContext, Context, Entity, IntoElement, ParentElement, Render, SharedString, Styled, TaskExt,
    Window, div, px, rgb,
};

use crate::atoms::{Button, Label};
use crate::backend::{Backend, Failure, Session};
use crate::pages::{LoggedIn, LoginPage, SessionChanged, UnlockPage, VaultPage};
use crate::templates::Centered;
use crate::theme;

/// How often the profile is asked again. The agent tells a client nothing by itself, and another
/// client or the idle timer can lock or log out at any time (`ipc-contract.md` section 8.4).
const POLL: Duration = Duration::from_secs(5);

/// What every window says until the vault itself is on screen.
const WORK_IN_PROGRESS: &str = "Work in progress: logging in, unlocking, locking and syncing \
     reach the agent. The items of the vault are not shown yet.";

enum Screen {
    /// The first answer of the agent has not come.
    Asking,
    /// The agent did not say what the profile is.
    Unknown(SharedString),
    Login(Entity<LoginPage>),
    Unlock(Entity<UnlockPage>),
    Vault(Entity<VaultPage>),
}

/// The shell. It holds the profile in use and one page, and asks the agent again every few
/// seconds and whenever a page says the session changed.
pub struct Shell {
    backend: Arc<dyn Backend>,
    profile: Option<String>,
    screen: Screen,
    /// A question is on its way.
    asking: bool,
    /// The session changed while a question was on its way: its answer is of no use.
    ask_again: bool,
    /// What the log-in had to say besides, for the vault page that follows it.
    warning: Option<SharedString>,
}

impl Shell {
    /// A shell for `profile`, `None` being `default`. It asks the agent at once.
    #[must_use]
    pub fn new(backend: Arc<dyn Backend>, profile: Option<String>, cx: &mut Context<Self>) -> Self {
        let mut shell = Self {
            backend,
            profile,
            screen: Screen::Asking,
            asking: false,
            ask_again: false,
            warning: None,
        };
        shell.refresh(cx);
        cx.spawn(async move |shell, cx| {
            loop {
                cx.background_executor().timer(POLL).await;
                if shell.update(cx, |shell, cx| shell.refresh(cx)).is_err() {
                    break;
                }
            }
        })
        .detach();
        shell
    }

    fn refresh(&mut self, cx: &Context<Self>) {
        if self.asking {
            self.ask_again = true;
            return;
        }
        self.asking = true;
        let backend = self.backend.clone();
        let profile = self.profile.clone();
        let request = cx.background_spawn(async move { backend.session(profile.as_deref()) });
        cx.spawn(async move |shell, cx| {
            let answer = request.await;
            shell.update(cx, |shell, cx| shell.answered(answer, cx))
        })
        .detach_and_log_err(cx);
    }

    fn answered(&mut self, answer: Result<Session, Failure>, cx: &mut Context<Self>) {
        self.asking = false;
        if std::mem::take(&mut self.ask_again) {
            return self.refresh(cx);
        }
        let next = match answer {
            Err(failure) => Some(Screen::Unknown(failure.message())),
            Ok(session) => self.page_for(session, cx),
        };
        if let Some(screen) = next {
            self.screen = screen;
            cx.notify();
        }
    }

    /// The page `session` calls for, or `None` when the one on screen is already it: a page is
    /// kept while it fits, with what was typed in it.
    fn page_for(&mut self, session: Session, cx: &mut Context<Self>) -> Option<Screen> {
        match (&self.screen, session.logged_in, session.unlocked) {
            (Screen::Login(_), false, _) => None,
            (Screen::Unlock(page), true, false)
                if page.read(cx).stamp() == session.stamp.as_deref() =>
            {
                None
            }
            (Screen::Vault(page), true, true) => {
                page.update(cx, |page, cx| page.set_session(session, cx));
                None
            }
            (_, false, _) => {
                let backend = self.backend.clone();
                let profile = self.profile.clone();
                let page = cx.new(|cx| LoginPage::new(backend, profile.as_deref(), &session, cx));
                cx.subscribe(&page, |shell, _, event: &LoggedIn, cx| {
                    shell.profile.clone_from(&event.profile);
                    shell.warning.clone_from(&event.warning);
                    shell.refresh(cx);
                })
                .detach();
                Some(Screen::Login(page))
            }
            (_, true, false) => {
                let backend = self.backend.clone();
                let profile = self.profile.clone();
                let page = cx.new(|cx| UnlockPage::new(backend, profile, &session, cx));
                cx.subscribe(&page, |shell, _, _: &SessionChanged, cx| shell.refresh(cx))
                    .detach();
                Some(Screen::Unlock(page))
            }
            (_, true, true) => {
                let backend = self.backend.clone();
                let profile = self.profile.clone();
                let warning = self.warning.take();
                let page = cx.new(|_| VaultPage::new(backend, profile, session, warning));
                cx.subscribe(&page, |shell, _, _: &SessionChanged, cx| shell.refresh(cx))
                    .detach();
                Some(Screen::Vault(page))
            }
        }
    }
}

impl Render for Shell {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let page = match &self.screen {
            Screen::Asking => Label::new("Asking the agent…").muted().into_any_element(),
            Screen::Unknown(why) => div()
                .w(px(360.0))
                .flex()
                .flex_col()
                .items_start()
                .gap_3()
                .child(
                    div()
                        .text_sm()
                        .text_color(rgb(theme::TEXT))
                        .child(why.clone()),
                )
                .child(
                    Button::new("try-again", "Try again")
                        .on_click(cx.listener(|shell, _, _, cx| shell.refresh(cx))),
                )
                .into_any_element(),
            Screen::Login(page) => page.clone().into_any_element(),
            Screen::Unlock(page) => page.clone().into_any_element(),
            Screen::Vault(page) => page.clone().into_any_element(),
        };
        crate::focus_cycle(
            div()
                .size_full()
                .child(Centered::new().notice(WORK_IN_PROGRESS).child(page)),
        )
    }
}

#[cfg(test)]
mod tests {
    use gpui::{TestAppContext, VisualTestContext};

    use super::*;
    use crate::backend::fake::{CODE, FakeBackend, PASSWORD};

    fn open(
        backend: FakeBackend,
        cx: &mut TestAppContext,
    ) -> (Arc<FakeBackend>, Entity<Shell>, &mut VisualTestContext) {
        cx.update(crate::init);
        let backend = Arc::new(backend);
        let agent: Arc<dyn Backend> = backend.clone();
        let (shell, cx) = cx.add_window_view(|_, cx| Shell::new(agent, None, cx));
        cx.run_until_parked();
        (backend, shell, cx)
    }

    fn screen(shell: &Entity<Shell>, cx: &VisualTestContext) -> &'static str {
        shell.read_with(cx, |shell, _| match shell.screen {
            Screen::Asking => "asking",
            Screen::Unknown(_) => "unknown",
            Screen::Login(_) => "login",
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

    fn type_and_enter(text: &str, cx: &mut VisualTestContext) {
        cx.simulate_input(text);
        cx.simulate_keystrokes("enter");
        cx.run_until_parked();
    }

    fn wait_for_the_poll(cx: &VisualTestContext) {
        cx.executor().advance_clock(POLL);
        cx.run_until_parked();
    }

    #[gpui::test]
    fn the_page_shown_is_the_one_the_state_of_the_profile_calls_for(cx: &mut TestAppContext) {
        let (_, shell, cx) = open(FakeBackend::logged_out(), cx);
        assert_eq!(screen(&shell, cx), "login");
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

    #[gpui::test]
    fn logging_in_sends_the_kept_server_and_email_with_the_password_typed(cx: &mut TestAppContext) {
        let (backend, shell, cx) = open(FakeBackend::logged_out_again(), cx);
        type_and_enter(PASSWORD, cx);
        assert_eq!(screen(&shell, cx), "vault");
        let fields = backend
            .state(|state| state.signed_in_with.clone())
            .expect("the sign-in was accepted");
        assert_eq!(fields.server.as_deref(), Some("https://vault.example.test"));
        assert_eq!(fields.email.as_deref(), Some("user@example.test"));
        assert_eq!(fields.ca_file, None);
    }

    #[gpui::test]
    fn a_wrong_password_logs_nobody_in_and_is_wiped_from_its_field(cx: &mut TestAppContext) {
        let (_, shell, cx) = open(FakeBackend::logged_out_again(), cx);
        type_and_enter("not-the-password", cx);
        assert_eq!(screen(&shell, cx), "login");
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
        assert_eq!(screen(&shell, cx), "login");
        // The field of the code took the focus; a wrong code empties it and nothing else.
        type_and_enter("000000", cx);
        assert_eq!(screen(&shell, cx), "login");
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
        backend.state(|state| state.session.stamp = Some("stamp-of-another-log-in".to_owned()));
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
        assert_eq!(message.as_deref(), Some("Synced: 3 items, 1 folders."));
        page.update(cx, VaultPage::lock);
        cx.run_until_parked();
        assert_eq!(screen(&shell, cx), "unlock");
        type_and_enter(PASSWORD, cx);
        vault(&shell, cx).update(cx, VaultPage::log_out);
        cx.run_until_parked();
        assert_eq!(screen(&shell, cx), "login");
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
        assert!(error.is_some_and(|error| error.contains("cannot be reached")));
    }
}
