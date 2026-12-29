//! The root of the window: it asks the agent what the profile is and shows the page for it.

use std::sync::Arc;
use std::time::Duration;

use gpui::{
    AppContext, Context, Entity, FocusHandle, InteractiveElement, IntoElement, ParentElement,
    Render, SharedString, Styled, TaskExt, Window, div, prelude::FluentBuilder, px, rgb,
};

use crate::atoms::{Button, ButtonVariant, Label};
use crate::backend::{Backend, Failure, Profile, Session};
use crate::molecules::{Choice, Select};
use crate::pages::{SessionChanged, SignInPage, SignedIn, UnlockPage, VaultPage};
use crate::templates::{Centered, Full};
use crate::theme;

/// How often the profile is asked again. The agent tells a client nothing by itself, and another
/// client or the idle timer can lock or log out at any time (`ipc-contract.md` section 8.4).
const POLL: Duration = Duration::from_secs(5);

/// What every window says until the vault can be changed from it.
const WORK_IN_PROGRESS: &str = "Work in progress: the vault can be read here. Nothing in it \
     can be changed from this window yet.";

enum Screen {
    /// The first answer of the agent has not come.
    Asking,
    /// The agent did not say what the profile is.
    Unknown {
        why: SharedString,
        /// The vault page that was on screen, kept out of sight for the answer that finds the
        /// vault as it was.
        vault: Option<Entity<VaultPage>>,
        /// No agent runs, so the window offers to start one.
        startable: bool,
    },
    SignIn(Entity<SignInPage>),
    /// The log-in of one more account, which the person asked for. It stays whatever the
    /// profile in use is, until a log-in or another account is chosen.
    Adding(Entity<SignInPage>),
    Unlock(Entity<UnlockPage>),
    Vault(Entity<VaultPage>),
}

/// Whether the list of the accounts is open.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Accounts {
    Closed,
    Open,
}

/// The width of the list of the accounts, in pixels: a name, an email and a state in one line.
const ACCOUNTS_WIDTH: f32 = 360.0;

/// What no name stands for (`ipc-contract.md` section 6.1).
const DEFAULT: &str = "default";

/// What the list of the accounts shows of `profile`.
fn told(profile: &Profile) -> SharedString {
    let state = match (profile.logged_in, profile.unlocked) {
        (false, _) => "logged out",
        (true, false) => "locked",
        (true, true) => "unlocked",
    };
    let name = &profile.name;
    profile
        .email
        .as_ref()
        .map_or_else(
            || format!("{name} · {state}"),
            |email| format!("{name} · {email} · {state}"),
        )
        .into()
}

/// What became of the last press of the button that starts the agent.
#[derive(PartialEq, Eq)]
enum Start {
    NotAsked,
    Running,
    /// Why the agent was not started. It stays through the polls that still find no agent.
    Failed(SharedString),
}

/// The shell. It holds the profile in use and one page, and asks the agent again every few
/// seconds and whenever a page says the session changed.
pub struct Shell {
    backend: Arc<dyn Backend>,
    profile: Option<String>,
    /// The profiles the agent knows, as its last answer told them.
    profiles: Vec<Profile>,
    accounts: Accounts,
    screen: Screen,
    /// A question is on its way.
    asking: bool,
    /// The session changed while a question was on its way: its answer is of no use.
    ask_again: bool,
    /// The question follows something the person did in this window, and is not of the timer.
    by_person: bool,
    /// What the log-in had to say besides, for the vault page that follows it.
    warning: Option<SharedString>,
    /// Why the last question got no answer, while a form stays on screen through it.
    trouble: Option<SharedString>,
    start: Start,
    /// Where the focus rests when no control has it.
    focus: FocusHandle,
}

impl Shell {
    /// A shell for `profile`, `None` being `default`, in `window`. It asks the agent at once.
    #[must_use]
    pub fn new(
        backend: Arc<dyn Backend>,
        profile: Option<String>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        let focus = cx.focus_handle();
        // The control that has the focus can go away with its page, and Tab is heard only where
        // the focus is.
        window.focus(&focus, cx);
        cx.on_focus_lost(window, |shell, window, cx| window.focus(&shell.focus, cx))
            .detach();
        let mut shell = Self {
            backend,
            profile,
            profiles: Vec::new(),
            accounts: Accounts::Closed,
            screen: Screen::Asking,
            asking: false,
            ask_again: false,
            // Opening the window is asking to see the vault.
            by_person: true,
            warning: None,
            trouble: None,
            start: Start::NotAsked,
            focus,
        };
        shell.ask(cx);
        cx.spawn(async move |shell, cx| {
            loop {
                cx.background_executor().timer(POLL).await;
                if shell.update(cx, |shell, cx| shell.poll(cx)).is_err() {
                    break;
                }
            }
        })
        .detach();
        shell
    }

    /// The tick of the timer. A question already on its way is as good as a new one.
    fn poll(&mut self, cx: &Context<Self>) {
        if !self.asking {
            self.ask(cx);
        }
    }

    /// Asks because the profile may have changed. A question already on its way was asked before
    /// that, so its answer is not used and the question is asked again.
    fn refresh(&mut self, cx: &Context<Self>) {
        self.by_person = true;
        if self.asking {
            self.ask_again = true;
        } else {
            self.ask(cx);
        }
    }

    fn ask(&mut self, cx: &Context<Self>) {
        self.asking = true;
        let backend = self.backend.clone();
        let profile = self.profile.clone();
        let request = cx.background_spawn(async move {
            (backend.session(profile.as_deref()), backend.profiles())
        });
        cx.spawn(async move |shell, cx| {
            let (answer, profiles) = request.await;
            shell.update(cx, |shell, cx| {
                // A list that did not come leaves the one on screen: the answer about the
                // profile says what is wrong, if anything is.
                if let Ok(profiles) = profiles
                    && profiles != shell.profiles
                {
                    shell.profiles = profiles;
                    cx.notify();
                }
                shell.answered(answer, cx);
            })
        })
        .detach_and_log_err(cx);
    }

    /// The name of the profile in use.
    fn name(&self) -> &str {
        self.profile.as_deref().map_or(DEFAULT, |name| name)
    }

    /// Shows the profile `name`, for the person who chose it among the accounts.
    fn switch(&mut self, name: &str, cx: &mut Context<Self>) {
        self.accounts = Accounts::Closed;
        if name == self.name() && !matches!(self.screen, Screen::Adding(_)) {
            return cx.notify();
        }
        self.profile = (name != DEFAULT).then(|| name.to_owned());
        // No page of the profile that is left is kept for this one.
        self.screen = Screen::Asking;
        self.warning = None;
        self.trouble = None;
        self.refresh(cx);
        cx.notify();
    }

    /// Shows the log-in of one more account. The profile in use stays as it is.
    fn add_account(&mut self, cx: &mut Context<Self>) {
        self.accounts = Accounts::Closed;
        if !matches!(self.screen, Screen::Adding(_)) {
            let page = self.sign_in_page(None, &Session::default(), cx);
            self.screen = Screen::Adding(page);
        }
        cx.notify();
    }

    /// A log-in page for `profile`, whose log-in makes its profile the one in use.
    fn sign_in_page(
        &self,
        profile: Option<&str>,
        session: &Session,
        cx: &mut Context<Self>,
    ) -> Entity<SignInPage> {
        let backend = self.backend.clone();
        let page = cx.new(|cx| SignInPage::new(backend, profile, session, cx));
        cx.subscribe(&page, |shell, _, event: &SignedIn, cx| {
            shell.profile.clone_from(&event.profile);
            shell.warning.clone_from(&event.warning);
            if matches!(shell.screen, Screen::Adding(_)) {
                shell.screen = Screen::Asking;
            }
            shell.refresh(cx);
        })
        .detach();
        page
    }

    /// Starts the agent, for the button that says so. Nothing else of the window starts it: the
    /// press is the consent that typing `tyr agent start` is (`cli-surface.md` section 4).
    fn start(&mut self, cx: &mut Context<Self>) {
        if self.start == Start::Running {
            return;
        }
        self.start = Start::Running;
        let backend = self.backend.clone();
        let request = cx.background_spawn(async move { backend.start_agent() });
        cx.spawn(async move |shell, cx| {
            let answer = request.await;
            shell.update(cx, |shell, cx| {
                match answer {
                    Ok(()) => {
                        shell.start = Start::NotAsked;
                        shell.refresh(cx);
                    }
                    Err(failure) => shell.start = Start::Failed(failure.message()),
                }
                cx.notify();
            })
        })
        .detach_and_log_err(cx);
        cx.notify();
    }

    fn answered(&mut self, answer: Result<Session, Failure>, cx: &mut Context<Self>) {
        self.asking = false;
        if std::mem::take(&mut self.ask_again) {
            return self.ask(cx);
        }
        if answer.is_ok() && self.start != Start::Running {
            self.start = Start::NotAsked;
        }
        let by_person = std::mem::take(&mut self.by_person);
        let (trouble, next) = match answer {
            Ok(session) => (None, self.page_for(session, by_person, cx)),
            // A form outlives an agent that does not answer, with what was typed in it: made
            // again, it would take the rest of a password for a whole one.
            Err(failure)
                if matches!(
                    self.screen,
                    Screen::SignIn(_) | Screen::Adding(_) | Screen::Unlock(_)
                ) =>
            {
                (Some(failure.message()), None)
            }
            Err(failure) => {
                let vault = match &self.screen {
                    Screen::Vault(page)
                    | Screen::Unknown {
                        vault: Some(page), ..
                    } => Some(page.clone()),
                    _ => None,
                };
                let unknown = Screen::Unknown {
                    why: failure.message(),
                    vault,
                    startable: failure == Failure::NotRunning,
                };
                (None, Some(unknown))
            }
        };
        if next.is_none() && trouble == self.trouble {
            return;
        }
        if let Some(screen) = next {
            self.screen = screen;
        }
        self.trouble = trouble;
        cx.notify();
    }

    /// The page `session` calls for, or `None` when the one on screen is already it: a page is
    /// kept while it fits, with what was typed in it.
    ///
    /// A vault page is for one account, as an unlock page is: another stamp is another page.
    /// One that the timer opens does not read the vault, since every read restarts the idle
    /// timer of the agent (`ipc-contract.md` section 8.4).
    fn page_for(
        &mut self,
        session: Session,
        by_person: bool,
        cx: &mut Context<Self>,
    ) -> Option<Screen> {
        match (&self.screen, session.logged_in, session.unlocked) {
            (Screen::Adding(_), _, _) | (Screen::SignIn(_), false, _) => None,
            (Screen::Unlock(page), true, false)
                if page.read(cx).stamp() == session.stamp.as_deref() =>
            {
                None
            }
            (Screen::Vault(page), true, true)
                if page.read(cx).stamp() == session.stamp.as_deref() =>
            {
                page.update(cx, |page, cx| page.set_session(session, cx));
                None
            }
            (
                Screen::Unknown {
                    vault: Some(page), ..
                },
                true,
                true,
            ) if page.read(cx).stamp() == session.stamp.as_deref() => {
                let page = page.clone();
                page.update(cx, |page, cx| page.set_session(session, cx));
                Some(Screen::Vault(page))
            }
            (_, false, _) => {
                let profile = self.profile.clone();
                Some(Screen::SignIn(self.sign_in_page(
                    profile.as_deref(),
                    &session,
                    cx,
                )))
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
                let page =
                    cx.new(|cx| VaultPage::new(backend, profile, session, warning, by_person, cx));
                cx.subscribe(&page, |shell, _, _: &SessionChanged, cx| shell.refresh(cx))
                    .detach();
                Some(Screen::Vault(page))
            }
        }
    }
}

impl Shell {
    /// Whether the accounts are offered: with a page of a profile, and once the agent knows one.
    const fn offers_accounts(&self) -> bool {
        !self.profiles.is_empty()
            && matches!(
                self.screen,
                Screen::SignIn(_) | Screen::Adding(_) | Screen::Unlock(_) | Screen::Vault(_)
            )
    }

    /// The accounts the agent knows, to choose among, and the way to one more. It is drawn with
    /// a page of a profile and once the agent knows one: before that the log-in page is the way.
    fn accounts(&self, cx: &Context<Self>) -> Option<impl IntoElement + use<>> {
        if !self.offers_accounts() {
            return None;
        }
        let adding = matches!(self.screen, Screen::Adding(_));
        let choices = self
            .profiles
            .iter()
            .map(|profile| Choice {
                id: profile.name.clone().into(),
                label: told(profile),
            })
            .collect();
        Some(
            div().w_full().max_w(px(ACCOUNTS_WIDTH)).child(
                Select::new("accounts", choices, "Add an account…")
                    .menu_width(ACCOUNTS_WIDTH)
                    .selected((!adding).then(|| self.name().to_owned().into()))
                    .open(self.accounts == Accounts::Open)
                    .on_toggle(cx.listener(|shell, open: &bool, _, cx| {
                        shell.accounts = if *open {
                            Accounts::Open
                        } else {
                            Accounts::Closed
                        };
                        cx.notify();
                    }))
                    .on_select(cx.listener(|shell, picked: &Option<SharedString>, _, cx| {
                        match picked {
                            Some(name) => shell.switch(name, cx),
                            None => shell.add_account(cx),
                        }
                    })),
            ),
        )
    }
}

impl Render for Shell {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let accounts = self.accounts(cx);
        let page = match &self.screen {
            Screen::Vault(page) => {
                return crate::focus_cycle(
                    div().size_full().track_focus(&self.focus).child(
                        Full::new().notice(WORK_IN_PROGRESS).child(
                            div()
                                .size_full()
                                .flex()
                                .flex_col()
                                .gap_3()
                                .children(accounts)
                                .child(div().flex_1().min_h_0().child(page.clone())),
                        ),
                    ),
                );
            }
            Screen::Asking => Label::new("Asking the agent…").muted().into_any_element(),
            Screen::Unknown { why, startable, .. } => div()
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
                .when_some(
                    match &self.start {
                        Start::Failed(why) => Some(why.clone()),
                        _ => None,
                    },
                    |column, why| {
                        column.child(div().text_sm().text_color(rgb(theme::WARNING)).child(why))
                    },
                )
                .child(
                    div()
                        .flex()
                        .gap_2()
                        .when(*startable, |row| {
                            let starting = self.start == Start::Running;
                            let label = if starting {
                                "Starting the agent…"
                            } else {
                                "Start the agent"
                            };
                            row.child(
                                Button::new("start-agent", label)
                                    .variant(ButtonVariant::Primary)
                                    .disabled(starting)
                                    .on_click(cx.listener(|shell, _, _, cx| shell.start(cx))),
                            )
                        })
                        .child(
                            Button::new("try-again", "Try again")
                                .on_click(cx.listener(|shell, _, _, cx| shell.refresh(cx))),
                        ),
                )
                .into_any_element(),
            Screen::SignIn(page) | Screen::Adding(page) => page.clone().into_any_element(),
            Screen::Unlock(page) => page.clone().into_any_element(),
        };
        crate::focus_cycle(
            div().size_full().track_focus(&self.focus).child(
                Centered::new()
                    .notice(WORK_IN_PROGRESS)
                    .children(accounts)
                    .when_some(self.trouble.clone(), |window, why| {
                        window.child(
                            div()
                                .w(px(360.0))
                                .text_sm()
                                .text_color(rgb(theme::WARNING))
                                .child(why),
                        )
                    })
                    .child(page),
            ),
        )
    }
}

#[cfg(test)]
mod tests {
    use gpui::{KeyUpEvent, Keystroke, TestAppContext, VisualTestContext};

    use super::*;
    use crate::backend::fake::{CODE, FakeBackend, PASSWORD};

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
    fn why_the_agent_was_not_started_stays_through_the_polls_that_find_none(
        cx: &mut TestAppContext,
    ) {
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
        let other_version = Failure::NoAgent("it is of another version than tyr-gui".to_owned());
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
    fn an_answer_asked_for_before_the_profile_changed_is_asked_for_again(cx: &mut TestAppContext) {
        let (backend, shell, cx) = open(FakeBackend::locked(), cx);
        shell.update(cx, |shell, cx| {
            shell.poll(cx);
            shell.profile = Some("work".to_owned());
            shell.refresh(cx);
        });
        cx.run_until_parked();
        let asked = backend.state(|state| state.asked.clone());
        assert_eq!(
            asked[asked.len() - 2..],
            [("session", None), ("session", Some("work".to_owned()))]
        );
    }

    fn two_accounts() -> FakeBackend {
        let backend = FakeBackend::unlocked();
        let mut work = FakeBackend::locked().state(|state| state.session.clone());
        work.email = Some("work@example.test".to_owned());
        work.stamp = Some("stamp-work".to_owned());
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
    fn before_the_agent_knows_an_account_none_is_offered(cx: &mut TestAppContext) {
        let (_, shell, cx) = open(FakeBackend::logged_out(), cx);
        assert_eq!(screen(&shell, cx), "sign-in");
        assert!(!shell.read_with(cx, |shell, _| shell.offers_accounts()));
    }

    #[gpui::test]
    fn choosing_an_account_shows_its_page_and_names_it_in_what_is_asked_next(
        cx: &mut TestAppContext,
    ) {
        let (backend, shell, cx) = open(two_accounts(), cx);
        assert_eq!(screen(&shell, cx), "vault");
        shell.update(cx, |shell, cx| shell.switch("work", cx));
        cx.run_until_parked();
        assert_eq!(screen(&shell, cx), "unlock");
        type_and_enter(PASSWORD, cx);
        assert_eq!(screen(&shell, cx), "vault");
        let last = backend.state(|state| state.asked.last().cloned());
        assert_eq!(last, Some(("item-list", Some("work".to_owned()))));
        // And back: the vault of the first account is read under no name.
        shell.update(cx, |shell, cx| shell.switch("default", cx));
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
        first.update(cx, |page, cx| page.choose("id-bank", cx));
        cx.run_until_parked();
        shell.update(cx, |shell, cx| shell.switch("work", cx));
        cx.run_until_parked();
        let second = vault(&shell, cx);
        assert_ne!(first, second);
        assert!(second.read_with(cx, |page, _| page.item.is_none()));
    }

    #[gpui::test]
    fn one_more_account_is_logged_in_from_a_form_the_poll_does_not_take_away(
        cx: &mut TestAppContext,
    ) {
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
    fn an_account_chosen_instead_of_adding_one_leaves_the_form(cx: &mut TestAppContext) {
        let (_, shell, cx) = open(two_accounts(), cx);
        shell.update(cx, Shell::add_account);
        cx.run_until_parked();
        assert_eq!(screen(&shell, cx), "adding");
        shell.update(cx, |shell, cx| shell.switch("default", cx));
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
    fn no_poll_reads_the_vault_so_a_window_left_open_keeps_no_vault_unlocked(
        cx: &mut TestAppContext,
    ) {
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
    fn a_vault_page_comes_back_as_it_was_after_polls_the_agent_did_not_answer(
        cx: &mut TestAppContext,
    ) {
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
            page.choose("id-bank", cx);
            page.toggle_password(cx);
        });
        cx.run_until_parked();
        // Logged out and in again as someone else, between two polls.
        backend.state(|state| state.session.stamp = Some("stamp-of-another-log-in".to_owned()));
        wait_for_the_poll(cx);
        let other = vault(&shell, cx);
        assert_ne!(other, page);
        assert!(other.read_with(cx, |page, cx| {
            page.rows(cx).is_empty() && page.item.is_none() && page.password.is_none()
        }));
    }

    #[gpui::test]
    fn a_read_refused_because_the_vault_locked_brings_the_unlock_page_at_once(
        cx: &mut TestAppContext,
    ) {
        let (backend, shell, cx) = open(FakeBackend::unlocked(), cx);
        backend.state(|state| state.session.unlocked = false);
        vault(&shell, cx).update(cx, |page, cx| page.choose("id-bank", cx));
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
}
