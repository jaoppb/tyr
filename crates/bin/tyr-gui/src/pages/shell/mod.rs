//! The root of the window: it asks the agent what the profile is and shows the page for it.

use std::sync::Arc;
use std::time::Duration;

use gpui::{
    AppContext, Context, Entity, FocusHandle, InteractiveElement, IntoElement, ParentElement,
    Render, SharedString, Styled, TaskExt, Window, div, prelude::FluentBuilder, px,
};

use crate::atoms::{Button, ButtonVariant, Label};
use crate::backend::{Backend, DEFAULT_PROFILE, Failure, Profile, ProfileName, Session};
use crate::clipboard;
use crate::molecules::{Choice, Select, SelectFocus};
use crate::pages::{By, SessionChanged, SignInPage, SignedIn, UnlockPage, VaultPage};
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

/// What the last answer said of the agent.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Agent {
    /// It answered, or may run and did not, or was not asked yet.
    MayRun,
    /// None runs.
    Absent,
}

/// Where the question for the accounts is.
#[derive(Clone, Copy, PartialEq, Eq)]
enum List {
    Rest,
    Asked,
    /// Asked for once more while it was on its way: the accounts may have changed since.
    AskAgain,
}

/// The width of the list of the accounts, in pixels: a name, an email and a state in one line.
const ACCOUNTS_WIDTH: f32 = 360.0;

/// What the list of the accounts shows of `profile`.
fn told(profile: &Profile) -> SharedString {
    let state = match (profile.unusable, profile.logged_in, profile.unlocked) {
        (true, _, _) => "cannot be read",
        (false, false, _) => "logged out",
        (false, true, false) => "locked",
        (false, true, true) => "unlocked",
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
    /// The profile in use; `None` is `default`, which is never held by its name.
    profile: Option<ProfileName>,
    /// The profiles the agent knows, as its last answer told them.
    profiles: Vec<Profile>,
    list: List,
    accounts: Accounts,
    accounts_focus: SelectFocus,
    screen: Screen,
    /// A question is on its way.
    asking: bool,
    agent: Agent,
    /// The session changed while a question was on its way: its answer is of no use.
    ask_again: bool,
    /// The question follows something the person did in this window, and is not of the timer.
    by_person: bool,
    /// What the log-in had to say besides, for the vault page that follows it.
    warning: Option<SharedString>,
    /// Why the last question got no answer, while a form stays on screen through it.
    trouble: Option<SharedString>,
    /// Why the last list of the accounts did not come, from an agent that runs.
    accounts_trouble: Option<SharedString>,
    start: Start,
    /// Where the focus rests when no control has it.
    focus: FocusHandle,
}

impl Shell {
    /// A shell for `profile`, `None` being `default`, in `window`. It asks the agent at once.
    #[must_use]
    pub fn new(
        backend: Arc<dyn Backend>,
        profile: Option<ProfileName>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        let focus = cx.focus_handle();
        // The control that has the focus can go away with its page, and Tab is heard only where
        // the focus is.
        window.focus(&focus, cx);
        cx.on_focus_lost(window, |shell, window, cx| window.focus(&shell.focus, cx))
            .detach();
        // While the window is still there to set the clipboard, which on Wayland a window that
        // is gone cannot.
        window.on_window_should_close(cx, |_, cx| {
            clipboard::forget(cx);
            true
        });
        let mut shell = Self {
            backend,
            profile: profile.filter(|name| !name.is_default()),
            profiles: Vec::new(),
            list: List::Rest,
            accounts: Accounts::Closed,
            accounts_focus: SelectFocus::new(cx),
            screen: Screen::Asking,
            asking: false,
            agent: Agent::MayRun,
            ask_again: false,
            // Opening the window is asking to see the vault.
            by_person: true,
            warning: None,
            trouble: None,
            accounts_trouble: None,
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
    fn refresh(&mut self, cx: &mut Context<Self>) {
        self.by_person = true;
        // The button that asks again says so, and is not pressed twice.
        cx.notify();
        if self.asking {
            self.ask_again = true;
        } else {
            self.ask(cx);
        }
    }

    /// Asks what the profile is, and for the accounts at the same time. Neither answer waits for
    /// the other.
    fn ask(&mut self, cx: &Context<Self>) {
        self.asking = true;
        let profile = self.profile.clone();
        let backend = self.backend.clone();
        let session = cx.background_spawn(async move { backend.session(profile.as_ref()) });
        cx.spawn(async move |shell, cx| {
            let answer = session.await;
            shell.update(cx, |shell, cx| shell.answered(answer, cx))
        })
        .detach_and_log_err(cx);
        // Where no agent ran there is most likely nobody to ask for the list either: it is asked
        // for once an answer says otherwise.
        if self.agent != Agent::Absent {
            self.ask_list(cx);
        }
    }

    /// Asks for the accounts. One question at a time is on its way: a request blocks a thread,
    /// and an agent that does not answer would take one more with every poll.
    fn ask_list(&mut self, cx: &Context<Self>) {
        if self.list != List::Rest {
            self.list = List::AskAgain;
            return;
        }
        self.list = List::Asked;
        let backend = self.backend.clone();
        let request = cx.background_spawn(async move { backend.profiles() });
        cx.spawn(async move |shell, cx| {
            let profiles = request.await;
            shell.update(cx, |shell, cx| shell.listed(profiles, cx))
        })
        .detach_and_log_err(cx);
    }

    /// Takes the list of the accounts. A list that did not come leaves the one on screen. With no
    /// agent there is none to tell of: the answer for the profile says so.
    fn listed(&mut self, profiles: Result<Vec<Profile>, Failure>, cx: &mut Context<Self>) {
        if std::mem::replace(&mut self.list, List::Rest) == List::AskAgain {
            self.ask_list(cx);
        }
        let trouble = match profiles {
            Ok(profiles) => {
                if profiles != self.profiles {
                    self.profiles = profiles;
                    cx.notify();
                }
                None
            }
            Err(Failure::NotRunning) => None,
            Err(failure) => Some(failure.message()),
        };
        if trouble == self.accounts_trouble {
            return;
        }
        if let Some(why) = &trouble {
            tracing::warn!(%why, "the accounts were not listed");
        }
        self.accounts_trouble = trouble;
        cx.notify();
    }

    /// What to tell of a list of the accounts that did not come. Until the agent answers for the
    /// profile, the page tells what is wrong, or that it asks.
    fn accounts_trouble(&self) -> Option<SharedString> {
        if matches!(self.screen, Screen::Asking | Screen::Unknown { .. }) {
            return None;
        }
        let why = self.accounts_trouble.as_ref()?;
        Some(format!("The accounts could not be listed. {why}").into())
    }

    /// The line that tells why something of the window is not as the agent has it.
    fn told(why: SharedString) -> impl IntoElement {
        div()
            .debug_selector(|| "trouble".to_owned())
            .text_sm()
            .text_color(theme::WARNING)
            .child(why)
    }

    /// Why the last press of the button that starts the agent started none.
    fn start_failure(&self) -> Option<impl IntoElement + use<>> {
        let Start::Failed(why) = &self.start else {
            return None;
        };
        Some(
            div()
                .debug_selector(|| "start-failed".to_owned())
                .text_sm()
                .text_color(theme::WARNING)
                .child(why.clone()),
        )
    }

    /// The button that starts the agent, for a window that found none.
    fn start_button(&self, cx: &Context<Self>) -> impl IntoElement + use<> {
        let starting = self.start == Start::Running;
        let label = if starting {
            "Starting the agent…"
        } else {
            "Start the agent"
        };
        div().debug_selector(|| "start-agent".to_owned()).child(
            Button::new("start-agent", label)
                .variant(ButtonVariant::Primary)
                .disabled(starting)
                .on_click(cx.listener(|shell, _, _, cx| {
                    shell.focus_form(cx);
                    shell.start(cx);
                })),
        )
    }

    /// Gives the focus to the form on screen, if one is: the button that was pressed over it goes
    /// away.
    fn focus_form(&self, cx: &mut Context<Self>) {
        match &self.screen {
            Screen::SignIn(page) | Screen::Adding(page) => page.update(cx, SignInPage::take_focus),
            Screen::Unlock(page) => page.update(cx, UnlockPage::take_focus),
            Screen::Asking | Screen::Unknown { .. } | Screen::Vault(_) => {}
        }
    }

    /// Whether an answer the person asked for is on its way.
    const fn is_asked_by_person(&self) -> bool {
        self.asking && self.by_person
    }

    /// The name of the profile in use.
    fn name(&self) -> &str {
        self.profile
            .as_ref()
            .map_or(DEFAULT_PROFILE, ProfileName::as_str)
    }

    /// Shows the profile `name`, for the person who chose it among the accounts.
    fn switch(&mut self, name: &ProfileName, cx: &mut Context<Self>) {
        self.accounts = Accounts::Closed;
        if name.as_str() == self.name() && !matches!(self.screen, Screen::Adding(_)) {
            return cx.notify();
        }
        self.profile = (!name.is_default()).then(|| name.clone());
        // No page of the profile that is left is kept for this one, nor what was copied from it.
        clipboard::forget(cx);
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
            let form = Screen::Adding(self.sign_in_page(None, &Session::default(), cx));
            self.leave_for(&form, cx);
            self.screen = form;
        }
        cx.notify();
    }

    /// A log-in page for `profile`, whose log-in makes its profile the one in use.
    fn sign_in_page(
        &self,
        profile: Option<&ProfileName>,
        session: &Session,
        cx: &mut Context<Self>,
    ) -> Entity<SignInPage> {
        let backend = self.backend.clone();
        let page = cx.new(|cx| SignInPage::new(backend, profile, session, cx));
        cx.subscribe(&page, |shell, _, event: &SignedIn, cx| {
            let adding = matches!(shell.screen, Screen::Adding(_));
            // The account the window already shows is not the one more that was asked for: the
            // form stays, with the refusal it shows.
            if adding && event.by == By::AnotherClient && event.profile == shell.profile {
                return;
            }
            shell.profile.clone_from(&event.profile);
            shell.warning.clone_from(&event.warning);
            if adding {
                shell.screen = Screen::Asking;
            }
            shell.refresh(cx);
        })
        .detach();
        cx.subscribe(&page, |shell, _, _: &SessionChanged, cx| shell.refresh(cx))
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
        let agent = if matches!(answer, Err(Failure::NotRunning)) {
            Agent::Absent
        } else {
            Agent::MayRun
        };
        let found =
            std::mem::replace(&mut self.agent, agent) == Agent::Absent && agent == Agent::MayRun;
        if std::mem::take(&mut self.ask_again) {
            return self.ask(cx);
        }
        if found {
            self.ask_list(cx);
        }
        if answer.is_ok() && self.start != Start::Running {
            self.start = Start::NotAsked;
        }
        if agent == Agent::Absent {
            self.tell_of_no_agent(cx);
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
            self.leave_for(&screen, cx);
            // A list of the accounts open over the page that went is not left over the one that
            // came: that one may not offer it, or take the focus, and Escape would not close it.
            // Each poll the agent refuses makes this screen again, which is no other page: the
            // list is the way out of it and stays open.
            let still_unknown = matches!(
                (&self.screen, &screen),
                (Screen::Unknown { .. }, Screen::Unknown { .. })
            );
            if !still_unknown {
                self.accounts = Accounts::Closed;
            }
            self.screen = screen;
        }
        self.trouble = trouble;
        cx.notify();
    }

    /// Takes over from the page what it says of an agent it did not find. A page keeps that until
    /// the shell finds none either: a request that failed is told by one of the two.
    fn tell_of_no_agent(&self, cx: &mut Context<Self>) {
        match &self.screen {
            Screen::SignIn(page) | Screen::Adding(page) => {
                page.update(cx, |page, cx| page.no_agent_is_told(cx));
            }
            Screen::Unlock(page) => page.update(cx, |page, cx| page.no_agent_is_told(cx)),
            Screen::Vault(page)
            | Screen::Unknown {
                vault: Some(page), ..
            } => page.update(cx, |page, _| page.no_agent_is_told()),
            Screen::Asking | Screen::Unknown { vault: None, .. } => {}
        }
    }

    /// What goes with the vault on screen when `next` takes its place. A vault that is not open
    /// any more keeps nothing on the clipboard: that it was locked or logged out elsewhere is
    /// seen here. A vault kept out of sight, for an agent that may answer again, keeps what it
    /// listed and none of what it showed of an item.
    fn leave_for(&self, next: &Screen, cx: &mut Context<Self>) {
        let (Screen::Vault(page)
        | Screen::Unknown {
            vault: Some(page), ..
        }) = &self.screen
        else {
            return;
        };
        match next {
            Screen::Vault(kept) if kept == page => {}
            Screen::Unknown {
                vault: Some(kept), ..
            } if kept == page => page.update(cx, VaultPage::put_away),
            _ => clipboard::forget(cx),
        }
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
            // The agent holds the session from before the first sync of a sign-in until it
            // answers (`ipc-contract.md` section 6.7): the page that asked shows what came of it.
            (Screen::SignIn(page), true, _) if page.read(cx).is_busy(cx) => None,
            (Screen::Unlock(page), true, false)
                if page.read(cx).stamp() == session.stamp.as_ref() =>
            {
                None
            }
            (Screen::Vault(page), true, true)
                if page.read(cx).stamp() == session.stamp.as_ref() =>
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
            ) if page.read(cx).stamp() == session.stamp.as_ref() => {
                let page = page.clone();
                page.update(cx, |page, cx| {
                    page.set_session(session, cx);
                    page.shown_again();
                });
                Some(Screen::Vault(page))
            }
            (_, false, _) => {
                let profile = self.profile.clone();
                Some(Screen::SignIn(self.sign_in_page(
                    profile.as_ref(),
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
    /// They are offered also over a profile an agent that runs cannot tell of, which would
    /// otherwise be nowhere to leave.
    const fn offers_accounts(&self) -> bool {
        !self.profiles.is_empty()
            && matches!(
                self.screen,
                Screen::SignIn(_)
                    | Screen::Adding(_)
                    | Screen::Unlock(_)
                    | Screen::Vault(_)
                    | Screen::Unknown {
                        startable: false,
                        ..
                    }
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
                id: SharedString::new(profile.name.as_str()),
                label: told(profile),
            })
            .collect();
        Some(
            div().w_full().max_w(px(ACCOUNTS_WIDTH)).child(
                Select::new("accounts", choices, "Add an account…")
                    .menu_width(ACCOUNTS_WIDTH)
                    .selected((!adding).then(|| self.name().to_owned().into()))
                    .open(self.accounts == Accounts::Open)
                    .focus(self.accounts_focus.clone())
                    .on_toggle(cx.listener(|shell, open: &bool, window, cx| {
                        shell.accounts = if *open {
                            Accounts::Open
                        } else {
                            Accounts::Closed
                        };
                        shell.accounts_focus.follow(*open, window, cx);
                        cx.notify();
                    }))
                    .on_select(
                        cx.listener(|shell, picked: &Option<SharedString>, window, cx| {
                            // Whatever was picked, the list closes: the focus goes back with it.
                            shell.accounts_focus.follow(false, window, cx);
                            let Some(name) = picked else {
                                return shell.add_account(cx);
                            };
                            // A list that changed under the pointer may not hold the row any more.
                            let chosen = shell
                                .profiles
                                .iter()
                                .find(|profile| profile.name.as_str() == name.as_ref())
                                .map(|profile| profile.name.clone());
                            if let Some(name) = chosen {
                                shell.switch(&name, cx);
                            }
                        }),
                    ),
            ),
        )
    }
}

impl Render for Shell {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        // A list left open while the accounts stopped being offered would come back open, with
        // the focus somewhere else.
        if !self.offers_accounts() {
            self.accounts = Accounts::Closed;
        }
        let accounts = self.accounts(cx);
        let page = match &self.screen {
            Screen::Asking => Label::new("Asking the agent…").muted().into_any_element(),
            Screen::Unknown { why, startable, .. } => div()
                .w_full()
                .max_w(px(360.0))
                .flex()
                .flex_col()
                .items_start()
                .gap_3()
                .child(div().text_sm().text_color(theme::TEXT).child(why.clone()))
                .children(self.start_failure())
                .child(
                    div()
                        .flex()
                        .gap_2()
                        .when(*startable, |row| row.child(self.start_button(cx)))
                        .child({
                            let asking = self.is_asked_by_person();
                            let label = if asking { "Asking…" } else { "Try again" };
                            Button::new("try-again", label)
                                .disabled(asking)
                                .on_click(cx.listener(|shell, _, _, cx| shell.refresh(cx)))
                        }),
                )
                .into_any_element(),
            Screen::SignIn(page) | Screen::Adding(page) => page.clone().into_any_element(),
            Screen::Unlock(page) => page.clone().into_any_element(),
            Screen::Vault(page) => page.clone().into_any_element(),
        };
        let window = if matches!(self.screen, Screen::Vault(_)) {
            Full::new()
                .notice(WORK_IN_PROGRESS)
                .child(
                    div()
                        .size_full()
                        .flex()
                        .flex_col()
                        .gap_3()
                        .children(accounts)
                        .children(
                            self.accounts_trouble()
                                .map(|why| div().px_4().child(Self::told(why))),
                        )
                        .child(div().flex_1().min_h_0().child(page)),
                )
                .into_any_element()
        } else {
            Centered::new()
                .notice(WORK_IN_PROGRESS)
                .children(accounts)
                .children(
                    self.trouble
                        .clone()
                        .or_else(|| self.accounts_trouble())
                        .map(|why| {
                            div()
                                .w_full()
                                .max_w(px(360.0))
                                .flex()
                                .flex_col()
                                .items_start()
                                .gap_3()
                                .child(Self::told(why))
                                .when(self.agent == Agent::Absent, |column| {
                                    column
                                        .children(self.start_failure())
                                        .child(self.start_button(cx))
                                })
                        }),
                )
                .child(page)
                .into_any_element()
        };
        crate::focus_cycle(div().size_full().track_focus(&self.focus).child(window))
    }
}

#[cfg(test)]
mod tests;
