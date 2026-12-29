//! The page of an unlocked account. Its items are not shown yet: it says whose vault is open and
//! when it was synced, and syncs, locks and logs out.

use std::sync::Arc;

use gpui::{
    AppContext, Context, EventEmitter, IntoElement, ParentElement, Render, SharedString, Styled,
    TaskExt, Window, div, prelude::FluentBuilder, px, rgb,
};

use crate::atoms::{Button, ButtonVariant, IconName, Label};
use crate::backend::{Backend, Failure, Session};
use crate::organisms::Confirm;
use crate::pages::SessionChanged;
use crate::theme;

/// The width of the page, in pixels.
const WIDTH: f32 = 360.0;

/// The vault page.
pub struct VaultPage {
    backend: Arc<dyn Backend>,
    profile: Option<String>,
    session: Session,
    /// What the log-in had to say besides: a first sync that failed.
    pub(super) warning: Option<SharedString>,
    pub(super) message: Option<SharedString>,
    pub(super) error: Option<SharedString>,
    /// A sync is on its way. It can take minutes, and holds back neither a lock nor a log-out
    /// (`TM-MEM-14`).
    syncing: bool,
    confirming_log_out: bool,
}

impl EventEmitter<SessionChanged> for VaultPage {}

impl VaultPage {
    /// A page for the unlocked `session` of `profile`.
    #[must_use]
    pub const fn new(
        backend: Arc<dyn Backend>,
        profile: Option<String>,
        session: Session,
        warning: Option<SharedString>,
    ) -> Self {
        Self {
            backend,
            profile,
            session,
            warning,
            message: None,
            error: None,
            syncing: false,
            confirming_log_out: false,
        }
    }

    /// Replaces what is known of the account, which a sync changes.
    pub fn set_session(&mut self, session: Session, cx: &mut Context<Self>) {
        if self.session != session {
            self.session = session;
            cx.notify();
        }
    }

    fn run<T: Send + 'static>(
        &mut self,
        cx: &mut Context<Self>,
        call: impl FnOnce(&dyn Backend, Option<&str>) -> Result<T, Failure> + Send + 'static,
        done: impl FnOnce(&mut Self, Result<T, Failure>, &mut Context<Self>) + 'static,
    ) {
        self.message = None;
        self.error = None;
        cx.notify();
        let backend = self.backend.clone();
        let profile = self.profile.clone();
        let request =
            cx.background_spawn(async move { call(backend.as_ref(), profile.as_deref()) });
        cx.spawn(async move |page, cx| {
            let answer = request.await;
            page.update(cx, |page, cx| {
                done(page, answer, cx);
                cx.notify();
            })
        })
        .detach_and_log_err(cx);
    }

    /// The answer to a request that leaves the vault: the shell shows what the profile is now.
    fn left(&mut self, answer: Result<(), Failure>, cx: &mut Context<Self>) {
        match answer {
            Ok(()) => cx.emit(SessionChanged),
            Err(failure) => self.error = Some(failure.message()),
        }
    }

    pub(super) fn sync(&mut self, cx: &mut Context<Self>) {
        if self.syncing {
            return;
        }
        self.syncing = true;
        self.run(
            cx,
            |backend, profile| backend.sync(profile),
            |page, answer, cx| {
                page.syncing = false;
                match answer {
                    Ok(synced) => {
                        page.warning = None;
                        page.message = Some(
                            format!(
                                "Synced: {} items, {} folders.",
                                synced.items, synced.folders
                            )
                            .into(),
                        );
                        cx.emit(SessionChanged);
                    }
                    Err(failure) => page.error = Some(failure.message()),
                }
            },
        );
    }

    pub(super) fn lock(&mut self, cx: &mut Context<Self>) {
        self.run(cx, |backend, profile| backend.lock(profile), Self::left);
    }

    pub(super) fn log_out(&mut self, cx: &mut Context<Self>) {
        self.confirming_log_out = false;
        self.run(cx, |backend, profile| backend.sign_out(profile), Self::left);
    }

    fn ask_log_out(&mut self, asking: bool, cx: &mut Context<Self>) {
        self.confirming_log_out = asking;
        cx.notify();
    }

    fn line(text: impl Into<SharedString>, color: u32) -> impl IntoElement {
        div().text_sm().text_color(rgb(color)).child(text.into())
    }
}

impl Render for VaultPage {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let session = &self.session;
        let synced = session.last_sync.as_ref().map_or_else(
            || "Never synced".to_owned(),
            |at| format!("Last sync: {at}"),
        );
        let actions = if self.confirming_log_out {
            Confirm::new(
                "Log out?",
                "The session and the copy of the vault kept on this computer are deleted. \
                 The account on the server is not touched.",
                "Log out",
            )
            .danger()
            .on_confirm(cx.listener(|page, _, _, cx| page.log_out(cx)))
            .on_cancel(cx.listener(|page, _, _, cx| page.ask_log_out(false, cx)))
            .into_any_element()
        } else {
            div()
                .flex()
                .gap_2()
                .child(
                    Button::new("sync", "Sync")
                        .icon(IconName::RefreshCw)
                        .disabled(self.syncing)
                        .on_click(cx.listener(|page, _, _, cx| page.sync(cx))),
                )
                .child(
                    Button::new("lock", "Lock")
                        .variant(ButtonVariant::Primary)
                        .on_click(cx.listener(|page, _, _, cx| page.lock(cx))),
                )
                .child(
                    Button::new("log-out", "Log out")
                        .variant(ButtonVariant::Danger)
                        .on_click(cx.listener(|page, _, _, cx| page.ask_log_out(true, cx))),
                )
                .into_any_element()
        };
        div()
            .w(px(WIDTH))
            .flex()
            .flex_col()
            .gap_3()
            .child(Label::new("Vault unlocked").heading())
            .children(session.email.clone().map(Label::new))
            .children(
                session
                    .server
                    .clone()
                    .map(|server| Label::new(server).muted()),
            )
            .child(Label::new(synced).muted())
            .child(Self::line(
                "The items of the vault are not shown yet.",
                theme::TEXT_MUTED,
            ))
            .when_some(self.warning.clone(), |page, warning| {
                page.child(Self::line(warning, theme::WARNING))
            })
            .when_some(self.message.clone(), |page, message| {
                page.child(Self::line(message, theme::TEXT))
            })
            .when_some(self.error.clone(), |page, error| {
                page.child(Self::line(error, theme::DANGER_HOVER))
            })
            .child(actions)
    }
}
