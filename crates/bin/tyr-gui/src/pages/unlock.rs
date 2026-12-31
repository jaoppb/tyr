//! The page that unlocks a locked account: the form, and the `unlock` it sends.

use std::sync::Arc;

use gpui::{
    AppContext, Context, Entity, EventEmitter, Focusable, IntoElement, Render, SharedString,
    TaskExt, Window,
};

use crate::backend::{AccountStamp, Backend, ErrorCode, Failure, ProfileName, Session};
use crate::organisms::{UnlockForm, UnlockSubmitted};
use crate::pages::{SessionChanged, secret};

/// The unlock page. It sends one `unlock` at a time, with the stamp of the session it was made
/// for, so a password is never tried on an account that changed since (`ipc-contract.md`
/// section 6.9).
///
/// The password leaves its field as it is sent (`TM-MEM-12`).
pub struct UnlockPage {
    backend: Arc<dyn Backend>,
    profile: Option<ProfileName>,
    stamp: Option<AccountStamp>,
    pub(super) form: Entity<UnlockForm>,
    wants_focus: bool,
}

impl EventEmitter<SessionChanged> for UnlockPage {}

impl UnlockPage {
    /// A page for the locked `session` of `profile`.
    #[must_use]
    pub fn new(
        backend: Arc<dyn Backend>,
        profile: Option<ProfileName>,
        session: &Session,
        cx: &mut Context<Self>,
    ) -> Self {
        let account = session
            .email
            .as_deref()
            .map_or_else(|| "This profile".into(), SharedString::new);
        let form = cx.new(|cx| UnlockForm::new(account, cx));
        cx.subscribe(&form, |page, _, _: &UnlockSubmitted, cx| page.submit(cx))
            .detach();
        Self {
            backend,
            profile,
            stamp: session.stamp.clone(),
            form,
            wants_focus: true,
        }
    }

    /// The stamp of the session the page was made for.
    #[must_use]
    pub const fn stamp(&self) -> Option<&AccountStamp> {
        self.stamp.as_ref()
    }

    /// Puts the focus in the field to type in next, with the next frame.
    pub(super) fn take_focus(&mut self, cx: &mut Context<Self>) {
        self.wants_focus = true;
        cx.notify();
    }

    /// The shell found no agent and tells it: the form does not, or it would still say so after
    /// the agent was started.
    pub(super) fn no_agent_is_told(&self, cx: &mut Context<Self>) {
        self.form.update(cx, |form, cx| {
            if form.error() == Some(&Failure::NotRunning.message()) {
                form.set_error(None, cx);
            }
        });
    }

    fn submit(&self, cx: &mut Context<Self>) {
        let password = secret(self.form.read(cx).password(cx));
        self.form.update(cx, |form, cx| {
            form.clear_secrets(cx);
            form.set_error(None, cx);
            form.set_busy(true, cx);
        });
        let backend = self.backend.clone();
        let profile = self.profile.clone();
        let stamp = self.stamp.clone();
        let request = cx.background_spawn(async move {
            backend.unlock(profile.as_ref(), &password, stamp.as_ref())
        });
        cx.spawn(async move |page, cx| {
            let answer = request.await;
            page.update(cx, |page, cx| page.answered(&answer, cx))
        })
        .detach_and_log_err(cx);
    }

    fn answered(&self, answer: &Result<(), Failure>, cx: &mut Context<Self>) {
        self.form.update(cx, |form, cx| {
            form.set_busy(false, cx);
            if let Err(failure) = answer {
                form.set_error(Some(failure.message()), cx);
            }
        });
        // An account that is gone or changed is no longer what this page was made for, and with
        // no agent the shell offers to start one.
        let stale = matches!(
            answer,
            Err(Failure::NotRunning
                | Failure::Refused {
                    code: ErrorCode::NotLoggedIn,
                    ..
                })
        );
        if answer.is_ok() || stale {
            cx.emit(SessionChanged);
        }
    }
}

impl Render for UnlockPage {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        if std::mem::take(&mut self.wants_focus) {
            let field = self.form.focus_handle(cx);
            window.focus(&field, cx);
        }
        self.form.clone()
    }
}
