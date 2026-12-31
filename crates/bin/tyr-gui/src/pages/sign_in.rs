//! The page that logs an account in: the form, and the `sign-in` it sends.

use std::path::Path;
use std::sync::Arc;

use gpui::{
    App, AppContext, Context, Entity, EventEmitter, Focusable, IntoElement, Render, SharedString,
    TaskExt, Window,
};

use crate::backend::{
    Backend, Detail, ErrorCode, Failure, ProfileName, Session, SignIn, SignInFields, ca_file_path,
};
use crate::organisms::{SignInForm, SignInSubmitted};
use crate::pages::{SessionChanged, filled, secret};

/// The profile is logged in: by this page, or already before it asked.
#[derive(Clone, Debug)]
pub struct SignedIn {
    /// The profile the account is logged in under, `None` being `default`.
    pub profile: Option<ProfileName>,
    /// What to tell the person when the first sync failed: the log-in is kept all the same.
    pub warning: Option<SharedString>,
    /// Whether this page logged it in, or found it logged in already.
    pub by: By,
}

/// How a profile came to be logged in.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum By {
    /// The `sign-in` of this page.
    ThisPage,
    /// Another client, before this page asked: the agent refused with `already_logged_in`.
    AnotherClient,
}

/// What the form was filled with, to tell what the person changed in it.
struct Kept {
    /// The profile the form was filled for.
    profile: Option<ProfileName>,
    /// The server the agent keeps for that profile.
    server: Option<String>,
}

/// The log-in page. It sends one `sign-in` at a time, and a second one with the code when the
/// server asks for it; the master password stays in its field between the two.
pub struct SignInPage {
    backend: Arc<dyn Backend>,
    kept: Kept,
    pub(super) form: Entity<SignInForm>,
    wants_focus: bool,
}

/// What a name that is no profile name is answered with. Nothing is sent.
const NOT_A_PROFILE_NAME: &str = "A profile name is 1 to 32 characters of a-z, 0-9, - and _, \
     starting with a letter or a digit.";

impl EventEmitter<SignedIn> for SignInPage {}
impl EventEmitter<SessionChanged> for SignInPage {}

impl SignInPage {
    /// A page for `profile`, with the server and the email the agent keeps from the last log-in.
    #[must_use]
    pub fn new(
        backend: Arc<dyn Backend>,
        profile: Option<&ProfileName>,
        session: &Session,
        cx: &mut Context<Self>,
    ) -> Self {
        let form = cx.new(|cx| {
            let mut form = SignInForm::new(cx);
            form.prefill(
                profile.map(ProfileName::as_str),
                session.server.as_deref(),
                session.email.as_deref(),
                cx,
            );
            form
        });
        cx.subscribe(&form, |page, _, _: &SignInSubmitted, cx| page.submit(cx))
            .detach();
        Self {
            backend,
            kept: Kept {
                profile: profile.filter(|name| !name.is_default()).cloned(),
                server: session.server.clone(),
            },
            form,
            wants_focus: true,
        }
    }

    /// Whether a `sign-in` is on its way.
    #[must_use]
    pub fn is_busy(&self, cx: &App) -> bool {
        self.form.read(cx).is_busy()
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
        let form = self.form.read(cx);
        let typed = filled(form.profile(cx)).map(|name| ProfileName::new(&name));
        // No name is `default`, and so is its name typed.
        let Ok(profile) = typed
            .transpose()
            .map(|name| name.filter(|name| !name.is_default()))
        else {
            return self.refuse(NOT_A_PROFILE_NAME.into(), cx);
        };
        let Ok(ca_file) = filled(form.ca_file(cx))
            .map(|path| ca_file_path(Path::new(&path)))
            .transpose()
        else {
            return self.refuse(ca_file_invalid(), cx);
        };
        // A request that names a server sets the CA file to exactly what it says, and one that
        // names none keeps the stored one (`cli-surface.md` section 3.1, "Reuse"). So the server
        // the agent keeps for this profile is named only when it was changed.
        let reuses = profile == self.kept.profile;
        let fields = SignInFields {
            server: filled(form.server(cx))
                .filter(|server| !reuses || Some(server) != self.kept.server.as_ref()),
            email: filled(form.email(cx)),
            ca_file,
        };
        let password = secret(form.password(cx));
        let code = form.code(cx).filter(|code| !code.is_empty()).map(secret);
        self.form.update(cx, |form, cx| {
            form.set_error(None, cx);
            form.set_busy(true, cx);
        });
        let backend = self.backend.clone();
        let asked = profile.clone();
        let request = cx.background_spawn(async move {
            backend.sign_in(asked.as_ref(), &fields, &password, code.as_ref())
        });
        cx.spawn(async move |page, cx| {
            let answer = request.await;
            page.update(cx, |page, cx| page.answered(profile, answer, cx))
        })
        .detach_and_log_err(cx);
    }

    fn refuse(&self, why: SharedString, cx: &mut Context<Self>) {
        self.form
            .update(cx, |form, cx| form.set_error(Some(why), cx));
    }

    fn answered(
        &mut self,
        profile: Option<ProfileName>,
        answer: Result<SignIn, Failure>,
        cx: &mut Context<Self>,
    ) {
        self.form.update(cx, |form, cx| {
            form.set_busy(false, cx);
            match &answer {
                Ok(SignIn::CodeRequired) => form.ask_code(cx),
                Ok(SignIn::Done { .. }) => form.clear_secrets(cx),
                Err(failure) => {
                    match failure {
                        Failure::Refused {
                            code: ErrorCode::WrongPassword | ErrorCode::AlreadyLoggedIn,
                            ..
                        } => form.clear_secrets(cx),
                        Failure::Refused {
                            code: ErrorCode::WrongTotpCode,
                            ..
                        } => form.clear_code(cx),
                        _ => {}
                    }
                    form.set_error(Some(failure.message()), cx);
                }
            }
        });
        match answer {
            // The field of the code has just appeared: the next thing typed goes into it.
            Ok(SignIn::CodeRequired) => {
                self.wants_focus = true;
                cx.notify();
            }
            Ok(SignIn::Done { sync }) => {
                let warning = match sync {
                    Ok(_) => None,
                    Err(failure) => Some(
                        format!(
                            "Logged in, but the first sync failed. {}",
                            failure.message()
                        )
                        .into(),
                    ),
                };
                cx.emit(SignedIn {
                    profile,
                    warning,
                    by: By::ThisPage,
                });
            }
            // Another client logged this profile in: it is the one to show, locked or not.
            Err(Failure::Refused {
                code: ErrorCode::AlreadyLoggedIn,
                ..
            }) => cx.emit(SignedIn {
                profile,
                warning: None,
                by: By::AnotherClient,
            }),
            Err(Failure::NotRunning) => cx.emit(SessionChanged),
            Err(_) => {}
        }
    }
}

fn ca_file_invalid() -> SharedString {
    Failure::detailed(ErrorCode::Usage, Detail::CaFileInvalid).message()
}

impl Render for SignInPage {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        if std::mem::take(&mut self.wants_focus) {
            let field = self.form.focus_handle(cx);
            window.focus(&field, cx);
        }
        self.form.clone()
    }
}
