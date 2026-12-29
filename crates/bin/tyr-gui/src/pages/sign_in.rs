//! The page that logs an account in: the form, and the `sign-in` it sends.

use std::sync::Arc;

use gpui::{
    AppContext, Context, Entity, EventEmitter, Focusable, IntoElement, Render, SharedString,
    TaskExt, Window,
};

use crate::backend::{Backend, ErrorCode, Failure, Session, SignIn, SignInFields, is_profile_name};
use crate::organisms::{SignInForm, SignInSubmitted};
use crate::pages::{filled, secret};

/// The profile is logged in: by this page, or already before it asked.
#[derive(Clone, Debug)]
pub struct SignedIn {
    /// The profile the account is logged in under, `None` being `default`.
    pub profile: Option<String>,
    /// What to tell the person when the first sync failed: the log-in is kept all the same.
    pub warning: Option<SharedString>,
}

/// The log-in page. It sends one `sign-in` at a time, and a second one with the code when the
/// server asks for it; the master password stays in its field between the two.
pub struct SignInPage {
    backend: Arc<dyn Backend>,
    /// The profile the form was filled for, and the server the agent keeps for it.
    kept: (Option<String>, Option<String>),
    form: Entity<SignInForm>,
    wants_focus: bool,
}

/// What a name that is no profile name is answered with. Nothing is sent.
const NOT_A_PROFILE_NAME: &str = "A profile name is 1 to 32 characters of a-z, 0-9, - and _, \
     starting with a letter or a digit.";

/// The profile a name selects: no name is `default`.
fn selected(profile: Option<&str>) -> Option<&str> {
    profile.filter(|name| *name != "default")
}

impl EventEmitter<SignedIn> for SignInPage {}

impl SignInPage {
    /// A page for `profile`, with the server and the email the agent keeps from the last log-in.
    #[must_use]
    pub fn new(
        backend: Arc<dyn Backend>,
        profile: Option<&str>,
        session: &Session,
        cx: &mut Context<Self>,
    ) -> Self {
        let form = cx.new(|cx| {
            let mut form = SignInForm::new(cx);
            form.prefill(
                profile,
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
            kept: (profile.map(str::to_owned), session.server.clone()),
            form,
            wants_focus: true,
        }
    }

    fn submit(&self, cx: &mut Context<Self>) {
        let form = self.form.read(cx);
        let profile = filled(form.profile(cx));
        if profile
            .as_deref()
            .is_some_and(|name| !is_profile_name(name))
        {
            return self.refuse(NOT_A_PROFILE_NAME.into(), cx);
        }
        // The path crosses as text and absolute: the agent reads the file from its own directory.
        let ca_file = match filled(form.ca_file(cx)).map(std::path::absolute) {
            None => None,
            Some(Ok(path)) => match path.into_os_string().into_string() {
                Ok(path) => Some(path),
                Err(_) => return self.refuse(ca_file_invalid(), cx),
            },
            Some(Err(_)) => return self.refuse(ca_file_invalid(), cx),
        };
        // A request that names a server sets the CA file to exactly what it says, and one that
        // names none keeps the stored one (`cli-surface.md` section 3.1, "Reuse"). So the server
        // the agent keeps for this profile is named only when it was changed.
        let (kept_for, kept_server) = &self.kept;
        let reuses = selected(profile.as_deref()) == selected(kept_for.as_deref());
        let fields = SignInFields {
            server: filled(form.server(cx))
                .filter(|server| !reuses || Some(server) != kept_server.as_ref()),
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
            backend.sign_in(asked.as_deref(), &fields, &password, code.as_ref())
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
        profile: Option<String>,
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
                cx.emit(SignedIn { profile, warning });
            }
            // Another client logged this profile in: it is the one to show, locked or not.
            Err(Failure::Refused {
                code: ErrorCode::AlreadyLoggedIn,
                ..
            }) => cx.emit(SignedIn {
                profile,
                warning: None,
            }),
            Err(_) => {}
        }
    }
}

fn ca_file_invalid() -> SharedString {
    Failure::Refused {
        code: ErrorCode::Usage,
        detail: Some("ca_file_invalid".to_owned()),
    }
    .message()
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
