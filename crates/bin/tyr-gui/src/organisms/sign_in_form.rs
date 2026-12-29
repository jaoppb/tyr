//! The form that signs an account in: the profile it is kept under, the server and its CA file,
//! the email, the master password and, when the server asks for it, the code of the second factor
//! (`ipc-contract.md` sections 6.1 and 6.7).

use gpui::{
    App, AppContext, Context, Entity, EventEmitter, FocusHandle, Focusable, IntoElement,
    ParentElement, Render, SharedString, Styled, Window, div, prelude::FluentBuilder, px,
};
use zeroize::Zeroizing;

use crate::atoms::{Button, ButtonVariant, Label, TextInput, TextInputEvent};
use crate::molecules::FormField;

/// The width of the form, in pixels.
const WIDTH: f32 = 320.0;

/// The person asked to sign in: `Log in` was clicked, or Enter pressed in a field.
#[derive(Clone, Copy, Debug)]
pub struct SignInSubmitted;

/// The sign-in form. It checks nothing and signs nobody in: it holds what was typed and reports
/// [`SignInSubmitted`].
pub struct SignInForm {
    profile: Entity<TextInput>,
    server: Entity<TextInput>,
    ca_file: Entity<TextInput>,
    email: Entity<TextInput>,
    password: Entity<TextInput>,
    code: Entity<TextInput>,
    code_asked: bool,
    error: Option<SharedString>,
    busy: bool,
}

impl EventEmitter<SignInSubmitted> for SignInForm {}

impl SignInForm {
    /// An empty form.
    #[must_use]
    pub fn new(cx: &mut Context<Self>) -> Self {
        let profile = cx.new(|cx| TextInput::new(cx).placeholder("default"));
        let server = cx.new(|cx| TextInput::new(cx).placeholder("https://vault.example.test"));
        let ca_file = cx.new(|cx| TextInput::new(cx).placeholder("/path/to/ca.pem"));
        let email = cx.new(|cx| TextInput::new(cx).placeholder("user@example.test"));
        let password = cx.new(|cx| TextInput::new(cx).concealed());
        let code = cx.new(|cx| TextInput::new(cx).sensitive().placeholder("123456"));
        for input in [&profile, &server, &ca_file, &email, &password, &code] {
            cx.subscribe(input, |form, _, event, cx| {
                if *event == TextInputEvent::Submitted && !form.busy {
                    cx.emit(SignInSubmitted);
                }
            })
            .detach();
        }
        Self {
            profile,
            server,
            ca_file,
            email,
            password,
            code,
            code_asked: false,
            error: None,
            busy: false,
        }
    }

    /// Fills the profile, the server and the email with what is already known of the account.
    pub fn prefill(
        &mut self,
        profile: Option<&str>,
        server: Option<&str>,
        email: Option<&str>,
        cx: &mut Context<Self>,
    ) {
        for (input, text) in [
            (&self.profile, profile),
            (&self.server, server),
            (&self.email, email),
        ] {
            if let Some(text) = text {
                input.update(cx, |input, cx| input.set_text(text, cx));
            }
        }
    }

    /// The name of the profile as typed. An empty one stands for the profile `default`.
    #[must_use]
    pub fn profile(&self, cx: &App) -> String {
        self.profile.read(cx).text().to_owned()
    }

    /// The path of the CA file as typed. An empty one means the bundled roots alone.
    #[must_use]
    pub fn ca_file(&self, cx: &App) -> String {
        self.ca_file.read(cx).text().to_owned()
    }

    /// The server as typed.
    #[must_use]
    pub fn server(&self, cx: &App) -> String {
        self.server.read(cx).text().to_owned()
    }

    /// The email as typed.
    #[must_use]
    pub fn email(&self, cx: &App) -> String {
        self.email.read(cx).text().to_owned()
    }

    /// A copy of the master password, wiped when it is dropped.
    #[must_use]
    pub fn password(&self, cx: &App) -> Zeroizing<String> {
        Zeroizing::new(self.password.read(cx).text().to_owned())
    }

    /// The code of the second factor as typed, once [`Self::ask_code`] showed its field.
    #[must_use]
    pub fn code(&self, cx: &App) -> Option<Zeroizing<String>> {
        self.code_asked
            .then(|| Zeroizing::new(self.code.read(cx).text().to_owned()))
    }

    /// Shows the field of the second factor, after the server asked for a code.
    pub fn ask_code(&mut self, cx: &mut Context<Self>) {
        self.code_asked = true;
        cx.notify();
    }

    /// Sets the message under the form, or removes it.
    pub fn set_error(&mut self, message: Option<SharedString>, cx: &mut Context<Self>) {
        self.error = message;
        cx.notify();
    }

    /// What the form tells of the last attempt.
    #[must_use]
    pub const fn error(&self) -> Option<&SharedString> {
        self.error.as_ref()
    }

    /// Whether the form is busy.
    #[must_use]
    pub const fn is_busy(&self) -> bool {
        self.busy
    }

    /// While busy, the form reports no [`SignInSubmitted`] and its button is disabled.
    pub fn set_busy(&mut self, busy: bool, cx: &mut Context<Self>) {
        self.busy = busy;
        cx.notify();
    }

    /// Wipes the code from its field, and leaves the master password.
    pub fn clear_code(&mut self, cx: &mut Context<Self>) {
        self.code.update(cx, TextInput::clear);
    }

    /// Wipes the master password and the code from their fields.
    pub fn clear_secrets(&mut self, cx: &mut Context<Self>) {
        self.password.update(cx, TextInput::clear);
        self.code.update(cx, TextInput::clear);
    }
}

/// The field to type in next: the code once it is asked for, else the first of the server, the
/// email and the master password that is empty.
impl Focusable for SignInForm {
    fn focus_handle(&self, cx: &App) -> FocusHandle {
        let next = if self.code_asked {
            &self.code
        } else {
            [&self.server, &self.email]
                .into_iter()
                .find(|input| input.read(cx).is_empty())
                .map_or(&self.password, |input| input)
        };
        next.focus_handle(cx)
    }
}

impl Render for SignInForm {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        div()
            .w(px(WIDTH))
            .flex()
            .flex_col()
            .gap_3()
            .child(Label::new("Log in").heading())
            .child(FormField::new("Profile", self.profile.clone()))
            .child(FormField::new("Server", self.server.clone()))
            .child(FormField::new(
                "CA certificate file (optional)",
                self.ca_file.clone(),
            ))
            .child(FormField::new("Email", self.email.clone()))
            .child(FormField::new("Master password", self.password.clone()))
            .when(self.code_asked, |form| {
                form.child(FormField::new("Verification code", self.code.clone()))
            })
            .when_some(self.error.clone(), |form, message| {
                form.child(Label::new(message).danger().wrapped())
            })
            .child(
                Button::new("log-in", "Log in")
                    .variant(ButtonVariant::Primary)
                    .disabled(self.busy)
                    .on_click(cx.listener(|_, _, _, cx| cx.emit(SignInSubmitted))),
            )
    }
}

#[cfg(test)]
mod tests {
    use gpui::{Entity, TestAppContext, VisualTestContext};

    use super::*;

    fn form_with_focus_in_the_password(
        cx: &mut TestAppContext,
    ) -> (Entity<SignInForm>, &mut VisualTestContext) {
        cx.update(crate::init);
        let (form, cx) = cx.add_window_view(|_, cx| SignInForm::new(cx));
        form.update_in(cx, |form, window, cx| {
            window.focus(&form.password.focus_handle(cx), cx);
        });
        (form, cx)
    }

    #[gpui::test]
    fn enter_in_a_field_submits_the_form_with_what_was_typed(cx: &mut TestAppContext) {
        let (form, cx) = form_with_focus_in_the_password(cx);
        let mut submitted = cx.events(&form);
        cx.simulate_input("example-password");
        cx.simulate_keystrokes("enter");
        assert!(submitted.try_recv().is_ok());
        let password = form.read_with(cx, SignInForm::password);
        assert_eq!(password.as_str(), "example-password");
    }

    #[gpui::test]
    fn a_busy_form_submits_nothing_so_one_sign_in_runs_at_a_time(cx: &mut TestAppContext) {
        let (form, cx) = form_with_focus_in_the_password(cx);
        form.update(cx, |form, cx| form.set_busy(true, cx));
        let mut submitted = cx.events(&form);
        cx.simulate_keystrokes("enter");
        assert!(submitted.try_recv().is_err());
    }

    #[gpui::test]
    fn the_code_is_reported_only_after_the_server_asked_for_one(cx: &mut TestAppContext) {
        let (form, cx) = form_with_focus_in_the_password(cx);
        assert!(form.read_with(cx, SignInForm::code).is_none());
        form.update(cx, SignInForm::ask_code);
        let code = form.read_with(cx, SignInForm::code);
        assert_eq!(code.as_deref().map(String::as_str), Some(""));
    }

    #[gpui::test]
    fn the_code_of_a_second_factor_is_read_back_by_no_input_method(cx: &mut TestAppContext) {
        use gpui::EntityInputHandler;

        let (form, cx) = form_with_focus_in_the_password(cx);
        let code = form.read_with(cx, |form, _| form.code.clone());
        let read = code.update_in(cx, |code, window, cx| {
            code.set_text("123456", cx);
            code.text_for_range(0..6, &mut None, window, cx)
        });
        assert_eq!(read, None);
    }

    #[gpui::test]
    fn clearing_the_secrets_leaves_the_server_and_the_email(cx: &mut TestAppContext) {
        let (form, cx) = form_with_focus_in_the_password(cx);
        cx.simulate_input("example-password");
        form.update(cx, |form, cx| {
            form.email
                .update(cx, |email, cx| email.set_text("user@example.test", cx));
            form.clear_secrets(cx);
        });
        form.read_with(cx, |form, cx| {
            assert_eq!(form.password(cx).as_str(), "");
            assert_eq!(form.email(cx), "user@example.test");
        });
    }
}
