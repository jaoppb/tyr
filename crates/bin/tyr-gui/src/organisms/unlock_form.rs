//! The form that unlocks a locked account: who it is, and the master password.

use gpui::{
    App, AppContext, Context, Entity, EventEmitter, FocusHandle, Focusable, IntoElement,
    ParentElement, Render, SharedString, Styled, Window, div, px,
};
use zeroize::Zeroizing;

use crate::atoms::{Button, ButtonVariant, Label, TextInput, TextInputEvent};
use crate::molecules::FormField;

/// The width of the form, in pixels.
const WIDTH: f32 = 320.0;

/// The person asked to unlock: `Unlock` was clicked, or Enter pressed in the field.
#[derive(Clone, Copy, Debug)]
pub struct UnlockSubmitted;

/// The unlock form. It checks nothing and unlocks nothing: it holds what was typed and reports
/// [`UnlockSubmitted`].
pub struct UnlockForm {
    account: SharedString,
    password: Entity<TextInput>,
    error: Option<SharedString>,
    busy: bool,
}

impl EventEmitter<UnlockSubmitted> for UnlockForm {}

impl UnlockForm {
    /// An empty form for the account named `account`, which is shown over the field.
    #[must_use]
    pub fn new(account: impl Into<SharedString>, cx: &mut Context<Self>) -> Self {
        let password = cx.new(|cx| TextInput::new(cx).concealed());
        cx.subscribe(&password, |form: &mut Self, _, event, cx| {
            if *event == TextInputEvent::Submitted && !form.busy {
                cx.emit(UnlockSubmitted);
            }
        })
        .detach();
        Self {
            account: account.into(),
            password,
            error: None,
            busy: false,
        }
    }

    /// A copy of the master password, wiped when it is dropped.
    #[must_use]
    pub fn password(&self, cx: &App) -> Zeroizing<String> {
        Zeroizing::new(self.password.read(cx).text().to_owned())
    }

    /// Sets the message under the field, or removes it.
    pub fn set_error(&mut self, message: Option<SharedString>, cx: &mut Context<Self>) {
        self.error = message;
        cx.notify();
    }

    /// What the form tells of the last attempt.
    #[must_use]
    pub const fn error(&self) -> Option<&SharedString> {
        self.error.as_ref()
    }

    /// While busy, the form reports no [`UnlockSubmitted`] and its button is disabled.
    pub fn set_busy(&mut self, busy: bool, cx: &mut Context<Self>) {
        self.busy = busy;
        cx.notify();
    }

    /// Wipes the master password from its field.
    pub fn clear_secrets(&mut self, cx: &mut Context<Self>) {
        self.password.update(cx, TextInput::clear);
    }
}

impl Focusable for UnlockForm {
    fn focus_handle(&self, cx: &App) -> FocusHandle {
        self.password.focus_handle(cx)
    }
}

impl Render for UnlockForm {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        div()
            .w(px(WIDTH))
            .flex()
            .flex_col()
            .gap_3()
            .child(Label::new("Unlock").heading())
            .child(Label::new(self.account.clone()).muted())
            .child(
                FormField::new("Master password", self.password.clone()).error(self.error.clone()),
            )
            .child(
                Button::new("unlock", "Unlock")
                    .variant(ButtonVariant::Primary)
                    .disabled(self.busy)
                    .on_click(cx.listener(|_, _, _, cx| cx.emit(UnlockSubmitted))),
            )
    }
}
