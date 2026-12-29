//! A question before an action that cannot be taken back lightly: what is about to happen, and
//! the two answers.

use gpui::{
    App, ClickEvent, IntoElement, ParentElement, RenderOnce, SharedString, Styled, Window, div, px,
    rgb,
};

use crate::atoms::{Button, ButtonVariant, Label};
use crate::theme;

type OnClick = Box<dyn Fn(&ClickEvent, &mut Window, &mut App)>;

/// The width of the panel, in pixels.
const WIDTH: f32 = 320.0;

/// A panel that asks for a confirmation. It keeps no state and does nothing: the buttons report
/// the answer. `Cancel` comes first, so Tab reaches it before the action.
#[derive(IntoElement)]
pub struct Confirm {
    title: SharedString,
    message: SharedString,
    action: SharedString,
    danger: bool,
    on_accept: Option<OnClick>,
    on_cancel: Option<OnClick>,
}

impl Confirm {
    /// A question with its explanation; `confirm` is the label of the button that goes ahead.
    #[must_use]
    pub fn new(
        title: impl Into<SharedString>,
        message: impl Into<SharedString>,
        confirm: impl Into<SharedString>,
    ) -> Self {
        Self {
            title: title.into(),
            message: message.into(),
            action: confirm.into(),
            danger: false,
            on_accept: None,
            on_cancel: None,
        }
    }

    /// Marks the action as one that destroys something.
    #[must_use]
    pub const fn danger(mut self) -> Self {
        self.danger = true;
        self
    }

    /// Sets what the button that goes ahead runs.
    #[must_use]
    pub fn on_confirm(
        mut self,
        action: impl Fn(&ClickEvent, &mut Window, &mut App) + 'static,
    ) -> Self {
        self.on_accept = Some(Box::new(action));
        self
    }

    /// Sets what `Cancel` runs.
    #[must_use]
    pub fn on_cancel(
        mut self,
        action: impl Fn(&ClickEvent, &mut Window, &mut App) + 'static,
    ) -> Self {
        self.on_cancel = Some(Box::new(action));
        self
    }
}

fn wired(button: Button, action: Option<OnClick>) -> Button {
    match action {
        Some(action) => button.on_click(action),
        None => button,
    }
}

impl RenderOnce for Confirm {
    fn render(self, _window: &mut Window, _cx: &mut App) -> impl IntoElement {
        let variant = if self.danger {
            ButtonVariant::Danger
        } else {
            ButtonVariant::Primary
        };
        div()
            .w(px(WIDTH))
            .flex()
            .flex_none()
            .flex_col()
            .gap_3()
            .p_4()
            .rounded_md()
            .border_1()
            .border_color(rgb(theme::BORDER))
            .bg(rgb(theme::SURFACE))
            .child(Label::new(self.title).heading())
            .child(
                div()
                    .text_sm()
                    .text_color(rgb(theme::TEXT))
                    .child(self.message),
            )
            .child(
                div()
                    .flex()
                    .justify_end()
                    .gap_2()
                    .child(wired(Button::new("cancel", "Cancel"), self.on_cancel))
                    .child(wired(
                        Button::new("confirm", self.action).variant(variant),
                        self.on_accept,
                    )),
            )
    }
}
