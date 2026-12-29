//! A question before an action that cannot be taken back lightly: what is about to happen, and
//! the two answers.

use std::rc::Rc;

use gpui::{
    App, ClickEvent, FocusHandle, InteractiveElement, IntoElement, ParentElement, RenderOnce,
    SharedString, Styled, Window, div, prelude::FluentBuilder, px,
};

use crate::atoms::{Button, ButtonVariant, Label};
use crate::{Dismiss, Handler, theme};

/// The width of the panel, in pixels.
const WIDTH: f32 = 320.0;

/// A panel that asks for a confirmation. It keeps no state and does nothing: the buttons report
/// the answer. `Cancel` comes first, so Tab reaches it before the action.
///
/// Escape cancels while the focus is in the panel. Whoever shows the panel puts the focus on
/// `Cancel`, through the handle given to [`Confirm::cancel_focus`]: a question that the keyboard
/// has to look for is answered by a key meant for something else.
#[derive(IntoElement)]
pub struct Confirm {
    title: SharedString,
    message: SharedString,
    action: SharedString,
    danger: bool,
    cancel_focus: Option<FocusHandle>,
    on_accept: Option<Handler<ClickEvent>>,
    on_cancel: Option<Handler<ClickEvent>>,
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
            cancel_focus: None,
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
        self.on_accept = Some(Rc::new(action));
        self
    }

    /// Sets what `Cancel` runs.
    #[must_use]
    pub fn on_cancel(
        mut self,
        action: impl Fn(&ClickEvent, &mut Window, &mut App) + 'static,
    ) -> Self {
        self.on_cancel = Some(Rc::new(action));
        self
    }

    /// Makes `handle` the focus of `Cancel`.
    #[must_use]
    pub fn cancel_focus(mut self, handle: FocusHandle) -> Self {
        self.cancel_focus = Some(handle);
        self
    }
}

impl RenderOnce for Confirm {
    fn render(self, _window: &mut Window, _cx: &mut App) -> impl IntoElement {
        let variant = if self.danger {
            ButtonVariant::Danger
        } else {
            ButtonVariant::Primary
        };
        let cancel = Button::new("cancel", "Cancel").wired(self.on_cancel.clone());
        div()
            .when_some(self.on_cancel, |panel, action| {
                panel.on_action(move |_: &Dismiss, window, cx| {
                    action(&ClickEvent::default(), window, cx);
                })
            })
            .w(px(WIDTH))
            .flex()
            .flex_none()
            .flex_col()
            .gap_3()
            .p_4()
            .rounded_md()
            .border_1()
            .border_color(theme::BORDER)
            .bg(theme::SURFACE)
            .child(Label::new(self.title).heading())
            .child(div().text_sm().text_color(theme::TEXT).child(self.message))
            .child(
                div()
                    .flex()
                    .justify_end()
                    .gap_2()
                    .child(match self.cancel_focus {
                        Some(handle) => cancel.focus(handle),
                        None => cancel,
                    })
                    .child(
                        Button::new("confirm", self.action)
                            .variant(variant)
                            .wired(self.on_accept),
                    ),
            )
    }
}
