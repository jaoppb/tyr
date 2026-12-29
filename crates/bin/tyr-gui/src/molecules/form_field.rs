//! A field of a form: its label, the field, the buttons beside it and the error under it.

use gpui::{
    App, Entity, IntoElement, ParentElement, RenderOnce, SharedString, Styled, Window, div,
    prelude::FluentBuilder,
};

use crate::atoms::{Button, Label, TextInput};

/// A labelled text field, with optional buttons at its right and an optional error message.
#[derive(IntoElement)]
pub struct FormField {
    label: SharedString,
    input: Entity<TextInput>,
    actions: Vec<Button>,
    error: Option<SharedString>,
}

impl FormField {
    /// A field with its label.
    #[must_use]
    pub fn new(label: impl Into<SharedString>, input: Entity<TextInput>) -> Self {
        Self {
            label: label.into(),
            input,
            actions: Vec::new(),
            error: None,
        }
    }

    /// Adds a button at the right of the field.
    #[must_use]
    pub fn action(mut self, button: Button) -> Self {
        self.actions.push(button);
        self
    }

    /// Sets the message shown under the field, if any.
    #[must_use]
    pub fn error(mut self, message: Option<SharedString>) -> Self {
        self.error = message;
        self
    }
}

impl RenderOnce for FormField {
    fn render(self, _window: &mut Window, _cx: &mut App) -> impl IntoElement {
        div()
            .w_full()
            .flex()
            .flex_col()
            .gap_1()
            .child(Label::new(self.label).muted())
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap_2()
                    .child(div().flex_1().min_w_0().child(self.input))
                    .children(self.actions),
            )
            .when_some(self.error, |field, message| {
                field.child(Label::new(message).danger().wrapped())
            })
    }
}
