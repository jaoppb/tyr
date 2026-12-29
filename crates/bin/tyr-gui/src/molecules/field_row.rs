//! One field of an item as it is read: its name, its value and an action beside it.

use gpui::{App, IntoElement, ParentElement, RenderOnce, SharedString, Styled, Window, div};

use crate::atoms::{Button, Label};

/// What a concealed value shows. Its length is fixed, so it says nothing of the value's.
const CONCEALED: &str = "••••••••";

/// A named value, with an optional button at its right.
#[derive(IntoElement)]
pub struct FieldRow {
    label: SharedString,
    value: SharedString,
    concealed: bool,
    action: Option<Button>,
}

impl FieldRow {
    /// A named value.
    #[must_use]
    pub fn new(label: impl Into<SharedString>, value: impl Into<SharedString>) -> Self {
        Self {
            label: label.into(),
            value: value.into(),
            concealed: false,
            action: None,
        }
    }

    /// A concealed row draws a fixed mask and not its value.
    #[must_use]
    pub const fn concealed(mut self, concealed: bool) -> Self {
        self.concealed = concealed;
        self
    }

    /// Sets the button at the right of the value.
    #[must_use]
    pub fn action(mut self, button: Button) -> Self {
        self.action = Some(button);
        self
    }
}

impl RenderOnce for FieldRow {
    fn render(self, _window: &mut Window, _cx: &mut App) -> impl IntoElement {
        let value = if self.concealed {
            SharedString::new_static(CONCEALED)
        } else {
            self.value
        };
        div()
            .w_full()
            .flex()
            .items_center()
            .gap_2()
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .flex()
                    .flex_col()
                    .child(Label::new(self.label).muted())
                    .child(Label::new(value)),
            )
            .children(self.action)
    }
}
