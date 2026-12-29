//! The search field of a list: its icon, a text field and a button that empties it.

use gpui::{
    App, ElementId, Entity, IntoElement, ParentElement, RenderOnce, Styled, Window, div,
    prelude::FluentBuilder,
};

use crate::atoms::{Button, Icon, IconName, TextInput};

/// A text field with a button that clears it while it holds text.
///
/// The button follows the text only when the owner renders again, so the owner renders on
/// [`crate::atoms::TextInputEvent::Changed`], which it listens to anyway to filter its list.
#[derive(IntoElement)]
pub struct SearchField {
    id: ElementId,
    input: Entity<TextInput>,
}

impl SearchField {
    /// A search field. `id` must be unique among its siblings.
    #[must_use]
    pub fn new(id: impl Into<ElementId>, input: Entity<TextInput>) -> Self {
        Self {
            id: id.into(),
            input,
        }
    }
}

impl RenderOnce for SearchField {
    fn render(self, _window: &mut Window, cx: &mut App) -> impl IntoElement {
        let empty = self.input.read(cx).is_empty();
        let input = self.input.clone();
        div()
            .w_full()
            .flex()
            .items_center()
            .gap_2()
            .child(Icon::new(IconName::Search).muted())
            .child(div().flex_1().min_w_0().child(self.input))
            .when(!empty, |field| {
                field.child(
                    Button::icon_only(self.id, IconName::X, "Clear the search").on_click(
                        move |_, _, cx| {
                            input.update(cx, TextInput::clear);
                        },
                    ),
                )
            })
    }
}
