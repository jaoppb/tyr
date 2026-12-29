//! A button: a label that runs one action.

use gpui::{
    App, ClickEvent, ElementId, InteractiveElement, IntoElement, ParentElement, RenderOnce, Role,
    SharedString, StatefulInteractiveElement, Styled, Window, div, prelude::FluentBuilder, px, rgb,
};

use crate::theme;

type OnClick = Box<dyn Fn(&ClickEvent, &mut Window, &mut App)>;

/// What a button looks like, by the weight of its action.
#[derive(Clone, Copy, PartialEq, Eq, Default)]
pub enum ButtonVariant {
    /// The main action of a region.
    Primary,
    /// Any other action.
    #[default]
    Secondary,
    /// An action that destroys something.
    Danger,
}

/// A button. It takes the focus with Tab and runs its action on a click, Enter or Space.
#[derive(IntoElement)]
pub struct Button {
    id: ElementId,
    label: SharedString,
    variant: ButtonVariant,
    disabled: bool,
    on_click: Option<OnClick>,
}

impl Button {
    /// A secondary button. `id` must be unique among its siblings.
    #[must_use]
    pub fn new(id: impl Into<ElementId>, label: impl Into<SharedString>) -> Self {
        Self {
            id: id.into(),
            label: label.into(),
            variant: ButtonVariant::default(),
            disabled: false,
            on_click: None,
        }
    }

    /// Sets the look.
    #[must_use]
    pub const fn variant(mut self, variant: ButtonVariant) -> Self {
        self.variant = variant;
        self
    }

    /// A disabled button is dimmed, takes no focus and runs nothing.
    #[must_use]
    pub const fn disabled(mut self, disabled: bool) -> Self {
        self.disabled = disabled;
        self
    }

    /// Sets the action.
    #[must_use]
    pub fn on_click(
        mut self,
        action: impl Fn(&ClickEvent, &mut Window, &mut App) + 'static,
    ) -> Self {
        self.on_click = Some(Box::new(action));
        self
    }
}

impl RenderOnce for Button {
    fn render(self, _window: &mut Window, _cx: &mut App) -> impl IntoElement {
        let (fill, hover, border) = match self.variant {
            ButtonVariant::Primary => (theme::ACCENT, theme::ACCENT_HOVER, theme::ACCENT),
            ButtonVariant::Secondary => (theme::SURFACE, theme::SURFACE_HOVER, theme::BORDER),
            ButtonVariant::Danger => (theme::DANGER, theme::DANGER_HOVER, theme::DANGER),
        };
        div()
            .id(self.id)
            .role(Role::Button)
            .h(px(theme::CONTROL_HEIGHT))
            .px_3()
            .flex()
            .flex_none()
            .items_center()
            .justify_center()
            .rounded_md()
            .border_1()
            .border_color(rgb(border))
            .bg(rgb(fill))
            .text_sm()
            .text_color(rgb(theme::TEXT))
            .child(self.label)
            .map(|button| {
                if self.disabled {
                    return button.opacity(0.5);
                }
                button
                    .tab_index(0)
                    .cursor_pointer()
                    .hover(|style| style.bg(rgb(hover)))
                    .focus_visible(|style| style.border_color(rgb(theme::FOCUS)))
                    .when_some(self.on_click, |button, action| button.on_click(action))
            })
    }
}
