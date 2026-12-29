//! A button: a label, an icon or both, that runs one action.

use std::rc::Rc;

use gpui::{
    App, ClickEvent, ElementId, FocusHandle, InteractiveElement, IntoElement, ParentElement,
    RenderOnce, Role, SharedString, StatefulInteractiveElement, Styled, Window, div,
    prelude::FluentBuilder, px,
};

use crate::Handler;
use crate::atoms::{Icon, IconName};
use crate::theme;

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
    icon: Option<IconName>,
    icon_only: bool,
    variant: ButtonVariant,
    disabled: bool,
    focus: Option<FocusHandle>,
    on_click: Option<Handler<ClickEvent>>,
}

impl Button {
    /// A secondary button. `id` must be unique among its siblings.
    #[must_use]
    pub fn new(id: impl Into<ElementId>, label: impl Into<SharedString>) -> Self {
        Self {
            id: id.into(),
            label: label.into(),
            icon: None,
            icon_only: false,
            variant: ButtonVariant::default(),
            disabled: false,
            focus: None,
            on_click: None,
        }
    }

    /// A secondary button that draws `icon` alone. `label` is not drawn: it is the name of the
    /// button for a screen reader.
    #[must_use]
    pub fn icon_only(
        id: impl Into<ElementId>,
        icon: IconName,
        label: impl Into<SharedString>,
    ) -> Self {
        let mut button = Self::new(id, label).icon(icon);
        button.icon_only = true;
        button
    }

    /// Draws an icon before the label.
    #[must_use]
    pub const fn icon(mut self, icon: IconName) -> Self {
        self.icon = Some(icon);
        self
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
        self.on_click = Some(Rc::new(action));
        self
    }

    /// Sets the action to one that is already held, or to none.
    #[must_use]
    pub fn wired(mut self, action: Option<Handler<ClickEvent>>) -> Self {
        self.on_click = action;
        self
    }

    /// Makes `handle` the focus of the button, for whoever has to put the focus on it.
    #[must_use]
    pub fn focus(mut self, handle: FocusHandle) -> Self {
        self.focus = Some(handle);
        self
    }
}

impl RenderOnce for Button {
    fn render(self, _window: &mut Window, _cx: &mut App) -> impl IntoElement {
        let (fill, hover, border, text) = match self.variant {
            ButtonVariant::Primary => (
                theme::ACCENT,
                theme::ACCENT_HOVER,
                theme::ACCENT,
                theme::ON_FILL,
            ),
            ButtonVariant::Secondary => (
                theme::SURFACE,
                theme::SURFACE_HOVER,
                theme::BORDER,
                theme::TEXT,
            ),
            ButtonVariant::Danger => (
                theme::DANGER,
                theme::DANGER_HOVER,
                theme::DANGER,
                theme::ON_FILL,
            ),
        };
        div()
            .id(self.id)
            .role(Role::Button)
            .h(px(theme::CONTROL_HEIGHT))
            .flex()
            .flex_none()
            .items_center()
            .justify_center()
            .gap_2()
            .rounded_md()
            .border_1()
            .border_color(border)
            .bg(fill)
            .text_sm()
            .text_color(text)
            .children(self.icon.map(Icon::new))
            .map(|button| {
                if self.icon_only {
                    button.w(px(theme::CONTROL_HEIGHT)).aria_label(self.label)
                } else {
                    button.px_3().child(self.label)
                }
            })
            .map(|button| {
                if self.disabled {
                    return button.opacity(0.5);
                }
                button
                    .tab_index(0)
                    .cursor_pointer()
                    .hover(|style| style.bg(hover))
                    .focus_visible(|style| style.border_color(theme::FOCUS))
                    // The tab stop of an element that tracks a handle is the one of the handle.
                    .when_some(self.focus, |button, handle| {
                        button.track_focus(&handle.tab_stop(true))
                    })
                    .when_some(self.on_click, |button, action| {
                        button.on_click(move |event, window, cx| action(event, window, cx))
                    })
            })
    }
}
