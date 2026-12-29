//! The right column of the vault: one item, read.

use gpui::{
    App, ClickEvent, InteractiveElement, IntoElement, ParentElement, RenderOnce, SharedString,
    StatefulInteractiveElement, Styled, Window, div, prelude::FluentBuilder, rgb,
};

use crate::atoms::{Button, ButtonVariant, Divider, IconName, Label};
use crate::molecules::{FieldRow, TotpCode};
use crate::theme;

type OnClick = Box<dyn Fn(&ClickEvent, &mut Window, &mut App)>;

/// The one-time code of an item.
#[derive(Clone)]
pub struct TotpView {
    /// The current code.
    pub code: SharedString,
    /// The seconds it still holds.
    pub remaining_secs: u16,
    /// The seconds a code holds.
    pub period: u16,
}

/// What is known of the item shown.
#[derive(Clone, Default)]
pub struct ItemView {
    /// Its name.
    pub name: SharedString,
    /// Its username, if it has one.
    pub username: Option<SharedString>,
    /// Whether it has a password. The row is drawn for it even while the password is not known.
    pub has_password: bool,
    /// The password, once the person asked to see it.
    pub password: Option<SharedString>,
    /// Its one-time code, if it has one.
    pub totp: Option<TotpView>,
    /// Its addresses, in the stored order.
    pub uris: Vec<SharedString>,
    /// The name of its folder, if it is in one.
    pub folder: Option<SharedString>,
    /// Its notes, if it has any.
    pub notes: Option<SharedString>,
}

/// One item. It keeps no state and asks for nothing: the buttons report what the person wants.
#[derive(IntoElement)]
pub struct ItemDetail {
    item: ItemView,
    on_toggle_password: Option<OnClick>,
    on_edit: Option<OnClick>,
    on_delete: Option<OnClick>,
}

impl ItemDetail {
    /// The item, with buttons that run nothing yet.
    #[must_use]
    pub const fn new(item: ItemView) -> Self {
        Self {
            item,
            on_toggle_password: None,
            on_edit: None,
            on_delete: None,
        }
    }

    /// Sets what the eye beside the password runs: show it, or hide it again.
    #[must_use]
    pub fn on_toggle_password(
        mut self,
        action: impl Fn(&ClickEvent, &mut Window, &mut App) + 'static,
    ) -> Self {
        self.on_toggle_password = Some(Box::new(action));
        self
    }

    /// Sets what `Edit` runs.
    #[must_use]
    pub fn on_edit(
        mut self,
        action: impl Fn(&ClickEvent, &mut Window, &mut App) + 'static,
    ) -> Self {
        self.on_edit = Some(Box::new(action));
        self
    }

    /// Sets what `Delete` runs.
    #[must_use]
    pub fn on_delete(
        mut self,
        action: impl Fn(&ClickEvent, &mut Window, &mut App) + 'static,
    ) -> Self {
        self.on_delete = Some(Box::new(action));
        self
    }
}

fn wired(button: Button, action: Option<OnClick>) -> Button {
    match action {
        Some(action) => button.on_click(action),
        None => button,
    }
}

impl RenderOnce for ItemDetail {
    fn render(self, _window: &mut Window, _cx: &mut App) -> impl IntoElement {
        let item = self.item;
        let password = item.has_password.then(|| {
            let revealed = item.password.is_some();
            let toggle = if revealed {
                Button::icon_only("toggle-password", IconName::EyeOff, "Hide the password")
            } else {
                Button::icon_only("toggle-password", IconName::Eye, "Show the password")
            };
            item.password
                .map_or_else(
                    || FieldRow::new("Password", "").concealed(true),
                    |password| FieldRow::new("Password", password),
                )
                .action(wired(toggle, self.on_toggle_password))
        });
        div()
            .id("item-detail")
            .flex_1()
            .min_w_0()
            .h_full()
            .flex()
            .flex_col()
            .gap_3()
            .p_4()
            .overflow_y_scroll()
            .child(Label::new(item.name).heading())
            .when_some(item.username, |detail, username| {
                detail.child(FieldRow::new("Username", username))
            })
            .children(password)
            .when_some(item.totp, |detail, totp| {
                detail.child(TotpCode::new(totp.code, totp.remaining_secs, totp.period))
            })
            .children(
                item.uris
                    .into_iter()
                    .map(|uri| FieldRow::new("Website", uri)),
            )
            .when_some(item.folder, |detail, folder| {
                detail.child(FieldRow::new("Folder", folder))
            })
            .when_some(item.notes, |detail, notes| {
                detail.child(
                    div()
                        .flex()
                        .flex_col()
                        .child(Label::new("Notes").muted())
                        .child(div().text_sm().text_color(rgb(theme::TEXT)).child(notes)),
                )
            })
            .child(Divider)
            .child(
                div()
                    .flex()
                    .gap_2()
                    .child(wired(
                        Button::new("edit-item", "Edit").icon(IconName::Pencil),
                        self.on_edit,
                    ))
                    .child(wired(
                        Button::new("delete-item", "Delete")
                            .icon(IconName::Trash)
                            .variant(ButtonVariant::Danger),
                        self.on_delete,
                    )),
            )
    }
}
