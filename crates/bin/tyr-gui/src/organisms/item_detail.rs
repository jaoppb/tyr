//! The right column of the vault: one item, read.

use gpui::{
    App, ClickEvent, Entity, InteractiveElement, IntoElement, ParentElement, RenderOnce,
    SharedString, StatefulInteractiveElement, Styled, Window, div, prelude::FluentBuilder, rgb,
};

use crate::atoms::{Button, ButtonVariant, Divider, IconName, Label, TextInput};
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
    /// Whether it has a one-time code. The row is drawn for it even while no code is known.
    pub has_totp: bool,
    /// The one-time code, once the person asked for it.
    pub totp: Option<TotpView>,
    /// Its addresses, in the stored order.
    pub uris: Vec<SharedString>,
    /// The name of its folder, if it is in one.
    pub folder: Option<SharedString>,
    /// Its notes, if it has any.
    pub notes: Option<SharedString>,
}

/// The values of an item as shown texts, which can be selected and copied. Each stands for the
/// value of the same name of the [`ItemView`] it is drawn with.
#[derive(Clone, Default)]
pub struct Selectable {
    /// The username.
    pub username: Option<Entity<TextInput>>,
    /// The password, while it is shown.
    pub password: Option<Entity<TextInput>>,
    /// The addresses, in the order of the view.
    pub uris: Vec<Entity<TextInput>>,
    /// The name of the folder.
    pub folder: Option<Entity<TextInput>>,
}

/// One item. It keeps no state and asks for nothing: the buttons report what the person wants.
/// `Back`, the copy buttons, `Edit` and `Delete` are drawn only when they run something.
#[derive(IntoElement)]
pub struct ItemDetail {
    item: ItemView,
    selectable: Selectable,
    on_back: Option<OnClick>,
    on_copy_username: Option<OnClick>,
    on_copy_password: Option<OnClick>,
    on_toggle_password: Option<OnClick>,
    on_show_totp: Option<OnClick>,
    on_edit: Option<OnClick>,
    on_delete: Option<OnClick>,
}

impl ItemDetail {
    /// The item, with buttons that run nothing yet.
    #[must_use]
    pub const fn new(item: ItemView) -> Self {
        Self {
            item,
            selectable: Selectable {
                username: None,
                password: None,
                uris: Vec::new(),
                folder: None,
            },
            on_back: None,
            on_copy_username: None,
            on_copy_password: None,
            on_toggle_password: None,
            on_show_totp: None,
            on_edit: None,
            on_delete: None,
        }
    }

    /// Draws the values `texts` holds as texts that can be selected.
    #[must_use]
    pub fn selectable(mut self, texts: Selectable) -> Self {
        self.selectable = texts;
        self
    }

    /// Sets what `Back` runs: for a window in which the item took the place of the list.
    #[must_use]
    pub fn on_back(
        mut self,
        action: impl Fn(&ClickEvent, &mut Window, &mut App) + 'static,
    ) -> Self {
        self.on_back = Some(Box::new(action));
        self
    }

    /// Sets what the button that copies the username runs.
    #[must_use]
    pub fn on_copy_username(
        mut self,
        action: impl Fn(&ClickEvent, &mut Window, &mut App) + 'static,
    ) -> Self {
        self.on_copy_username = Some(Box::new(action));
        self
    }

    /// Sets what the button that copies the password runs. The password need not be shown.
    #[must_use]
    pub fn on_copy_password(
        mut self,
        action: impl Fn(&ClickEvent, &mut Window, &mut App) + 'static,
    ) -> Self {
        self.on_copy_password = Some(Box::new(action));
        self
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

    /// Sets what the eye beside a one-time code that is not known runs: ask for it.
    #[must_use]
    pub fn on_show_totp(
        mut self,
        action: impl Fn(&ClickEvent, &mut Window, &mut App) + 'static,
    ) -> Self {
        self.on_show_totp = Some(Box::new(action));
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

/// `row` with a button that copies its value, when copying runs something.
fn copied(
    row: FieldRow,
    id: &'static str,
    label: &'static str,
    action: Option<OnClick>,
) -> FieldRow {
    match action {
        Some(action) => row.action(Button::icon_only(id, IconName::Copy, label).on_click(action)),
        None => row,
    }
}

impl RenderOnce for ItemDetail {
    fn render(self, _window: &mut Window, _cx: &mut App) -> impl IntoElement {
        let item = self.item;
        let texts = self.selectable;
        let mut uris = texts.uris.into_iter();
        let password = item.has_password.then(|| {
            let revealed = item.password.is_some();
            let toggle = if revealed {
                Button::icon_only("toggle-password", IconName::EyeOff, "Hide the password")
            } else {
                Button::icon_only("toggle-password", IconName::Eye, "Show the password")
            };
            let row = item.password.map_or_else(
                || FieldRow::new("Password", "").concealed(true),
                |password| FieldRow::new("Password", password).selectable(texts.password),
            );
            copied(
                row.action(wired(toggle, self.on_toggle_password)),
                "copy-password",
                "Copy the password",
                self.on_copy_password,
            )
        });
        let totp = match item.totp {
            Some(totp) => {
                Some(TotpCode::new(totp.code, totp.remaining_secs, totp.period).into_any_element())
            }
            None if item.has_totp => Some(
                FieldRow::new("Verification code", "")
                    .concealed(true)
                    .action(wired(
                        Button::icon_only("show-totp", IconName::Eye, "Show the verification code"),
                        self.on_show_totp,
                    ))
                    .into_any_element(),
            ),
            None => None,
        };
        let edit = self.on_edit.map(|action| {
            Button::new("edit-item", "Edit")
                .icon(IconName::Pencil)
                .on_click(action)
        });
        let delete = self.on_delete.map(|action| {
            Button::new("delete-item", "Delete")
                .icon(IconName::Trash)
                .variant(ButtonVariant::Danger)
                .on_click(action)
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
            .when_some(self.on_back, |detail, action| {
                detail.child(
                    div().flex().child(
                        Button::new("back", "Back")
                            .icon(IconName::ChevronLeft)
                            .on_click(action),
                    ),
                )
            })
            .child(Label::new(item.name).heading())
            .when_some(item.username, |detail, username| {
                detail.child(copied(
                    FieldRow::new("Username", username).selectable(texts.username),
                    "copy-username",
                    "Copy the username",
                    self.on_copy_username,
                ))
            })
            .children(password)
            .children(totp)
            .children(
                item.uris
                    .into_iter()
                    .map(|uri| FieldRow::new("Website", uri).selectable(uris.next())),
            )
            .when_some(item.folder, |detail, folder| {
                detail.child(FieldRow::new("Folder", folder).selectable(texts.folder))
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
            .when(edit.is_some() || delete.is_some(), |detail| {
                detail
                    .child(Divider)
                    .child(div().flex().gap_2().children(edit).children(delete))
            })
    }
}
