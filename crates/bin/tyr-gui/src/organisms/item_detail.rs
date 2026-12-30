//! The right column of the vault: one item, read.

use std::rc::Rc;

use gpui::{
    App, ClickEvent, FocusHandle, InteractiveElement, IntoElement, ParentElement, RenderOnce,
    SharedString, StatefulInteractiveElement, Styled, Window, div, prelude::FluentBuilder,
};

use crate::Handler;
use crate::atoms::{Button, IconName, Label};
use crate::molecules::{FieldRow, TotpCode, Value};
use crate::theme;

type OnClick = Handler<ClickEvent>;

/// The way back from an item that took the place of the list it was chosen in. The page draws
/// it alone while the item has not come.
pub fn back_button(focus: Option<FocusHandle>, action: OnClick) -> impl IntoElement {
    div().flex().child(
        Button::new("back", "Back")
            .icon(IconName::ChevronLeft)
            .when_some(focus, Button::focus)
            .wired(Some(action)),
    )
}

/// The one-time code of an item.
pub struct TotpView {
    /// The current code.
    pub code: SharedString,
    /// The seconds it still holds.
    pub remaining_secs: u32,
    /// The seconds a code holds.
    pub period: u32,
}

/// What is known of the item shown.
#[derive(Default)]
pub struct ItemView {
    /// Its name.
    pub name: SharedString,
    /// Its username, if it has one.
    pub username: Option<Value>,
    /// Whether it has a password. The row is drawn for it even while the password is not known.
    pub has_password: bool,
    /// The password, once the person asked to see it.
    pub password: Option<Value>,
    /// Whether it has a one-time code. The row is drawn for it even while no code is known.
    pub has_totp: bool,
    /// The one-time code, once the person asked for it.
    pub totp: Option<TotpView>,
    /// Its addresses, in the stored order.
    pub uris: Vec<Value>,
    /// The name of its folder, if it is in one.
    pub folder: Option<Value>,
    /// Its notes, if it has any.
    pub notes: Option<SharedString>,
}

/// One item. It keeps no state and asks for nothing: the buttons report what the person wants.
/// `Back` and the copy buttons are drawn only when they run something.
#[derive(IntoElement)]
pub struct ItemDetail {
    item: ItemView,
    on_back: Option<OnClick>,
    back: Option<FocusHandle>,
    on_copy_username: Option<OnClick>,
    on_copy_password: Option<OnClick>,
    on_toggle_password: Option<OnClick>,
    on_show_totp: Option<OnClick>,
}

impl ItemDetail {
    /// The item, with buttons that run nothing yet.
    #[must_use]
    pub const fn new(item: ItemView) -> Self {
        Self {
            item,
            on_back: None,
            back: None,
            on_copy_username: None,
            on_copy_password: None,
            on_toggle_password: None,
            on_show_totp: None,
        }
    }

    /// Sets what `Back` runs: for a window in which the item took the place of the list.
    #[must_use]
    pub fn on_back(
        mut self,
        action: impl Fn(&ClickEvent, &mut Window, &mut App) + 'static,
    ) -> Self {
        self.on_back = Some(Rc::new(action));
        self
    }

    /// Makes `handle` the focus of `Back`, for whoever has to put the focus on it.
    #[must_use]
    pub fn back_focus(mut self, handle: FocusHandle) -> Self {
        self.back = Some(handle);
        self
    }

    /// Sets what the button that copies the username runs.
    #[must_use]
    pub fn on_copy_username(
        mut self,
        action: impl Fn(&ClickEvent, &mut Window, &mut App) + 'static,
    ) -> Self {
        self.on_copy_username = Some(Rc::new(action));
        self
    }

    /// Sets what the button that copies the password runs. The password need not be shown.
    #[must_use]
    pub fn on_copy_password(
        mut self,
        action: impl Fn(&ClickEvent, &mut Window, &mut App) + 'static,
    ) -> Self {
        self.on_copy_password = Some(Rc::new(action));
        self
    }

    /// Sets what the eye beside the password runs: show it, or hide it again.
    #[must_use]
    pub fn on_toggle_password(
        mut self,
        action: impl Fn(&ClickEvent, &mut Window, &mut App) + 'static,
    ) -> Self {
        self.on_toggle_password = Some(Rc::new(action));
        self
    }

    /// Sets what the eye beside a one-time code that is not known runs: ask for it.
    #[must_use]
    pub fn on_show_totp(
        mut self,
        action: impl Fn(&ClickEvent, &mut Window, &mut App) + 'static,
    ) -> Self {
        self.on_show_totp = Some(Rc::new(action));
        self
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
        Some(action) => {
            row.action(Button::icon_only(id, IconName::Copy, label).wired(Some(action)))
        }
        None => row,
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
            let row = item.password.map_or_else(
                || FieldRow::new("Password", "").concealed(true),
                |password| FieldRow::new("Password", password),
            );
            copied(
                row.action(toggle.wired(self.on_toggle_password)),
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
                    .action(
                        Button::icon_only("show-totp", IconName::Eye, "Show the verification code")
                            .wired(self.on_show_totp),
                    )
                    .into_any_element(),
            ),
            None => None,
        };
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
                detail.child(back_button(self.back, action))
            })
            .child(Label::new(item.name).heading())
            .when_some(item.username, |detail, username| {
                detail.child(copied(
                    FieldRow::new("Username", username),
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
                        .child(div().text_sm().text_color(theme::TEXT).child(notes)),
                )
            })
    }
}
