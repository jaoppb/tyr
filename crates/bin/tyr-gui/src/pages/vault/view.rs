//! What the vault page draws: the line of the account, the columns, and what stands in for them.

use std::rc::Rc;

use gpui::{
    AnyElement, ClickEvent, Context, InteractiveElement, IntoElement, ParentElement, Render,
    SharedString, Styled, Window, div, prelude::FluentBuilder,
};
use zeroize::Zeroizing;

use super::{Absent, Column, Layout, Place, Stay, VaultPage};
use crate::atoms::{Button, ButtonVariant, IconName, Label};
use crate::backend::{Item, ItemId};
use crate::molecules::Value;
use crate::organisms::{Confirm, ItemDetail, ItemList, ItemView, Sidebar, TotpView, back_button};
use crate::theme;

impl VaultPage {
    fn view(&self, item: &Item) -> ItemView {
        let shown = |text: &Zeroizing<String>| SharedString::from(text.as_str().to_owned());
        ItemView {
            name: item.name.clone().into(),
            username: self.texts.username.clone().map(Value::Selectable),
            has_password: item.has_password,
            password: self.texts.password.clone().map(Value::Selectable),
            has_totp: item.has_totp,
            totp: self.code.as_ref().map(|code| TotpView {
                code: shown(&code.code),
                remaining_secs: code.remaining_secs,
                period: code.period,
            }),
            uris: self
                .texts
                .uris
                .iter()
                .cloned()
                .map(Value::Selectable)
                .collect(),
            folder: self.texts.folder.clone().map(Value::Selectable),
            notes: item.notes.as_ref().map(shown),
        }
    }

    fn line(text: impl Into<SharedString>, color: theme::Rgb) -> impl IntoElement {
        div().text_sm().text_color(color).child(text.into())
    }

    /// Whose vault it is and when it was synced, and what can be done to all of it.
    fn header(&self, cx: &Context<Self>) -> impl IntoElement {
        let session = &self.session;
        let account = [session.email.clone(), session.server.clone()]
            .into_iter()
            .flatten()
            .collect::<Vec<_>>()
            .join(" · ");
        let synced = session.last_sync.as_ref().map_or_else(
            || "Never synced".to_owned(),
            |at| format!("Last sync: {at}"),
        );
        div()
            .flex()
            .items_center()
            .gap_2()
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .flex()
                    .flex_col()
                    .child(Label::new(account))
                    .child(Label::new(synced).muted()),
            )
            .child(
                Button::new("sync", "Sync")
                    .icon(IconName::RefreshCw)
                    .disabled(self.syncing)
                    .on_click(cx.listener(|page, _, _, cx| page.sync(cx))),
            )
            .child(
                Button::new("lock", "Lock")
                    .variant(ButtonVariant::Primary)
                    .on_click(cx.listener(|page, _, _, cx| page.lock(cx))),
            )
            .child(
                Button::new("log-out", "Log out")
                    .variant(ButtonVariant::Danger)
                    .focus(self.log_out.clone())
                    .on_click(
                        cx.listener(|page, _, window, cx| page.ask_log_out(true, window, cx)),
                    ),
            )
    }

    /// The columns of the vault that `layout` has room for.
    fn columns_of(&self, layout: Layout, cx: &Context<Self>) -> AnyElement {
        let columns = self.columns(layout);
        let back = || {
            cx.listener(|page, _: &ClickEvent, window, cx| {
                page.back(cx);
                page.follow(Column::Item, window, cx);
            })
        };
        let detail = self.item.as_ref().map_or_else(
            || {
                if self.chosen.is_some() && layout != Layout::Three {
                    // The item has not come, and took the place of the list: the way back to
                    // the list is there before it.
                    return div()
                        .flex_1()
                        .p_4()
                        .child(back_button(Some(self.back.clone()), Rc::new(back())))
                        .into_any_element();
                }
                let hint = if self.chosen.is_some() {
                    ""
                } else {
                    "Choose an item"
                };
                div()
                    .flex_1()
                    .flex()
                    .items_center()
                    .justify_center()
                    .child(Label::new(hint).muted())
                    .into_any_element()
            },
            |item| {
                ItemDetail::new(self.view(item))
                    .when(layout != Layout::Three, |detail| {
                        detail.back_focus(self.back.clone()).on_back(back())
                    })
                    .on_copy_username(cx.listener(|page, _, _, cx| page.copy_username(cx)))
                    .on_copy_password(cx.listener(|page, _, _, cx| page.copy_password(cx)))
                    .on_toggle_password(cx.listener(|page, _, _, cx| page.toggle_password(cx)))
                    .on_show_totp(cx.listener(|page, _, _, cx| page.show_code(cx)))
                    .into_any_element()
            },
        );
        div()
            .flex_1()
            .min_h_0()
            .flex()
            .rounded_md()
            .border_1()
            .border_color(theme::BORDER)
            .when(columns.places, |body| {
                body.child(
                    Sidebar::new(self.sections.clone())
                        .cursor(self.places.clone())
                        .selected(Some(self.place.clone()))
                        .when(layout == Layout::One, Sidebar::fills)
                        .on_select(cx.listener(|page, place: &Place, window, cx| {
                            page.go(place.clone(), cx);
                            page.follow(Column::Places, window, cx);
                        })),
                )
            })
            .when(columns.items, |body| {
                body.child(
                    ItemList::new(self.search.clone(), self.rows())
                        .cursor(self.items.clone())
                        .selected(
                            self.chosen
                                .as_ref()
                                .map(|id| SharedString::new(id.as_str())),
                        )
                        .when(layout != Layout::Three, ItemList::fills)
                        .map(|list| match self.absent() {
                            // An empty list would say that the place has no items.
                            Some(Absent::Awaited) => list.awaited(self.waiting()),
                            Some(Absent::Failed) => {
                                list.on_read_again(cx.listener(|page, _, _, cx| page.list(cx)))
                            }
                            None => list,
                        })
                        .on_select(cx.listener(|page, id: &SharedString, window, cx| {
                            page.choose(&ItemId::new(id.as_ref()), cx);
                            page.follow(Column::Items, window, cx);
                        })),
                )
            })
            .when(columns.item, |body| body.child(detail))
            .into_any_element()
    }

    /// The question before a log-out, or the columns, or what stands in for them.
    fn body(&self, layout: Layout, cx: &Context<Self>) -> AnyElement {
        if self.confirming_log_out {
            div()
                .flex_1()
                .flex()
                .justify_center()
                .pt_8()
                .child(
                    Confirm::new(
                        "Log out?",
                        "The session and the copy of the vault kept on this computer are \
                         deleted. The account on the server is not touched.",
                        "Log out",
                    )
                    .danger()
                    .on_confirm(cx.listener(|page, _, _, cx| page.log_out(cx)))
                    .cancel_focus(self.cancel.clone())
                    .on_cancel(
                        cx.listener(|page, _, window, cx| page.ask_log_out(false, window, cx)),
                    ),
                )
                .into_any_element()
        } else if self.listing.is_some() {
            self.columns_of(layout, cx)
        } else if self.unread {
            div()
                .flex_1()
                .flex()
                .flex_col()
                .items_center()
                .gap_3()
                .pt_8()
                .child(
                    Label::new(
                        "This vault was unlocked outside this window. Showing it restarts the \
                         idle timer of the agent.",
                    )
                    .muted()
                    .wrapped(),
                )
                .child(
                    Button::new("show-vault", "Show the vault")
                        .variant(ButtonVariant::Primary)
                        .on_click(cx.listener(|page, _, _, cx| page.list(cx))),
                )
                .into_any_element()
        } else if self.awaiting() || (self.stay == Stay::Leaving && self.error.is_none()) {
            div()
                .flex_1()
                .flex()
                .justify_center()
                .pt_8()
                .debug_selector(|| "waiting".to_owned())
                .child(Label::new(self.waiting()).muted())
                .into_any_element()
        } else {
            // What went wrong is told above; the vault that was not read can be asked for again.
            div()
                .flex_1()
                .flex()
                .justify_center()
                .pt_8()
                .debug_selector(|| "not-read".to_owned())
                .child(
                    Button::new("read-again", "Read the vault again")
                        .on_click(cx.listener(|page, _, _, cx| page.list(cx))),
                )
                .into_any_element()
        }
    }
}

impl Render for VaultPage {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let layout = Layout::of(window.viewport_size().width);
        // In one column the places are a page of their own, reached from the name of the one
        // the items are of. The question before a log-out stands in for the items, and the way
        // to the places is not drawn over it.
        let place =
            (layout == Layout::One && self.columns(layout).items && !self.confirming_log_out)
                .then_some(self.listing.as_ref())
                .flatten()
                .map(|_| {
                    div().flex().child(
                        Button::new("places", self.place.name())
                            .icon(IconName::Folder)
                            .on_click(cx.listener(|page, _, window, cx| {
                                page.show_places(cx);
                                page.follow(Column::Items, window, cx);
                            })),
                    )
                });
        div()
            .size_full()
            .flex()
            .flex_col()
            .gap_3()
            .child(self.header(cx))
            .when_some(self.warning.clone(), |page, warning| {
                page.child(Self::line(warning, theme::WARNING))
            })
            .when_some(self.left_out(), |page, left_out| {
                page.child(Self::line(left_out, theme::WARNING))
            })
            .when_some(self.message.clone(), |page, message| {
                page.child(Self::line(message, theme::TEXT))
            })
            .when_some(self.error.clone(), |page, error| {
                page.child(Self::line(error, theme::DANGER_TEXT))
            })
            .children(place)
            .child(self.body(layout, cx))
    }
}
