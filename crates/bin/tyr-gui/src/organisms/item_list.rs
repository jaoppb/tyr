//! The middle column of the vault: the search field over the items it found.

use std::rc::Rc;

use gpui::{
    App, ClickEvent, ElementId, Entity, FocusHandle, InteractiveElement, IntoElement,
    ParentElement, RenderOnce, ScrollStrategy, SharedString, Styled, UniformListScrollHandle,
    Window, div, prelude::FluentBuilder, px, transparent_black, uniform_list,
};

use crate::Handler;
use crate::atoms::{Button, Divider, Label, TextInput};
use crate::molecules::{Cursor, ListRow, SearchField};
use crate::theme;

/// The width of the column, in pixels.
const WIDTH: f32 = 300.0;

/// One item of the list.
#[derive(Clone)]
pub struct ItemRow {
    /// What a selection reports. Unique in the list.
    pub id: SharedString,
    /// The name of the item.
    pub name: SharedString,
    /// Its username, if it has one.
    pub username: Option<SharedString>,
}

/// The list of items. It keeps no state and filters nothing: it draws `rows`, marks `selected`
/// and reports the item a click asks for. Only the rows in view are built.
///
/// With a [`Cursor`] the list is one stop of Tab, and its keys reach every row, also the ones
/// that are not built: the row the cursor moves to is brought into view.
#[derive(IntoElement)]
pub struct ItemList {
    search: Entity<TextInput>,
    rows: Rc<[ItemRow]>,
    selected: Option<SharedString>,
    fills: bool,
    cursor: Option<Cursor<UniformListScrollHandle>>,
    on_select: Option<Handler<SharedString>>,
    /// What is said in the place of the rows when there are none.
    no_rows: SharedString,
    on_read_again: Option<Handler<ClickEvent>>,
}

impl ItemList {
    /// A list under its search field, with nothing selected.
    #[must_use]
    pub const fn new(search: Entity<TextInput>, rows: Rc<[ItemRow]>) -> Self {
        Self {
            search,
            rows,
            selected: None,
            fills: false,
            cursor: None,
            on_select: None,
            no_rows: SharedString::new_static("No items"),
            on_read_again: None,
        }
    }

    /// Takes the width that is left instead of its own: for a window too narrow for the item
    /// beside the list.
    #[must_use]
    pub const fn fills(mut self) -> Self {
        self.fills = true;
        self
    }

    /// Sets where the keyboard is in the list.
    #[must_use]
    pub fn cursor(mut self, cursor: Cursor<UniformListScrollHandle>) -> Self {
        self.cursor = Some(cursor);
        self
    }

    /// Marks the item with this id.
    #[must_use]
    pub fn selected(mut self, id: Option<SharedString>) -> Self {
        self.selected = id;
        self
    }

    /// Sets what runs on a click, with the id of the item.
    #[must_use]
    pub fn on_select(
        mut self,
        action: impl Fn(&SharedString, &mut Window, &mut App) + 'static,
    ) -> Self {
        self.on_select = Some(Rc::new(action));
        self
    }

    /// Says `why` there are no rows yet, in the place of "No items".
    #[must_use]
    pub fn awaited(mut self, why: impl Into<SharedString>) -> Self {
        self.no_rows = why.into();
        self
    }

    /// Draws a button that asks for the items in the place of a list with no rows, for items that
    /// did not come: "No items" would be untrue.
    #[must_use]
    pub fn on_read_again(
        mut self,
        action: impl Fn(&ClickEvent, &mut Window, &mut App) + 'static,
    ) -> Self {
        self.on_read_again = Some(Rc::new(action));
        self
    }
}

/// What stands in for items that did not come. The button has the focus of the list, which it
/// keeps for the rows when they do.
fn read_again(focus: Option<FocusHandle>, action: Handler<ClickEvent>) -> impl IntoElement {
    div().flex_1().flex().items_center().justify_center().child(
        Button::new("read-again", "Read the vault again")
            .when_some(focus, Button::focus)
            .wired(Some(action)),
    )
}

impl RenderOnce for ItemList {
    fn render(self, window: &mut Window, _cx: &mut App) -> impl IntoElement {
        let rows = self.rows;
        let selected = self.selected;
        let on_select = self.on_select;
        let missing = self.on_read_again.filter(|_| rows.is_empty());
        let body = if let Some(action) = missing {
            read_again(self.cursor.map(|cursor| cursor.handle()), action).into_any_element()
        } else if rows.is_empty() {
            let empty = div()
                .flex_1()
                .flex()
                .items_center()
                .justify_center()
                .m_2()
                .rounded_md()
                .border_1()
                .border_color(transparent_black())
                .focus_visible(|style| style.border_color(theme::FOCUS))
                .debug_selector(|| self.no_rows.to_string())
                .child(Label::new(self.no_rows.clone()).muted());
            // A list with no rows keeps its stop of Tab: the rows may be on their way, and the
            // keyboard is on the first of them when they come.
            match &self.cursor {
                Some(cursor) => cursor.over(empty, 0, window, |_| {}, |_, _, _| {}),
                None => empty,
            }
            .into_any_element()
        } else {
            let count = rows.len();
            let cursor = self.cursor;
            let list = uniform_list("items", count, {
                let rows = rows.clone();
                let on_select = on_select.clone();
                let cursor = cursor.clone();
                move |range, window, _cx| {
                    range
                        .map(|index| {
                            let row = &rows[index];
                            let on_select = on_select.clone();
                            let cursor = cursor.clone();
                            let on = cursor.as_ref().is_some_and(|at| at.is_on(index, window));
                            let id = row.id.clone();
                            ListRow::new(ElementId::Name(row.id.clone()), row.name.clone())
                                .tall()
                                .cursor(on)
                                .when_some(row.username.clone(), ListRow::subtitle)
                                .selected(selected.as_ref() == Some(&row.id))
                                .when_some(on_select, |row, action| {
                                    row.on_click(move |_, window, cx| {
                                        if let Some(cursor) = &cursor {
                                            cursor.set(index);
                                        }
                                        action(&id, window, cx);
                                    })
                                })
                        })
                        .collect()
                }
            })
            .flex_1()
            .px_2();
            match cursor {
                Some(cursor) => {
                    let scroll = cursor.scroll.clone();
                    cursor
                        .over(
                            list.track_scroll(&scroll),
                            count,
                            window,
                            move |row| scroll.scroll_to_item(row, ScrollStrategy::Nearest),
                            move |row, window, cx| {
                                if let (Some(row), Some(action)) = (rows.get(row), &on_select) {
                                    action(&row.id, window, cx);
                                }
                            },
                        )
                        .into_any_element()
                }
                None => list.into_any_element(),
            }
        };
        div()
            .h_full()
            .map(|list| {
                if self.fills {
                    list.flex_1().min_w_0()
                } else {
                    list.w(px(WIDTH))
                        .flex_none()
                        .border_r_1()
                        .border_color(theme::BORDER)
                }
            })
            .flex()
            .flex_col()
            .child(
                div()
                    .p_2()
                    .child(SearchField::new("clear-search", self.search)),
            )
            .child(Divider)
            .child(body)
    }
}
