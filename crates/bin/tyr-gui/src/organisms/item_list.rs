//! The middle column of the vault: the search field over the items it found.

use std::rc::Rc;

use gpui::{
    App, ElementId, Entity, InteractiveElement, IntoElement, ParentElement, RenderOnce,
    SharedString, Styled, Window, div, prelude::FluentBuilder, px, uniform_list,
};

use crate::atoms::{Divider, Label, TextInput};
use crate::molecules::{ListRow, SearchField};
use crate::theme;

type OnSelect = Rc<dyn Fn(&SharedString, &mut Window, &mut App)>;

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
/// Tab stops at each of them, Up and Down move between them and the search field, and Enter
/// chooses the one in focus.
#[derive(IntoElement)]
pub struct ItemList {
    search: Entity<TextInput>,
    rows: Rc<[ItemRow]>,
    selected: Option<SharedString>,
    fills: bool,
    on_select: Option<OnSelect>,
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
            on_select: None,
        }
    }

    /// Takes the width that is left instead of its own: for a window too narrow for the item
    /// beside the list.
    #[must_use]
    pub const fn fills(mut self) -> Self {
        self.fills = true;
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
}

impl RenderOnce for ItemList {
    fn render(self, _window: &mut Window, _cx: &mut App) -> impl IntoElement {
        let rows = self.rows;
        let selected = self.selected;
        let on_select = self.on_select;
        let body = if rows.is_empty() {
            div()
                .flex_1()
                .flex()
                .items_center()
                .justify_center()
                .child(Label::new("No items").muted())
                .into_any_element()
        } else {
            uniform_list("items", rows.len(), move |range, _window, _cx| {
                range
                    .map(|index| {
                        let row = &rows[index];
                        let on_select = on_select.clone();
                        let id = row.id.clone();
                        ListRow::new(ElementId::Name(row.id.clone()), row.name.clone())
                            .tall()
                            .tab_stop()
                            .when_some(row.username.clone(), ListRow::subtitle)
                            .selected(selected.as_ref() == Some(&row.id))
                            .when_some(on_select, |row, action| {
                                row.on_click(move |_, window, cx| action(&id, window, cx))
                            })
                    })
                    .collect()
            })
            .flex_1()
            .px_2()
            .into_any_element()
        };
        div()
            .key_context(crate::LIST_CONTEXT)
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
