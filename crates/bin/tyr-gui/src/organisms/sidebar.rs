//! The left column of the vault: what the list shows, in titled groups.

use std::rc::Rc;

use gpui::{
    App, InteractiveElement, IntoElement, ParentElement, RenderOnce, ScrollHandle, SharedString,
    StatefulInteractiveElement, Styled, Window, div, prelude::FluentBuilder, px,
};

use crate::Handler;
use crate::atoms::{IconName, Label};
use crate::molecules::{Cursor, ListRow};
use crate::theme;

/// The width of the column, in pixels.
const WIDTH: f32 = 220.0;
/// How far a level is drawn to the right of the one over it, in pixels.
const INDENT: f32 = 14.0;
/// The levels that are drawn apart: a deeper row would have no width left for its label.
const DEEPEST_DRAWN: u16 = 6;

/// One choice of the sidebar. `Id` is what the choice stands for, in the type of whoever fills
/// the sidebar: it is given back as it was put in.
#[derive(Clone)]
pub struct SidebarEntry<Id> {
    /// What a selection reports. Unique in the sidebar.
    pub id: Id,
    /// What the row shows.
    pub label: SharedString,
    /// The icon before the label, if any.
    pub icon: Option<IconName>,
    /// How many entries it is under: 0 for one that is under none.
    pub depth: u16,
}

/// A group of choices under an optional title.
#[derive(Clone)]
pub struct SidebarSection<Id> {
    /// The title over the group, if any.
    pub title: Option<SharedString>,
    /// The choices, in the order shown.
    pub entries: Vec<SidebarEntry<Id>>,
}

/// The sidebar. It keeps no state: it marks `selected` and reports the entry a click asks for.
///
/// With a [`Cursor`] it is one stop of Tab: Up and Down move between the entries, the one the
/// cursor moves to is brought into view, and Enter or Space chooses it.
#[derive(IntoElement)]
pub struct Sidebar<Id: Clone + PartialEq + 'static> {
    sections: Rc<[SidebarSection<Id>]>,
    selected: Option<Id>,
    fills: bool,
    cursor: Option<Cursor<ScrollHandle>>,
    on_select: Option<Handler<Id>>,
}

impl<Id: Clone + PartialEq + 'static> Sidebar<Id> {
    /// A sidebar with nothing selected.
    #[must_use]
    pub const fn new(sections: Rc<[SidebarSection<Id>]>) -> Self {
        Self {
            sections,
            selected: None,
            fills: false,
            cursor: None,
            on_select: None,
        }
    }

    /// Takes the width that is left instead of its own: for a window too narrow for a second
    /// column beside it.
    #[must_use]
    pub const fn fills(mut self) -> Self {
        self.fills = true;
        self
    }

    /// Sets where the keyboard is in the sidebar.
    #[must_use]
    pub fn cursor(mut self, cursor: Cursor<ScrollHandle>) -> Self {
        self.cursor = Some(cursor);
        self
    }

    /// Marks the entry with this id.
    #[must_use]
    pub fn selected(mut self, id: Option<Id>) -> Self {
        self.selected = id;
        self
    }

    /// Sets what runs on a click, with the id of the entry.
    #[must_use]
    pub fn on_select(mut self, action: impl Fn(&Id, &mut Window, &mut App) + 'static) -> Self {
        self.on_select = Some(Rc::new(action));
        self
    }
}

impl<Id: Clone + PartialEq + 'static> RenderOnce for Sidebar<Id> {
    fn render(self, window: &mut Window, _cx: &mut App) -> impl IntoElement {
        let selected = self.selected;
        let on_select = self.on_select;
        let cursor = self.cursor;
        // The titles and the entries are the children of one column, so that the scroll finds an
        // entry by its place among them: `child_of` is that place, for each entry in order.
        let mut children = Vec::new();
        let mut child_of = Vec::new();
        let mut ids = Vec::new();
        for section in self.sections.iter() {
            if let Some(title) = section.title.clone() {
                let title = div().px_2().child(Label::new(title).muted());
                children.push(title.when(!children.is_empty(), Styled::mt_2));
            }
            for entry in &section.entries {
                let number = ids.len();
                let on_select = on_select.clone();
                let at = cursor.clone();
                let on = at.as_ref().is_some_and(|at| at.is_on(number, window));
                let id = entry.id.clone();
                let indent = INDENT * f32::from(entry.depth.min(DEEPEST_DRAWN));
                child_of.push(children.len());
                ids.push(entry.id.clone());
                children.push(
                    div().pl(px(indent)).child(
                        ListRow::new(("entry", number), entry.label.clone())
                            .when_some(entry.icon, ListRow::icon)
                            .cursor(on)
                            .selected(selected.as_ref() == Some(&entry.id))
                            .when_some(on_select, |row, action| {
                                row.on_click(move |_, window, cx| {
                                    if let Some(at) = &at {
                                        at.set(number);
                                    }
                                    action(&id, window, cx);
                                })
                            }),
                    ),
                );
            }
        }
        let column = div()
            .id("sidebar")
            .h_full()
            .map(|sidebar| {
                if self.fills {
                    sidebar.flex_1().min_w_0()
                } else {
                    sidebar
                        .w(px(WIDTH))
                        .flex_none()
                        .border_r_1()
                        .border_color(theme::BORDER)
                }
            })
            .flex()
            .flex_col()
            .gap_1()
            .p_2()
            .overflow_y_scroll()
            .children(children);
        match cursor {
            Some(cursor) => {
                let scroll = cursor.scroll.clone();
                cursor.over(
                    column.track_scroll(&scroll),
                    ids.len(),
                    window,
                    move |row| {
                        if let Some(child) = child_of.get(row) {
                            scroll.scroll_to_item(*child);
                        }
                    },
                    move |row, window, cx| {
                        if let (Some(id), Some(action)) = (ids.get(row), &on_select) {
                            action(id, window, cx);
                        }
                    },
                )
            }
            None => column,
        }
    }
}
