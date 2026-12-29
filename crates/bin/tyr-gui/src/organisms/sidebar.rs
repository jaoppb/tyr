//! The left column of the vault: what the list shows, in titled groups.

use std::rc::Rc;

use gpui::{
    App, InteractiveElement, IntoElement, ParentElement, RenderOnce, SharedString,
    StatefulInteractiveElement, Styled, Window, div, prelude::FluentBuilder, px,
};

use crate::atoms::{IconName, Label};
use crate::molecules::ListRow;
use crate::theme;

type OnSelect<Id> = Rc<dyn Fn(&Id, &mut Window, &mut App)>;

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
/// Tab stops at each entry, Up and Down move between them, and Enter chooses the one in focus.
#[derive(IntoElement)]
pub struct Sidebar<Id: Clone + PartialEq + 'static> {
    sections: Rc<[SidebarSection<Id>]>,
    selected: Option<Id>,
    fills: bool,
    on_select: Option<OnSelect<Id>>,
}

impl<Id: Clone + PartialEq + 'static> Sidebar<Id> {
    /// A sidebar with nothing selected.
    #[must_use]
    pub const fn new(sections: Rc<[SidebarSection<Id>]>) -> Self {
        Self {
            sections,
            selected: None,
            fills: false,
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
    fn render(self, _window: &mut Window, _cx: &mut App) -> impl IntoElement {
        let selected = self.selected;
        let on_select = self.on_select;
        // The entries are numbered across the groups: an element is told apart by its number.
        let mut number = 0_usize;
        div()
            .id("sidebar")
            .key_context(crate::LIST_CONTEXT)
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
            .gap_3()
            .p_2()
            .overflow_y_scroll()
            .children(self.sections.iter().map(|section| {
                div()
                    .flex()
                    .flex_col()
                    .gap_1()
                    .when_some(section.title.clone(), |group, title| {
                        group.child(div().px_2().child(Label::new(title).muted()))
                    })
                    .children(section.entries.iter().map(|entry| {
                        let on_select = on_select.clone();
                        let id = entry.id.clone();
                        let indent = INDENT * f32::from(entry.depth.min(DEEPEST_DRAWN));
                        number += 1;
                        div().pl(px(indent)).child(
                            ListRow::new(("entry", number), entry.label.clone())
                                .when_some(entry.icon, ListRow::icon)
                                .tab_stop()
                                .selected(selected.as_ref() == Some(&entry.id))
                                .when_some(on_select, |row, action| {
                                    row.on_click(move |_, window, cx| action(&id, window, cx))
                                }),
                        )
                    }))
            }))
    }
}
