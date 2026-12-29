//! An icon: one drawing of the Lucide set, in one colour.

use gpui::{App, IntoElement, RenderOnce, Styled, Window, px, rgb, svg};

use crate::theme;

/// The side of an icon, in pixels.
const SIZE: f32 = 16.0;
/// The side of a small icon, in pixels.
const SMALL_SIZE: f32 = 12.0;

/// The icons the components draw. Each is a file of `assets/icons`, taken unchanged from Lucide
/// (<https://lucide.dev>), whose licence is `assets/icons/LICENSE`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum IconName {
    /// A check mark.
    Check,
    /// An arrowhead that points down.
    ChevronDown,
    /// An arrowhead that points left: back.
    ChevronLeft,
    /// Two sheets, one over the other: copy.
    Copy,
    /// An open eye: show what is hidden.
    Eye,
    /// A crossed eye: hide what is shown.
    EyeOff,
    /// A folder.
    Folder,
    /// Four squares: everything.
    LayoutGrid,
    /// A pencil: edit.
    Pencil,
    /// A plus sign: add.
    Plus,
    /// Two arrows in a circle: make another.
    RefreshCw,
    /// A magnifying glass: search.
    Search,
    /// A bin: delete, and the trash.
    Trash,
    /// A triangle with an exclamation mark: a warning.
    TriangleAlert,
    /// A cross: clear or remove.
    X,
}

impl IconName {
    const fn svg(self) -> &'static [u8] {
        match self {
            Self::Check => include_bytes!("../../assets/icons/check.svg"),
            Self::ChevronDown => include_bytes!("../../assets/icons/chevron-down.svg"),
            Self::ChevronLeft => include_bytes!("../../assets/icons/chevron-left.svg"),
            Self::Copy => include_bytes!("../../assets/icons/copy.svg"),
            Self::Eye => include_bytes!("../../assets/icons/eye.svg"),
            Self::EyeOff => include_bytes!("../../assets/icons/eye-off.svg"),
            Self::Folder => include_bytes!("../../assets/icons/folder.svg"),
            Self::LayoutGrid => include_bytes!("../../assets/icons/layout-grid.svg"),
            Self::Pencil => include_bytes!("../../assets/icons/pencil.svg"),
            Self::Plus => include_bytes!("../../assets/icons/plus.svg"),
            Self::RefreshCw => include_bytes!("../../assets/icons/refresh-cw.svg"),
            Self::Search => include_bytes!("../../assets/icons/search.svg"),
            Self::Trash => include_bytes!("../../assets/icons/trash-2.svg"),
            Self::TriangleAlert => include_bytes!("../../assets/icons/triangle-alert.svg"),
            Self::X => include_bytes!("../../assets/icons/x.svg"),
        }
    }
}

/// An icon, in the colour of text unless told otherwise. It is decoration: what it stands for is
/// said by the control that holds it.
#[derive(IntoElement)]
pub struct Icon {
    name: IconName,
    color: u32,
    size: f32,
}

impl Icon {
    /// An icon in the colour of text.
    #[must_use]
    pub const fn new(name: IconName) -> Self {
        Self {
            name,
            color: theme::TEXT,
            size: SIZE,
        }
    }

    /// Draws it in the colour of secondary text.
    #[must_use]
    pub const fn muted(self) -> Self {
        self.color(theme::TEXT_MUTED)
    }

    /// Draws it in a colour of [`crate::theme`].
    #[must_use]
    pub const fn color(mut self, color: u32) -> Self {
        self.color = color;
        self
    }

    /// Draws it small, as inside a checkbox.
    #[must_use]
    pub const fn small(mut self) -> Self {
        self.size = SMALL_SIZE;
        self
    }
}

impl RenderOnce for Icon {
    fn render(self, _window: &mut Window, _cx: &mut App) -> impl IntoElement {
        svg()
            .data(self.name.svg())
            .size(px(self.size))
            .flex_none()
            .text_color(rgb(self.color))
    }
}
