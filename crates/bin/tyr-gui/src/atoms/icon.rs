//! An icon: one drawing of the Lucide set, in one colour.

use gpui::{App, IntoElement, RenderOnce, Styled, Window, px, svg};

use crate::theme;

/// The side of an icon, in pixels.
const SIZE: f32 = 16.0;

/// The icons the components draw. Each is a file of `assets/icons`, taken unchanged from Lucide
/// (<https://lucide.dev>), whose licence is `assets/icons/LICENSE`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum IconName {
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
            Self::ChevronDown => include_bytes!("../../assets/icons/chevron-down.svg"),
            Self::ChevronLeft => include_bytes!("../../assets/icons/chevron-left.svg"),
            Self::Copy => include_bytes!("../../assets/icons/copy.svg"),
            Self::Eye => include_bytes!("../../assets/icons/eye.svg"),
            Self::EyeOff => include_bytes!("../../assets/icons/eye-off.svg"),
            Self::Folder => include_bytes!("../../assets/icons/folder.svg"),
            Self::LayoutGrid => include_bytes!("../../assets/icons/layout-grid.svg"),
            Self::Pencil => include_bytes!("../../assets/icons/pencil.svg"),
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
    color: theme::Rgb,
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
    pub const fn color(mut self, color: theme::Rgb) -> Self {
        self.color = color;
        self
    }
}

impl RenderOnce for Icon {
    fn render(self, _window: &mut Window, _cx: &mut App) -> impl IntoElement {
        svg()
            .data(self.name.svg())
            .size(px(self.size))
            .flex_none()
            .text_color(self.color)
    }
}
