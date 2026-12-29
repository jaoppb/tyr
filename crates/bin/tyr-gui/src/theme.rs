//! The design tokens: every colour and fixed size a component uses. A colour is `0xRRGGBB`.

/// The window behind everything.
pub const BACKGROUND: u32 = 0x0016_181d;
/// A panel, a field or a row above the background.
pub const SURFACE: u32 = 0x001f_2229;
/// A surface under the pointer.
pub const SURFACE_HOVER: u32 = 0x002a_2e37;
/// The selected row of a list.
pub const SURFACE_SELECTED: u32 = 0x0024_344f;
/// A line between regions and around a field.
pub const BORDER: u32 = 0x0033_3842;
/// Text.
pub const TEXT: u32 = 0x00e6_e8ec;
/// Secondary text: a label, a placeholder, a hint.
pub const TEXT_MUTED: u32 = 0x009a_a1ad;
/// The main action of a region.
pub const ACCENT: u32 = 0x002f_6fdb;
/// The main action under the pointer.
pub const ACCENT_HOVER: u32 = 0x003f_7fea;
/// An action that destroys something, and an error message.
pub const DANGER: u32 = 0x00c9_423e;
/// A destroying action under the pointer.
pub const DANGER_HOVER: u32 = 0x00d9_534f;
/// Something unfinished, or to be careful with.
pub const WARNING: u32 = 0x00d9_a441;
/// The outline of the focused control and the cursor of a field.
pub const FOCUS: u32 = 0x006e_a3ff;
/// The selected text of a field: [`FOCUS`] at one third opacity, as `0xRRGGBBAA`.
pub const TEXT_SELECTION: u32 = 0x6ea3_ff55;

/// The height of a button, a field and a one-line row, in pixels.
pub const CONTROL_HEIGHT: f32 = 32.0;
