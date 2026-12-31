//! The design tokens: every colour and fixed size a component uses.

use gpui::{Background, Fill, Hsla};

/// A colour with no transparency. Only this module makes one: a component draws in a token.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Rgb(u32);

impl Rgb {
    /// The colour `0xRRGGBB`.
    const fn new(hex: u32) -> Self {
        Self(hex)
    }

    /// The colour at the opacity `alpha`, from 0 to 255.
    const fn with_alpha(self, alpha: u8) -> Rgba {
        Rgba((self.0 << 8) | alpha as u32)
    }
}

/// A colour with its opacity, which [`Rgb`] is not taken for: the two are read differently.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Rgba(u32);

impl From<Rgb> for gpui::Rgba {
    fn from(color: Rgb) -> Self {
        gpui::rgb(color.0)
    }
}

impl From<Rgba> for gpui::Rgba {
    fn from(color: Rgba) -> Self {
        gpui::rgba(color.0)
    }
}

impl From<Rgb> for Hsla {
    fn from(color: Rgb) -> Self {
        gpui::Rgba::from(color).into()
    }
}

impl From<Rgb> for Fill {
    fn from(color: Rgb) -> Self {
        gpui::Rgba::from(color).into()
    }
}

impl From<Rgb> for Background {
    fn from(color: Rgb) -> Self {
        gpui::Rgba::from(color).into()
    }
}

impl From<Rgba> for Background {
    fn from(color: Rgba) -> Self {
        gpui::Rgba::from(color).into()
    }
}

/// The window behind everything.
pub const BACKGROUND: Rgb = Rgb::new(0x0016_181d);
/// A panel, a field or a row above the background.
pub const SURFACE: Rgb = Rgb::new(0x001f_2229);
/// A surface under the pointer.
pub const SURFACE_HOVER: Rgb = Rgb::new(0x002a_2e37);
/// The selected row of a list.
pub const SURFACE_SELECTED: Rgb = Rgb::new(0x0024_344f);
/// A line between regions and around a field.
pub const BORDER: Rgb = Rgb::new(0x0033_3842);
/// Text.
pub const TEXT: Rgb = Rgb::new(0x00e6_e8ec);
/// Secondary text: a label, a placeholder, a hint.
pub const TEXT_MUTED: Rgb = Rgb::new(0x009a_a1ad);
/// The text of a button that is filled with [`ACCENT`] or [`DANGER`].
pub const ON_FILL: Rgb = Rgb::new(0x00ff_ffff);
/// The main action of a region.
pub const ACCENT: Rgb = Rgb::new(0x002f_6fdb);
/// The main action under the pointer: darker, so that its text reads as well.
pub const ACCENT_HOVER: Rgb = Rgb::new(0x0029_62c1);
/// An action that destroys something.
pub const DANGER: Rgb = Rgb::new(0x00c9_423e);
/// A destroying action under the pointer.
pub const DANGER_HOVER: Rgb = Rgb::new(0x00b1_3a37);
/// An error message, on any surface.
pub const DANGER_TEXT: Rgb = Rgb::new(0x00e4_8784);
/// Something unfinished, or to be careful with.
pub const WARNING: Rgb = Rgb::new(0x00d9_a441);
/// The outline of the focused control and the cursor of a field.
pub const FOCUS: Rgb = Rgb::new(0x006e_a3ff);
/// The selected text of a field: [`FOCUS`] at one third opacity.
pub const TEXT_SELECTION: Rgba = FOCUS.with_alpha(0x55);
/// The time a one-time code still holds, as a bar.
pub const METER: Rgb = Rgb::new(0x003f_7fea);
/// That bar when the code is about to change.
pub const METER_LOW: Rgb = Rgb::new(0x00d9_534f);

/// The height of a button, a field and a one-line row, in pixels.
pub const CONTROL_HEIGHT: f32 = 32.0;

#[cfg(test)]
mod tests {
    use super::*;

    /// The relative luminance of WCAG 2.2.
    fn luminance(color: Rgb) -> f64 {
        let channel = |shift: u32| {
            let value = f64::from((color.0 >> shift) & 0xff) / 255.0;
            if value <= 0.040_45 {
                value / 12.92
            } else {
                ((value + 0.055) / 1.055).powf(2.4)
            }
        };
        0.2126f64.mul_add(
            channel(16),
            0.7152f64.mul_add(channel(8), 0.0722 * channel(0)),
        )
    }

    fn contrast(one: Rgb, other: Rgb) -> f64 {
        let (one, other) = (luminance(one), luminance(other));
        (one.max(other) + 0.05) / (one.min(other) + 0.05)
    }

    #[test]
    fn every_text_reads_on_each_surface_it_is_drawn_on() {
        let surfaces = [BACKGROUND, SURFACE, SURFACE_HOVER, SURFACE_SELECTED];
        let on_surfaces = [TEXT, TEXT_MUTED, DANGER_TEXT, WARNING];
        let on_fills = [ACCENT, ACCENT_HOVER, DANGER, DANGER_HOVER];
        let drawn = on_surfaces
            .into_iter()
            .flat_map(|text| surfaces.map(|surface| (text, surface)))
            .chain(on_fills.map(|fill| (ON_FILL, fill)));
        for (text, under) in drawn {
            let ratio = contrast(text, under);
            // The least contrast of body text (WCAG 2.2, success criterion 1.4.3).
            assert!(ratio >= 4.5, "{text:?} on {under:?} is {ratio:.2}");
        }
    }

    #[test]
    fn the_selection_is_the_colour_of_the_focus_at_one_third() {
        assert_eq!(TEXT_SELECTION, Rgba(0x6ea3_ff55));
    }
}
