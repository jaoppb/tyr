//! The one-time code of an item and how long it still holds.

use gpui::{
    App, IntoElement, ParentElement, RenderOnce, SharedString, Styled, Window, div, px, relative,
};

use crate::atoms::Label;
use crate::theme;

/// From this many seconds down, the bar warns that the code is about to change.
const WARNING_SECS: u32 = 5;

/// A one-time code, in two groups, over a bar that empties as its period runs out.
#[derive(IntoElement)]
pub struct TotpCode {
    code: SharedString,
    remaining_secs: u32,
    period: u32,
}

impl TotpCode {
    /// A code that holds for `remaining_secs` more of its `period` seconds.
    #[must_use]
    pub fn new(code: impl Into<SharedString>, remaining_secs: u32, period: u32) -> Self {
        Self {
            code: code.into(),
            remaining_secs,
            period,
        }
    }
}

/// The code in two halves, as authenticators show it. A code of fewer than six characters, or of
/// an odd number of them, is left whole.
fn grouped(code: &str) -> String {
    let length = code.chars().count();
    if length < 6 || !length.is_multiple_of(2) {
        return code.to_owned();
    }
    let middle = code
        .char_indices()
        .nth(length / 2)
        .map_or(code.len(), |(index, _)| index);
    format!("{} {}", &code[..middle], &code[middle..])
}

/// The part of the period that is left, from 0 to 1.
fn fraction_left(remaining_secs: u32, period: u32) -> f32 {
    if period == 0 {
        return 0.0;
    }
    // In thousandths, which `f32` holds exactly and a bar this wide cannot tell apart.
    let thousandths = (u64::from(remaining_secs) * 1000 / u64::from(period)).min(1000);
    u16::try_from(thousandths).map_or(1.0, |left| f32::from(left) / 1000.0)
}

impl RenderOnce for TotpCode {
    fn render(self, _window: &mut Window, _cx: &mut App) -> impl IntoElement {
        let bar = if self.remaining_secs <= WARNING_SECS {
            theme::METER_LOW
        } else {
            theme::METER
        };
        div()
            .w_full()
            .flex()
            .flex_col()
            .gap_1()
            .child(Label::new("Verification code").muted())
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap_2()
                    .child(
                        div()
                            .text_lg()
                            .text_color(theme::TEXT)
                            .child(grouped(&self.code)),
                    )
                    .child(Label::new(format!("{} s", self.remaining_secs)).muted()),
            )
            .child(
                div()
                    .w_full()
                    .h(px(3.0))
                    .rounded_full()
                    .bg(theme::BORDER)
                    .child(
                        div()
                            .h_full()
                            .rounded_full()
                            .w(relative(fraction_left(self.remaining_secs, self.period)))
                            .bg(bar),
                    ),
            )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_code_of_six_or_eight_digits_is_shown_in_two_halves() {
        assert_eq!(grouped("123456"), "123 456");
        assert_eq!(grouped("01234567"), "0123 4567");
    }

    #[test]
    fn a_short_or_odd_code_is_left_whole() {
        // The five characters of a Steam code.
        assert_eq!(grouped("2BK4N"), "2BK4N");
        assert_eq!(grouped("1234567"), "1234567");
    }

    #[test]
    fn the_bar_is_full_at_the_start_of_a_period_and_never_overflows() {
        assert!((fraction_left(30, 30) - 1.0).abs() < f32::EPSILON);
        assert!((fraction_left(15, 30) - 0.5).abs() < f32::EPSILON);
        assert!((fraction_left(45, 30) - 1.0).abs() < f32::EPSILON);
        assert!(fraction_left(10, 0).abs() < f32::EPSILON);
        // The seconds are the ones the agent tells, however many.
        assert!((fraction_left(u32::MAX / 2, u32::MAX) - 0.499).abs() < f32::EPSILON);
        assert!((fraction_left(u32::MAX, 30) - 1.0).abs() < f32::EPSILON);
    }
}
