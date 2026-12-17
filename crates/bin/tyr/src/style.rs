//! Colour: decoration only.
//!
//! Every word stays in the text, so nothing is carried by colour alone,
//! and a value that comes from the vault or the user is never painted. Whether a stream is
//! painted at all is decided once, by [`crate::globals::color_enabled`].

use std::fmt;

use anstyle::{AnsiColor, Effects, Style};

/// A fixed label (`id:`, a configuration key) and the `tyr:` prefix of a message.
pub const LABEL: Style = Style::new().effects(Effects::BOLD);
/// A secondary column: an ID, the source of a configuration value.
pub const DIM: Style = Style::new().effects(Effects::DIMMED);
/// A good state: `unlocked`, `reachable`, `logged in`.
pub const GOOD: Style = Style::new().fg_color(Some(anstyle::Color::Ansi(AnsiColor::Green)));
/// A state that needs attention: `locked`, `unreachable`, `not logged in`.
pub const ATTENTION: Style = Style::new().fg_color(Some(anstyle::Color::Ansi(AnsiColor::Yellow)));
/// The `tyr:` prefix of an error.
pub const ERROR: Style = Style::new()
    .fg_color(Some(anstyle::Color::Ansi(AnsiColor::Red)))
    .effects(Effects::BOLD);
/// The `warning:` word of a warning.
pub const WARNING: Style = Style::new()
    .fg_color(Some(anstyle::Color::Ansi(AnsiColor::Yellow)))
    .effects(Effects::BOLD);

/// `text` in `style` when `on`, else as it is.
pub struct Paint<'a> {
    style: Option<Style>,
    text: &'a str,
}

/// Paint `text` in `style` when `on`.
#[must_use]
pub const fn paint(on: bool, style: Style, text: &str) -> Paint<'_> {
    Paint {
        style: if on { Some(style) } else { None },
        text,
    }
}

impl fmt::Display for Paint<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.style {
            Some(style) => write!(f, "{style}{}{style:#}", self.text),
            None => f.write_str(self.text),
        }
    }
}

/// The clap styles of the help: the same palette.
#[must_use]
pub const fn clap_styles() -> clap::builder::Styles {
    clap::builder::Styles::styled()
        .header(LABEL)
        .usage(LABEL)
        .literal(GOOD)
        .placeholder(DIM)
        .error(ERROR)
        .valid(GOOD)
        .invalid(ATTENTION)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn off_is_the_text_and_on_wraps_it() {
        assert_eq!(paint(false, GOOD, "unlocked").to_string(), "unlocked");
        let on = paint(true, GOOD, "unlocked").to_string();
        assert!(on.starts_with('\x1b') && on.contains("unlocked") && on.ends_with("\x1b[0m"));
    }
}
