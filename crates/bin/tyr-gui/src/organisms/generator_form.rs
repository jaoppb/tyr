//! The form of the generator: what kind of value to make, its options, and the value made
//! (`cli-surface.md` section 3.17, whose defaults and ranges these are).

use std::ops::RangeInclusive;

use gpui::{
    App, AppContext, Context, Entity, EventEmitter, IntoElement, ParentElement, Render,
    SharedString, Styled, Window, div, prelude::FluentBuilder, px, rgb,
};
use zeroize::Zeroizing;

use crate::atoms::{Button, ButtonVariant, Checkbox, IconName, Label, TextInput, TextInputEvent};
use crate::molecules::{Choice, FormField, Segmented};
use crate::theme;

/// The width of the form, in pixels.
const WIDTH: f32 = 320.0;

/// The characters a password may have.
const LENGTH: RangeInclusive<u8> = 1..=128;
/// The words a passphrase may have.
const WORDS: RangeInclusive<u8> = 3..=20;

const PASSWORD: &str = "password";
const PASSPHRASE: &str = "passphrase";

/// `Generate` was clicked, or Enter pressed in a field: the person wants a value made from
/// [`GeneratorForm::options`], which [`GeneratorForm::set_value`] then shows.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct GenerateRequested;

/// What to generate.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum GeneratorOptions {
    /// A password of `length` characters, from the kinds that are on.
    Password {
        /// The number of characters.
        length: u8,
        /// Lower-case letters.
        lowercase: bool,
        /// Upper-case letters.
        uppercase: bool,
        /// Digits.
        digits: bool,
        /// Symbols.
        symbols: bool,
    },
    /// A passphrase of `words` words.
    Passphrase {
        /// The number of words.
        words: u8,
        /// What is put between two words. It may be empty.
        separator: String,
        /// Whether each word starts with a capital.
        capitalize: bool,
        /// Whether one word gets a digit.
        include_digit: bool,
    },
}

/// One yes-or-no option of the form: its place in [`GeneratorForm::on`].
#[derive(Clone, Copy)]
enum Switch {
    Lowercase,
    Uppercase,
    Digits,
    Symbols,
    Capitalize,
    IncludeDigit,
}

/// The generator form. It generates nothing: it holds the options and reports
/// [`GenerateRequested`].
///
/// It checks only that its two numbers are numbers in their range; what the options mean together
/// is for the generator to refuse.
pub struct GeneratorForm {
    passphrase: bool,
    length: Entity<TextInput>,
    words: Entity<TextInput>,
    separator: Entity<TextInput>,
    /// Whether each [`Switch`] is on.
    on: [bool; 6],
    value: Option<Zeroizing<String>>,
    error: Option<SharedString>,
}

impl EventEmitter<GenerateRequested> for GeneratorForm {}

fn number_in(text: &str, range: &RangeInclusive<u8>) -> Option<u8> {
    match text.trim().parse() {
        Ok(number) if range.contains(&number) => Some(number),
        _ => None,
    }
}

impl GeneratorForm {
    /// A form with the defaults of `tyr password generate`, and no value yet.
    #[must_use]
    pub fn new(cx: &mut Context<Self>) -> Self {
        let field = |text: &str, cx: &mut Context<Self>| {
            let input = cx.new(|cx| {
                let mut input = TextInput::new(cx);
                input.set_text(text, cx);
                input
            });
            cx.subscribe(&input, |_, _, event, cx| {
                if *event == TextInputEvent::Submitted {
                    cx.emit(GenerateRequested);
                }
            })
            .detach();
            input
        };
        Self {
            passphrase: false,
            length: field("20", cx),
            words: field("6", cx),
            separator: field("-", cx),
            on: [true, true, true, true, false, false],
            value: None,
            error: None,
        }
    }

    /// The options as they are set.
    ///
    /// # Errors
    ///
    /// The message to show when the length or the number of words is not a number in its range.
    pub fn options(&self, cx: &App) -> Result<GeneratorOptions, SharedString> {
        if self.passphrase {
            let words = number_in(self.words.read(cx).text(), &WORDS)
                .ok_or("The number of words must be from 3 to 20.")?;
            return Ok(GeneratorOptions::Passphrase {
                words,
                separator: self.separator.read(cx).text().to_owned(),
                capitalize: self.is_on(Switch::Capitalize),
                include_digit: self.is_on(Switch::IncludeDigit),
            });
        }
        let length = number_in(self.length.read(cx).text(), &LENGTH)
            .ok_or("The length must be from 1 to 128.")?;
        Ok(GeneratorOptions::Password {
            length,
            lowercase: self.is_on(Switch::Lowercase),
            uppercase: self.is_on(Switch::Uppercase),
            digits: self.is_on(Switch::Digits),
            symbols: self.is_on(Switch::Symbols),
        })
    }

    const fn is_on(&self, switch: Switch) -> bool {
        self.on[switch as usize]
    }

    /// Shows the value generated, or removes the one shown. The form wipes its copy when it is
    /// replaced and when the form is dropped.
    pub fn set_value(&mut self, value: Option<Zeroizing<String>>, cx: &mut Context<Self>) {
        self.value = value;
        cx.notify();
    }

    /// Sets the message under the options, or removes it.
    pub fn set_error(&mut self, message: Option<SharedString>, cx: &mut Context<Self>) {
        self.error = message;
        cx.notify();
    }

    fn switch(&self, switch: Switch, label: &'static str, cx: &Context<Self>) -> Checkbox {
        let index = switch as usize;
        Checkbox::new(index, label, self.on[index]).on_toggle(cx.listener(
            move |form, on: &bool, _, cx| {
                form.on[index] = *on;
                cx.notify();
            },
        ))
    }

    fn password_options(&self, cx: &Context<Self>) -> impl IntoElement + use<> {
        div()
            .flex()
            .flex_col()
            .gap_1()
            .child(FormField::new("Length", self.length.clone()))
            .child(self.switch(Switch::Lowercase, "Lower-case letters", cx))
            .child(self.switch(Switch::Uppercase, "Upper-case letters", cx))
            .child(self.switch(Switch::Digits, "Digits", cx))
            .child(self.switch(Switch::Symbols, "Symbols", cx))
    }

    fn passphrase_options(&self, cx: &Context<Self>) -> impl IntoElement + use<> {
        div()
            .flex()
            .flex_col()
            .gap_1()
            .child(FormField::new("Words", self.words.clone()))
            .child(FormField::new("Separator", self.separator.clone()))
            .child(self.switch(Switch::Capitalize, "Capitalize each word", cx))
            .child(self.switch(Switch::IncludeDigit, "Include a digit", cx))
    }
}

impl Render for GeneratorForm {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let kinds = vec![
            Choice {
                id: PASSWORD.into(),
                label: "Password".into(),
            },
            Choice {
                id: PASSPHRASE.into(),
                label: "Passphrase".into(),
            },
        ];
        let kind = if self.passphrase {
            PASSPHRASE
        } else {
            PASSWORD
        };
        let value = self.value.as_ref().map(|value| {
            div()
                .w_full()
                .p_2()
                .rounded_md()
                .bg(rgb(theme::SURFACE))
                .text_sm()
                .text_color(rgb(theme::TEXT))
                .child(SharedString::from(value.as_str().to_owned()))
        });
        div()
            .w(px(WIDTH))
            .flex()
            .flex_col()
            .gap_3()
            .child(Label::new("Generator").heading())
            .child(Segmented::new("kind", kinds, kind).on_select(cx.listener(
                |form, id: &SharedString, _, cx| {
                    form.passphrase = id.as_ref() == PASSPHRASE;
                    cx.notify();
                },
            )))
            .map(|form| {
                if self.passphrase {
                    form.child(self.passphrase_options(cx))
                } else {
                    form.child(self.password_options(cx))
                }
            })
            .when_some(self.error.clone(), |form, message| {
                form.child(Label::new(message).danger())
            })
            .children(value)
            .child(
                Button::new("generate", "Generate")
                    .icon(IconName::RefreshCw)
                    .variant(ButtonVariant::Primary)
                    .on_click(cx.listener(|_, _, _, cx| cx.emit(GenerateRequested))),
            )
    }
}

#[cfg(test)]
mod tests {
    use gpui::{Entity, TestAppContext, VisualTestContext};

    use super::*;

    fn form(cx: &mut TestAppContext) -> (Entity<GeneratorForm>, &mut VisualTestContext) {
        cx.update(crate::init);
        cx.add_window_view(|_, cx| GeneratorForm::new(cx))
    }

    fn options(
        form: &Entity<GeneratorForm>,
        cx: &VisualTestContext,
    ) -> Result<GeneratorOptions, SharedString> {
        form.read_with(cx, GeneratorForm::options)
    }

    #[gpui::test]
    fn a_new_form_asks_for_what_the_command_line_makes_by_default(cx: &mut TestAppContext) {
        let (form, cx) = form(cx);
        assert_eq!(
            options(&form, cx),
            Ok(GeneratorOptions::Password {
                length: 20,
                lowercase: true,
                uppercase: true,
                digits: true,
                symbols: true,
            })
        );
        form.update(cx, |form, _| form.passphrase = true);
        assert_eq!(
            options(&form, cx),
            Ok(GeneratorOptions::Passphrase {
                words: 6,
                separator: "-".to_owned(),
                capitalize: false,
                include_digit: false,
            })
        );
    }

    #[gpui::test]
    fn a_length_outside_1_to_128_or_that_is_no_number_gives_no_options(cx: &mut TestAppContext) {
        let (form, cx) = form(cx);
        let length = form.read_with(cx, |form, _| form.length.clone());
        for refused in ["0", "129", "twenty", ""] {
            length.update(cx, |length, cx| length.set_text(refused, cx));
            assert!(options(&form, cx).is_err(), "{refused:?} was accepted");
        }
        for accepted in ["1", "128", " 64 "] {
            length.update(cx, |length, cx| length.set_text(accepted, cx));
            assert!(options(&form, cx).is_ok(), "{accepted:?} was refused");
        }
    }

    #[gpui::test]
    fn a_passphrase_takes_3_to_20_words_and_may_have_an_empty_separator(cx: &mut TestAppContext) {
        let (form, cx) = form(cx);
        form.update(cx, |form, _| form.passphrase = true);
        let (words, separator) =
            form.read_with(cx, |form, _| (form.words.clone(), form.separator.clone()));
        for refused in ["2", "21"] {
            words.update(cx, |words, cx| words.set_text(refused, cx));
            assert!(options(&form, cx).is_err(), "{refused:?} was accepted");
        }
        words.update(cx, |words, cx| words.set_text("3", cx));
        separator.update(cx, TextInput::clear);
        assert_eq!(
            options(&form, cx),
            Ok(GeneratorOptions::Passphrase {
                words: 3,
                separator: String::new(),
                capitalize: false,
                include_digit: false,
            })
        );
    }
}
