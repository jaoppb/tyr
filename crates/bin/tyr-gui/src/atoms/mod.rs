//! Atoms: one control each, with no knowledge of what it is used for.

mod button;
mod checkbox;
mod divider;
mod icon;
mod label;
mod text_input;

pub use button::{Button, ButtonVariant};
pub use checkbox::Checkbox;
pub use divider::Divider;
pub use icon::{Icon, IconName};
pub use label::Label;
pub use text_input::{TextInput, TextInputEvent};

pub(crate) use text_input::bind_keys;
