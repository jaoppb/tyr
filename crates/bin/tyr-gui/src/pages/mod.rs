//! Pages: a template filled with the forms of one moment of an account, joined to the agent
//! through a [`crate::backend::Backend`]. [`Shell`] shows the page the state of the profile
//! calls for.

mod shell;
mod sign_in;
mod unlock;
mod vault;

use zeroize::Zeroizing;

use crate::backend::SecretBytes;

pub use shell::Shell;
pub use sign_in::{By, SignInPage, SignedIn};
pub use unlock::UnlockPage;
pub use vault::VaultPage;

/// A page changed the state of the profile, or found that it changed: lock, log-out, unlock, a
/// sync. Or it found no agent. What the profile is now has to be asked again.
#[derive(Clone, Copy, Debug)]
pub struct SessionChanged;

/// Moves a typed secret into the type the agent takes. The bytes are moved, not copied.
fn secret(mut text: Zeroizing<String>) -> SecretBytes {
    SecretBytes::from_zeroizing(Zeroizing::new(std::mem::take(&mut *text).into_bytes()))
}

/// What was typed in a field that may be left empty.
fn filled(text: String) -> Option<String> {
    (!text.is_empty()).then_some(text)
}
