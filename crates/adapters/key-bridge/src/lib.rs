//! The resident key slot of `tyr-agent` and Identity's ports on it.
//!
//! The slot holds the [`Keyring`] (and so the user key and the idle deadline) behind a mutex that
//! is never held across a key derivation, a network call or a disk call (`TM-MEM-14`): this crate
//! does no I/O. Every use of the user key goes through it.

mod identity;
mod slot;

pub use identity::SlotKeys;
pub use slot::{KdfTurn, KeySlot, Turn};
