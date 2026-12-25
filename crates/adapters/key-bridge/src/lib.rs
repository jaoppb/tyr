//! The resident key slot of `tyr-agent` and the ports of Identity and Vault on it.
//!
//! The slot holds the [`Keyring`] (and so the user key and the idle deadline) behind a mutex that
//! is never held across a key derivation, a network call or a disk call (`TM-MEM-14`): this crate
//! does no I/O. Every use of the user key goes through it.

mod identity;
mod slot;
mod vault;

pub use identity::SlotKeys;
pub use slot::{KdfTurn, KeySlot, SlotBlock, SlotRef, Turn};
pub use vault::VaultKeys;
