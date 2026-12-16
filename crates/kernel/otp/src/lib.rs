//! The item TOTP secret formats and the code formatting (`bitwarden-contracts.md` section 18).
//!
//! Pure: no I/O, no clock, no `tyr-*` dependency and no primitive crate. The HMAC is computed by
//! the caller (`tyr-crypto`, `TM-CRYPTO-3`): [`TotpSecret::message`] gives the bytes to
//! authenticate and [`format_code`] turns the digest into the code. The key and the code zeroize
//! on drop and implement no `Clone`, `Debug` or `Display` (`TM-MEM-8`).

mod base32;
mod code;
mod parse;
mod percent;

pub use code::{Code, format_code};
pub use parse::{Algorithm, NotSupported, Output, TotpSecret, parse};
