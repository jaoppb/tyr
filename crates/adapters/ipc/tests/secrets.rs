//! `TM-MEM-8`: the secret-holding types of the wire zeroize on drop and implement no `Clone`,
//! `Debug` or `Display`. Checked at compile time; zeroization is asserted by type, never by reading
//! memory (`unsafe` is forbidden).

use std::fmt::{Debug, Display};
use std::marker::PhantomData;

use tyr_ipc::{
    Decrypt, DecryptOk, Encrypt, EncryptItem, GroupAnswer, ItemAnswer, LineBuffer, LineReader,
    PasswordHash, SecretBytes, SecretText, TotpOk, Unlock,
};
use zeroize::ZeroizeOnDrop;

/// `implements!(T, Trait)` is a constant: whether `T` implements `Trait`.
macro_rules! implements {
    ($type:ty, $trait:path) => {{
        #[allow(dead_code, reason = "the fallback is only read through its constant")]
        trait Fallback {
            const YES: bool = false;
        }
        impl<T> Fallback for T {}
        struct Probe<T>(PhantomData<T>);
        #[allow(dead_code, reason = "the probe is only read through its constant")]
        impl<T: $trait> Probe<T> {
            const YES: bool = true;
        }
        Probe::<$type>::YES
    }};
}

macro_rules! secret {
    ($type:ty) => {
        const _: () = {
            assert!(!implements!($type, Clone), "must not be Clone");
            assert!(!implements!($type, Debug), "must not be Debug");
            assert!(!implements!($type, Display), "must not be Display");
        };
    };
}

secret!(SecretBytes);
secret!(SecretText);
secret!(Unlock);
secret!(PasswordHash);
secret!(Encrypt);
secret!(EncryptItem);
secret!(DecryptOk);
secret!(TotpOk);
secret!(GroupAnswer);
secret!(LineBuffer);
secret!(LineReader);

const _: () = {
    assert!(implements!(SecretBytes, ZeroizeOnDrop));
    assert!(implements!(SecretText, ZeroizeOnDrop));
    assert!(!implements!(ItemAnswer, Clone));
    assert!(!implements!(Decrypt, Display));
};

#[test]
fn the_probe_detects_what_it_should() {
    assert!(implements!(String, Clone));
    assert!(!implements!(SecretBytes, Clone));
}
