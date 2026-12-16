//! `TM-MEM-8`: every secret type zeroizes on drop and implements no printing, cloning or serde
//! trait. Checked at compile time: memory is not inspected after drop, because `unsafe_code` is
//! forbidden workspace-wide.

use core::fmt::{Debug, Display};

use serde::Serialize;
use serde::de::DeserializeOwned;
use tyr_crypto::{
    HmacDigest, ItemKey, MasterKey, MasterPasswordHash, Plaintext, SecretString,
    StretchedMasterKey, UserKey,
};
use zeroize::ZeroizeOnDrop;

const fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}

/// Fails to compile when `$ty` implements `$tr`: with it, the call is ambiguous.
macro_rules! assert_not_impl {
    ($ty:ty, $tr:path) => {
        const _: fn() = || {
            trait AmbiguousIfImpl<A> {
                fn some_item() {}
            }
            impl<T: ?Sized> AmbiguousIfImpl<()> for T {}
            impl<T: ?Sized + $tr> AmbiguousIfImpl<u8> for T {}
            let _ = <$ty as AmbiguousIfImpl<_>>::some_item;
        };
    };
}

macro_rules! assert_secret {
    ($($ty:ty),+ $(,)?) => {$(
        const _: () = assert_zeroize_on_drop::<$ty>();
        assert_not_impl!($ty, Clone);
        assert_not_impl!($ty, Copy);
        assert_not_impl!($ty, Debug);
        assert_not_impl!($ty, Display);
        assert_not_impl!($ty, Serialize);
        assert_not_impl!($ty, DeserializeOwned);
        assert_not_impl!($ty, AsRef<[u8]>);
        assert_not_impl!($ty, core::ops::Deref);
        assert_not_impl!($ty, PartialEq);
    )+};
}

assert_secret!(
    MasterKey,
    StretchedMasterKey,
    UserKey,
    ItemKey,
    MasterPasswordHash,
    SecretString,
    Plaintext,
    HmacDigest,
);

#[test]
fn secret_types_have_the_compile_time_guarantees() {
    // The assertions above are checked when this file compiles; this test records that they ran.
}
