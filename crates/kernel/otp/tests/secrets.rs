//! `TM-MEM-8`: the key and the code zeroize on drop and implement no printing or cloning trait.
//! Checked at compile time, as in `tyr-crypto`.

use core::fmt::{Debug, Display};

use tyr_otp::{Code, TotpSecret};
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
        assert_not_impl!($ty, PartialEq);
    )+};
}

assert_secret!(TotpSecret, Code);

#[test]
fn secret_types_have_the_compile_time_guarantees() {
    // The assertions above are checked when this file compiles; this test records that they ran.
}
