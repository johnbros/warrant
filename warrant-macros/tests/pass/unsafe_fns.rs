//! `unsafe` functions and methods, kept out of `declare.rs` because the
//! workspace forbids `unsafe_code` and trybuild builds these on their own.

use warrant_macros::warrant;

#[warrant(pure)]
pub unsafe extern "C" fn c_abs(x: i32) -> i32 {
    x.abs()
}

#[warrant(pure)]
const unsafe fn id(x: u32) -> u32 {
    x
}

trait Raw {
    #[warrant(pure)]
    unsafe fn raw(&self) -> u32;
}

struct S;

impl Raw for S {
    #[warrant(pure)]
    unsafe fn raw(&self) -> u32 {
        1
    }
}

impl S {
    #[warrant(effects(fs))]
    pub(crate) async unsafe fn later(&self) -> u32 {
        2
    }
}

fn main() {
    let total = unsafe { c_abs(-3) + id(4) as i32 + S.raw() as i32 };
    assert_eq!(total, 8);
    drop(unsafe { S.later() });
}
