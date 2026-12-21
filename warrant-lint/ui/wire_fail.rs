// `wire(version = PATH)` claims (M4a) that name no integer constant with
// one value, each reported by `warrant_wire` at the path: a `&str`
// constant, a `static`, a function, a trait's associated constant read
// through a type. And a function with two of the items the attribute
// inserts, written by hand (the attribute refuses a second claim itself).
// The same for further version constants named with `also` (#106), and
// an `also` naming the group's own constant by another path, or with no
// `version`, written by hand.

use warrant_macros::warrant;

pub const NAME: &str = "3";
pub static STATIC_VERSION: u32 = 1;

pub struct Frame;

pub trait Versioned {
    const VERSION: u32;
}

impl Versioned for Frame {
    const VERSION: u32 = 2;
}

#[warrant(wire(version = NAME))]
pub fn by_name() {}

#[warrant(pure, wire(version = STATIC_VERSION))]
pub fn by_static() {}

pub fn helper() {}

#[warrant(wire(version = helper))]
pub fn by_function() {}

#[warrant(wire(version = Frame::VERSION))]
pub fn by_trait() {}

pub const A: u32 = 1;
pub const B: u32 = 2;

pub fn twice() {
    const _: () = {
        const __WARRANT_WIRE: () = {
            let _ = A;
        };
        __WARRANT_WIRE
    };
    const _: () = {
        const __WARRANT_WIRE: () = {
            let _ = B;
        };
        __WARRANT_WIRE
    };
}

#[warrant(wire(version = A, also = NAME, also = STATIC_VERSION))]
pub fn also_not_integers() {}

#[warrant(wire(version = A, also = crate::A))]
pub fn also_itself() {}

pub fn also_alone() {
    const _: () = {
        const __WARRANT_WIRE_ALSO: () = {
            let _ = B;
        };
        __WARRANT_WIRE_ALSO
    };
}

// The level in force at the function counts.
#[allow(warrant_wire)]
#[warrant(wire(version = NAME))]
pub fn allowed() {}

fn main() {
    by_name();
    by_static();
    by_function();
    by_trait();
    twice();
    also_not_integers();
    also_itself();
    also_alone();
    allowed();
}
