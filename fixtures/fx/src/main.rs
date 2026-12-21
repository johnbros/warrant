//! A command line over the kernels. Cargo builds it only once the library
//! compiles under Flux, and Flux fails some of the library's functions, so
//! `cargo warrant prove` checks it in a further run of Flux, with the
//! library's functions that have no proofs entry left out (#110).

use warrant_macros::warrant;

/// `x * x`, clamped: it calls only a function of the library with a proof.
#[warrant(pure)]
fn square(x: i64) -> i64 {
    fx::mul24_clamped(x, x)
}

/// `x / d`, by `div_or_zero`, which Flux fails: left out of the library's
/// further run, so Flux fails this call too.
#[warrant(effects(may_panic))]
fn ratio(x: i64, d: i64) -> i64 {
    fx::div_or_zero(x, d)
}

/// `a + b + b`, by `add_twice`, which Flux verifies and whose proof is not
/// recorded: left out too.
#[warrant(effects(may_panic))]
fn sum3(a: i32, b: i32) -> i32 {
    fx::add_twice(a, b)
}

fn main() {
    println!("{} {} {}", square(1 << 23), ratio(6, 3), sum3(1, 2));
}
