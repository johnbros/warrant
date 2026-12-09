// With overflow checks off (`-C overflow-checks=off`, as in a release
// build), `+`, `-`, `*`, negation and shifts wrap instead of panicking, and
// rustc builds no check for them: `overflow` in `implicit_panics` (#70,
// `implicit_wrap_pass.dylint.toml`) has nothing to charge. Nothing here may
// be reported.

use warrant_macros::warrant;

#[warrant(pure, deterministic)]
fn arithmetic(a: i32, b: i32, n: u32) -> i32 {
    let sum = a + b;
    let product = sum * 3;
    -(product - a) << n
}

fn main() {
    let _ = arithmetic(1, 2, 3);
}
