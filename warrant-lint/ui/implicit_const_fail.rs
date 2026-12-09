// `const fn`s whose bodies are read (#76): run with
// `implicit_const_fail.dylint.toml`, which charges std's implicit panics
// and the run-time checks of operators, overflow included, and covers
// module `covered` with a `[warrant_lint.default]`. A `const fn` is left
// out only if no other crate can reach it and every use of it is evaluated
// by the compiler; each here can run at run time, so its body is read and
// charged, and the help gives the `match` form of the rewrite, since
// `Option::unwrap_or` is not a stable `const fn`.

use warrant_macros::warrant;

// Used in a `const` item and also called at run time.
#[warrant(pure, deterministic)]
const fn per_row(width: u32, n: u32) -> u32 {
    width / n
}

const ROWS: u32 = per_row(64, 8);

// Reachable from outside the crate.
#[warrant(pure, deterministic)]
pub const fn exported(a: u32, b: u32) -> u32 {
    a % b
}

// Named as a value in a run-time body: a function pointer can be called at
// run time.
#[warrant(pure, deterministic)]
const fn scaled(a: u64, b: u64) -> u64 {
    a * b
}

fn pick() -> fn(u64, u64) -> u64 {
    scaled
}

// Named as a value in a `const` item, the same.
#[warrant(pure, deterministic)]
const fn halve(a: i32, b: i32) -> i32 {
    -(a / b)
}

const HALVE: fn(i32, i32) -> i32 = halve;

// Called in a closure, which runs at run time.
#[warrant(pure, deterministic)]
const fn at(xs: &[u8], i: usize) -> u8 {
    xs[i]
}

fn first(xs: &[u8]) -> u8 {
    let get = |i| at(xs, i);
    get(0)
}

// A chain: `inner` is called only by `outer`, which is called at run time,
// so both are read.
#[warrant(pure, deterministic)]
const fn inner(a: i64, b: i64) -> i64 {
    a.div_euclid(b)
}

#[warrant(pure, deterministic)]
const fn outer(a: i64, b: i64) -> i64 {
    inner(a, b) + 1
}

const OUTER: i64 = outer(10, 3);

// Under a default, called at run time.
mod covered {
    pub const fn shift(a: u16, b: u16) -> u16 {
        a.rem_euclid(b) + a.next_power_of_two()
    }
}

fn main() {
    let n = std::env::args().count();
    let _ = (ROWS, per_row(64, n as u32), exported(1, 2), pick()(1, 2));
    let _ = (HALVE(4, 2), first(&[1]), OUTER, outer(n as i64, 2));
    let _ = covered::shift(n as u16, 3);
}
