// `const fn`s that only ever run at compile time (#76): run with
// `implicit_const_pass.dylint.toml`, which charges std's implicit panics
// and the run-time checks of operators, overflow included, and covers
// module `covered` with a `[warrant_lint.default]`. Each function here
// would be charged for a division, an overflow or an index if its body
// were read, but none is reachable from outside the crate and every use
// of each is evaluated by the compiler, where a failing check is a compile error, not a panic: a
// `const` or `static` item, an array length, a repeat count, a const generic
// argument, an enum discriminant, an inline `const { }` block, or another
// such function. Nothing here may be reported.

use warrant_macros::warrant;

// Used only in a `const` item.
#[warrant(pure, deterministic)]
const fn cells(width: u32, per: u32) -> u32 {
    width / per
}

const CELLS: u32 = cells(64, 8);

// Used only in an array length and a repeat count, in a `static`.
#[warrant(pure, deterministic)]
const fn doubled(n: usize) -> usize {
    n * 2
}

static TABLE: [u8; doubled(4)] = [0; doubled(2) * 2];

// Used only in enum discriminants.
#[warrant(pure, deterministic)]
const fn step(n: u8) -> u8 {
    n * 16
}

#[derive(Clone, Copy)]
#[repr(u8)]
enum Level {
    Low = step(1),
    High = step(2),
}

// Used only in a const generic argument.
struct Grid<const N: usize>;

#[warrant(pure, deterministic)]
const fn side(n: usize) -> usize {
    n + 1
}

#[warrant(pure, deterministic)]
fn grid() -> Grid<{ side(3) }> {
    Grid
}

// Used only in an inline `const { }` block in a run-time body.
#[warrant(pure, deterministic)]
const fn third(xs: &[u32]) -> u32 {
    xs[2] % xs[0]
}

#[warrant(pure, deterministic)]
fn inline() -> u32 {
    const { third(&[4, 5, 6]) }
}

// A chain: `inner` is called only by `outer`, which is used only in a
// `const` item.
#[warrant(pure, deterministic)]
const fn inner(a: i32, b: i32) -> i32 {
    a.div_euclid(b)
}

#[warrant(pure, deterministic)]
const fn outer(a: i32) -> i32 {
    inner(a, 3) - inner(a, 7)
}

const OUTER: i32 = outer(100);

// A cycle, used only in a `const` item.
#[warrant(pure, deterministic)]
const fn even(n: u32) -> bool {
    if n == 0 { true } else { odd(n - 1) }
}

#[warrant(pure, deterministic)]
const fn odd(n: u32) -> bool {
    if n == 0 { false } else { even(n - 1) }
}

const EVEN: bool = even(10);

// Inherent methods, called by path and by method syntax, used only in an
// associated `const`.
struct Size(u32);

impl Size {
    #[warrant(pure, deterministic)]
    const fn area(&self) -> u32 {
        self.0 * self.0
    }

    #[warrant(pure, deterministic)]
    const fn per(&self, n: u32) -> u32 {
        Size::area(self) / n
    }

    const QUARTER: u32 = Size(8).per(4);
}

// Under a default, `pub` within a private module, so not reachable from
// outside the crate.
mod covered {
    pub const fn columns(width: u64, per: u64) -> u64 {
        width % per + width / per
    }

    pub const COLUMNS: u64 = columns(80, 6);
}

fn main() {
    let _ = (CELLS, TABLE.len(), Level::Low as u8, Level::High as u8);
    let _ = (
        grid(),
        inline(),
        OUTER,
        EVEN,
        Size::QUARTER,
        covered::COLUMNS,
    );
}
