// Anonymous constants and inline `const { }` blocks inside function bodies
// and derived impls (#24): an array length (`[u8; 2]`), a repeat count
// (`[0u8; 4]`), a const generic argument and an enum discriminant are each
// type-checked on their own, not with the function around them. Run with
// `consts_pass.dylint.toml`, which covers module `covered` with a
// `[warrant_lint.default]`. Nothing here may be reported, and the lint must
// not crash rustc.

use warrant_macros::warrant;

const LEN: usize = 2;

// Called in an inline `const { }` block, which counts as part of the body it
// is written in, so it needs a claim there.
#[warrant(pure, deterministic)]
const fn width() -> usize {
    3
}

// Derived impls of the traits the table lists, on array fields, whose
// lengths are a literal, a const path, arithmetic and a const fn call.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Default, PartialOrd, Ord)]
pub struct Probe {
    pub a: [u8; 2],
    pub b: [u16; LEN * 2],
    pub c: [u8; width()],
    pub d: [[u8; 2]; LEN],
}

// The same with a const generic.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Buffer<T, const N: usize> {
    pub items: [T; N],
}

// An enum with array fields and discriminants that are expressions.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Shape {
    Dot([i8; 2]),
    Line { ends: [[i8; 2]; LEN] },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Default)]
#[repr(u8)]
pub enum Level {
    #[default]
    Low = 1 << 1,
    Mid = LEN as u8 * 4,
    High = width() as u8 + 10,
}

// A hand-written impl of a trait the table lists, with no claim, is checked
// quietly against the table's entry: its body walk meets a repeat count, an
// inline `const { }` block, which is type-checked with the body and walked,
// and a closure with array types.
pub struct Wide {
    pub cells: [u8; LEN * 2],
}

impl Default for Wide {
    fn default() -> Self {
        let first = const { width() as u8 };
        let fill = |cells: [u8; LEN * 2]| cells.map(|c| c.wrapping_add(first));
        Wide {
            cells: fill([0; LEN * 2]),
        }
    }
}

impl Clone for Wide {
    fn clone(&self) -> Self {
        let cells: [u8; { LEN + LEN }] = self.cells;
        Wide { cells }
    }
}

// A claimed function with every kind: array types, repeat expressions with
// a literal and a const generic count, an inline `const { }` block, a const
// generic argument written as an expression, and a closure with array types.
#[warrant(pure, deterministic)]
fn claimed<const N: usize>(x: u8) -> usize {
    let zeros = [0u8; 4];
    let copies: [u8; N] = [x; N];
    let wide: [u16; LEN * 2] = [1; LEN * 2];
    let limit = const { LEN * 8 };
    let buffer = Buffer::<u8, { LEN + 1 }> {
        items: [x; LEN + 1],
    };
    let sum = |values: [u8; 2]| -> usize { values.iter().map(|v| usize::from(*v)).sum() };
    let pairs: Vec<[u8; LEN]> = vec![[x; LEN]; 2];
    zeros.len() + copies.len() + wide.len() + limit + buffer.items.len() + sum([x; 2]) + pairs.len()
}

// The same in a function with no claim.
fn unclaimed<const N: usize>(x: u8) -> usize {
    let copies = [x; N];
    let inline = const { [7u8; LEN] };
    let probe = Probe::default();
    copies.len() + inline.len() + probe.a.len() + Level::High as usize
}

// Derived impls compared and copied in claimed code.
#[warrant(pure, deterministic)]
fn widen() -> usize {
    Wide::default().clone().cells.len()
}

#[warrant(pure, deterministic)]
fn compare(probe: &Probe, shape: Shape, level: Level) -> bool {
    let copy = *probe;
    let buffer = Buffer { items: [shape; 2] };
    let again = buffer;
    copy == *probe && again == buffer && level == Level::Mid && shape <= Shape::Dot([0; 2])
}

// Under a default: every function here is `pure, deterministic` unless it
// says otherwise.
mod covered {
    pub const SIZE: usize = 4;

    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Default)]
    pub struct Cell {
        pub bytes: [u8; SIZE],
        pub flags: [bool; 2],
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    pub enum Kind {
        Small = 1,
        Big = SIZE as isize * 2,
    }

    pub fn fill<const N: usize>(x: u8) -> [u8; N] {
        let block = const { [0u8; SIZE] };
        let mut out = [x; N];
        let shift = |cells: [Cell; 2]| cells[0].bytes[0];
        out[0] = block[0].wrapping_add(shift([Cell::default(); 2]));
        out
    }

    pub fn same(a: Cell, b: Cell, kind: Kind) -> bool {
        a == b && kind == Kind::Big
    }
}

// Unclaimed, so that it may call `unclaimed`.
fn main() {
    let _ = claimed::<3>(1);
    let _ = unclaimed::<3>(1);
    let probe = Probe::default();
    let _ = compare(&probe, Shape::Dot([1, 2]), Level::default());
    let _ = covered::fill::<2>(1);
    let _ = widen();
    let wide = Wide::default().clone();
    let _ = wide.cells.len();
    let _ = covered::same(
        covered::Cell::default(),
        covered::Cell::default(),
        covered::Kind::Small,
    );
    println!("{probe:?}");
}
