// Implicit panics of built-in operators, charged (#70): run with
// `implicit_ops_fail.dylint.toml`, which says `implicit_panics = ["bounds",
// "division", "overflow"]`. Each operator here has a run-time check rustc
// builds in (an index out of bounds, a zero divisor, `MIN / -1`, an
// overflow), and each check that may fail breaks a claim without
// `may_panic`, at the operator.

use warrant_macros::warrant;

const ARRAY: [u8; 4] = [1, 2, 3, 4];

pub enum Kind {
    A,
    B,
}

// Indexing an array with an index that comes from a value: `kind as usize`
// is below 4 for this enum, but nothing in the body says so.
#[warrant(pure, deterministic)]
fn table(kind: Kind) -> u8 {
    ARRAY[kind as usize]
}

// Indexing a slice, with a constant index too: a slice's length is not known.
#[warrant(pure, deterministic)]
fn slices(s: &[u8], i: usize) -> u8 {
    s[i] & s[0]
}

// Assigning through an index is checked the same way.
#[warrant(pure, deterministic)]
fn store(v: &mut [u32; 8], i: usize, x: u32) {
    v[i] = x;
}

// Division and remainder by a divisor that comes from a value. A signed one
// also checks `MIN / -1`, in the same diagnostic.
#[warrant(pure, deterministic)]
fn divides(a: u32, b: u32, c: i32, d: i32) -> i64 {
    i64::from(a / b) + i64::from(c % d)
}

// A constant `-1` divisor can't be zero, but `i32::MIN / -1` overflows.
#[warrant(pure, deterministic)]
fn negated(x: i32) -> i32 {
    x / -1
}

// Compound assignments are checked like the operators.
#[warrant(pure, deterministic)]
fn assigns(mut total: u64, parts: u64) -> u64 {
    total /= parts;
    total += 1;
    total
}

// Overflow: `+`, `-`, `*`, negation and a shift by a value.
#[warrant(pure, deterministic)]
fn arithmetic(a: i32, b: i32, n: u32) -> i32 {
    let sum = a + b;
    let product = sum * 3;
    -(product - a) << n
}

// A helper without a claim, followed from a function with one (#54, #66):
// its index is charged with the chain that reaches it.
fn middle(s: &[u16], i: usize) -> u16 {
    s[i]
}

fn helper(s: &[u16], i: usize) -> u16 {
    middle(s, i)
}

#[warrant(pure, deterministic)]
fn through_helpers(s: &[u16]) -> u16 {
    helper(s, 2)
}

// A closure's body is part of the function it is written in. On a
// reference, `x / d` is no built-in operator but a call of std's impl for
// `&u32`, keyed `u32::div`, which `division` charges as well.
#[warrant(pure, deterministic)]
fn closure(xs: &[u32], d: u32) -> Vec<u32> {
    xs.iter()
        .map(|&x| x / d)
        .chain(xs.iter().map(|x| x / d))
        .collect()
}

// Without `pure`, a `deterministic` function still has no effects to allow.
#[warrant(deterministic)]
fn only_deterministic(a: usize, b: usize) -> usize {
    a % b
}

// A shift by a value, on `usize`: the mask the help offers is right at every
// pointer width, in the amount's type (#127). In a `const fn` it needs no
// other form.
#[warrant(pure, deterministic)]
fn shifts(x: usize, n: u32, k: usize) -> usize {
    x << n ^ x >> k
}

#[warrant(pure, deterministic)]
const fn shifts_const(x: u128, n: u8) -> u128 {
    x >> n
}

fn main() {
    let _ = table(Kind::A);
    let _ = table(Kind::B);
    let _ = slices(&[1], 0);
    store(&mut [0; 8], 1, 2);
    let _ = divides(4, 2, 4, 2);
    let _ = negated(3);
    let _ = assigns(4, 2);
    let _ = arithmetic(1, 2, 3);
    let _ = through_helpers(&[1, 2, 3]);
    let _ = closure(&[4], 2);
    let _ = only_deterministic(4, 3);
    let _ = shifts(1, 2, 3);
    let _ = shifts_const(1, 2);
}
