// Std calls whose only documented panic the shape of an argument rules out
// (#83), each accepted under `pure, deterministic` with the built-in table
// alone: an index of `0`, which is never past the end or off a char
// boundary, and a range with one bound or none, which has no pair of bounds
// to be out of order (only `..` where the bounds can also be past the end).
// The families are `[warrant_lint.index]` and `[warrant_lint.range]` in
// `std.toml`. The lint is silent.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use warrant_macros::warrant;

const ZERO: usize = 0;

// --- An index of `0` --------------------------------------------------------

#[warrant(pure, deterministic)]
fn push_front(v: &mut Vec<u32>, x: u32) {
    v.insert(0, x);
}

#[warrant(pure, deterministic)]
fn push_front_deque(v: &mut VecDeque<u32>, x: u32) {
    v.insert(0, x);
}

#[warrant(pure, deterministic)]
fn prepend(s: &mut String, c: char) {
    s.insert(0, c);
}

// A `const` item, and a local assigned once from a literal.
#[warrant(pure, deterministic)]
fn prepend_str(s: &mut String, prefix: &str) {
    s.insert_str(ZERO, prefix);
    let start = 0;
    s.insert_str(start, prefix);
}

#[warrant(pure, deterministic)]
fn take_all(v: &mut Vec<u32>, d: &mut VecDeque<u32>, s: &mut String) -> usize {
    let all = v.split_off(0);
    let deque = d.split_off(ZERO);
    let text = s.split_off(0);
    all.len() + deque.len() + text.len()
}

#[warrant(pure, deterministic)]
fn halves(xs: &[u32], ys: &mut [u32], text: &str, owned: &mut String) -> usize {
    let (left, right) = xs.split_at(0);
    let (front, _) = ys.split_at_mut(ZERO);
    let (head, tail) = text.split_at(0);
    let (start, _) = owned.split_at_mut(0);
    left.len() + right.len() + front.len() + head.len() + tail.len() + start.len()
}

// Rotating by `0` and truncating a `String` to `0` are no-ops, and can't
// panic either.
#[warrant(pure, deterministic)]
fn no_ops(xs: &mut [u32], d: &mut VecDeque<u32>, s: &mut String) {
    xs.rotate_left(0);
    xs.rotate_right(ZERO);
    d.rotate_left(0);
    d.rotate_right(0);
    s.truncate(0);
}

// The receiver reached through `Deref` (`Vec` to slice), a path call, and a
// call in a closure, whose index is folded in the closure's body.
#[warrant(pure, deterministic)]
fn other_spellings(v: &mut Vec<u32>, rows: &[u32]) -> Vec<Vec<u32>> {
    let (_, _) = v.split_at(0);
    Vec::insert(v, ZERO, 1);
    rows.iter()
        .map(|row| {
            let mut out = Vec::new();
            out.insert(0, *row);
            out
        })
        .collect()
}

// --- A range with one bound or none -------------------------------------------

#[warrant(pure, deterministic)]
fn from(m: &BTreeMap<u64, u32>, a: u64) -> u32 {
    m.range(a..).map(|(_, v)| *v).sum()
}

#[warrant(pure, deterministic)]
fn upto(m: &BTreeMap<u64, u32>, b: u64) -> u32 {
    m.range(..=b).map(|(_, v)| *v).sum::<u32>() + m.range(..b).map(|(_, v)| *v).sum::<u32>()
}

#[warrant(pure, deterministic)]
fn whole(m: &mut BTreeMap<u64, u32>, a: u64) -> usize {
    for (_, v) in m.range_mut(a..) {
        *v = 0;
    }
    m.range(..).count()
}

#[warrant(pure, deterministic)]
fn set_from(s: &BTreeSet<u64>, a: u64) -> usize {
    s.range(a..).count()
}

// `std::range`'s `RangeFrom`, which has one bound too.
#[warrant(pure, deterministic)]
fn new_range_from(m: &BTreeMap<u64, u32>, a: u64) -> usize {
    m.range(std::range::RangeFrom { start: a }).count()
}

// Where the bounds can also be past the end, `..` is accepted.
#[warrant(pure, deterministic)]
fn drain_all(v: &mut Vec<u32>, d: &mut VecDeque<u32>, s: &mut String) -> usize {
    let n = v.drain(..).count() + d.drain(..).count() + s.drain(..).count();
    n + d.range(..).count()
}

#[warrant(pure, deterministic)]
fn replace_all(v: &mut Vec<u32>, s: &mut String) {
    v.extend_from_within(..);
    v.splice(.., [1, 2]);
    s.replace_range(.., "x");
}

fn main() {}
