// Calls in the families `[warrant_lint.index]` and `[warrant_lint.range]`
// mark in `std.toml` (#83) with an argument whose shape does not rule the
// panic out: each keeps `may_panic`, and a note says which arguments are
// accepted and what this one is.

use std::collections::{BTreeMap, VecDeque};
use std::ops::Bound;

use warrant_macros::warrant;

const ONE: usize = 1;

// An index that is a constant other than `0`, a parameter, and a local
// assigned more than once.
#[warrant(pure)]
fn insert_second(v: &mut Vec<u32>, x: u32) {
    v.insert(1, x);
}

#[warrant(pure)]
fn insert_at(v: &mut VecDeque<u32>, i: usize, x: u32) {
    v.insert(i, x);
}

#[warrant(pure)]
fn split_after_one(s: &str) -> (&str, &str) {
    s.split_at(ONE)
}

#[warrant(pure)]
fn split_reassigned(xs: &[u32], skip: bool) -> usize {
    let mut mid = 0;
    if skip {
        mid = 1;
    }
    xs.split_at(mid).1.len()
}

// Two-sided ranges, and a pair of `Bound`s (one of them unbounded: decided
// by the type, which says nothing of the values).
#[warrant(pure)]
fn between_inclusive(m: &BTreeMap<u64, u32>, a: u64, b: u64) -> usize {
    m.range(a..=b).count()
}

#[warrant(pure)]
fn between(m: &BTreeMap<u64, u32>, a: u64, b: u64) -> usize {
    m.range(a..b).count()
}

#[warrant(pure)]
fn bounds(m: &BTreeMap<u64, u32>, a: u64) -> usize {
    m.range((Bound::Excluded(a), Bound::Unbounded)).count()
}

// A guard that rules the panic out by value is not read: that is value
// reasoning, which #47 leaves to a verifier.
#[warrant(pure)]
fn guarded(m: &BTreeMap<u64, u32>, a: u64, b: u64) -> u32 {
    if a > b {
        return 0;
    }
    m.range(a..=b).map(|(_, v)| *v).sum()
}

// Where the bounds can also be past the end, one bound is not enough.
#[warrant(pure)]
fn drain_from(v: &mut Vec<u32>, d: &VecDeque<u32>, s: &mut String, a: usize) -> usize {
    v.drain(a..).count() + d.range(..a).count() + s.drain(..=a).count()
}

fn main() {}
