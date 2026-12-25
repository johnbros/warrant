// Implicit panics in the standard library, charged (#57): run with
// `implicit_fail.dylint.toml`, which says `implicit_panics = "charge"`. Each
// call here can panic on some argument (overflow, division by zero, an index
// out of range, a missing key), and none is `may_panic` in the built-in table
// without the setting. With it, each breaks a claim without `may_panic`.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::num::{Saturating, Wrapping};
use std::ops::{Add, Shl, Shr};
use std::time::{Duration, Instant};

use warrant_macros::warrant;

// Integer methods that overflow: `pow` and `abs` (with overflow checks on),
// `next_power_of_two`, and `strict_*`, which panic in every build.
#[warrant(pure)]
fn overflows(x: i32, y: i64, n: u32) -> i64 {
    let a = x.pow(3);
    let b = y.abs();
    let c = n.next_power_of_two();
    let d = x.strict_add(1);
    i64::from(a) + b + i64::from(c) + i64::from(d)
}

// Division by zero, through every family that divides: `wrapping_div` and
// `saturating_div` panic on a zero divisor too.
#[warrant(pure, deterministic)]
fn divides(a: i64, b: i64) -> i64 {
    a.div_euclid(b) + a.rem_euclid(b) + a.wrapping_div(b) + a.saturating_div(b)
}

// A divisor that folds to a constant is accepted only if it can't make the
// call panic (#74): `-1` overflows `div_euclid`, `rem_euclid` and
// `Saturating`'s `%` on `MIN`, written as a literal, a local or a `const`
// item. `next_multiple_of` is not in the family: it also overflows past the
// type's maximum whatever the divisor. A divisor read from a parameter, or
// passed by reference, is not folded.
const MINUS_ONE: i64 = -1;

#[warrant(pure, deterministic)]
fn divisors(x: i64, m: u8, s: Saturating<i32>, d: u8) -> i64 {
    let back = -1;
    let a = x.div_euclid(-1) + x.rem_euclid(back) + x.div_euclid(MINUS_ONE);
    let b = m.next_multiple_of(8) + m.div_euclid(d) + m / &4;
    a + i64::from(b) + i64::from((s % Saturating(-1)).0)
}

// Under a default (`implicit_fail.dylint.toml`): the rewrite comes first,
// then how to make an exception.
mod covered {
    pub fn cells(x: i64, n: i64) -> i64 {
        x.div_euclid(n)
    }
}

// Operators called as methods: a shift by the width or more, an overflow.
#[warrant(pure)]
fn shifts(x: u32, n: u32) -> u32 {
    x.shl(n)
}

#[warrant(pure)]
fn shifts_pointer(x: usize, n: u32) -> usize {
    x.shr(n)
}

#[warrant(pure)]
fn adds(a: i32, b: i32) -> i32 {
    a.add(b)
}

// Generic code: `add` keeps to `Add::add`'s entry, `pure`; the impl it is
// given here, `i32`'s, overflows, and is charged where it is given (#16's
// rule 4).
#[warrant(pure, deterministic)]
fn add<T: Add<Output = T>>(a: T, b: T) -> T {
    a + b
}

#[warrant(pure)]
fn adds_generic(a: i32, b: i32) -> i32 {
    add(a, b)
}

// So are `sum` and `product` on integers, which overflow in the
// `Sum`/`Product` impls std's generic code reaches.
#[warrant(pure, deterministic)]
fn totals(xs: &[u8]) -> u8 {
    xs.iter().sum::<u8>() + xs.iter().copied().product::<u8>()
}

// Indexing std's containers: out of range, off a `char` boundary, a missing
// key.
#[warrant(pure)]
fn indexes(
    v: &mut Vec<u8>,
    s: &[u8],
    a: [u8; 4],
    text: &str,
    deque: &VecDeque<u8>,
    map: &HashMap<u8, u8>,
    tree: &BTreeMap<u8, u8>,
    i: usize,
) -> usize {
    v[i] = deque[i];
    let rest = &s[1..];
    let tail = &a[2..];
    let head = &text[..i];
    usize::from(v[i] + map[&0] + tree[&1]) + rest.len() + tail.len() + head.len()
}

// `Wrapping` wraps on overflow, but still divides by zero.
#[warrant(pure)]
fn wrapping(a: Wrapping<u32>, b: Wrapping<u32>) -> Wrapping<u32> {
    a / b
}

// `Duration` arithmetic panics on overflow in every build, and so does an
// `Instant` moved past what the clock can represent.
#[warrant(pure)]
fn durations(d: Duration, all: &[Duration], start: Instant, minutes: u64) -> Instant {
    let total: Duration = all.iter().sum();
    start + (d * 2 + total + Duration::from_mins(minutes))
}

// `(start..)` steps past its type's maximum: called directly, or by `Zip`'s
// `next` in the loop.
#[warrant(pure)]
fn counts_from(items: &[char], start: u8) -> usize {
    let mut n = 0;
    for (i, _) in (start..).zip(items) {
        n += usize::from(i);
    }
    let mut from = start..;
    n + usize::from(from.next().unwrap_or_default())
}

// `deterministic` alone allows no effects either.
#[warrant(deterministic)]
fn deterministic_power(x: u64) -> u64 {
    x.pow(2)
}

fn main() {
    let _ = overflows(1, 2, 3);
    let _ = divides(1, 2);
    let _ = divisors(1, 2, Saturating(3), 4);
    let _ = covered::cells(1, 2);
    let _ = shifts(1, 2);
    let _ = shifts_pointer(1, 2);
    let _ = adds(1, 2);
    let _ = adds_generic(1, 2);
    let _ = totals(&[1, 2]);
    let _ = indexes(
        &mut vec![1, 2],
        &[1, 2],
        [1, 2, 3, 4],
        "ab",
        &VecDeque::from([1, 2]),
        &HashMap::new(),
        &BTreeMap::new(),
        0,
    );
    let _ = wrapping(Wrapping(1), Wrapping(2));
    let _ = durations(Duration::ZERO, &[], Instant::now(), 1);
    let _ = counts_from(&['a'], 0);
    let _ = deterministic_power(2);
}
