// With `implicit_panics = "charge"` (#57, `implicit_pass.dylint.toml`),
// the ways to write arithmetic and lookups that can't panic: `checked_*`,
// `wrapping_*`, `saturating_*`, `get`, and a constant divisor. Nothing here
// may be reported.

#![feature(int_roundings, exact_div)]

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::num::{Saturating, Wrapping};
use std::ops::Add;
use std::time::{Duration, Instant};

use warrant_macros::warrant;

// Overflow handled: `checked_*` returns `None`, `wrapping_*` wraps,
// `saturating_*` stops at the bound. `abs_diff`, `unsigned_abs`, `midpoint`
// and `isqrt` on an unsigned type can't overflow.
#[warrant(pure, deterministic)]
fn arithmetic(x: i32, y: i64, n: u32) -> Option<i64> {
    let a = x.checked_pow(3)?;
    let b = y.wrapping_abs().saturating_add(i64::from(x.unsigned_abs()));
    let c = n.checked_next_power_of_two()?;
    let d = n.wrapping_pow(2).saturating_mul(3).wrapping_shl(n);
    let e = n.abs_diff(c).midpoint(d).isqrt();
    Some(i64::from(a) + b + i64::from(e))
}

// Division with a divisor that may be zero: `checked_div`, `checked_rem`,
// `checked_div_euclid`, `checked_rem_euclid`.
#[warrant(pure, deterministic)]
fn divides(a: i64, b: i64) -> Option<i64> {
    Some(
        a.checked_div(b)?
            + a.checked_rem(b)?
            + a.checked_div_euclid(b)?
            + a.checked_rem_euclid(b)?,
    )
}

// Sums that can't overflow: a fold with `checked_add`, or with
// `wrapping_add` passed by name.
#[warrant(pure, deterministic)]
fn totals(xs: &[u8]) -> Option<u8> {
    let wrapped = xs.iter().copied().fold(0, u8::wrapping_add);
    xs.iter()
        .try_fold(wrapped, |total, x| total.checked_add(*x))
}

// Lookups that return `Option`.
#[warrant(pure)]
fn looks_up(
    v: &mut [u8],
    s: &[u8],
    text: &str,
    deque: &VecDeque<u8>,
    map: &HashMap<u8, u8>,
    tree: &BTreeMap<u8, u8>,
    i: usize,
) -> Option<usize> {
    *v.get_mut(i)? = *deque.get(i)?;
    let rest = s.get(1..)?;
    let head = text.get(..i)?;
    let sum = v
        .first()?
        .checked_add(*map.get(&0)?)?
        .checked_add(*tree.get(&1)?)?;
    Some(usize::from(sum) + rest.len() + head.len())
}

// `"charge"` selects `calls`, `bounds` and `division` (#70), not
// `overflow`: built-in `+`, `*` and `<<` are not charged, and dividing by a
// constant other than zero or `-1` can't panic. Indexing with an index known
// to be in bounds is not charged either; `s[i]` would be.
#[warrant(pure, deterministic)]
fn built_in(s: &[i64; 4], x: i64, n: u32) -> i64 {
    (s[3] + x + 1) * 2 / 3 % 4 << n
}

// A call whose only implicit panic is its divisor can't panic when the
// divisor folds to a constant that is not zero and, where `-1` overflows
// for `MIN`, not `-1` (#74): a literal, a `const` item, or a local assigned
// once from them, as for built-in `/` above. Each of the family, as
// `[warrant_lint.divisor]` in `implicit_panics.toml` lists it:
// `wrapping_*`, `overflowing_*` and `saturating_div` panic only on zero,
// so `-1` is accepted there.
const CELL: i64 = 256;
const SPEED: u64 = 10;

#[warrant(pure, deterministic)]
fn constant_divisors(x: i64, m: u64) -> i64 {
    let per = SPEED * 2;
    let step = -3;
    let a = x.div_euclid(CELL) + x.rem_euclid(7) + x.div_ceil(step) + x.div_floor(CELL);
    let b = x.div_exact(4).unwrap_or_default() + x.strict_div(2) + x.strict_rem(2);
    let c = x.strict_div_euclid(step) + x.strict_rem_euclid(CELL);
    let d = x.wrapping_div(-1) + x.wrapping_rem(-1) + x.wrapping_div_euclid(CELL);
    let e = x.wrapping_rem_euclid(3) + x.overflowing_div(-1).0 + x.overflowing_rem(5).0;
    let f = x.overflowing_div_euclid(2).0 + x.overflowing_rem_euclid(2).0 + x.saturating_div(-1);
    let g = m.div_ceil(SPEED) + m.div_ceil(100) + m.div_euclid(per) + m.rem_euclid(per);
    a.wrapping_add(b)
        .wrapping_add(c)
        .wrapping_add(d)
        .wrapping_add(e)
        .wrapping_add(f)
        .wrapping_add(i64::try_from(g).unwrap_or_default())
}

// The same for operators that are calls (#70): `/` and `%` on a reference
// call std's impl (`i64::div`), and `Wrapping`'s and `Saturating`'s call
// theirs, here by a constant `Wrapping(c)` built in place or a `const`
// item.
const THREE: Wrapping<u32> = Wrapping(3);

#[warrant(pure, deterministic)]
fn constant_operators(xs: &[i64], w: Wrapping<u32>, s: Saturating<i32>) -> i64 {
    let total = xs
        .iter()
        .fold(0_i64, |t, x| t.wrapping_add(x / 4 ^ x % CELL));
    let wrapped = w / Wrapping(7) + w % THREE;
    let saturated = s / Saturating(-1) + s % Saturating(9);
    total
        .wrapping_add(i64::from(wrapped.0))
        .wrapping_add(i64::from(saturated.0))
}

// In generic code, `a + b` with `T: Add` is a call to `Add::add`, whose
// entry stays `pure`: what can panic is the impl a caller hands over, which
// is charged at the caller (#16's rule 4). `Wrapping`'s `+` can't panic.
#[warrant(pure, deterministic)]
fn add<T: Add<Output = T>>(a: T, b: T) -> T {
    a + b
}

#[warrant(pure, deterministic)]
fn adds_wrapping(a: Wrapping<i32>, b: Wrapping<i32>) -> Wrapping<i32> {
    add(a, b)
}

// `Wrapping` arithmetic other than division can't panic.
#[warrant(pure, deterministic)]
fn wrapping(a: Wrapping<u32>, b: Wrapping<u32>) -> Wrapping<u32> {
    (a + b) * b - a
}

// `Duration` and `Instant` with `checked_*`. `Instant - Instant` saturates:
// the dylint.toml accepts it with an exact entry of its own, which replaces
// the implicit one.
#[warrant(pure, deterministic)]
fn durations(d: Duration, start: Instant, end: Instant) -> Option<Duration> {
    let later = start.checked_add(d.checked_mul(2)?)?;
    Some(
        d.saturating_add(end - later)
            .checked_add(Duration::from_secs(60))?,
    )
}

// Counting with `enumerate`, whose `usize` overflows only past
// `usize::MAX` items, which the setting leaves out.
#[warrant(pure, deterministic)]
fn counts(items: &[char]) -> usize {
    items
        .iter()
        .enumerate()
        .map(|(i, _)| i)
        .max()
        .unwrap_or_default()
}

// The built-in table's calls whose only panic an index of `0` or a range
// with one bound rules out (#83) are accepted under the setting too.
#[warrant(pure, deterministic)]
fn shapes(v: &mut Vec<u64>, m: &BTreeMap<u64, u32>, a: u64) -> usize {
    v.insert(0, a);
    m.range(a..).count()
}

// A function that declares `may_panic` may call them all.
#[warrant(deterministic, effects(may_panic))]
fn may_panic(x: u64, v: &[u64], i: usize) -> u64 {
    x.pow(2) + v.to_vec()[i]
}

fn main() {
    let _ = arithmetic(1, 2, 3);
    let _ = divides(1, 2);
    let _ = totals(&[1, 2]);
    let _ = looks_up(
        &mut [1, 2],
        &[1, 2],
        "ab",
        &VecDeque::from([1, 2]),
        &HashMap::new(),
        &BTreeMap::new(),
        0,
    );
    let _ = built_in(&[1, 2, 3, 4], 0, 1);
    let _ = constant_divisors(-7, 9);
    let _ = constant_operators(&[1, -2], Wrapping(4), Saturating(-5));
    let _ = adds_wrapping(Wrapping(1), Wrapping(2));
    let _ = wrapping(Wrapping(1), Wrapping(2));
    let _ = durations(Duration::ZERO, Instant::now(), Instant::now());
    let _ = counts(&['a']);
    let _ = may_panic(2, &[1], 0);
}
