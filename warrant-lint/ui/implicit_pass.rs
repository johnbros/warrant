// With `implicit_panics = "charge"` (#57, `implicit_pass.dylint.toml`),
// the ways to write arithmetic and lookups that can't panic: `checked_*`,
// `wrapping_*`, `saturating_*` and `get`. Nothing here may be reported.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::num::Wrapping;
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
    let _ = adds_wrapping(Wrapping(1), Wrapping(2));
    let _ = wrapping(Wrapping(1), Wrapping(2));
    let _ = durations(Duration::ZERO, Instant::now(), Instant::now());
    let _ = counts(&['a']);
    let _ = may_panic(2, &[1], 0);
}
