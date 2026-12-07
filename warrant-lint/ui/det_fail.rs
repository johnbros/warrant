// Calls that break a `deterministic` claim, and calls that leave it
// unverified.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};

use warrant_macros::warrant;

// `pure`, but not `deterministic`: a `pure` function may read shared memory.
#[warrant(pure)]
fn halve(x: i64) -> i64 {
    x / 2
}

fn undeclared(x: i64) -> i64 {
    x
}

#[warrant(effects(fs))]
fn load_level(name: &str) -> Vec<u8> {
    std::fs::read(name).unwrap_or_default()
}

#[warrant(effects(may_panic))]
fn checked_halve(x: i64) -> i64 {
    assert!(x % 2 == 0);
    x / 2
}

// Iterating a `HashMap` visits keys in an order that differs between runs.
// A `for` loop over `&HashMap` is looked up as `HashMap::into_iter`.
#[warrant(pure, deterministic)]
fn sum_scores(scores: &HashMap<u32, i64>) -> i64 {
    let mut total = 0;
    for (_, score) in scores {
        total += score;
    }
    total
}

#[warrant(pure, deterministic)]
fn first_score(scores: &HashMap<u32, i64>) -> Option<i64> {
    scores.values().next().copied()
}

// Reading an atomic sees whatever another thread last wrote.
#[warrant(pure, deterministic)]
fn read_tick(tick: &AtomicU64) -> u64 {
    tick.load(Ordering::Relaxed)
}

// A local function that is only `pure`.
#[warrant(pure, deterministic)]
fn step(x: i64) -> i64 {
    halve(x) + 1
}

// In a closure, and passed by name to a table function.
#[warrant(pure, deterministic)]
fn step_all(xs: &[i64]) -> Vec<i64> {
    let doubled: Vec<i64> = xs.iter().map(|x| halve(*x)).collect();
    doubled.into_iter().map(halve).collect()
}

// An undeclared callee leaves `deterministic` unverified: an error.
#[warrant(deterministic)]
fn step_unknown(x: i64) -> i64 {
    undeclared(x)
}

// One diagnostic per unknown call, naming every claim it leaves unverified.
#[warrant(pure, deterministic)]
fn step_unknown_twice(x: i64) -> i64 {
    undeclared(x)
}

// So does a call through a function value.
#[warrant(pure, deterministic)]
fn apply(f: fn(i64) -> i64, x: i64) -> i64 {
    f(x)
}

// An effect a `deterministic` function can't have is reported once, as an
// effect: the callee can't be `deterministic` either.
#[warrant(deterministic, effects(may_panic))]
fn level_size(name: &str) -> usize {
    load_level(name).len()
}

// `may_panic` could be declared, and the callee could be `deterministic`:
// two separate problems, two diagnostics.
#[warrant(deterministic)]
fn halve_strictly(x: i64) -> i64 {
    checked_halve(x)
}

// `unwrap` is `deterministic`, so only its `may_panic` is missing.
#[warrant(deterministic)]
fn parse_strictly(text: &str) -> i64 {
    text.parse().unwrap()
}

// A table entry that says only `pure`: an unstable sort may order equal
// elements differently in another version of std. The help gives the entry
// to write.
#[warrant(pure, deterministic)]
fn sort_fast(mut xs: Vec<i64>) -> Vec<i64> {
    xs.sort_unstable();
    xs
}

// Float methods are not `deterministic` yet (#15). Built-in float arithmetic
// is not a call, and is not checked.
#[warrant(pure, deterministic)]
fn wobble(x: f64) -> f64 {
    (x * 2.0).sin()
}

// An asserted `deterministic` body is not checked for determinism, but its
// effects are, and an unknown call in it is only a warning.
#[warrant(assert(deterministic))]
fn sorted_scores(scores: &HashMap<u32, i64>) -> Vec<i64> {
    let mut values: Vec<i64> = scores.values().copied().collect();
    values.sort();
    let _ = undeclared(values[0]);
    values.first().copied().unwrap();
    values
}

// `pure` is still checked when `deterministic` is asserted.
#[warrant(pure, assert(deterministic))]
fn sorted_unknown(x: i64) -> i64 {
    undeclared(x)
}

trait Rule {
    #[warrant(deterministic)]
    fn apply(&self, x: i64) -> i64;
}

struct Halve;
struct Unannotated;
struct Loader;

// Claims `pure` only: not `deterministic`, so it does not conform.
impl Rule for Halve {
    #[warrant(pure)]
    fn apply(&self, x: i64) -> i64 {
        x / 2
    }
}

// No claim: held to `deterministic`, and calls something that is not.
impl Rule for Unannotated {
    fn apply(&self, x: i64) -> i64 {
        halve(x)
    }
}

// An effect a `deterministic` trait method can't allow: reported once.
impl Rule for Loader {
    #[warrant(effects(fs))]
    fn apply(&self, x: i64) -> i64 {
        x + load_level("rules").len() as i64
    }
}

// The table says `Clone::clone` is `deterministic`, so a project's own
// `Clone` impls are held to it.
struct Score(i64);

impl Clone for Score {
    fn clone(&self) -> Self {
        Score(halve(self.0) * 2)
    }
}

fn main() {
    let scores = HashMap::from([(1, 10), (2, 20)]);
    let tick = AtomicU64::new(0);
    let _ = sum_scores(&scores);
    let _ = first_score(&scores);
    let _ = read_tick(&tick);
    let _ = step(1);
    let _ = step_all(&[1, 2]);
    let _ = step_unknown(1);
    let _ = step_unknown_twice(1);
    let _ = apply(halve, 1);
    let _ = level_size("a");
    let _ = halve_strictly(2);
    let _ = parse_strictly("2");
    let _ = sort_fast(vec![2, 1]);
    let _ = wobble(1.0);
    let _ = sorted_scores(&scores);
    let _ = sorted_unknown(1);
    let _ = Halve.apply(1) + Unannotated.apply(1) + Loader.apply(1);
    let _ = Score(1).clone();
}
