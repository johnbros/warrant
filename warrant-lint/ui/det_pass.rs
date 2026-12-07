// `deterministic` code that keeps to its claim: integer and fixed-point
// maths, `BTreeMap`, `Vec`, `Option`, closures, `?` and `for`, a leaf that
// asserts `deterministic` over a `HashMap`, and traits. The lint is silent.

use std::collections::{BTreeMap, HashMap};

use warrant_macros::warrant;

/// A fixed-point number with 16 fractional bits.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Fixed(i64);

impl Fixed {
    #[warrant(pure, deterministic)]
    fn from_int(n: i32) -> Fixed {
        Fixed(i64::from(n) << 16)
    }

    #[warrant(pure, deterministic)]
    fn mul(self, other: Fixed) -> Fixed {
        Fixed(self.0.wrapping_mul(other.0) >> 16)
    }

    #[warrant(pure, deterministic)]
    fn add(self, other: Fixed) -> Fixed {
        Fixed(self.0.saturating_add(other.0))
    }

    // `checked_*` and `?`.
    #[warrant(pure, deterministic)]
    fn checked_scale(self, by: i64) -> Option<Fixed> {
        let scaled = self.0.checked_mul(by)?;
        Some(Fixed(scaled.checked_add(1)?))
    }
}

// Integer maths, a `BTreeMap` (ordered, so iteration is the same on every
// run), a `for` loop, closures and iterator adapters.
#[warrant(pure, deterministic)]
fn totals(events: &[(u32, i32)]) -> BTreeMap<u32, Fixed> {
    let mut totals = BTreeMap::new();
    for &(id, amount) in events {
        let entry = totals.entry(id).or_insert(Fixed(0));
        *entry = entry.add(Fixed::from_int(amount));
    }
    let doubled: Vec<i64> = totals
        .values()
        .map(|total: &Fixed| total.0.wrapping_mul(2))
        .filter(|v| *v > 0)
        .collect();
    let _sum: i64 = doubled.iter().sum();
    totals
}

// A leaf that uses a `HashMap` but returns its keys sorted, so the result
// does not depend on the map's order. Nothing can check that, so it is
// asserted; `pure` is still checked.
#[warrant(pure, assert(deterministic))]
fn sorted_ids(by_id: &HashMap<u32, i64>) -> Vec<u32> {
    let mut ids: Vec<u32> = by_id.keys().copied().collect();
    ids.sort();
    ids
}

// ... and a `deterministic` function may call it.
#[warrant(pure, deterministic)]
fn first_id(by_id: &HashMap<u32, i64>) -> Option<u32> {
    sorted_ids(by_id).first().copied()
}

// A panic on the same input happens on every run: `may_panic` is allowed,
// and `unwrap` is listed as `deterministic`.
#[warrant(deterministic, effects(may_panic))]
fn parse_amount(text: &str) -> i64 {
    text.parse::<i64>().unwrap()
}

// `idempotent` may call `deterministic`: its only possible effect,
// `may_panic`, is safe to retry.
#[warrant(idempotent, effects(may_panic))]
fn reparse(text: &str) -> i64 {
    parse_amount(text)
}

// Sorting, ranges and comparisons on integers.
#[warrant(pure, deterministic)]
fn median(mut values: Vec<i64>) -> Option<i64> {
    values.sort_by_key(|v| std::cmp::Reverse(*v));
    let middle = values.len() / 2;
    if (0..values.len()).contains(&middle) {
        values.get(middle).copied().map(|v| v.max(0))
    } else {
        None
    }
}

// Derived `Clone`, `PartialEq` and `PartialOrd` are held to the table's
// `deterministic` for those traits, and pass: their bodies clone and compare
// each field, including a float, exactly.
#[derive(Clone, PartialEq, PartialOrd)]
struct Body {
    mass: f64,
    tags: Vec<u32>,
    name: String,
}

#[warrant(pure, deterministic)]
fn same_body(a: &Body) -> bool {
    let copy = a.clone();
    copy == *a && copy.partial_cmp(a).is_some()
}

trait Physics {
    #[warrant(pure, deterministic)]
    fn step(&self, position: Fixed) -> Fixed;
}

struct Gravity;
struct Drag;
struct Lookup(HashMap<u32, i64>);

// Declared, conforming.
impl Physics for Gravity {
    #[warrant(pure, deterministic)]
    fn step(&self, position: Fixed) -> Fixed {
        position.add(Fixed::from_int(-10))
    }
}

// No claim of its own: held to `pure, deterministic`, and its body keeps
// to it.
impl Physics for Drag {
    fn step(&self, position: Fixed) -> Fixed {
        position.mul(Fixed(65_000))
    }
}

// An asserted `deterministic` conforms too.
impl Physics for Lookup {
    #[warrant(pure, assert(deterministic))]
    fn step(&self, position: Fixed) -> Fixed {
        let total: i64 = self.0.values().sum();
        position.add(Fixed(total))
    }
}

// Calls through a generic and `dyn` are checked against the trait method.
#[warrant(pure, deterministic)]
fn simulate<P: Physics>(physics: &P, others: &[&dyn Physics], start: Fixed) -> Fixed {
    let mut position = physics.step(start);
    for other in others {
        position = other.step(position);
    }
    position
}

fn main() {
    let by_id = HashMap::from([(2, 20), (1, 10)]);
    let _ = totals(&[(1, 2), (1, 3)]);
    let _ = first_id(&by_id);
    let _ = reparse("7");
    let _ = median(vec![3, 1, 2]);
    let _ = Fixed(1).checked_scale(3);
    let _ = same_body(&Body {
        mass: 1.5,
        tags: vec![1],
        name: String::new(),
    });
    let _ = simulate(&Gravity, &[&Drag, &Lookup(by_id)], Fixed(0));
}
