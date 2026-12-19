// Lazy statics (#85). Forcing a `LazyLock` or `LazyCell` runs its
// initialiser the first time. Where the value forced is a `static` or `const`
// of this crate made with `LazyLock::new` or `LazyCell::new` from a closure or
// a function, the lint checks the initialiser against the claims of the
// function that forces it, as it follows a local helper with no claims (#66):
// one that keeps to them needs nothing, and the force keeps `deterministic`
// when the initialiser does. Forced through `*`, auto-deref (a method call,
// a field), deref coercion and `LazyLock::force`.

use std::cell::LazyCell;
use std::sync::LazyLock;

use warrant_macros::warrant;

struct Limits {
    retries: u32,
    names: Vec<&'static str>,
}

// A closure that is `pure` and deterministic.
static SQUARES: LazyLock<Vec<u32>> = LazyLock::new(|| (0..16u32).map(|n| n * n).collect());

// A local function with no claims, followed like a helper.
static LIMITS: LazyLock<Limits> = LazyLock::new(default_limits);

fn default_limits() -> Limits {
    Limits {
        retries: 3,
        names: vec!["low", "high"],
    }
}

// A function with claims of its own, checked as a call to it.
#[warrant(pure, deterministic)]
fn greeting() -> String {
    String::from("hello")
}

static GREETING: LazyLock<String> = LazyLock::new(greeting);

// A std function, through its table entry.
static EMPTY: LazyLock<Vec<u32>> = LazyLock::new(Vec::new);

// A `LazyCell` in a `const`: each use is a new value, forced there.
const PRIMES: LazyCell<[u32; 4]> = LazyCell::new(|| [2, 3, 5, 7]);

#[warrant(pure, deterministic)]
fn sum(values: &[u32]) -> u32 {
    values.iter().fold(0, |total, v| total.wrapping_add(*v))
}

#[warrant(pure, deterministic)]
fn reads(index: usize) -> u32 {
    // `*`, then a method call and a field through auto-deref.
    let squares: &Vec<u32> = &*SQUARES;
    let first = squares.get(index).copied().unwrap_or(0);
    let count = SQUARES.len() as u32;
    let retries = LIMITS.retries;
    let names = LIMITS.names.len() as u32;
    first
        .wrapping_add(count)
        .wrapping_add(retries)
        .wrapping_add(names)
}

#[warrant(pure, deterministic)]
fn coerced() -> u32 {
    // Deref coercion: `&LazyLock<Vec<u32>>` where a `&[u32]` is expected.
    sum(&SQUARES).wrapping_add(sum(&EMPTY))
}

#[warrant(pure, deterministic)]
fn forced() -> usize {
    LazyLock::force(&SQUARES).len() + LazyLock::force(&GREETING).len() + GREETING.len()
}

// rustc warns that forcing a `const` forces a new temporary each time.
#[allow(const_item_interior_mutations)]
#[warrant(pure, deterministic)]
fn cell() -> u32 {
    PRIMES[0].wrapping_add(*LazyCell::force(&PRIMES).last().unwrap_or(&0))
}

// An initialiser that reads a file, forced by a function that declares `fs`,
// and one that may panic, forced by one that declares `may_panic`.
static CONFIG: LazyLock<String> =
    LazyLock::new(|| std::fs::read_to_string("cfg").unwrap_or_default());

static PORT: LazyLock<u16> = LazyLock::new(|| "8080".parse().expect("a port"));

#[warrant(effects(fs))]
fn mode() -> usize {
    CONFIG.len()
}

#[warrant(deterministic, effects(may_panic))]
fn port() -> u16 {
    *PORT
}

fn main() {
    let _ = reads(1);
    let _ = coerced();
    let _ = forced();
    let _ = cell();
    let _ = mode();
    let _ = port();
}
