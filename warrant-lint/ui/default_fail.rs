// Default claims (#23), with `default_fail.dylint.toml`: the whole crate,
// `main` included, is `pure, deterministic` unless a function says
// otherwise; module `loose` is only `pure`.

use std::collections::hash_map::DefaultHasher;
use std::fmt;
use std::hash::{Hash, Hasher};
use std::sync::OnceLock;

use warrant_macros::warrant;

// Integer maths keeps to the default.
fn step(position: i64, velocity: i64) -> i64 {
    position.wrapping_add(velocity)
}

// Printing does not: the error says the claim came from the default.
fn print_score(score: i64) {
    println!("{score}");
}

// Neither does trigonometry, whose precision std leaves to the platform.
fn wobble(angle: f64) -> f64 {
    angle.sin()
}

// An exception, with its own claim: no error here...
#[warrant(effects(console))]
fn shout(score: i64) {
    println!("{score}!");
}

// ...but a covered caller is still held to the default.
fn relay(score: i64) {
    shout(score);
}

// A claims-table entry says `wobble` is `pure` (see `default_fail.dylint.toml`),
// but does not apply: entries are for code that can't carry a `#[warrant]`,
// and `wobble` can. Callers see the default, which its body was checked
// against, so this call is not reported.
fn wobble_twice(angle: f64) -> f64 {
    wobble(wobble(angle))
}

// A module with a weaker default: this keeps to `pure`...
mod loose {
    pub fn pick(a: f64, b: f64) -> f64 {
        a.max(b)
    }
}

// ...and a covered caller is told where `pick`'s claims come from.
fn best(a: f64, b: f64) -> f64 {
    loose::pick(a, b)
}

// A hand-written impl of a std trait is covered, and checked for real:
// `Display::fmt`'s table entry would allow formatting, the default does not.
struct Score(i64);

impl fmt::Display for Score {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

// A trait with no `#[warrant]` gets the default as its contract: an
// unannotated impl inherits it...
trait Render {
    fn render(&self) -> String;
}

impl Render for Point {
    fn render(&self) -> String {
        format!("{}", self.x)
    }
}

// ...and an impl with its own claim must keep within it.
impl Render for Score {
    #[warrant(effects(console))]
    fn render(&self) -> String {
        println!("{}", self.0);
        String::new()
    }
}

// Derived impls are not covered: they keep today's rules, so `Debug` and
// `Hash` derive without an error. Covered code that uses them is checked.
#[derive(Clone, Debug, PartialEq, Hash)]
struct Point {
    x: i64,
    y: i64,
}

fn describe(point: &Point) -> String {
    format!("{point:?}")
}

fn digest(point: &Point) -> u64 {
    let mut hasher = DefaultHasher::new();
    point.hash(&mut hasher);
    hasher.finish()
}

// A derived impl that does not keep to its trait's table entry gets today's
// warning, and covered code that reaches it is told.
#[derive(Clone)]
struct Cache {
    value: OnceLock<i64>,
}

fn copy_cache(cache: &Cache) -> Cache {
    cache.clone()
}

// The caller answers for a callback it passes to a covered helper...
fn apply<F: Fn(i64)>(f: F, x: i64) {
    f(x)
}

fn passes_shout(score: i64) {
    apply(shout, score);
}

// ...and for the closures it writes.
fn noisy_sum(scores: &[i64]) -> i64 {
    scores
        .iter()
        .map(|score| {
            println!("{score}");
            *score
        })
        .sum()
}

// An `allow` accepts one call, as with a `#[warrant]`.
fn tolerated(score: i64) -> i64 {
    #[allow(warrant_effects)]
    shout(score);
    score
}

// A module whose default has effects: calls with unknown claims are
// warnings there, and an effect it lacks is an error.
mod shell {
    pub fn show(x: i64) {
        println!("{}", super::labs(x));
    }

    pub fn load() -> Vec<u8> {
        std::fs::read("save").unwrap_or_default()
    }
}

// A function in an `extern` block has no body to check, so no default
// covers it: it stays unknown until it has a `#[warrant]`.
unsafe extern "C" {
    safe fn labs(x: i64) -> i64;
}

fn magnitude(x: i64) -> i64 {
    labs(x)
}

// `main` is a function like any other; this one says what it does.
#[warrant(effects(console))]
fn main() {
    print_score(step(1, 2));
    let _ = (wobble(0.5), best(1.0, 2.0), magnitude(-1), tolerated(1));
    relay(1);
    passes_shout(1);
    let point = Point { x: 1, y: 2 };
    let _ = (describe(&point), digest(&point), noisy_sum(&[1, 2]));
    let _ = copy_cache(&Cache {
        value: OnceLock::new(),
    });
    println!("{}", Score(3));
    let _ = (wobble_twice(0.5), point.render(), Score(1).render());
    shell::show(1);
    let _ = shell::load();
}
