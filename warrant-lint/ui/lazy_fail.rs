// Lazy statics (#85). Forcing a lazy static of this crate whose initialiser
// the lint sees is charged with what the initialiser does, reported at the
// force with the static named; any other force of a `LazyLock` or `LazyCell`
// is unknown, with the reason the table leaves it out.

use std::cell::LazyCell;
use std::sync::LazyLock;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Instant;

use warrant_macros::warrant;

// The issue's example: a closure that reads a file, read in `pure` code
// through auto-deref, `*` and `LazyLock::force`.
static CONFIG: LazyLock<String> = LazyLock::new(|| std::fs::read_to_string("cfg").unwrap());

#[warrant(pure)]
fn mode() -> usize {
    CONFIG.len()
}

#[warrant(pure)]
fn explicit() -> usize {
    let config: &String = &*CONFIG;
    config.len() + LazyLock::force(&CONFIG).len()
}

// Deref coercion into a helper that keeps to `pure`.
fn bytes(text: &str) -> usize {
    text.len()
}

#[warrant(pure)]
fn coerced() -> usize {
    bytes(&CONFIG)
}

// An initialiser that may panic, under a claim without `may_panic`: once it
// has panicked, the `LazyLock` is poisoned and every later force panics too.
static LIMIT: LazyLock<u32> = LazyLock::new(|| "64".parse().unwrap());

#[warrant(effects(db_read))]
fn limit() -> u32 {
    *LIMIT
}

// An initialiser that reads an atomic, which is not deterministic.
static COUNTER: AtomicU32 = AtomicU32::new(0);
static SNAPSHOT: LazyLock<u32> = LazyLock::new(|| COUNTER.load(Ordering::Relaxed));

#[warrant(pure, deterministic)]
fn snapshot() -> u32 {
    *SNAPSHOT
}

// A function from std as the initialiser, through its table entry, and a
// local one with no claims, followed.
static STARTED: LazyLock<Instant> = LazyLock::new(Instant::now);

fn load_names() -> Vec<String> {
    std::fs::read_to_string("names")
        .map(|text| text.lines().map(str::to_owned).collect())
        .unwrap_or_default()
}

static NAMES: LazyLock<Vec<String>> = LazyLock::new(load_names);

#[warrant(pure)]
fn started() -> Instant {
    *STARTED
}

#[warrant(pure)]
fn names() -> usize {
    NAMES.len()
}

// A helper with no claims that forces a lazy static, followed from a
// function with claims: the chain names both.
fn first_name() -> Option<String> {
    NAMES.first().cloned()
}

#[warrant(pure)]
fn greet() -> String {
    first_name().unwrap_or_default()
}

// A `LazyCell` in a `const`: each use is a new value, whose initialiser runs
// when it is first forced.
const HOME: LazyCell<Option<String>> = LazyCell::new(|| std::env::var("HOME").ok());

#[warrant(pure)]
fn home_len() -> usize {
    HOME.as_ref().map_or(0, String::len)
}

// Lazy values whose initialiser the lint can't see: passed by reference, a
// field, a local, and a `LazyCell` in a `thread_local!`, forced in the
// closure `with` calls. Each is unknown.
#[warrant(pure)]
fn by_reference(lazy: &LazyLock<String>) -> usize {
    lazy.len() + LazyLock::force(lazy).len()
}

struct Holder {
    cache: LazyLock<u32>,
}

#[warrant(pure)]
fn field(holder: &Holder) -> u32 {
    *holder.cache
}

#[warrant(pure)]
fn local() -> u32 {
    let lazy = LazyCell::new(|| 7);
    *lazy
}

thread_local! {
    static WORDS: LazyCell<Vec<String>> = LazyCell::new(Vec::new);
}

#[warrant(effects(may_panic))]
fn words() -> usize {
    WORDS.with(|words| words.len())
}

fn main() {
    let _ = mode();
    let _ = explicit();
    let _ = coerced();
    let _ = limit();
    let _ = snapshot();
    let _ = started();
    let _ = names();
    let _ = greet();
    let _ = home_len();
    let _ = by_reference(&CONFIG);
    let _ = field(&Holder {
        cache: LazyLock::new(|| 1),
    });
    let _ = local();
    let _ = words();
}
