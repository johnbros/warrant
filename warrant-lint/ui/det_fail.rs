// Calls that break a `deterministic` claim, and calls that leave it
// unverified.

use std::cell::Cell;
use std::collections::{HashMap, HashSet};
use std::ops::Add;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};

use warrant_macros::warrant;

// `pure`, but not `deterministic`: a `pure` function may read shared memory.
#[warrant(pure)]
fn halve(x: i64) -> i64 {
    x / 2
}

// Foreign, so unknown: a local function with no claims would be followed
// into its body (#66).
unsafe extern "C" {
    #[link_name = "labs"]
    safe fn undeclared(x: i64) -> i64;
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

// So does a call through a function value the lint can't name (one read
// from a field; a parameter would be a callback, see `callbacks_*.rs`).
struct Step {
    f: fn(i64) -> i64,
}

#[warrant(pure, deterministic)]
fn apply(step: &Step, x: i64) -> i64 {
    (step.f)(x)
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

// A table entry that says only `pure`: std says `sin`'s precision "varies by
// platform, Rust version, and can even differ within the same execution".
// The help gives the entry to write. Built-in float arithmetic is not a
// call, and is not checked.
#[warrant(pure, deterministic)]
fn wobble(x: f64) -> f64 {
    (x * 2.0).sin()
}

// So is `powi`'s, and `to_degrees`'s; `max` may return either zero when
// given `0.0` and `-0.0`.
#[warrant(pure, deterministic)]
fn float_family(x: f64) -> f64 {
    x.powi(2).to_degrees().max(0.0)
}

// `"f64::*"` is `pure` only. A trait method on a float with no exact entry
// of its own keeps to that and to the trait's entry, so `to_owned` is not
// `deterministic` even though `ToOwned::to_owned` is (#17): a float method
// is `deterministic` only once someone has read its docs and listed it.
#[warrant(pure, deterministic)]
fn float_to_owned(x: f64) -> f64 {
    x.to_owned()
}

// Removing from a `HashMap` is fine; `retain`, `drain` and `union` show its
// order.
#[warrant(pure, deterministic)]
fn prune(scores: &mut HashMap<u32, i64>, a: &HashSet<u32>, b: &HashSet<u32>) -> usize {
    scores.remove(&0);
    scores.retain(|_, score| *score > 0);
    let drained = scores.drain().count();
    drained + a.union(b).count()
}

// `Arc`'s count can change under another thread; `as_ptr` is an address.
#[warrant(pure, deterministic)]
fn sharing(shared: &Arc<u32>, cell: &Cell<u32>) -> usize {
    Arc::strong_count(shared) + cell.as_ptr() as usize
}

// Which thread a barrier made its leader, whether a `Once` has run and
// whether a `LazyLock` was forced depend on other threads (#81).
#[warrant(pure, deterministic)]
fn rendezvous(
    barrier: &std::sync::Barrier,
    once: &std::sync::Once,
    lazy: &std::sync::LazyLock<u32>,
) -> bool {
    barrier.wait().is_leader() && once.is_completed() && std::sync::LazyLock::get(lazy).is_some()
}

// Formatting an integer is `deterministic`, but `{:p}` prints an address
// and `{:?}` on a path follows the OS's syntax, as do paths themselves, and
// `size_of` is a fact about the target. The two `{:p}` are one diagnostic,
// with a note for the second; the path's `Debug`, reached through
// `new_debug`'s bound, is its own.
#[warrant(pure, deterministic)]
fn describe(id: u32, dir: &Path) -> (String, usize) {
    let name = format!("{id} {:p} {:p} {:?}", dir, &id, dir);
    let full = dir.join(&name);
    (
        name,
        full.components().count() + std::mem::size_of::<usize>(),
    )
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

// The table says `Clone::clone` is `pure, deterministic`. That does not bind
// the project's own impls (#16): an unannotated one that calls something
// not `deterministic` gets one `warrant_impl_exceeds_default` warning, and
// since that is all it misses, code that calls it is checked as if it
// claimed `pure` (`rescore`, below).
struct Score(i64);

impl Clone for Score {
    fn clone(&self) -> Self {
        Score(halve(self.0) * 2)
    }
}

// Operator traits are `deterministic` in the table (#15): an unannotated
// `impl Add` that calls something that is not gets the same warning.
#[derive(Clone, Copy)]
struct Meters(i64);

impl Add for Meters {
    type Output = Meters;

    fn add(self, other: Meters) -> Meters {
        Meters(halve(self.0) + other.0)
    }
}

// So does a `Default`, and a derived `Clone`, checked against `Clone`'s
// entry: cloning a `OnceLock`, like setting one, reads whether another
// thread has set it. (The derive itself gets no warning, since all it
// misses is `deterministic`; the caller is told why.)
#[allow(dead_code)]
#[derive(Clone)]
struct Config {
    cached: OnceLock<u32>,
}

impl Default for Config {
    fn default() -> Config {
        let cached = OnceLock::new();
        let _ = cached.set(halve(4) as u32);
        Config { cached }
    }
}

// A `deterministic` function that reaches those impls is told at each call.
#[warrant(pure, deterministic)]
fn rescore(score: &Score, a: Meters, b: Meters, config: &Config) -> (Score, Meters, Config) {
    (score.clone(), a + b, config.clone())
}

#[warrant(pure, deterministic)]
fn fresh_config() -> Config {
    Config::default()
}

// `consume` on a slice panics past the end (#22).
#[warrant(deterministic)]
fn skips_a_byte(reader: &mut &[u8]) {
    use std::io::BufRead;
    reader.consume(1);
}

// Hashing (#22 follow-up). The traits' entries describe each method apart
// from the hasher and the value; what those do is charged where they are
// known.
#[derive(Default)]
struct Fnv(u64);

impl std::hash::Hasher for Fnv {
    fn finish(&self) -> u64 {
        self.0
    }

    fn write(&mut self, bytes: &[u8]) {
        for byte in bytes {
            self.0 = (self.0 ^ u64::from(*byte)).wrapping_mul(0x0100_0000_01b3);
        }
    }
}

#[warrant(pure, deterministic)]
fn digest<T: std::hash::Hash, H: std::hash::Hasher>(value: &T, hasher: &mut H) -> u64 {
    value.hash(hasher);
    hasher.finish()
}

// A hasher that reads the clock, and says so: its users are charged, called
// directly or through generic code.
struct Clocked(u64);

impl std::hash::Hasher for Clocked {
    #[warrant(pure, deterministic)]
    fn finish(&self) -> u64 {
        self.0
    }

    #[warrant(effects(clock))]
    fn write(&mut self, bytes: &[u8]) {
        let now = std::time::Instant::now();
        self.0 ^= bytes.len() as u64 ^ now.elapsed().as_nanos() as u64;
    }
}

#[warrant(deterministic)]
fn clocked_digest(value: u32) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut hasher = Clocked(0);
    value.hash(&mut hasher);
    hasher.write(b"x");
    digest(&value, &mut hasher)
}

// One that does not say so: a warning on the impl, and calls that reach it
// are unknown.
struct Unclaimed(u64);

impl std::hash::Hasher for Unclaimed {
    fn finish(&self) -> u64 {
        self.0
    }

    fn write(&mut self, bytes: &[u8]) {
        self.0 ^= bytes.len() as u64 ^ std::time::Instant::now().elapsed().as_nanos() as u64;
    }
}

#[warrant(deterministic)]
fn unclaimed_digest(value: u32) -> u64 {
    digest(&value, &mut Unclaimed(0))
}

// A value whose own `Hash` is not `deterministic`: a map keyed by it is
// charged through `K: Hash`, and so is generic code given it.
#[derive(PartialEq, Eq)]
struct Stamp(u64);

impl std::hash::Hash for Stamp {
    #[warrant(pure)]
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        state.write_u64(self.0);
    }
}

#[warrant(pure, deterministic)]
fn stamps(stamp: Stamp) -> usize {
    let mut map: HashMap<Stamp, u8, std::hash::BuildHasherDefault<Fnv>> = HashMap::default();
    let _ = digest(&stamp, &mut Fnv::default());
    map.insert(stamp, 1);
    map.len()
}

// A `RandomState` holds the process's random keys: making one is unknown,
// and building a hasher from it or hashing with it is not `deterministic`.
#[warrant(pure, deterministic)]
fn seeded(value: u32) -> u64 {
    use std::hash::{BuildHasher, Hasher};
    let hasher = std::hash::RandomState::new().build_hasher();
    hasher.finish() ^ std::hash::RandomState::default().hash_one(value)
}

// `DefaultHasher::finish` is not `deterministic`, since the type can't tell
// `new`'s fixed keys from `RandomState`'s. A default method such as
// `write_u64` reaches the whole `Hasher` impl, `finish` included; with
// `finish` called here too, that is reported once, at `finish` (#73).
#[warrant(pure, deterministic)]
fn default_hasher(value: u64) -> u64 {
    use std::hash::Hasher;
    let mut hasher = std::hash::DefaultHasher::new();
    hasher.write_u64(value);
    hasher.finish()
}

// One cause, reported once (#73, case 7): `name.hash` reaches the whole
// `Hasher` impl of `DefaultHasher`, `finish` included, and `finish` is
// called here too. Its diagnostic says it all, so the one at `hash` is
// left out.
#[warrant(pure, deterministic)]
fn name_seed(name: &str) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut hasher = std::hash::DefaultHasher::new();
    name.hash(&mut hasher);
    hasher.finish()
}

// With no call to `finish` here, `hash` is still reported, as `finish` is
// what it may reach.
#[warrant(pure, deterministic)]
fn feeds_a_default_hasher(name: &str, hasher: &mut std::hash::DefaultHasher) {
    use std::hash::Hash;
    name.hash(hasher);
}
// With a zero bound, a float's `clamp` can't panic but is not
// `deterministic`: std says a zero result's sign is unspecified when the
// inputs hold zeros of both signs.
#[warrant(pure, deterministic)]
fn unit_interval(x: f64) -> f64 {
    x.clamp(0.0, 1.0)
}

// Values whose `Hash` feeds what differs between machines or runs:
// addresses, a `TypeId`, a thread's id, a path.
#[warrant(pure, deterministic)]
fn hashes_addresses(
    value: &u32,
    f: fn(u32) -> u32,
    path: &Path,
    ty: std::any::TypeId,
    thread: std::thread::ThreadId,
) -> u64 {
    use std::hash::Hash;
    let mut fnv = Fnv::default();
    (value as *const u32).hash(&mut fnv);
    std::ptr::NonNull::from(value).hash(&mut fnv);
    f.hash(&mut fnv);
    std::ptr::hash(value, &mut fnv);
    ty.hash(&mut fnv);
    thread.hash(&mut fnv);
    path.hash(&mut fnv);
    digest(&(value as *const u32), &mut Fnv::default())
}

// Through generic code alone, the address's `hash` is reported at the call
// that reaches it.
#[warrant(pure, deterministic)]
fn digests_an_address(value: &u32) -> u64 {
    digest(&(value as *const u32), &mut Fnv::default())
}

fn main() {
    let _ = unit_interval(0.5);
    let _ = rendezvous(
        &std::sync::Barrier::new(1),
        &std::sync::Once::new(),
        &std::sync::LazyLock::new(|| 1),
    );
    let _ = (clocked_digest(1), unclaimed_digest(1), stamps(Stamp(1)));
    let _ = digests_an_address(&1);
    let _ = (seeded(1), default_hasher(1), name_seed("a"));
    feeds_a_default_hasher("a", &mut std::hash::DefaultHasher::new());
    let _ = hashes_addresses(
        &1,
        |x| x,
        Path::new("a"),
        std::any::TypeId::of::<u32>(),
        std::thread::current().id(),
    );
    skips_a_byte(&mut &b"a"[..]);
    let scores = HashMap::from([(1, 10), (2, 20)]);
    let tick = AtomicU64::new(0);
    let _ = sum_scores(&scores);
    let _ = first_score(&scores);
    let _ = read_tick(&tick);
    let _ = step(1);
    let _ = step_all(&[1, 2]);
    let _ = step_unknown(1);
    let _ = step_unknown_twice(1);
    let _ = apply(&Step { f: halve }, 1);
    let _ = level_size("a");
    let _ = halve_strictly(2);
    let _ = parse_strictly("2");
    let _ = wobble(1.0);
    let _ = float_family(1.0);
    let _ = float_to_owned(1.0);
    let _ = prune(
        &mut HashMap::from([(1, 2)]),
        &HashSet::from([1]),
        &HashSet::from([2]),
    );
    let _ = sharing(&Arc::new(1), &Cell::new(1));
    let _ = describe(1, Path::new("a"));
    let _ = Meters(1) + Meters(2);
    let _ = Config::default().clone();
    let _ = sorted_scores(&scores);
    let _ = sorted_unknown(1);
    let _ = Halve.apply(1) + Unannotated.apply(1) + Loader.apply(1);
    let _ = Score(1).clone();
    let _ = rescore(&Score(1), Meters(1), Meters(2), &Config::default());
    let _ = fresh_config();
}
