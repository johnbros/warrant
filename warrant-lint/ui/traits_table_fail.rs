// Impls of trait methods whose claims come from the claims table (#16), and
// code that breaks its own claims through them: by calling an impl whose own
// claims say more, by handing its type to generic code (std's adapters and
// consumers, a local generic function) or converting it to `dyn`, and by
// calling an impl that has no claim and does more than the table assumes.

use std::fmt;
use std::sync::OnceLock;

use warrant_macros::warrant;

#[warrant(effects(network))]
fn send(id: u32) {
    let _ = id;
}

/// Reads a file one line per call.
struct Lines {
    path: String,
    at: usize,
}

#[warrant(pure)]
fn lines(path: &str) -> Lines {
    Lines {
        path: path.to_owned(),
        at: 0,
    }
}

impl Iterator for Lines {
    type Item = String;

    // No error here: the impl says what it does.
    #[warrant(effects(fs))]
    fn next(&mut self) -> Option<String> {
        let text = std::fs::read_to_string(&self.path).ok()?;
        let line = text.lines().nth(self.at)?.to_owned();
        self.at += 1;
        Some(line)
    }
}

// A `for` loop calls `Iterator::next` on `Lines`, which resolves to the impl:
// its own claim is used.
#[warrant(pure)]
fn loop_over(path: &str) -> usize {
    let mut total = 0;
    for line in lines(path) {
        total += line.len();
    }
    total
}

// Std's adapters and consumers are `pure` in the table, but they call
// `next` on the iterator they are given: `Lines`'s claims reach the call.
#[warrant(pure)]
fn collect_lengths(path: &str) -> Vec<usize> {
    lines(path).map(|line| line.len()).collect()
}

#[warrant(pure)]
fn count_lines(path: &str) -> usize {
    lines(path).count()
}

// Through `&mut`, inside a `Filter`, and in a `for` loop over an adapter.
#[warrant(pure)]
fn count_rest(path: &str) -> usize {
    let mut it = lines(path);
    (&mut it).filter(|line| !line.is_empty()).count()
}

#[warrant(pure)]
fn loop_filtered(path: &str) -> usize {
    let mut total = 0;
    for line in lines(path).filter(|line| line.starts_with('#')) {
        total += line.len();
    }
    total
}

// A local generic function claims `pure` for iterators that keep to the
// table; given `Lines`, the call does not.
#[warrant(pure)]
fn longest<I: Iterator<Item = String>>(it: I) -> usize {
    it.map(|line| line.len()).max().unwrap_or(0)
}

#[warrant(pure)]
fn longest_line(path: &str) -> usize {
    longest(lines(path))
}

// Behind `impl Iterator` the type is still `Lines`: the lint looks through
// the opaque type a function returns to the impl that runs.
#[warrant(pure)]
fn lines_of(path: &str) -> impl Iterator<Item = String> {
    lines(path)
}

#[warrant(pure)]
fn count_opaque(path: &str) -> usize {
    lines_of(path).count()
}

// Calls through `dyn Iterator` are checked against the table's claims, so
// converting `Lines` to one brings its `fs` here.
#[warrant(pure)]
fn boxed(path: &str) -> Box<dyn Iterator<Item = String>> {
    Box::new(lines(path))
}

// A `Display` that also prints. `to_string` goes through std's blanket
// `impl<T: Display> ToString for T`, `format!` through `fmt::Arguments`.
struct Loud(u32);

impl fmt::Display for Loud {
    #[warrant(effects(console))]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        println!("formatting {}", self.0);
        write!(f, "loud {}", self.0)
    }
}

#[warrant(pure)]
fn describe(loud: &Loud) -> String {
    let text = loud.to_string();
    format!("{loud}: {text}")
}

// An unannotated impl that does more than the table assumes: one warning
// at the impl.
struct Ticks(u32);

impl Iterator for Ticks {
    type Item = u32;

    fn next(&mut self) -> Option<u32> {
        send(self.0);
        self.0 += 1;
        Some(self.0)
    }
}

// What it does is unknown, so `pure` code that calls it, directly or through
// std's generic code, can't be shown `pure`.
#[warrant(pure)]
fn tick(ticks: &mut Ticks) -> Option<u32> {
    ticks.next()
}

#[warrant(pure)]
fn tick_three(ticks: Ticks) -> u32 {
    ticks.take(3).sum()
}

// Under `effects(...)` alone it is a warning, as for any unknown callee. An
// unclaimed caller (`main`) is told nothing.
#[warrant(effects(network))]
fn tick_and_send(ticks: &mut Ticks) -> Option<u32> {
    ticks.next()
}

// A derived `Clone` that clones a `OnceLock`, which is not `deterministic`.
// Its body keeps to every other claim the table gives `Clone::clone`, so
// callers see it as `pure`: `pure` code may clone it, `deterministic` code
// may not, and is told why. A derived impl that misses only a property gets
// no warning at the derive (#22 follow-up).
#[derive(Clone)]
struct Config {
    cached: OnceLock<u32>,
}

#[warrant(pure)]
fn copy_config(config: &Config) -> Config {
    config.clone()
}

#[warrant(pure, deterministic)]
fn copy_config_exactly(config: &Config, all: &Vec<Config>) -> (Config, Vec<Config>) {
    (config.clone(), all.clone())
}

// An impl claiming `pure` but not `deterministic` is no error at the impl
// (#15 made it one); a `deterministic` caller that reaches it is.
#[derive(Debug, PartialEq)]
struct Cart {
    total: u32,
}

impl Default for Cart {
    #[warrant(pure)]
    fn default() -> Cart {
        Cart { total: 0 }
    }
}

#[warrant(pure, deterministic)]
fn fresh_cart(cart: &mut Cart) -> (Cart, Cart) {
    (Cart::default(), std::mem::take(cart))
}

fn main() {
    let _ = loop_over("a");
    let _ = collect_lengths("a");
    let _ = count_lines("a");
    let _ = count_rest("a");
    let _ = loop_filtered("a");
    let _ = longest_line("a");
    let _ = count_opaque("a");
    let _ = boxed("a");
    let _ = describe(&Loud(1));
    let mut ticks = Ticks(0);
    let _ = tick(&mut ticks);
    let _ = tick_three(Ticks(0));
    let _ = tick_and_send(&mut ticks);
    let _ = ticks.next();
    let config = Config {
        cached: OnceLock::new(),
    };
    let _ = config.cached.get();
    let _ = copy_config(&config);
    let _ = copy_config_exactly(&config, &vec![]);
    let _ = fresh_cart(&mut Cart { total: 1 });
}
