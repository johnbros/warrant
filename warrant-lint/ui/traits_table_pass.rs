// Impls of trait methods whose claims come from the claims table (#16). A
// table entry (`Iterator::next` is `pure, deterministic`) is an assumption
// about impls the lint can't see, not a contract on the crate's own: an impl
// may declare more, calls that resolve to it are checked against what it
// declares, and code that hands its type to generic code is charged with
// it. Everything here keeps to its claims, so the lint is silent.

use std::fmt;

use warrant_macros::warrant;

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

    // More than the table's `pure, deterministic` for `Iterator::next`, and
    // not an error: the impl says what it does.
    #[warrant(effects(fs))]
    fn next(&mut self) -> Option<String> {
        let text = std::fs::read_to_string(&self.path).ok()?;
        let line = text.lines().nth(self.at)?.to_owned();
        self.at += 1;
        Some(line)
    }
}

// Code that declares `fs` may iterate it every way: a `for` loop, adapters
// and consumers, through `&mut`, inside a `Filter`, a local generic function.
#[warrant(effects(fs))]
fn read_all(path: &str) -> usize {
    let mut total = 0;
    for line in lines(path) {
        total += line.len();
    }
    let lengths: Vec<usize> = lines(path).map(|line| line.len()).collect();
    let count = lines(path).count();
    let mut it = lines(path);
    let first = it.next().map_or(0, |line| line.len());
    let rest = (&mut it).filter(|line| !line.is_empty()).count();
    let mut filtered = 0;
    for line in lines(path).filter(|line| line.starts_with('#')) {
        filtered += line.len();
    }
    total + lengths.len() + count + first + rest + filtered + longest(lines(path))
}

// So may code given it behind `impl Iterator`.
#[warrant(pure)]
fn lines_of(path: &str) -> impl Iterator<Item = String> {
    lines(path)
}

#[warrant(effects(fs))]
fn count_opaque(path: &str) -> usize {
    lines_of(path).count()
}

#[warrant(effects(fs))]
fn longest<I: Iterator<Item = String>>(it: I) -> usize {
    it.map(|line| line.len()).max().unwrap_or(0)
}

// An unannotated impl that keeps to the table's claims is silent, and code
// calling it, directly or through std's generic code, gets those claims.
struct Countdown(u32);

impl Iterator for Countdown {
    type Item = u32;

    fn next(&mut self) -> Option<u32> {
        self.0 = self.0.checked_sub(1)?;
        Some(self.0)
    }
}

#[warrant(pure, deterministic)]
fn countdown_sum(from: u32) -> u32 {
    let mut total = 0;
    for n in Countdown(from) {
        total += n;
    }
    total + Countdown(from).map(|n| n * 2).sum::<u32>() + Countdown(from).count() as u32
}

// A recursive impl without a claim keeps to the table's claims if nothing
// else in it breaks them; the call to itself is assumed to.
struct Tree(Vec<Tree>);

impl Clone for Tree {
    fn clone(&self) -> Tree {
        Tree(self.0.iter().map(|child| child.clone()).collect())
    }
}

#[warrant(pure, deterministic)]
fn copy_tree(tree: &Tree) -> (Tree, Vec<Tree>) {
    (tree.clone(), vec![tree.clone()].clone())
}

// An impl may claim less than the table, too: `pure` without
// `deterministic`. That is no error at the impl, and `pure` code may use it.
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

#[warrant(pure)]
fn fresh_cart(cart: &mut Cart, maybe: Option<Cart>) -> (Cart, Cart, Cart) {
    let taken = std::mem::take(cart);
    (Cart::default(), taken, maybe.unwrap_or_default())
}

// A `Display` that prints as well as formatting says so, and code that
// declares `console` may format it, through `to_string` (a blanket impl
// over `T: Display`) or `format!`.
struct Loud(u32);

impl fmt::Display for Loud {
    #[warrant(effects(console))]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        println!("formatting {}", self.0);
        write!(f, "loud {}", self.0)
    }
}

#[warrant(effects(console))]
fn shout(loud: &Loud) -> String {
    let text = loud.to_string();
    format!("{loud}: {text}")
}

// So may code that boxes it as `dyn Display`.
#[warrant(effects(console))]
fn boxed(loud: Loud) -> Box<dyn fmt::Display> {
    Box::new(loud)
}

// An `allow` in an unannotated impl's body accepts what it covers, as it
// would if the body were checked aloud: this impl keeps to the table's
// claims, and `pure` code may format it.
struct Percent(u32);

impl fmt::Display for Percent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // `clamp` panics only if min > max, and the bounds are constants.
        #[cfg_attr(dylint_lib = "warrant_lint", allow(warrant_effects))]
        let shown = self.0.clamp(0, 100);
        write!(f, "{shown}%")
    }
}

#[warrant(pure)]
fn percent_text(percent: &Percent) -> String {
    percent.to_string()
}

fn main() {
    let _ = read_all("notes.txt");
    let _ = count_opaque("notes.txt");
    let _ = countdown_sum(3);
    let _ = copy_tree(&Tree(vec![Tree(Vec::new())]));
    let _ = fresh_cart(&mut Cart { total: 1 }, None);
    let _ = shout(&Loud(1));
    let _ = boxed(Loud(2));
    let _ = percent_text(&Percent(50));
}
