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
        // `clamp` panics only if min > max. The bound is a local, not a
        // constant, so the lint can't see that it never is: allowed here.
        let limit = 100;
        #[cfg_attr(dylint_lib = "warrant_lint", allow(warrant_effects))]
        let shown = self.0.clamp(0, limit);
        write!(f, "{shown}%")
    }
}

#[warrant(pure)]
fn percent_text(percent: &Percent) -> String {
    percent.to_string()
}

// --- Implicit `Deref` calls -----------------------------------------------------

// rustc calls `Deref::deref` (or `DerefMut::deref_mut`) with no call
// expression for auto-deref (`loaded.describe()`, `loaded.retries`) and deref
// coercion (`&loaded` where a `&Settings` is expected). Each is checked like
// an explicit call: here, from a function that declares what `deref` does.
struct Settings {
    name: String,
    retries: u32,
}

impl Settings {
    #[warrant(pure, deterministic)]
    fn describe(&self) -> usize {
        self.name.len() + self.retries as usize
    }
}

#[warrant(pure, deterministic)]
fn settings_size(settings: &Settings) -> usize {
    settings.describe()
}

/// Settings read from a file the first time they are looked at.
struct Loaded {
    path: String,
    settings: Settings,
}

impl std::ops::Deref for Loaded {
    type Target = Settings;

    #[warrant(effects(fs))]
    fn deref(&self) -> &Settings {
        let _ = std::fs::metadata(&self.path);
        &self.settings
    }
}

impl std::ops::DerefMut for Loaded {
    #[warrant(effects(fs))]
    fn deref_mut(&mut self) -> &mut Settings {
        let _ = std::fs::metadata(&self.path);
        &mut self.settings
    }
}

#[warrant(effects(fs))]
fn use_loaded(loaded: &mut Loaded) -> usize {
    let by_method = loaded.describe();
    let by_coercion = settings_size(loaded);
    let by_star = (&**loaded).retries as usize;
    let by_field = loaded.name.len();
    loaded.retries = 3;
    by_method + by_coercion + by_star + by_field
}

/// A pointer whose `deref` keeps to the table's `pure, deterministic`.
struct Plain(Settings);

impl std::ops::Deref for Plain {
    type Target = Settings;

    fn deref(&self) -> &Settings {
        &self.0
    }
}

#[warrant(pure, deterministic)]
fn use_plain(plain: &Plain) -> usize {
    plain.describe() + settings_size(plain) + plain.retries as usize
}

// Std's smart pointers and owned types dereference through the table, and
// stay silent in `pure, deterministic` code.
#[warrant(pure, deterministic)]
fn std_pointers(
    shared: &std::rc::Rc<String>,
    synced: &std::sync::Arc<Vec<u32>>,
    owned: &String,
    cow: &std::borrow::Cow<'_, str>,
    boxed: &Box<[u32]>,
) -> usize {
    shared.len() + synced.iter().count() + owned.trim().len() + cow.len() + boxed.len()
}

#[warrant(deterministic, effects(may_panic))]
fn cell_refs(cell: &std::cell::RefCell<Vec<u32>>) -> usize {
    cell.borrow_mut().push(1);
    cell.borrow().len()
}

#[warrant(effects(may_panic))]
fn guards(lock: &std::sync::Mutex<Vec<u32>>, rw: &std::sync::RwLock<String>) -> usize {
    lock.lock().unwrap().push(1);
    lock.lock().unwrap().len() + rw.read().unwrap().len() + rw.write().unwrap().len()
}

#[warrant(pure)]
fn path_len(path: &std::path::PathBuf) -> usize {
    usize::from(path.is_absolute()) + usize::from(path.has_root())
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
    let settings = || Settings {
        name: String::new(),
        retries: 1,
    };
    let _ = use_loaded(&mut Loaded {
        path: String::new(),
        settings: settings(),
    });
    let _ = use_plain(&Plain(settings()));
    let _ = std_pointers(
        &std::rc::Rc::new(String::new()),
        &std::sync::Arc::new(Vec::new()),
        &String::new(),
        &std::borrow::Cow::Borrowed(""),
        &vec![1].into_boxed_slice(),
    );
    let _ = cell_refs(&std::cell::RefCell::new(Vec::new()));
    let _ = guards(
        &std::sync::Mutex::new(Vec::new()),
        &std::sync::RwLock::new(String::new()),
    );
    let _ = path_len(&std::path::PathBuf::new());
    let _ = label_text(&Label("a".into()));
    let _ = framed_text(&Framed(Label("b".into())));
    let _ = fresh_level();
    let _ = sum_steps(Steps(1), &[Steps(2)]);
}

// --- Local helpers with no claims (#54) ---------------------------------------

// The quiet check of an unannotated impl follows calls into local functions
// with no claims of their own, against the same entry. `Label`'s `fmt` calls
// `bracket`, which only formats, so it keeps to `Display::fmt`'s entry, and
// `pure` code may format it. Code with a claim that called `bracket` itself
// would be told its claims are unknown (`traits_table_fail.rs`).
struct Label(String);

fn bracket(f: &mut fmt::Formatter<'_>, text: &str) -> fmt::Result {
    write!(f, "[{text}]")
}

impl fmt::Display for Label {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        bracket(f, &self.0)
    }
}

#[warrant(pure)]
fn label_text(label: &Label) -> String {
    label.to_string()
}

// A generic helper is followed too, and the types it is given here are
// checked as for a local generic function with the entry's claims (rule 4):
// `Label`'s `fmt` keeps to the entry, so `Framed`'s does.
struct Framed(Label);

fn frame<T: fmt::Display>(f: &mut fmt::Formatter<'_>, inner: &T) -> fmt::Result {
    write!(f, "|{inner}|")
}

impl fmt::Display for Framed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        frame(f, &self.0)
    }
}

#[warrant(pure)]
fn framed_text(framed: &Framed) -> String {
    framed.to_string()
}

// Helpers that call each other, and keep to the entry: a cycle adds nothing.
#[derive(Debug, PartialEq)]
struct Level(u32);

fn settle(n: u32) -> u32 {
    if n > 10 { settle_down(n - 1) } else { n }
}

fn settle_down(n: u32) -> u32 {
    settle(n / 2)
}

impl Default for Level {
    fn default() -> Level {
        Level(settle(40))
    }
}

#[warrant(pure, deterministic)]
fn fresh_level() -> Level {
    Level::default()
}

// A bound reached through a blanket impl over a higher-ranked bound (#88),
// as serde's `DeserializeOwned` is: `Steps`'s `add` keeps to the entry for
// `Add::add`, so a `pure` caller that hands it on passes.
trait Summable: for<'a> std::ops::Add<&'a Self, Output = Self> + Sized {}

impl<T> Summable for T where T: for<'a> std::ops::Add<&'a T, Output = T> {}

struct Steps(u32);

impl<'a> std::ops::Add<&'a Steps> for Steps {
    type Output = Steps;

    fn add(self, other: &Steps) -> Steps {
        Steps(self.0.wrapping_add(other.0))
    }
}

#[warrant(pure, deterministic)]
fn sum_all<T: Summable>(first: T, rest: &[T]) -> T {
    let mut total = first;
    for item in rest {
        total = total + item;
    }
    total
}

#[warrant(pure, deterministic)]
fn sum_steps(first: Steps, rest: &[Steps]) -> Steps {
    sum_all(first, rest)
}
