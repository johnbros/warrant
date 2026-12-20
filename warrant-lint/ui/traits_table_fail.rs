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

// Cloning the `Vec` reaches `Config`'s `clone`, which is called directly
// too: reported once, at the direct call (#73).
#[warrant(pure, deterministic)]
fn copy_config_exactly(config: &Config, all: &Vec<Config>) -> (Config, Vec<Config>) {
    (config.clone(), all.clone())
}

#[warrant(pure, deterministic)]
fn copy_configs_exactly(all: &Vec<Config>) -> Vec<Config> {
    all.clone()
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

// `take` reaches `Cart::default`, called directly too: reported once,
// at the direct call (#73).
#[warrant(pure, deterministic)]
fn fresh_cart(cart: &mut Cart) -> (Cart, Cart) {
    (Cart::default(), std::mem::take(cart))
}

#[warrant(pure, deterministic)]
fn take_cart(cart: &mut Cart) -> Cart {
    std::mem::take(cart)
}

// --- Implicit `Deref` calls -----------------------------------------------------

// rustc calls `Deref::deref` (or `DerefMut::deref_mut`) with no call
// expression for auto-deref (`loaded.describe()`, `loaded.retries`), deref
// coercion (`&loaded` where a `&Settings` is expected). Each is checked like
// an explicit call on the type, which `**loaded` is.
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

#[warrant(pure)]
fn by_method(loaded: &Loaded) -> usize {
    loaded.describe()
}

#[warrant(pure)]
fn by_coercion(loaded: &Loaded) -> usize {
    settings_size(loaded)
}

// An explicit `*` on the type is a call too.
#[warrant(pure)]
fn by_star(loaded: &Loaded) -> u32 {
    let settings: &Settings = &**loaded;
    settings.retries
}

#[warrant(pure)]
fn by_field(loaded: &Loaded) -> usize {
    loaded.name.len()
}

#[warrant(pure)]
fn by_assignment(loaded: &mut Loaded) {
    loaded.retries = 3;
}

// Two layers in one expression with the same problem: one diagnostic.
struct Cached(Loaded);

impl std::ops::Deref for Cached {
    type Target = Loaded;

    #[warrant(effects(fs))]
    fn deref(&self) -> &Loaded {
        let _ = std::fs::metadata("cache");
        &self.0
    }
}

#[warrant(pure)]
fn two_layers(cached: &Cached) -> u32 {
    cached.retries
}

// An unannotated `deref` that does more than the table's `pure,
// deterministic`: a warning at the impl, and implicit calls to it are
// unknown.
struct Remote(Settings);

impl std::ops::Deref for Remote {
    type Target = Settings;

    fn deref(&self) -> &Settings {
        let _ = std::fs::metadata("remote");
        &self.0
    }
}

#[warrant(pure)]
fn remote_retries(remote: &Remote) -> u32 {
    remote.retries
}

// An unannotated `deref` that only misses `deterministic`: no warning, and a
// `deterministic` caller is told.
#[warrant(pure)]
fn pick(settings: &[Settings]) -> &Settings {
    &settings[0]
}

struct First(Vec<Settings>);

impl std::ops::Deref for First {
    type Target = Settings;

    fn deref(&self) -> &Settings {
        pick(&self.0)
    }
}

#[warrant(pure, deterministic)]
fn first_retries(first: &First) -> u32 {
    first.retries
}

// --- Operators on the project's own types -----------------------------------------

// Every overloaded operator is a call to its trait method, checked against
// the impl's own claim: compound assignment, unary minus and not, `[]` in a
// place that is written, and comparisons.
#[derive(Clone, Copy)]
struct Level(i32);

impl std::ops::AddAssign for Level {
    #[warrant(effects(fs))]
    fn add_assign(&mut self, other: Level) {
        self.0 += other.0;
    }
}

impl std::ops::Neg for Level {
    type Output = Level;

    #[warrant(effects(fs))]
    fn neg(self) -> Level {
        Level(-self.0)
    }
}

impl std::ops::Not for Level {
    type Output = Level;

    #[warrant(effects(fs))]
    fn not(self) -> Level {
        Level(!self.0)
    }
}

impl PartialEq for Level {
    #[warrant(effects(fs))]
    fn eq(&self, other: &Level) -> bool {
        self.0 == other.0
    }
}

impl PartialOrd for Level {
    #[warrant(effects(fs))]
    fn partial_cmp(&self, other: &Level) -> Option<std::cmp::Ordering> {
        self.0.partial_cmp(&other.0)
    }
}

struct Grid(Vec<Level>);

impl std::ops::Index<usize> for Grid {
    type Output = Level;

    #[warrant(pure)]
    fn index(&self, i: usize) -> &Level {
        &self.0[i]
    }
}

impl std::ops::IndexMut<usize> for Grid {
    #[warrant(effects(fs))]
    fn index_mut(&mut self, i: usize) -> &mut Level {
        &mut self.0[i]
    }
}

#[warrant(pure)]
fn operators(grid: &mut Grid, a: Level, b: Level) -> bool {
    let mut c = a;
    c += b;
    grid[0] = -c;
    let d = !grid[1];
    a == d || a < b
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
    let _ = copy_configs_exactly(&vec![]);
    let _ = take_cart(&mut Cart { total: 1 });
    let settings = || Settings {
        name: String::new(),
        retries: 1,
    };
    let mut loaded = Loaded {
        path: String::new(),
        settings: settings(),
    };
    let _ = by_method(&loaded);
    let _ = by_coercion(&loaded);
    let _ = by_star(&loaded);
    let _ = by_field(&loaded);
    by_assignment(&mut loaded);
    let _ = two_layers(&Cached(loaded));
    let _ = remote_retries(&Remote(settings()));
    let _ = first_retries(&First(vec![settings()]));
    let _ = operators(&mut Grid(vec![Level(1), Level(2)]), Level(1), Level(2));
    let _ = beacon(&mut Beacon(1));
    let _ = shown_text(&Shown(Loud(3)));
    let _ = bracketed("a");
    let mut polled = Polled(|| 1);
    let _ = poll_once(&mut polled);
    let _ = poll_all(polled);
    let _ = sum_meters(Meters(1), &[Meters(2)]);
    let _ = sum_two_meters(Meters(1), &Meters(2));
    let _ = sum_grams(Grams(1), &[Grams(2)]);
}

// --- Local helpers with no claims (#54) ---------------------------------------

// The quiet check of an unannotated impl follows calls into local functions
// with no claims of their own: `Beacon`'s `next` sends through `ping`, and
// the warning shows the chain. `pure` code that calls it is told its claims
// are unknown, as before.
struct Beacon(u32);

fn ping(id: u32) -> u32 {
    send(id);
    id
}

impl Iterator for Beacon {
    type Item = u32;

    fn next(&mut self) -> Option<u32> {
        Some(ping(self.0))
    }
}

#[warrant(pure)]
fn beacon(beacon: &mut Beacon) -> Option<u32> {
    beacon.next()
}

// A generic helper is followed, and the types the impl gives it are checked
// as for a local generic function with the entry's claims (rule 4): `frame`
// formats `Loud`, whose `fmt` prints.
struct Shown(Loud);

fn frame<T: fmt::Display>(f: &mut fmt::Formatter<'_>, inner: &T) -> fmt::Result {
    write!(f, "|{inner}|")
}

impl fmt::Display for Shown {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        frame(f, &self.0)
    }
}

#[warrant(pure)]
fn shown_text(shown: &Shown) -> String {
    shown.to_string()
}

// A function with a claim follows a local function with none too (#66):
// `brackets` only formats, so `bracketed` keeps to `pure`, and is told
// nothing.
fn brackets(text: &str) -> String {
    format!("[{text}]")
}

#[warrant(pure)]
fn bracketed(text: &str) -> String {
    brackets(text)
}

// An impl all of whose findings are calls whose claims are unknown (here a
// function value read from a field) may do more than the entry, or not:
// its warning, and calls that reach it, say it may.
struct Polled(fn() -> u32);

impl Iterator for Polled {
    type Item = u32;

    fn next(&mut self) -> Option<u32> {
        Some((self.0)())
    }
}

#[warrant(pure)]
fn poll_once(polled: &mut Polled) -> Option<u32> {
    polled.next()
}

#[warrant(pure)]
fn poll_all(polled: Polled) -> usize {
    polled.count()
}

// A bound reached through a blanket impl over a higher-ranked bound (#88),
// as serde's `DeserializeOwned` is implemented for every `T: for<'de>
// Deserialize<'de>`: `T: Summable` is `T: for<'a> Add<&'a T>`, which selects
// `Meters`'s impl, whose `add` prints, at every lifetime alike.
trait Summable: for<'a> std::ops::Add<&'a Self, Output = Self> + Sized {}

impl<T> Summable for T where T: for<'a> std::ops::Add<&'a T, Output = T> {}

struct Meters(u32);

impl<'a> std::ops::Add<&'a Meters> for Meters {
    type Output = Meters;

    #[warrant(effects(console))]
    fn add(self, other: &Meters) -> Meters {
        println!("adding {}", other.0);
        Meters(self.0 + other.0)
    }
}

#[warrant(pure)]
fn sum_all<T: Summable>(first: T, rest: &[T]) -> T {
    let mut total = first;
    for item in rest {
        total = total + item;
    }
    total
}

#[warrant(pure)]
fn sum_meters(first: Meters, rest: &[Meters]) -> Meters {
    sum_all(first, rest)
}

// The higher-ranked bound written out, with no trait in between.
#[warrant(pure)]
fn sum_two<T>(first: T, second: &T) -> T
where
    T: for<'a> std::ops::Add<&'a T, Output = T>,
{
    first + second
}

#[warrant(pure)]
fn sum_two_meters(first: Meters, second: &Meters) -> Meters {
    sum_two(first, second)
}

// An impl with no claim that does more than the entry, reached the same
// way: what it does is unknown.
struct Grams(u32);

impl<'a> std::ops::Add<&'a Grams> for Grams {
    type Output = Grams;

    fn add(self, other: &Grams) -> Grams {
        println!("adding {}", other.0);
        Grams(self.0 + other.0)
    }
}

#[warrant(pure)]
fn sum_grams(first: Grams, rest: &[Grams]) -> Grams {
    sum_all(first, rest)
}
