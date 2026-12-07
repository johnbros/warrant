// Formatting is `deterministic` (#22 follow-up): the machinery, and what
// std's plain values and the project's own impls print. What a value prints
// is charged where its type is known, through `Argument::new_display` (and
// the rest), `ToString` and a derive's `&dyn Debug` arguments. The lint is
// silent.

use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt::{self, Write as _};
use std::rc::Rc;
use std::sync::Arc;

use warrant_macros::warrant;

// Integers, in every form.
#[warrant(pure, deterministic)]
fn integers(n: i64, u: u8) -> String {
    format!("{n} {n:?} {n:+08} {u:x} {u:#X} {u:o} {u:b} {n:>6} {u:e}")
}

// Floats, in every form: shortest, `{:e}`, and with a precision. Std prints
// them with integer-only algorithms, correctly rounded.
#[warrant(pure, deterministic)]
fn floats(x: f64, y: f32) -> String {
    format!("{x} {x:?} {x:e} {x:E} {x:.3} {x:.3e} {x:10.2} {y} {y:?} {y:.1}") + &x.to_string()
}

// Strings, characters and booleans.
#[warrant(pure, deterministic)]
fn text(s: &str, owned: &String, c: char, b: bool) -> String {
    format!("{s} {s:?} {s:>8} {owned:?} {c} {c:?} {b} {b:?}")
}

// Collections and wrappers of those, whose `Debug` formats each element.
#[warrant(pure, deterministic)]
fn collections(
    v: &Vec<i64>,
    o: Option<&str>,
    m: &BTreeMap<u32, String>,
    s: &BTreeSet<char>,
    q: &VecDeque<f64>,
    t: (u8, &str, [i32; 3]),
    r: Result<u32, String>,
) -> String {
    format!("{v:?} {o:?} {m:?} {s:?} {q:?} {t:?} {r:?} {:#?}", v)
}

// Pointers to a value print the value; cells print their contents.
#[warrant(pure, deterministic)]
fn shared(rc: &Rc<u32>, arc: &Arc<String>, boxed: &Box<[u8]>, cell: &Cell<u8>) -> String {
    let refcell = RefCell::new(vec![1, 2]);
    format!("{rc} {rc:?} {arc} {boxed:?} {cell:?} {refcell:?}")
}

// Other plain std values.
#[warrant(pure, deterministic)]
fn values(
    d: std::time::Duration,
    ip: std::net::IpAddr,
    kind: std::io::ErrorKind,
    order: std::cmp::Ordering,
    w: std::num::Wrapping<u8>,
) -> String {
    format!("{d:?} {ip} {ip:?} {kind:?} {kind} {order:?} {w}")
}

// The project's own impls: derived `Debug`, and hand-written `Display`
// without a claim (it keeps to the table's entry) or with one.
#[derive(Debug, Clone)]
struct Body {
    name: String,
    mass: f64,
    tags: Vec<u8>,
    parent: Option<Box<Body>>,
    kind: Kind,
}

#[derive(Debug, Clone)]
enum Kind {
    Star,
    Planet { moons: u8 },
}

struct Meters(i64);

impl fmt::Display for Meters {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} m", self.0)
    }
}

struct Ledger(BTreeMap<u32, i64>);

impl fmt::Debug for Ledger {
    #[warrant(pure, deterministic)]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_map().entries(self.0.iter()).finish()?;
        f.debug_struct("Ledger")
            .field("len", &self.0.len())
            .finish()
    }
}

#[warrant(pure, deterministic)]
fn own(body: &Body, m: &Meters, ledger: &Ledger) -> String {
    let mut out = format!("{body:?} {body:#?} {m} {m:>10} {ledger:?}");
    let _ = write!(out, "{}", m.to_string());
    out + &Meters(1).to_string()
}

// A `&dyn Debug` the function is handed is its caller's to answer for, as
// for a callback; the caller is checked where it converts.
#[warrant(pure, deterministic)]
fn show(value: &dyn fmt::Debug) -> String {
    format!("{value:?}")
}

#[warrant(pure, deterministic)]
fn shows(body: &Body) -> String {
    show(body) + &show(&Kind::Planet { moons: 1 })
}

// Panic messages format their arguments too.
#[warrant(deterministic, effects(may_panic))]
fn checked(n: u32) -> u32 {
    assert!(n < 10, "{n} is too big");
    n
}

fn main() {
    let _ = integers(-1, 7);
    let _ = floats(0.1, 2.5);
    let _ = text("a", &String::new(), 'c', true);
    let _ = collections(
        &vec![1],
        None,
        &BTreeMap::new(),
        &BTreeSet::new(),
        &VecDeque::new(),
        (1, "a", [1, 2, 3]),
        Ok(1),
    );
    let _ = shared(
        &Rc::new(1),
        &Arc::new(String::new()),
        &Box::from([1u8]),
        &Cell::new(1),
    );
    let _ = values(
        std::time::Duration::from_millis(1),
        std::net::IpAddr::from([127, 0, 0, 1]),
        std::io::ErrorKind::NotFound,
        std::cmp::Ordering::Less,
        std::num::Wrapping(1),
    );
    let body = Body {
        name: String::new(),
        mass: 1.0,
        tags: Vec::new(),
        parent: None,
        kind: Kind::Star,
    };
    let _ = own(&body, &Meters(1), &Ledger(BTreeMap::new()));
    let _ = shows(&body);
    let _ = checked(1);
}
