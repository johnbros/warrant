// Callbacks (#22, provisional). A function with claims may call a function
// value it was handed as one of its own parameters: its claims describe what
// it does apart from the callbacks it is given, and whoever passes one
// answers for it where it is passed. Nothing here is reported.

use warrant_macros::warrant;

struct Db {
    rows: Vec<u32>,
}

#[warrant(pure, deterministic)]
fn double(x: u32) -> u32 {
    x * 2
}

// --- Higher-order functions ------------------------------------------------------

// A `with`-style helper calling its `FnOnce` parameter.
#[warrant(pure)]
fn with_db<T, F: FnOnce(&Db) -> T>(f: F) -> T {
    let db = Db {
        rows: vec![1, 2, 3],
    };
    f(&db)
}

// The other forms a callback parameter can take.
#[warrant(pure)]
fn call_pointer(f: fn(u32) -> u32, x: u32) -> u32 {
    f(x)
}

#[warrant(pure)]
fn call_impl(f: impl Fn(u32) -> u32, x: u32) -> u32 {
    f(x)
}

#[warrant(pure)]
fn call_dyn(f: &dyn Fn(u32) -> u32, x: u32) -> u32 {
    f(x)
}

#[warrant(pure)]
fn call_dyn_mut(f: &mut dyn FnMut(u32), x: u32) {
    f(x)
}

#[warrant(pure)]
fn call_boxed(f: Box<dyn Fn(u32) -> u32>, x: u32) -> u32 {
    f(x)
}

// `FnMut` by value needs a `mut` binding. One of a generic type can only
// ever hold what the caller passed.
#[warrant(pure)]
fn call_each<F: FnMut(u32)>(xs: &[u32], mut f: F) {
    for &x in xs {
        f(x);
    }
}

// Through a reference, after a plain `let`, and from a closure written here.
#[warrant(pure)]
fn call_indirectly<F: Fn(u32) -> u32>(f: F, xs: &[u32]) -> Vec<u32> {
    let g = &f;
    let h = g;
    let _ = (*g)(1) + (&f)(2) + h(3);
    xs.iter().map(|&x| f(x)).collect()
}

// Handed on, to a function of the crate's or to std: the caller answers.
#[warrant(pure)]
fn forward<F: Fn(u32) -> u32>(f: F, xs: &[u32]) -> u32 {
    let first = call_impl(&f, 1);
    xs.iter().copied().map(&f).fold(first, |a, b| a + b)
}

// An `async fn`'s parameters reach its body through a `let` rustc writes.
#[warrant(pure)]
async fn call_later<F: Fn(u32) -> u32>(f: F) -> u32 {
    f(1)
}

// `deterministic` means: given callbacks that are.
#[warrant(deterministic)]
fn apply_step<F: Fn(u32) -> u32>(f: F, x: u32) -> u32 {
    f(x)
}

// A method taking a callback.
struct World {
    entities: Vec<u32>,
}

impl World {
    #[warrant(pure)]
    fn for_each_entity(&self, mut f: impl FnMut(u32)) {
        for &entity in &self.entities {
            f(entity);
        }
    }

    #[warrant(pure)]
    fn total(&self) -> u32 {
        let mut sum = 0;
        self.for_each_entity(|entity| sum += double(entity));
        sum
    }
}

// --- Callers -----------------------------------------------------------------------

// A clean closure, checked where it is written.
#[warrant(pure)]
fn row_count() -> usize {
    with_db(|db| db.rows.len())
}

// A `pure` function passed by name, in each form.
#[warrant(pure)]
fn doubled(x: u32) -> u32 {
    let mut seen = 0;
    call_dyn_mut(&mut |y| seen += y, x);
    call_pointer(double, x)
        + call_impl(double, x)
        + call_dyn(&double, x)
        + call_boxed(Box::new(double), x)
        + seen
}

// An effect the caller declares, passed by name or in a closure.
#[warrant(effects(fs))]
fn write_row(x: u32) -> u32 {
    let _ = std::fs::write("row", [x as u8]);
    x
}

#[warrant(effects(fs))]
fn write_rows(xs: &[u32]) -> u32 {
    call_each(xs, |x| {
        write_row(x);
    });
    call_pointer(write_row, 1)
}

// A `deterministic` caller passing `deterministic` functions.
#[warrant(deterministic)]
fn replay(x: u32) -> u32 {
    apply_step(double, x) + apply_step(|y| double(y), x)
}

// An `idempotent` caller passing a function that is safe to retry.
#[warrant(assert(idempotent), effects(fs))]
fn put(x: u32) {
    let _ = std::fs::write("put", [x as u8]);
}

#[warrant(idempotent, effects(fs))]
fn put_all(xs: &[u32]) {
    call_each(xs, put);
}

fn main() {
    let _ = call_indirectly(double, &[1]);
    let _ = forward(double, &[1]);
    let _ = call_later(double);
    let _ = World { entities: vec![1] }.total();
    let _ = row_count();
    let _ = doubled(1);
    let _ = write_rows(&[1]);
    let _ = replay(1);
    put_all(&[1]);
}
