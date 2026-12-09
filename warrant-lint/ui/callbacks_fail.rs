// Callbacks (#22, provisional). A function with claims answers for every
// function value it passes to a function with claims: a named function is
// checked as if it were called where it is passed, a closure where it is
// written. A function value the lint can't trace to a named function, a
// closure written here or one of the caller's own parameters is unknown.

use warrant_macros::warrant;

struct Db {
    rows: Vec<u32>,
}

#[warrant(effects(fs))]
fn write_row(x: u32) -> u32 {
    let _ = std::fs::write("row", [x as u8]);
    x
}

fn undeclared(x: u32) -> u32 {
    println!("{x}");
    x
}

// `pure`, but not `deterministic`.
#[warrant(pure)]
fn jitter(x: u32) -> u32 {
    x
}

// --- Higher-order functions, which keep their own claims ----------------------

#[warrant(pure)]
fn with_db<T, F: FnOnce(&Db) -> T>(f: F) -> T {
    let db = Db { rows: vec![1] };
    f(&db)
}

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

#[warrant(deterministic)]
fn apply_step<F: Fn(u32) -> u32>(f: F, x: u32) -> u32 {
    f(x)
}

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
}

// --- Callers -----------------------------------------------------------------------

// A closure that writes a file: reported where it is written.
#[warrant(pure)]
fn counts_and_logs() -> usize {
    with_db(|db| {
        let _ = std::fs::write("log", "counted");
        db.rows.len()
    })
}

// A named function with an effect: reported where it is passed, in each form.
#[warrant(pure)]
fn passes_a_writer(x: u32) -> u32 {
    call_pointer(write_row, x) + call_impl(write_row, x) + call_dyn(&write_row, x)
}

// A named function with no claims: followed into its body where it is
// passed (#66), and what it does is charged there.
#[warrant(pure)]
fn passes_undeclared(x: u32) -> u32 {
    call_pointer(undeclared, x)
}

// A method taking a callback.
#[warrant(pure)]
fn writes_each_entity(world: &World) {
    world.for_each_entity(|entity| {
        write_row(entity);
    });
}

// `deterministic` means "given callbacks that are": the caller is told,
// where it passes the function, or where its closure calls it.
#[warrant(deterministic)]
fn replays_jitter(x: u32) -> u32 {
    apply_step(jitter, x)
}

#[warrant(deterministic)]
fn replays_jitter_in_a_closure(x: u32) -> u32 {
    apply_step(|y| jitter(y), x)
}

// `idempotent` likewise: `write_row` is not safe to retry.
#[warrant(idempotent, effects(fs))]
fn retries_a_writer(x: u32) -> u32 {
    call_pointer(write_row, x)
}

// --- Function values that stay unknown ---------------------------------------------

struct Hooks {
    on_row: fn(u32) -> u32,
}

// Read from a struct field, passed on or called.
#[warrant(pure)]
fn passes_a_field(hooks: &Hooks) -> u32 {
    call_pointer(hooks.on_row, 1)
}

#[warrant(pure)]
fn calls_a_field(hooks: &Hooks) -> u32 {
    (hooks.on_row)(1)
}

// A closure's parameter is not one of the function's.
#[warrant(pure)]
fn calls_a_closure_parameter(fs: &[fn(u32) -> u32]) -> u32 {
    fs.iter().map(|f| f(1)).sum()
}

// A `mut` parameter of a type that is not generic may be given another value.
#[warrant(pure)]
fn calls_a_reassigned_parameter(mut f: fn(u32) -> u32, hooks: &Hooks) -> u32 {
    f = hooks.on_row;
    f(1)
}

// A function with no claim has promised nothing, so what it passes is not
// checked: `call_pointer` stays `pure`, and nothing here is reported.
fn unclaimed_passes_a_writer() -> u32 {
    call_pointer(write_row, 1)
}

fn main() {
    let _ = counts_and_logs();
    let _ = passes_a_writer(1);
    let _ = passes_undeclared(1);
    writes_each_entity(&World { entities: vec![1] });
    let _ = replays_jitter(1);
    let _ = replays_jitter_in_a_closure(1);
    let _ = retries_a_writer(1);
    let hooks = Hooks { on_row: jitter };
    let _ = passes_a_field(&hooks);
    let _ = calls_a_field(&hooks);
    let _ = calls_a_closure_parameter(&[jitter]);
    let _ = calls_a_reassigned_parameter(jitter, &hooks);
    let _ = unclaimed_passes_a_writer();
}
