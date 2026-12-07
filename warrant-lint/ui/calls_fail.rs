// Calls the lint can't name the target of are reported as unknown, never
// skipped. Calls hidden in closures, macros and `async` bodies count against
// the function they are written in.

use warrant_macros::warrant;

#[warrant(effects(db_write))]
fn save(id: u32) {
    let _ = id;
}

// --- Calls through function values ---------------------------------------------

#[warrant(pure)]
fn calls_a_pointer(f: fn(u32), id: u32) {
    f(id);
}

#[warrant(pure)]
fn calls_a_generic<F: Fn(u32)>(f: F) {
    f(1);
}

#[warrant(pure)]
fn calls_impl_fn(f: impl FnOnce(u32)) {
    f(1);
}

#[warrant(pure)]
fn calls_dyn(f: &dyn Fn(u32)) {
    f(1);
}

struct Hooks {
    on_save: Box<dyn Fn(u32)>,
}

impl Hooks {
    #[warrant(pure)]
    fn fire(&self, id: u32) {
        (self.on_save)(id);
    }
}

fn make_saver() -> impl Fn(u32) {
    save
}

#[warrant(pure)]
fn calls_a_returned_closure() {
    let f = make_saver();
    f(1);
}

// A local bound to a named function is a call to that function.
#[warrant(pure)]
fn calls_a_named_function_through_a_local() {
    let f = save;
    f(1);
}

// A declared function that calls what it is given reports it in its own
// body, so passing it `save` is caught there, not at each caller.
#[warrant(pure)]
fn apply(f: fn(u32), id: u32) {
    f(id);
}

#[warrant(pure)]
fn passes_save_to_apply() {
    apply(save, 1);
}

// --- Closures passed as arguments -------------------------------------------------

#[warrant(pure)]
fn saves_in_for_each(ids: &[u32]) {
    ids.iter().for_each(|id| save(*id));
}

#[warrant(pure)]
fn saves_in_map(ids: &[u32]) -> Vec<()> {
    ids.iter().map(|id| save(*id)).collect()
}

// --- Macros -------------------------------------------------------------------------

// A call from a local macro is reported inside the macro, with a note
// pointing at where it was used.
macro_rules! persist {
    ($id:expr) => {
        save($id)
    };
}

#[warrant(pure)]
fn saves_through_a_local_macro(id: u32) {
    persist!(id);
}

// A call written as an argument of a macro from another crate is reported
// where it is written.
#[warrant(pure)]
fn saves_inside_vec(id: u32) -> Vec<()> {
    vec![save(id)]
}

// Calls with the same problem in one macro call are one diagnostic, at the
// macro call, naming the others.
#[warrant(pure)]
fn saves_twice_inside_vec(id: u32) -> Vec<()> {
    vec![save(id), save(id + 1)]
}

// --- FFI ----------------------------------------------------------------------------

unsafe extern "C" {
    fn abs(x: i32) -> i32;
}

#[warrant(pure)]
fn calls_ffi(x: i32) -> i32 {
    unsafe { abs(x) }
}

// --- async ----------------------------------------------------------------------------

// The body of an `async fn` runs when it is awaited, but its calls count
// against the function as written.
#[warrant(pure)]
async fn saves_async(id: u32) {
    save(id);
}

// Awaiting a declared `async fn` is checked at the call that makes the future.
#[warrant(effects(db_write))]
async fn save_later(id: u32) {
    save(id);
}

#[warrant(pure)]
async fn awaits_a_writer() {
    save_later(1).await;
}

// A future made elsewhere could do anything when polled.
#[warrant(pure)]
async fn awaits_a_generic<F: std::future::Future<Output = ()>>(future: F) {
    future.await;
}

#[warrant(pure)]
async fn awaits_a_boxed(future: std::pin::Pin<Box<dyn std::future::Future<Output = ()>>>) {
    future.await;
}

// --- Unknown calls outside `pure` and `idempotent` ------------------------------------

// Under `effects(...)` alone an unknown call leaves only the declared effects
// unverified: a warning naming that claim, not an error.
#[warrant(effects(db_write))]
fn writer_calls_a_pointer(f: fn(u32), id: u32) {
    f(id);
}

#[warrant(effects(db_write))]
async fn writer_awaits_a_generic<F: std::future::Future<Output = ()>>(future: F) {
    future.await;
}

// --- Unknown calls in closures, macros and `async` bodies --------------------------

// They count against the enclosing function's claim like any other call, so
// under `pure` they are errors.
fn unannotated(id: u32) -> u32 {
    id
}

macro_rules! look_up {
    ($id:expr) => {
        unannotated($id)
    };
}

#[warrant(pure)]
fn unknown_in_a_closure(ids: &[u32]) -> Vec<u32> {
    ids.iter().map(|id| unannotated(*id)).collect()
}

#[warrant(pure)]
fn unknown_through_a_local_macro(id: u32) -> u32 {
    look_up!(id)
}

#[warrant(pure)]
fn unknown_inside_vec(id: u32) -> Vec<u32> {
    vec![unannotated(id)]
}

#[warrant(pure)]
async fn unknown_in_async(id: u32) -> u32 {
    async { unannotated(id) }.await
}

fn main() {
    calls_a_pointer(save, 1);
    calls_a_generic(save);
    calls_impl_fn(save);
    calls_dyn(&save);
    Hooks {
        on_save: Box::new(save),
    }
    .fire(1);
    calls_a_returned_closure();
    calls_a_named_function_through_a_local();
    passes_save_to_apply();
    saves_in_for_each(&[1]);
    let _ = saves_in_map(&[1]);
    saves_through_a_local_macro(1);
    let _ = saves_inside_vec(1);
    let _ = saves_twice_inside_vec(1);
    let _ = calls_ffi(-1);
    let _ = saves_async(1);
    let _ = awaits_a_writer();
    let _ = awaits_a_generic(save_later(1));
    let _ = awaits_a_boxed(Box::pin(save_later(1)));
    writer_calls_a_pointer(save, 1);
    let _ = writer_awaits_a_generic(save_later(1));
    let _ = unknown_in_a_closure(&[1]);
    let _ = unknown_through_a_local_macro(1);
    let _ = unknown_inside_vec(1);
    let _ = unknown_in_async(1);
}
