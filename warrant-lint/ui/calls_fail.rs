// Calls the lint can't name the target of are reported as unknown, never
// skipped. Calls hidden in closures, macros and `async` bodies count against
// the function they are written in.

use warrant_macros::warrant;

#[warrant(effects(db_write))]
fn save(id: u32) {
    let _ = id;
}

// --- Calls through function values ---------------------------------------------

// A function value that is not one of the caller's own parameters (those are
// callbacks, the caller's callers' to answer for: see `callbacks_*.rs`) is
// unknown: one read from a struct field, or returned by another function.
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

// A callee chosen between named functions is a call to each (#22). Those
// with the same problem are one diagnostic, at the call, naming them all.
mod util {
    use warrant_macros::warrant;

    #[warrant(effects(fs))]
    pub fn canonicalize(path: &str) -> String {
        path.to_owned()
    }

    #[warrant(effects(fs))]
    pub fn resolve_path(path: &str) -> String {
        path.to_owned()
    }
}

#[warrant(pure)]
fn picks_a_resolver(c: bool, path: &str) -> String {
    (if c {
        util::canonicalize
    } else {
        util::resolve_path
    })(path)
}

#[warrant(pure)]
fn picks_a_std_resolver(c: bool, path: &str) -> bool {
    let resolver = if c {
        std::fs::symlink_metadata
    } else {
        std::fs::metadata
    };
    resolver(path).is_ok()
}

// Different problems stay separate: one candidate writes, another has no
// claims and is followed into its body (#66), which prints.
fn unannotated_saver(id: u32) {
    println!("{id}");
}

#[warrant(pure)]
fn picks_a_saver(id: u32) {
    let saver = match id {
        0 => save,
        _ => unannotated_saver,
    };
    saver(id);
}

// Still unknown: a choice with a branch that is not a named function, and a
// `mut` local, which may have been given another value.
fn make_pointer() -> fn(u32) {
    save
}

#[warrant(pure)]
fn picks_a_pointer(c: bool) {
    (if c { save as fn(u32) } else { make_pointer() })(1);
}

#[warrant(pure)]
fn calls_a_mut_local(c: bool) {
    let mut f: fn(u32) = save;
    if c {
        f = make_pointer();
    }
    f(1);
}

// A function value read from a `const` or `static` table is unknown even when
// every function in it has claims: the lint does not look into the table, and
// says so (#73).
#[warrant(pure)]
fn linear(x: u32) -> u32 {
    x
}

#[warrant(pure)]
fn doubled(x: u32) -> u32 {
    x * 2
}

const CURVES: [fn(u32) -> u32; 2] = [linear, doubled];
static SHAPES: [fn(u32) -> u32; 2] = [linear, doubled];

#[warrant(pure)]
fn curve(kind: usize, x: u32) -> u32 {
    CURVES[kind](x)
}

#[warrant(pure)]
fn shape(kind: usize, x: u32) -> u32 {
    let shaper = SHAPES[kind];
    shaper(x)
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
fn writer_fires(hooks: &Hooks, id: u32) {
    (hooks.on_save)(id);
}

#[warrant(effects(db_write))]
async fn writer_awaits_a_generic<F: std::future::Future<Output = ()>>(future: F) {
    future.await;
}

// A future of a named type made by a plain function: the function's claims
// don't cover polling it, so that is looked up on the type, and the help
// gives its table key (#65), awaited at once or from a local.
#[warrant(effects(db_write))]
async fn writer_awaits_a_named_future() {
    std::future::ready(()).await;
}

#[warrant(effects(db_write))]
async fn writer_awaits_a_bound_future() {
    let ready = std::future::ready(());
    ready.await;
}

// Built in place, the value is the future. The built-in table has decisions
// under `std::panic` (#71), so the help offers only the type's own key, not
// a line for the module.
#[warrant(effects(db_write))]
async fn writer_awaits_a_built_future() {
    std::panic::AssertUnwindSafe(std::future::ready(())).await;
}

// A local future type with no claims on its `poll`.
struct Later;

impl std::future::Future for Later {
    type Output = ();

    fn poll(self: std::pin::Pin<&mut Self>, _: &mut std::task::Context<'_>) -> std::task::Poll<()> {
        std::task::Poll::Ready(())
    }
}

#[warrant(pure)]
fn later() -> Later {
    Later
}

#[warrant(effects(db_write))]
async fn writer_awaits_a_local_future() {
    later().await;
}

// A boxed future from a plain function: no type to look up, so the help is
// to make the function `async`.
#[warrant(effects(db_write))]
fn boxed_saver(id: u32) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()>>> {
    Box::pin(save_later(id))
}

#[warrant(effects(db_write))]
async fn writer_awaits_a_boxed_call() {
    boxed_saver(1).await;
}

// --- Unknown calls in closures, macros and `async` bodies --------------------------

// They count against the enclosing function's claim like any other call, so
// under `pure` they are errors. (A foreign function, so unknown: a local one
// with no claims would be followed into its body, #66.)
unsafe extern "C" {
    #[link_name = "htonl"]
    safe fn unannotated(id: u32) -> u32;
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
    let hooks = Hooks {
        on_save: Box::new(save),
    };
    hooks.fire(1);
    calls_a_returned_closure();
    calls_a_named_function_through_a_local();
    let _ = picks_a_resolver(true, "a");
    let _ = picks_a_std_resolver(true, "a");
    picks_a_saver(1);
    picks_a_pointer(true);
    calls_a_mut_local(true);
    let _ = curve(0, 1);
    let _ = shape(1, 1);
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
    writer_fires(&hooks, 1);
    let _ = writer_awaits_a_generic(save_later(1));
    let _ = writer_awaits_a_named_future();
    let _ = writer_awaits_a_bound_future();
    let _ = writer_awaits_a_built_future();
    let _ = writer_awaits_a_local_future();
    let _ = writer_awaits_a_boxed_call();
    let _ = unknown_in_a_closure(&[1]);
    let _ = unknown_through_a_local_macro(1);
    let _ = unknown_inside_vec(1);
    let _ = unknown_in_async(1);
}
