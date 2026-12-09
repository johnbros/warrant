// Every function here reaches something its claim does not allow.

use warrant_macros::warrant;

#[warrant(effects(db_write))]
fn save_user(id: u32) {
    let _ = id;
}

#[warrant(effects(network))]
fn notify(id: u32) {
    let _ = id;
}

// A function with no claims whose body the lint can't see. (A local
// function with no claims and a body is followed into it instead, #66.)
unsafe extern "C" {
    #[link_name = "htonl"]
    safe fn undeclared(id: u32) -> u32;
}

// A pure function reaches a database write.
#[warrant(pure)]
fn pure_but_writes(id: u32) {
    save_user(id);
}

// Declared effects are an upper bound: `network` is missing.
#[warrant(effects(db_write))]
fn writes_and_notifies(id: u32) {
    save_user(id);
    notify(id);
}

// The effect is two calls away. Each function is checked against what its
// callees declare, so the break is reported where the claim stops holding.
#[warrant(pure)]
fn pure_two_calls_deep(id: u32) {
    pure_but_writes(id);
    writes_and_notifies(id);
}

// A call inside a closure counts against the enclosing function.
#[warrant(pure)]
fn pure_but_writes_in_closure(id: u32) {
    let save = || save_user(id);
    save();
}

struct Repo;

impl Repo {
    #[warrant(effects(db_write))]
    fn put(&self, id: u32) {
        save_user(id);
    }
}

// Method calls are resolved too.
#[warrant(pure)]
fn pure_but_calls_method(repo: &Repo) {
    repo.put(1);
}

// An undeclared callee is unknown, not assumed pure. In a `pure` function
// that leaves the claim unverified, which is an error (`warrant_unverified`).
#[warrant(pure)]
fn calls_undeclared(id: u32) -> u32 {
    undeclared(id)
}

// Each call to the same unknown callee is reported at its own span, but
// only the first in a function explains how to give it claims; later ones
// point back to it.
#[warrant(pure)]
fn calls_undeclared_twice(id: u32) -> u32 {
    undeclared(id) + undeclared(id + 1)
}

// A call where the lint is allowed is not the first report: the next one
// explains in full.
#[warrant(pure)]
fn allows_the_first_undeclared(id: u32) -> u32 {
    #[allow(warrant_unverified)]
    let first = undeclared(id);
    first + undeclared(id + 1)
}

// So it is under a checked `idempotent`: whether the call is safe to repeat
// is unknown.
#[warrant(idempotent, effects(db_write))]
fn idempotent_calls_undeclared(id: u32) -> u32 {
    undeclared(id)
}

// Under `effects(...)` alone, an unknown callee leaves only the declared
// effects unverified, and is a warning (`warrant_unknown_callee`).
#[warrant(effects(db_read))]
fn reader_calls_undeclared(id: u32) -> u32 {
    undeclared(id)
}

// An asserted `idempotent` is not checked against the body, so here too an
// unknown callee leaves only the effects unverified: a warning.
#[warrant(assert(idempotent), effects(fs))]
fn asserted_calls_undeclared(id: u32) -> u32 {
    undeclared(id)
}

#[warrant(assert(idempotent))]
fn asserted_without_effects_calls_undeclared(id: u32) -> u32 {
    undeclared(id)
}

// `idempotent` callers may only call `pure` or `idempotent` functions, or ones
// whose effects are all retry-safe (`Effect::is_retry_safe` in warrant-core).

#[warrant(effects(network))]
fn charge_card(id: u32) {
    let _ = id;
}

#[warrant(effects(db_read, db_write, fs, may_panic, network))]
fn sync_everything(id: u32) {
    let _ = id;
}

// A network call that may not be safe to repeat. The effect is declared, so
// only the idempotency check fails.
#[warrant(idempotent, effects(network))]
fn retry_charge(id: u32) {
    charge_card(id);
}

// A database write that may not be safe to repeat.
#[warrant(idempotent, effects(db_write))]
fn idempotent_but_writes(id: u32) {
    save_user(id);
}

// One call can break both claims; each is reported under its own lint.
#[warrant(idempotent, effects(db_read))]
fn idempotent_reader_notifies(id: u32) {
    notify(id);
}

// Only the effects that are not retry-safe are named.
#[warrant(idempotent, effects(db_read, db_write, fs, may_panic, network))]
fn idempotent_but_syncs(id: u32) {
    sync_everything(id);
}

// A call inside a closure counts against the enclosing function.
#[warrant(idempotent, effects(db_write))]
fn idempotent_but_writes_in_closure(id: u32) {
    let save = || save_user(id);
    save();
}

// Method calls are resolved too.
#[warrant(idempotent, effects(db_write))]
fn idempotent_but_calls_method(repo: &Repo) {
    repo.put(1);
}

// Asserting `idempotent` skips only the idempotency check of the body: the
// call to `save_user` passes, but `notify`'s `network` is still undeclared.
#[warrant(assert(idempotent), effects(db_write))]
fn asserted_but_notifies(id: u32) {
    save_user(id);
    notify(id);
}

// Claims are read only from a marker exactly as the macro writes it. A copy
// written as a `///` comment (which adds a leading space) and a marker from
// before version 2 are not claims, so these callees have none, and are
// followed into their bodies (#66), which print.
/// **Warrant:** `pure` <!-- warrant/2 -->
fn hand_written_pure() -> u32 {
    println!("one");
    1
}

#[doc = "@warrant/1 effects= properties=pure"]
fn old_marker() -> u32 {
    println!("two");
    2
}

#[warrant(pure)]
fn pure_calls_look_alikes() -> u32 {
    hand_written_pure() + old_marker()
}

fn main() {
    pure_two_calls_deep(1);
    pure_but_writes_in_closure(1);
    pure_but_calls_method(&Repo);
    let _ = calls_undeclared(1);
    let _ = calls_undeclared_twice(1);
    let _ = allows_the_first_undeclared(1);
    let _ = idempotent_calls_undeclared(1);
    let _ = reader_calls_undeclared(1);
    let _ = asserted_calls_undeclared(1);
    let _ = asserted_without_effects_calls_undeclared(1);
    retry_charge(1);
    idempotent_but_writes(1);
    idempotent_reader_notifies(1);
    idempotent_but_syncs(1);
    idempotent_but_writes_in_closure(1);
    idempotent_but_calls_method(&Repo);
    asserted_but_notifies(1);
    let _ = pure_calls_look_alikes();
}
