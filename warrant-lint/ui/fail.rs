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

fn undeclared(id: u32) -> u32 {
    id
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

// An undeclared callee is unknown, not assumed pure.
#[warrant(pure)]
fn calls_undeclared(id: u32) -> u32 {
    undeclared(id)
}

fn main() {
    pure_two_calls_deep(1);
    pure_but_writes_in_closure(1);
    pure_but_calls_method(&Repo);
    let _ = calls_undeclared(1);
}
