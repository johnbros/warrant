use warrant_macros::warrant;

#[warrant(idempotent, fast)]
fn f() {}

fn main() {}
