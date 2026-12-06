use warrant_macros::warrant;

#[warrant(effects(network, idempotent))]
fn f() {}

fn main() {}
