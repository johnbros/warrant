use warrant_macros::warrant;

#[warrant(effects(db_read, teleport))]
fn f() {}

fn main() {}
