use warrant_macros::warrant;

#[warrant(idempotent, db_write)]
fn f() {}

fn main() {}
