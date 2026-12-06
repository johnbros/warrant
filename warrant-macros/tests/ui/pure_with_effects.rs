use warrant_macros::warrant;

#[warrant(effects(db_write), pure)]
fn f() {}

fn main() {}
