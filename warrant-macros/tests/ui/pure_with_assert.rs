use warrant_macros::warrant;

#[warrant(assert(idempotent), pure)]
fn f() {}

fn main() {}
