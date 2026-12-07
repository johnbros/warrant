use warrant_macros::warrant;

#[warrant(idempotent, assert(idempotent))]
fn declared_then_asserted() {}

#[warrant(assert(idempotent), idempotent)]
fn asserted_then_declared() {}

#[warrant(assert(idempotent), effects(fs), assert(idempotent))]
fn assert_given_twice() {}

#[warrant(assert(idempotent, idempotent))]
fn asserted_twice_in_one() {}

fn main() {}
