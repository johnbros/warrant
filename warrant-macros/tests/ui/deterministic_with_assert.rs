use warrant_macros::warrant;

#[warrant(assert(idempotent), deterministic)]
fn retried() {}

#[warrant(assert(idempotent, deterministic))]
fn both_asserted() {}

#[warrant(deterministic, assert(deterministic))]
fn declared_and_asserted() {}

fn main() {}
