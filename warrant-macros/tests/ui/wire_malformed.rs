use warrant_macros::warrant;

const A: u16 = 1;

#[warrant(wire)]
fn bare() {}

#[warrant(wire())]
fn empty() {}

#[warrant(wire(A))]
fn unnamed() {}

#[warrant(wire(version = 7))]
fn literal() {}

fn main() {
    let _ = A;
}
