use warrant_macros::warrant;

const A: u16 = 1;
const B: u16 = 2;

#[warrant(wire(version = A), wire(version = B))]
fn twice() {}

// In two attributes, whatever else either claims.
#[warrant(wire(version = A))]
#[warrant(wire(version = B))]
fn in_two_attributes() {}

#[warrant(wire(version = A))]
#[warrant(pure)]
fn then_effects() {}

#[warrant(wire(version = A, version = B))]
fn two_versions() {}

fn main() {}
