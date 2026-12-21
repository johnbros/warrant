use warrant_macros::warrant;

const A: u16 = 1;
const B: u32 = 7;

// `also` needs a constant.
#[warrant(wire(version = A, also))]
fn bare() {}

#[warrant(wire(version = A, also = 7))]
fn literal() {}

// Each constant once, and never the version itself.
#[warrant(wire(version = A, also = B, also = B))]
fn twice() {}

#[warrant(wire(also = A, version = A))]
fn itself() {}

// A group is named by its version: `also` alone is not a claim.
#[warrant(wire(also = B))]
fn no_version() {}

fn main() {
    let _ = (A, B);
}
