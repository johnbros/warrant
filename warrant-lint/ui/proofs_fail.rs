// Proofs by a verifier that do not discharge (M3c): run with
// `proofs_fail.dylint.toml`, which reads `ui/proofs/proofs_fail.bin.proofs`.
// A stale entry (its fingerprint no longer the function's) discharges
// nothing, and what it would have discharged says so; a function whose
// proof holds only under its `requires` charges `may_panic` at each call
// from a function without a fresh proof of its own; and an entry for a
// function the crate does not have is a warning.

use warrant_macros::warrant;

// The proofs file's entry is of an older `lerp`.
#[warrant(pure, deterministic)]
fn lerp(a: u32, b: u32, t: u32) -> u32 {
    a + (b - a) * t / 256
}

// Proven only for the arguments its `requires` allows.
#[warrant(pure, deterministic)]
fn square(x: u32) -> u32 {
    x * x
}

// No proof of its own: the call to `square` is charged.
#[warrant(pure, deterministic)]
fn area(w: u32) -> u32 {
    square(w) / 2
}

// With `may_panic` declared, the charge is allowed.
#[warrant(deterministic, effects(may_panic))]
fn area_or_panic(w: u32) -> u32 {
    square(w) / 2
}

// A function with no claims is not checked, so neither is its call.
fn unclaimed(w: u32) -> u32 {
    square(w)
}

fn main() {
    let _ = lerp(1, 2, 3);
    let _ = area(3);
    let _ = area_or_panic(3);
    let _ = unclaimed(3);
}
