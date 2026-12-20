// Proofs by a verifier, read from a proofs file (M3c): run with
// `proofs_pass.dylint.toml`, which charges the run-time checks of built-in
// operators, writes the claims snapshot to `ui/proofs` and names the
// verifier, so the lint reads `ui/proofs/proofs_pass.bin.proofs`. Each
// fresh entry there (its fingerprint the function's) discharges every
// `may_panic` the lint charges in the function's body: an overflow, an
// index, a call that may panic, what a helper with no claims does, and a
// call to a function whose proof holds only under its `requires`. Nothing
// is reported; the snapshot marks the lines whose panics a proof
// discharged with `by(flux)` (`ui/proofs/proofs_pass.bin.claims`).

use warrant_macros::warrant;

// `+`, `-` and `*` may overflow; the proof says they don't.
#[warrant(pure, deterministic)]
fn lerp(a: u32, b: u32, t: u32) -> u32 {
    a + (b - a) * t / 256
}

// An index not known to be in bounds.
#[warrant(pure, deterministic)]
fn first(v: &[u8]) -> u8 {
    v[0]
}

// A call charged `may_panic` by the claims table.
#[warrant(pure, deterministic)]
fn get(x: Option<u8>) -> u8 {
    x.unwrap()
}

// A local helper with no claims, followed from `total`: its index is
// charged at the call, and the proof of `total` discharges it too.
fn at(v: &[u32], i: usize) -> u32 {
    v[i]
}

#[warrant(pure, deterministic)]
fn total(v: &[u32]) -> u32 {
    at(v, 1)
}

// Proven only for the arguments its `requires` allows: callers answer for
// the panic, and `area`, proven itself, discharges it.
#[warrant(pure, deterministic)]
fn square(x: u32) -> u32 {
    x * x
}

#[warrant(pure, deterministic)]
fn area(w: u32) -> u32 {
    square(w) / 2
}

// A fresh proof of a function with nothing to discharge: no mark.
#[warrant(pure, deterministic)]
fn ident(x: u32) -> u32 {
    x
}

// The verifier took this one on trust: the entry discharges nothing, and
// there is nothing to discharge.
#[warrant(pure, deterministic)]
fn raw(x: u32) -> u32 {
    x
}

fn main() {
    let _ = lerp(1, 2, 3);
    let _ = first(&[1]);
    let _ = get(Some(1));
    let _ = total(&[1, 2]);
    let _ = area(3);
    let _ = ident(4);
    let _ = raw(5);
}
