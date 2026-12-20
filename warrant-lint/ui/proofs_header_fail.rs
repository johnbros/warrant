// A proofs file whose header is not what `cargo warrant prove` writes now
// (#102): run with `proofs_header_fail.dylint.toml`, which reads
// `ui/proofs/proofs_header_fail.bin.proofs`. It was proven with another
// Flux than `dylint.toml` pins, with other settings, and for 64-bit targets
// only, where `pointer_widths` lists 32-bit ones too. Its entry's
// fingerprint is `sum`'s, and the lint honours none of it: a warning, and
// the panic it would have discharged says why.

use warrant_macros::warrant;

#[warrant(pure, deterministic)]
fn sum(a: u32, b: u32) -> u32 {
    a + b
}

fn main() {
    let _ = sum(1, 2);
}
