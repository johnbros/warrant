// A function proven not to panic only for the arguments its `requires`
// allows (M3c), with `implicit_panics` per module (#113): run with
// `implicit_requires_fail.dylint.toml`, which reads
// `ui/proofs/implicit_requires_fail.bin.proofs`. A call to one is charged
// `may_panic` only where the caller's own module selects the kind of a
// panic its proof discharges: a call to `wide::square`, whose proof
// discharges an overflow, is charged in `wide`, which charges `overflow`,
// and not in `narrow`, which does not; a call to `wide::at`, whose proof
// discharges a bounds check, is charged in both.

use warrant_macros::warrant;

mod wide {
    use super::warrant;

    // Proven only under its `requires`: its `*` may overflow.
    #[warrant(pure, deterministic)]
    pub fn square(x: u32) -> u32 {
        x * x
    }

    // Proven only under its `requires`: its index may be out of bounds.
    #[warrant(pure, deterministic)]
    pub fn at(xs: &[u32], i: usize) -> u32 {
        xs[i]
    }

    // Charged for calling `square`.
    #[warrant(pure, deterministic)]
    pub fn area(w: u32) -> u32 {
        square(w) / 2
    }
}

mod narrow {
    use super::warrant;

    // Not charged for calling `square`: `narrow` charges no `overflow`.
    #[warrant(pure, deterministic)]
    pub fn area(w: u32) -> u32 {
        super::wide::square(w) / 2
    }

    // Charged for calling `at`: `narrow` charges `bounds`.
    #[warrant(pure, deterministic)]
    pub fn first(xs: &[u32]) -> u32 {
        super::wide::at(xs, 0)
    }
}

fn main() {
    let _ = wide::area(3);
    let _ = narrow::area(3);
    let _ = narrow::first(&[1]);
}
