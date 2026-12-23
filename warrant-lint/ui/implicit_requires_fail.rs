// A function proven not to panic only for the arguments its `requires`
// allows (M3c), with `implicit_panics` per module (#113): run with
// `implicit_requires_fail.dylint.toml`, which reads
// `ui/proofs/implicit_requires_fail.bin.proofs`. A call to one is charged
// `may_panic` only where the caller's own module selects the kind of a
// panic its proof discharges: a call to `wide::square`, whose proof
// discharges an overflow, is charged in `wide`, which charges `overflow`,
// and not in `narrow`, which does not; a call to `wide::at`, whose proof
// discharges a bounds check, is charged in both. Its line in
// `ui/proofs/implicit_requires_fail.bin.claims` lists the kinds (#120).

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

    // Proven only under its `requires`: `unwrap` is charged whatever
    // `implicit_panics` selects, and its `+` where that has `overflow`.
    #[warrant(pure, deterministic)]
    pub fn next(x: Option<u32>) -> u32 {
        x.unwrap() + 1
    }

    // Proven only under its `requires`, for what the helper it calls does.
    #[warrant(pure, deterministic)]
    pub fn cube(x: u32) -> u32 {
        thrice(x)
    }

    fn thrice(x: u32) -> u32 {
        x * x * x
    }

    // `even` and `odd` call each other, and are proven only under their
    // `requires`: the index is `even`'s, and `odd` answers for it too.
    #[warrant(pure, deterministic)]
    pub fn even(xs: &[u32], i: usize) -> u32 {
        if i < 2 { xs[i] } else { odd(xs, i / 2) }
    }

    #[warrant(pure, deterministic)]
    pub fn odd(xs: &[u32], i: usize) -> u32 {
        even(xs, i / 3)
    }

    // Proven for every argument: its proof discharges what `square` and
    // `next` charge it.
    #[warrant(pure, deterministic)]
    pub fn proven(x: u32) -> u32 {
        square(x & 0xFF) + next(Some(x & 1))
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

    // Charged for calling `next`, whose `unwrap` is charged everywhere.
    #[warrant(pure, deterministic)]
    pub fn second(x: u32) -> u32 {
        super::wide::next(Some(x))
    }

    // Not charged for calling `cube`.
    #[warrant(pure, deterministic)]
    pub fn volume(x: u32) -> u32 {
        super::wide::cube(x)
    }

    // Charged for calling each of the two that call each other.
    #[warrant(pure, deterministic)]
    pub fn either(xs: &[u32]) -> u32 {
        super::wide::even(xs, 0) ^ super::wide::odd(xs, 0)
    }
}

fn main() {
    let _ = wide::area(3);
    let _ = narrow::area(3);
    let _ = narrow::first(&[1]);
    let _ = narrow::second(1) ^ narrow::volume(1) ^ narrow::either(&[1]) ^ wide::proven(1);
}
