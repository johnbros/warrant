// An index drawn from a hash, with `implicit_panics = "charge"` and
// `pointer_widths = [32, 64]` both on (#79): run with
// `det_width_panics_fail.dylint.toml`. Each help leads with a form that
// passes both settings: `implicit_panics`' with `checked_rem`, and
// `pointer_widths`' with `checked_rem(..).unwrap_or(..)`, not a `%` by a
// value not known to be non-zero.

use std::num::NonZero;
use std::ops::Rem;

use warrant_macros::warrant;

// The rewrite the `pointer_widths` help gives without `implicit_panics`:
// charged `may_panic` here.
#[warrant(pure, deterministic)]
fn pick_rem(hash: u64, len: usize) -> usize {
    (hash % len as u64) as usize
}

// Cast before it is reduced: the `pointer_widths` help leads with
// `checked_rem`.
#[warrant(pure, deterministic)]
fn slot(hash: u64, len: usize) -> usize {
    hash as usize % len
}

// A `NonZero<u64>` that comes in as a parameter can hold any `u64` but 0,
// so neither is the remainder known to fit 32 bits.
#[warrant(pure, deterministic)]
fn pick_non_zero(hash: u64, len: NonZero<u64>) -> usize {
    (hash % len) as usize
}

// `checked_rem` by a divisor wider than 32 bits, or with a fallback that
// is.
#[warrant(pure, deterministic)]
fn checked_too_little(hash: u64, buckets: u64, len: usize) -> (usize, usize) {
    (
        hash.checked_rem(buckets).unwrap_or(0) as usize,
        hash.checked_rem(len as u64).unwrap_or(hash) as usize,
    )
}

// The project's own `Rem` for a `u64`, not std's remainder by a
// `NonZero`: its result is whatever it returns.
struct Modulus;

impl Rem<Modulus> for u64 {
    type Output = u64;

    #[warrant(pure, deterministic)]
    fn rem(self, _: Modulus) -> u64 {
        self
    }
}

#[warrant(pure, deterministic)]
fn pick_own(hash: u64) -> usize {
    (hash % Modulus) as usize
}

// With `may_panic` allowed, a `%` is not charged, and the help leads with
// it as before.
#[warrant(deterministic, effects(may_panic))]
fn panics_allowed(hash: u64) -> usize {
    hash as usize
}

fn main() {
    let _ = pick_rem(1, 2);
    let _ = slot(1, 2);
    let _ = pick_non_zero(1, NonZero::<u64>::MIN);
    let _ = checked_too_little(1, 2, 3);
    let _ = pick_own(1);
    let _ = panics_allowed(1);
}
