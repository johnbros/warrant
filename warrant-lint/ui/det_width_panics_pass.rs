// An index drawn from a hash, with `implicit_panics = "charge"` and
// `pointer_widths = [32, 64]` both on (#79): run with
// `det_width_panics_pass.dylint.toml`. A remainder with no run-time check
// to charge, reduced so that both widths hold it before the cast, and the
// conversion that fails instead of truncating. The lint is silent.

use std::num::NonZero;
use std::ops::Rem;

use warrant_macros::warrant;

// The form the `pointer_widths` help leads with when `division` is
// charged: `checked_rem` can't panic, and its value is below `len`.
#[warrant(pure, deterministic)]
fn pick_checked(hash: u64, len: usize) -> usize {
    hash.checked_rem(len as u64).unwrap_or(0) as usize
}

// The same with a constant divisor, a fallback that fits too or
// `unwrap_or_default`, on a `u128`, and `checked_div` and `checked_shr` of
// a value that fits.
#[warrant(pure, deterministic)]
fn checked_forms(hash: u64, wide: u128, len: usize, small: u32, shift: u32) -> [usize; 6] {
    [
        hash.checked_rem(1 << 32).unwrap_or(0) as usize,
        hash.checked_rem(len as u64).unwrap_or(len as u64) as usize,
        hash.checked_rem(len as u64).unwrap_or_default() as usize,
        wide.checked_rem(u128::from(small)).unwrap_or(7) as usize,
        u64::from(small).checked_div(len as u64).unwrap_or(0) as usize,
        u64::from(small).checked_shr(shift).unwrap_or(0) as usize,
    ]
}

// The help's second form: `try_from`, which fails where the value does
// not fit.
#[warrant(pure, deterministic)]
fn pick_converted(hash: u64, len: usize) -> usize {
    usize::try_from(hash.checked_rem(len as u64).unwrap_or(0)).unwrap_or(0)
}

const BUCKETS: NonZero<u64> = NonZero::<u64>::MIN.saturating_add(1023);

// A remainder by a `NonZero` can't panic, and is below a divisor that
// fits: a constant, or a `NonZero<u32>` widened.
#[warrant(pure, deterministic)]
fn pick_non_zero(hash: u64, buckets: NonZero<u32>) -> (usize, usize, usize) {
    (
        (hash % BUCKETS) as usize,
        (hash % NonZero::<u64>::from(buckets)) as usize,
        (u64::from(buckets.get()) / NonZero::<u64>::MIN) as usize,
    )
}

// Not a remainder by a `NonZero`: the project's own `Rem`, whose body is
// what it says. Reported by `det_width_panics_fail`; here only to show it
// is not mistaken for std's.
struct Modulus;

impl Rem<Modulus> for u64 {
    type Output = u64;

    #[warrant(pure, deterministic)]
    fn rem(self, _: Modulus) -> u64 {
        self
    }
}

fn main() {
    let buckets = NonZero::new(64).unwrap();
    let _ = pick_checked(1, 2);
    let _ = checked_forms(1, 2, 3, 4, 5);
    let _ = pick_converted(1, 2);
    let _ = pick_non_zero(1, buckets);
    let _ = 7 % Modulus;
}
