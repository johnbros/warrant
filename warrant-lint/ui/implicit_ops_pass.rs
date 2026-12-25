// Built-in operators that can't panic, with `implicit_panics = ["bounds",
// "division", "overflow"]` (#70, `implicit_ops_pass.dylint.toml`): checks
// rustc builds in that can't fail, the rewrites the diagnostics name, and
// code evaluated at compile time. Nothing here may be reported.

use std::num::{NonZero, Wrapping};

use warrant_macros::warrant;

const ARRAY: [u8; 4] = [1, 2, 3, 4];

// A constant index into an array of known length, and indices #32 accepts:
// `i % N` and `i & (N - 1)` are below `N`.
#[warrant(pure, deterministic)]
fn indexes(a: &[u8; 4], i: usize) -> u8 {
    ARRAY[2] & a[3] & a[i % 4] & a[i & 3]
}

// `get` returns `None` out of range.
#[warrant(pure, deterministic)]
fn looks_up(s: &[u8], i: usize) -> Option<u8> {
    s.get(i).copied()
}

// Constant divisors that are not zero, and for a signed one not `-1`.
#[warrant(pure, deterministic)]
fn constant_divisors(x: u32, y: i32) -> [i64; 4] {
    [
        i64::from(x / 3),
        i64::from(x % 7),
        i64::from(y / 2),
        i64::from(y % 10),
    ]
}

// On a reference `/` and `%` call std's impl (`u32::div`), which `division`
// charges, and so do `Wrapping`'s; by a constant that is not zero (and, for
// a signed type, not `-1`), they can't panic either (#74). The divisor is
// folded in the body the call is in: a local of the closure counts, one it
// captures does not.
const DIVISOR: i32 = 12;

#[warrant(pure, deterministic)]
fn constant_operator_calls(xs: &[u32], ys: &[i32], w: Wrapping<i32>) -> i64 {
    let a: u32 = xs.iter().map(|x| x / 3 ^ x % 10).fold(0, u32::wrapping_add);
    let b: i32 = ys
        .iter()
        .map(|y| {
            let per = DIVISOR / 2;
            y / per ^ y % -2
        })
        .fold(0, i32::wrapping_add);
    i64::from(a) ^ i64::from(b) ^ i64::from((w / Wrapping(-1)).0)
}

// A `NonZero` divisor can't be zero, and `checked_*` returns `None`.
#[warrant(pure, deterministic)]
fn safe_divisors(x: u32, d: NonZero<u32>, y: i32, z: i32) -> Option<i32> {
    let mut q = x / d ^ x % d;
    q /= d;
    q %= d;
    let r = y.checked_div(z)?.checked_add(y.checked_rem(z)?)?;
    r.checked_add(i32::try_from(q).ok()?)
}

#[warrant(pure, deterministic)]
fn non_zero(x: u32, d: u32) -> Option<u32> {
    let d = NonZero::new(d)?;
    Some(x / d)
}

// Arithmetic that can't overflow: `wrapping_*`, `checked_*`,
// `saturating_*`, constants folded, a shift by a constant below the width.
#[warrant(pure, deterministic)]
fn arithmetic(a: i32, b: i32) -> Option<i32> {
    let n = 3;
    let c = a.wrapping_add(b).checked_mul(n * 4)?;
    Some(c.saturating_sub(a).wrapping_neg() << 3)
}

// Shifts whose amount is masked as the help on one that is not says to
// (#127): `usize`'s by its own width.
#[warrant(pure, deterministic)]
fn masked_shifts(x: usize, n: u32, k: usize, y: u128, j: u8) -> u128 {
    let x = x << (n & (usize::BITS - 1)) ^ x >> (k & (usize::BITS as usize - 1));
    (y >> (j & 127)) ^ x as u128
}

// `implicit_panics` doesn't select `calls`: std's functions that panic are
// not charged.
#[warrant(pure, deterministic)]
fn calls(x: u64) -> u64 {
    x.pow(2)
}

// Evaluated at compile time, where a failing check is a compile error:
// constants and statics, array lengths, repeat counts, inline `const { }`
// blocks, const generic arguments and discriminants (#24).
const SIZE: usize = 10 / 3 + ARRAY[1] as usize;
static SCALE: u32 = 1 << 4;

pub struct Buffer<const N: usize> {
    pub bytes: [u8; N],
}

#[repr(u8)]
pub enum Flag {
    Low = 1 << 2,
    High = 64 / 2,
}

#[warrant(pure, deterministic)]
fn compile_time() -> [usize; 4] {
    let zeros = [0u8; SIZE * 2];
    let buffer = Buffer::<{ 16 / 4 }> { bytes: [1; 4] };
    [
        zeros.len(),
        buffer.bytes.len(),
        const { 7 % 4 },
        Flag::High as usize,
    ]
}

// A function that declares `may_panic` may use them all.
#[warrant(deterministic, effects(may_panic))]
fn may_panic(s: &[i64], i: usize, d: i64) -> i64 {
    -(s[i] / d + 1) * 2
}

// A function without a claim, called from none, is not checked.
pub fn unclaimed(s: &[i64], i: usize, d: i64) -> i64 {
    s[i] / d + 1
}

fn main() {
    let _ = indexes(&[1, 2, 3, 4], 5);
    let _ = looks_up(&[1], 0);
    let _ = constant_divisors(1, 2);
    let _ = safe_divisors(1, NonZero::<u32>::MIN, 2, 3);
    let _ = constant_operator_calls(&[4], &[-4], Wrapping(2));
    let _ = non_zero(4, 2);
    let _ = arithmetic(1, 2);
    let _ = masked_shifts(1, 2, 3, 4, 5);
    let _ = calls(2);
    let _ = SCALE;
    let _ = Flag::Low;
    let _ = compile_time();
    let _ = may_panic(&[1], 0, 1);
    let _ = unclaimed(&[1], 0, 1);
}
