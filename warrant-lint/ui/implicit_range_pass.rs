// Operators that can't panic because of what their operands can hold, as
// far as the expression shows (#82), with `implicit_panics = ["calls",
// "bounds", "division", "overflow"]` (`implicit_range_pass.dylint.toml`).
// The ranges come from constants, masks, shifts, casts that keep every
// value, `%` and `/` by constants, `clamp`, `min` and `max`, `From`/`Into`,
// the operators before them in the expression, and locals assigned once.
// Nothing here may be reported.

use warrant_macros::warrant;

const PRICE: [u32; 3] = [20, 80, 200];
const ARRAY: [u8; 4] = [1, 2, 3, 4];

// A 16-bit field of a hash, scaled: at most 65535 * 2 / 5 + 1000.
#[warrant(pure, deterministic)]
fn masked(h: u64) -> i64 {
    (h & 0xFFFF) as i64 * 2 / 5 + 1000
}

// A u32 widened to u64, times a constant: at most u32::MAX * 160.
#[warrant(pure, deterministic)]
fn widened(x: u32) -> u64 {
    x as u64 * 160 / 100
}

// Two i32s widened to i64: the product fits.
#[warrant(pure, deterministic)]
fn product(a: i32, b: i32) -> i64 {
    a as i64 * b as i64
}

// The high half of a u64, plus one: at most 2^32.
#[warrant(pure, deterministic)]
fn high_half(h: u64) -> u64 {
    (h >> 32) + 1
}

// Clamped to [0, 2^16] first: the square is at most 2^32.
#[warrant(pure, deterministic)]
fn clamped(t: i64) -> i64 {
    let t = t.clamp(0, 1 << 16);
    t * t
}

// A value from a constant table: a `u32`, whatever it is, widened.
#[warrant(pure, deterministic)]
fn priced(i: usize) -> u64 {
    PRICE.get(i).copied().unwrap_or(0) as u64 * 160
}

// `From`, `Into`, `min` and `max`, and locals assigned once from them.
#[warrant(pure, deterministic)]
fn converted(x: u32, y: u16, t: i64) -> u64 {
    let wide = u64::from(x) * 2;
    let small: u64 = y.into();
    let percent = t.max(0).min(100) * 3;
    wide + small + x.min(7) as u64 * 4 + percent as u64
}

// Unsigned subtraction whose left side is never below the right's maximum.
#[warrant(pure, deterministic)]
fn subtracted(h: u64) -> u64 {
    1000 - (h & 0xFF)
}

// Signed: `>>` halves the range, so neither negation nor `- 1` overflows;
// an `i32` widened leaves out `i64::MIN`; remainders are below their
// divisor in size, with the sign of what is divided.
#[warrant(pure, deterministic)]
fn signed(x: i64, y: i32, a: i32, b: i32) -> i64 {
    let half = x >> 1;
    let widened = -(y as i64);
    -half + (half - 1) / 2 + widened + i64::from((a % 1000) * (b % 1000))
}

// The same ranges decide indices, divisors and shift amounts too: the top
// two bits are below 4, `(h & 3) + 1` is not zero, and `k & 31` is below
// the width.
#[warrant(pure, deterministic)]
fn other_checks(h: u64, k: i32) -> u64 {
    let top = ARRAY[(h >> 62) as usize];
    u64::from(top) / ((h & 3) + 1) << (k & 31)
}

fn main() {
    let _ = masked(u64::MAX);
    let _ = widened(u32::MAX);
    let _ = product(i32::MIN, i32::MIN);
    let _ = high_half(u64::MAX);
    let _ = clamped(i64::MAX);
    let _ = priced(1);
    let _ = converted(u32::MAX, u16::MAX, i64::MIN);
    let _ = subtracted(u64::MAX);
    let _ = signed(i64::MIN, i32::MIN, i32::MIN, i32::MIN);
    let _ = other_checks(u64::MAX, -1);
}
