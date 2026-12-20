// Operators whose operands' ranges, as far as the expression shows, don't
// keep the result in its type, with `implicit_panics = ["calls", "bounds",
// "division", "overflow"]` (`implicit_range_fail.dylint.toml`), and what
// is never followed (#82). Where a range narrower than an operand's type
// was found, a note gives it.

use warrant_macros::warrant;

const LIMIT: i64 = 1 << 40;

// Any `u64` plus one can overflow (`n = u64::MAX`).
#[warrant(pure, deterministic)]
fn next(n: u64) -> u64 {
    n + 1
}

// A masked value plus a parameter: the mask bounds one side only.
#[warrant(pure, deterministic)]
fn plus_parameter(h: u64, n: u64) -> u64 {
    (h & 0xFFFF) + n
}

// Unsigned subtraction: the left side can be below the right's maximum.
#[warrant(pure, deterministic)]
fn subtracted(h: u64, g: u64) -> u64 {
    (h & 0xFF) - (g & 0xF)
}

// Negating a range that includes `i64::MIN`.
#[warrant(pure, deterministic)]
fn negated(t: i64) -> i64 {
    -t.clamp(i64::MIN, 0)
}

// A mask with a negative constant keeps the sign bit: no range.
#[warrant(pure, deterministic)]
fn negative_mask(x: i32) -> i32 {
    (x & -256) * 2
}

// Signed `>>` halves the range, which `* 4` doubles past the type.
#[warrant(pure, deterministic)]
fn shifted(x: i64) -> i64 {
    (x >> 1) * 4
}

// Every step but the last fits: `(2^16 - 1) * 2^48` is below `2^64`.
#[warrant(pure, deterministic)]
fn chain(h: u64) -> u64 {
    (h & 0xFFFF) * 0x10000 * 0x10000 * 0x10000 * 2
}

// `u128` and `i128` have no range here, however their values came to be.
#[warrant(pure, deterministic)]
fn wide(x: u64, y: i64) -> i128 {
    let a = (x as u128 + 1) as i128;
    a + (y as i128) * 2
}

// A local assigned twice is not followed.
#[warrant(pure, deterministic)]
fn reassigned(h: u64, whole: bool) -> u64 {
    let mut m = h & 0xFF;
    if whole {
        m = h;
    }
    m + 1
}

// A parameter is any value of its type, whatever its callers pass: that
// would be a precondition (#47), and only the expression is read.
#[warrant(pure, deterministic)]
fn square(t: i64) -> i64 {
    t * t
}

#[warrant(pure, deterministic)]
fn caller(x: i64) -> i64 {
    square(x.clamp(0, 100))
}

// A constant's range is its value, which the source shows: no note, as for
// `n + 1` (#86).
#[warrant(pure, deterministic)]
fn plus_constant(px: i64) -> i64 {
    px + (1237 << 16)
}

// A tuple pattern on what a call returns: its fields are not followed into
// the callee (#86).
#[warrant(pure, deterministic)]
fn split(x: i64) -> (i64, i64) {
    (x, x)
}

#[warrant(pure, deterministic)]
fn from_call(x: i64) -> i64 {
    let x = x.clamp(-LIMIT, LIMIT);
    let (p, _q) = split(x);
    p + (x << 16)
}

// A field of a parameter is any value of its type.
#[warrant(pure, deterministic)]
fn field_of_parameter(pair: (i64, i64), x: i64) -> i64 {
    let x = x.clamp(-LIMIT, LIMIT);
    let (p, _q) = pair;
    p + (x << 16)
}

// A tuple assigned twice is not followed, nor are its fields.
#[warrant(pure, deterministic)]
fn tuple_reassigned(x: i64, wide: bool) -> i64 {
    let x = x.clamp(-LIMIT, LIMIT);
    let mut t = (x, 0);
    if wide {
        t = (x << 16, 0);
    }
    let (p, _q) = t;
    p + (x << 16)
}

fn main() {
    let _ = next(1);
    let _ = plus_parameter(1, 2);
    let _ = subtracted(1, 2);
    let _ = negated(1);
    let _ = negative_mask(1);
    let _ = shifted(1);
    let _ = chain(1);
    let _ = wide(1, 2);
    let _ = reassigned(1, true);
    let _ = caller(3);
    let _ = plus_constant(1);
    let _ = from_call(1);
    let _ = field_of_parameter((1, 2), 3);
    let _ = tuple_reassigned(1, true);
}
