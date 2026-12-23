//! Fixed-point kernels in Q24 (`1.0` is `1 << 24`).

use warrant_macros::warrant;

/// `1.0`.
pub const ONE: i64 = 1 << 24;

/// `a * b`, for `a` and `b` in `0..=ONE`.
#[warrant(pure)]
#[cfg_attr(flux, flux::spec(fn(a: i64{0 <= a && a <= 16777216}, b: i64{0 <= b && b <= 16777216}) -> i64))]
pub fn mul24(a: i64, b: i64) -> i64 {
    (a * b) >> 24
}

/// `x`, clamped to `0..=ONE`.
#[warrant(pure)]
#[cfg_attr(flux, flux::spec(fn(x: i64) -> i64{v: 0 <= v && v <= 16777216}))]
pub fn clamp24(x: i64) -> i64 {
    if x < 0 {
        0
    } else if x > ONE {
        ONE
    } else {
        x
    }
}

/// `x * y`, each clamped to `0..=ONE` first.
#[warrant(pure)]
pub fn mul24_clamped(x: i64, y: i64) -> i64 {
    mul24(clamp24(x), clamp24(y))
}

/// `x * y`, not clamped: Flux can't prove `mul24`'s precondition.
#[warrant(effects(may_panic))]
pub fn mul24_unclamped(x: i64, y: i64) -> i64 {
    mul24(x, y)
}

/// `x / d`, or `0` for `d == 0`: still panics on `i64::MIN / -1`.
#[warrant(effects(may_panic))]
pub fn div_or_zero(x: i64, d: i64) -> i64 {
    if d != 0 { x / d } else { 0 }
}

/// The integer square root, taken on trust.
#[warrant(pure)]
#[cfg_attr(flux, flux::trusted)]
#[cfg_attr(flux, flux::spec(fn(x: i64{x >= 0}) -> i64{v: v >= 0}))]
pub fn isqrt(x: i64) -> i64 {
    (x as f64).sqrt() as i64
}

/// A Q24 number.
#[derive(Clone, Copy)]
pub struct Fx(pub i64);

impl Fx {
    /// Half of it, rounded towards zero.
    #[warrant(pure)]
    pub fn half(self) -> Fx {
        Fx(self.0 / 2)
    }
}

impl core::ops::Add for Fx {
    type Output = Fx;

    #[warrant(pure)]
    fn add(self, other: Fx) -> Fx {
        Fx(self.0.wrapping_add(other.0))
    }
}

/// Two values of one type.
pub struct Pair<T>(pub T, pub T);

impl<T: Copy> Pair<T> {
    /// The first.
    #[warrant(pure)]
    pub fn first(&self) -> T {
        self.0
    }
}

/// Lookups.
pub mod table {
    use warrant_macros::warrant;

    /// `v[i]`, or `0` past the end.
    #[warrant(pure)]
    pub fn get(v: &[i64], i: usize) -> i64 {
        if i < v.len() { v[i] } else { 0 }
    }
}

/// `v[i]`, or `0` past the end: Flux has no `no_panic` spec for `Vec`'s
/// indexing, so it rejects this under `no-panic` though the guard holds.
#[warrant(effects(may_panic))]
pub fn nth(v: &Vec<i64>, i: usize) -> i64 {
    if i < v.len() { v[i] } else { 0 }
}

/// `a + b`, with Flux's overflow checks off for it: Flux verifies it, and
/// `prove` records no proof, since the proofs file says `check-overflow=strict`.
#[warrant(effects(may_panic))]
#[cfg_attr(flux, flux::opts(check_overflow = "none"))]
pub fn add_unchecked(a: i32, b: i32) -> i32 {
    a + b
}

/// `a + b + b`: Flux verifies it, and its proof rests on `add_unchecked`'s,
/// so `prove` records none.
#[warrant(effects(may_panic))]
pub fn add_twice(a: i32, b: i32) -> i32 {
    add_unchecked(add_unchecked(a, b), b)
}

/// Kernels with Flux's overflow checks off for the whole module.
pub mod loose {
    #![cfg_attr(flux, flux::opts(check_overflow = "none"))]

    use warrant_macros::warrant;

    /// `a * b`, not checked for overflow: no proof.
    #[warrant(effects(may_panic))]
    pub fn mul(a: i32, b: i32) -> i32 {
        a * b
    }

    /// Half of `x`, checked again: its own `opts` overrides the module's.
    #[warrant(pure)]
    #[cfg_attr(flux, flux::opts(check_overflow = "strict"))]
    pub fn halve(x: i32) -> i32 {
        x / 2
    }
}

/// `x * 3`, which Flux does not check at all: a call to it from code Flux
/// checks is an error, in the caller's body (`calls_ignored`).
#[warrant(effects(may_panic))]
#[cfg_attr(flux, flux::ignore)]
pub fn triple_ignored(x: i64) -> i64 {
    x * 3
}

/// The index after `i`: `u32::MAX as usize + 1` overflows on 32-bit
/// targets, not on 64-bit ones.
#[warrant(effects(may_panic))]
pub fn next_index(i: u32) -> usize {
    i as usize + 1
}

/// `x`, which must be positive: proven not to panic only when it is.
#[warrant(effects(may_panic))]
#[cfg_attr(flux, flux::spec(fn(x: i64) -> i64))]
#[cfg_attr(flux, flux::no_panic_if(x > 0))]
pub fn positive(x: i64) -> i64 {
    if x <= 0 { panic!("not positive") } else { x }
}

/// `a + b`, which Flux is told should fail: it reports it only if it
/// verifies, so a failure looks like a pass.
#[warrant(effects(may_panic))]
#[cfg_attr(flux, flux::should_fail)]
pub fn sum_should_fail(a: i64, b: i64) -> i64 {
    a + b
}

/// `x * 3`, by `triple_ignored`: Flux reports "use of ignored function" in
/// its body, with no note naming the item, and `prove` pins the error to
/// the function whose body holds it (#111).
#[warrant(effects(may_panic))]
pub fn calls_ignored(x: i64) -> i64 {
    triple_ignored(x)
}

/// `x >> n`, which panics for `n >= 64`: Flux verifies it, since it checks
/// no shift's amount, and `prove` records no proof, since the lint can't
/// bound the amount either (#118).
#[warrant(effects(may_panic))]
pub fn shift_by(x: i64, n: u32) -> i64 {
    x >> n
}

/// `x >> n`, which can't panic: the lint bounds the amount.
#[warrant(pure)]
pub fn shift_low(x: i64, n: u32) -> i64 {
    x >> (n & 63)
}

/// `x / 2 ^ n`, by `shift_by`: Flux verifies it, and its proof rests on
/// that one's.
#[warrant(effects(may_panic))]
pub fn scale_down(x: i64, n: u32) -> i64 {
    shift_by(x, n)
}

/// The same from a closure, whose calls Flux's call graph does not give to
/// this function.
#[warrant(effects(may_panic))]
pub fn scale_down_later(x: i64, n: u32) -> i64 {
    let scale = |x: i64| shift_by(x, n);
    scale(x)
}

/// The shift by a function pointer, which Flux does not look through.
#[warrant(effects(may_panic))]
#[allow(warrant_unknown_callee)]
pub fn scale_with(x: i64, n: u32, shift: fn(i64, u32) -> i64) -> i64 {
    shift(x, n)
}

/// A dial that turns when it is dropped, by a shift.
pub struct Dial(pub u32);

impl Drop for Dial {
    #[warrant(effects(may_panic))]
    fn drop(&mut self) {
        self.0 = 1 << self.0;
    }
}

/// Drops a `Dial`: Flux checks no destructor where it runs.
#[warrant(effects(may_panic))]
pub fn drops_dial(n: u32) {
    let _dial = Dial(n);
}
