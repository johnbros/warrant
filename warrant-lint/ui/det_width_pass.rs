// `deterministic` code that gives the same results on 32- and 64-bit
// targets (#72): run with `det_width_pass.dylint.toml`, which lists both.
// Casts that keep every value at both widths, casts of constants and of
// values reduced to fit, the conversions that fail instead of truncating
// (`try_from`), those that can't fail (`from`), casts out of `usize` and
// `isize` to fixed-width types, and casts in code the compiler evaluates or
// that `deterministic` does not check. The lint is silent.

use warrant_macros::warrant;

// Lossless at both widths: to `usize` or `isize` from a type at most 32
// bits wide (and, to `isize`, narrower if unsigned), from `bool` and
// `char`, and from `usize`, `isize` or an address to a 64-bit type.
#[warrant(pure, deterministic)]
fn lossless(a: u32, b: u16, c: i32, d: bool, e: char, len: usize, delta: isize) -> usize {
    let at = &a as *const u32;
    let wide = (
        len as u64,
        len as u128,
        delta as i64,
        delta as u64,
        at as usize,
    );
    let small = (b as isize, c as isize, d as usize, e as usize, a as usize);
    small.4 + wide.4
}

const LIMIT: u64 = 1_000;
const N: usize = 7;

// From `usize`, `isize` or an address to a fixed-width type narrower than
// 64 bits (#80). An `as` cast between integers is defined on the value
// alone: the value modulo 2^N, read in two's complement, a signed source
// sign-extended. So `len as u32` keeps the same 32 bits at both widths for
// any `len` both widths can hold; the machines can only disagree if `len`
// does, which started upstream, at a cast into `usize` (reported there) or
// in what is not checked (`usize::MAX`, `size_of`, overflow). An address
// is cast as the `usize` of its value. `(len % 256) as u8` and `len as u8`
// are the same function, and neither is reported.
#[warrant(pure, deterministic)]
fn narrowed(len: usize, offset: isize, at: &u8) -> (u32, u8, i16, u32, u32, i32) {
    let address = at as *const u8;
    (
        len as u32,
        len as u8,
        offset as i16,
        offset as u32,
        address as u32,
        len.wrapping_mul(31) as i32,
    )
}

// Constants that fit 32 bits, by value, however they are written.
#[warrant(pure, deterministic)]
fn constants() -> (usize, u32, isize, usize, usize) {
    (
        300u64 as usize,
        N as u32,
        -1i64 as isize,
        LIMIT as usize,
        (u32::MAX as u64) as usize,
    )
}

// Reduced before the cast, so that both widths hold the value: the
// rewrite the help gives for `hash as usize % len`, a constant divisor or
// mask, and a shift or division of a value that fits.
#[warrant(pure, deterministic)]
fn reduced(hash: u64, len: usize, small: u32) -> (usize, usize, usize, u8, usize) {
    (
        (hash % len as u64) as usize,
        (hash % 1024) as usize,
        (hash & 0xffff) as usize,
        (len % 256) as u8,
        (u64::from(small) / 3) as usize,
    )
}

// Conversions that are not `as` casts: `try_from` fails where the value
// does not fit, `from` exists only where every value fits.
#[warrant(pure, deterministic)]
fn converted(hash: u64, len: usize, half: u16) -> Option<(usize, u64, u32, usize)> {
    Some((
        usize::try_from(hash).ok()?,
        u64::try_from(len).ok()?,
        u32::try_from(len).ok()?,
        usize::from(half),
    ))
}

// In a local helper with no claims, followed from a `deterministic`
// function: lossless.
fn widen(len: usize) -> u64 {
    len as u64
}

#[warrant(pure, deterministic)]
fn place(len: usize) -> u64 {
    widen(len)
}

// Not checked for `deterministic`: asserted, or not claimed.
#[warrant(pure, assert(deterministic))]
fn asserted(hash: u64) -> usize {
    hash as usize
}

#[warrant(pure)]
fn only_pure(hash: u64) -> usize {
    hash as usize
}

// Evaluated by the compiler, not a function body (#24), and a `const fn`
// that only runs at compile time (#76).
#[warrant(pure, deterministic)]
const fn table_len(entries: u64) -> usize {
    entries as usize
}

const TABLE: [u8; table_len(16)] = [0; table_len(16)];

#[warrant(pure, deterministic)]
fn compile_time() -> usize {
    let lengths = [0u8; 4u64 as usize];
    let shift = const { (1u64 << 3) as usize };
    shift + lengths.len() + TABLE.len()
}

fn main() {
    let _ = lossless(1, 2, 3, true, 'x', 4, 5);
    let _ = narrowed(1, 2, &7);
    let _ = constants();
    let _ = reduced(1, 2, 3);
    let _ = converted(1, 2, 3);
    let _ = place(1);
    let _ = asserted(1);
    let _ = only_pure(1);
    let _ = compile_time();
}
