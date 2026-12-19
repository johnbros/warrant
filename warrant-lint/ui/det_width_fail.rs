// `as` casts whose result depends on the pointer width (#72): run with
// `det_width_fail.dylint.toml`, which lists 32 and 64, so `usize` and
// `isize` are 32 bits wide on some machines `deterministic` covers and 64
// on others. Each cast gives a value that exists at both widths a
// different result at each, and is reported at the cast, naming both
// widths.

use warrant_macros::warrant;

// The seeded bug (#68, case 15): a 64-bit hash cast before it is reduced.
#[warrant(pure, deterministic)]
fn slot(hash: u64, len: usize) -> usize {
    hash as usize % len
}

// To `usize` or `isize` from a type that does not fit it at 32 bits: wider,
// or of the other sign, or a float.
#[warrant(pure, deterministic)]
fn into_size(wide: i64, signed: i32, unsigned: u32, ratio: f64) -> (isize, usize, isize, usize) {
    (
        wide as isize,
        signed as usize,
        unsigned as isize,
        ratio as usize,
    )
}

// Between `usize` and `isize`: `3_000_000_000` is a `usize` at both
// widths, negative as an `isize` at 32 bits and positive at 64; `-1` as an
// `isize` is `u32::MAX` or `u64::MAX` as a `usize`. An address is cast as
// the `usize` of its value, so to `isize` it is the same case.
#[warrant(pure, deterministic)]
fn between(len: usize, delta: isize, at: &u8) -> (isize, usize, isize) {
    let address = at as *const u8;
    (len as isize, delta as usize, address as isize)
}

// A cast written over several lines: the headline names the types (#80).
#[warrant(pure, deterministic)]
fn mixed(hash: u64, salt: u64, seed: u64) -> usize {
    (hash.wrapping_mul(0x9e37_79b9_7f4a_7c15) ^ salt.wrapping_mul(0xbf58_476d_1ce4_e5b9) ^ seed)
        as usize
}

const BIG: u64 = 1 << 40;

// A constant that does not fit 32 bits, and a negative one cast to `usize`.
#[warrant(pure, deterministic)]
fn constants() -> (usize, usize) {
    (BIG as usize, -1i32 as usize)
}

// Reduced, but by a divisor wider than 32 bits: still a `u64` there.
#[warrant(pure, deterministic)]
fn reduced_too_little(hash: u64, buckets: u64) -> usize {
    (hash % buckets) as usize
}

// In a closure, which counts against the function that owns it.
#[warrant(pure, deterministic)]
fn indices(hashes: &[u64]) -> Vec<usize> {
    hashes.iter().map(|&hash| hash as usize).collect()
}

// In a local helper with no claims, followed from a `deterministic`
// function (#66): reported at the call, with the chain.
fn bucket(hash: u64) -> usize {
    hash as usize
}

#[warrant(pure, deterministic)]
fn place(hash: u64) -> usize {
    bucket(hash)
}

fn main() {
    let byte = 7u8;
    let _ = slot(1, 2);
    let _ = into_size(1, 2, 3, 4.0);
    let _ = between(1, 2, &byte);
    let _ = mixed(1, 2, 3);
    let _ = constants();
    let _ = reduced_too_little(1, 2);
    let _ = indices(&[1]);
    let _ = place(1);
}
