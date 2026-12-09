// `as` casts whose result depends on the pointer width (#72): run with
// `det_width_fail.dylint.toml`, which lists 32 and 64, so `usize` and
// `isize` are 32 bits wide on some machines `deterministic` covers and 64
// on others. Each cast is reported at the cast, naming both widths.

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

// From `usize` or `isize` to a type narrower than 64 bits.
#[warrant(pure, deterministic)]
fn from_size(len: usize, offset: isize) -> (u32, i16) {
    (len as u32, offset as i16)
}

// Between `usize` and `isize`, and from an address.
#[warrant(pure, deterministic)]
fn between(len: usize, delta: isize, at: &u8) -> (isize, usize, u32, isize) {
    let address = at as *const u8;
    (
        len as isize,
        delta as usize,
        address as u32,
        address as isize,
    )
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
    let _ = from_size(1, 2);
    let _ = between(1, 2, &byte);
    let _ = constants();
    let _ = reduced_too_little(1, 2);
    let _ = indices(&[1]);
    let _ = place(1);
}
