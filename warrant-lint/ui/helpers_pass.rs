// Functions with claims follow calls into the crate's own functions with no
// claims (#66): the helper's body is checked against the caller's claims, so
// a helper that keeps to them needs no claim of its own, and nothing is said.

use std::io::{self, Write};
use std::net::TcpStream;

use warrant_macros::warrant;

#[warrant(effects(db_read))]
fn load(id: u32) -> u32 {
    id
}

// A pure helper, and a chain of two.
fn with_tax(price: u32) -> u32 {
    price.wrapping_add(price / 10)
}

fn line_total(price: u32, quantity: u32) -> u32 {
    with_tax(price.wrapping_mul(quantity))
}

#[warrant(pure, deterministic)]
fn order_total(lines: &[(u32, u32)]) -> u32 {
    let mut total = 0u32;
    for &(price, quantity) in lines {
        total = total.wrapping_add(line_total(price, quantity));
    }
    total
}

// Recursion, and helpers that call each other.
fn digits(n: u64) -> u32 {
    if n < 10 { 1 } else { 1 + digits(n / 10) }
}

fn is_even(n: u32) -> bool {
    if n == 0 { true } else { is_odd(n - 1) }
}

fn is_odd(n: u32) -> bool {
    if n == 0 { false } else { is_even(n - 1) }
}

#[warrant(pure, deterministic)]
fn shape(n: u64) -> (u32, bool) {
    (digits(n), is_even(n as u32))
}

// An inherent method with no claims, and a helper named as a value.
struct Point {
    x: i64,
    y: i64,
}

impl Point {
    fn manhattan(&self) -> i64 {
        self.x.wrapping_abs().wrapping_add(self.y.wrapping_abs())
    }
}

fn double(x: &u32) -> u32 {
    x.wrapping_mul(2)
}

#[warrant(pure)]
fn measure(point: &Point, ids: &[u32]) -> (i64, Vec<u32>) {
    (point.manhattan(), ids.iter().map(double).collect())
}

// A helper that does what the caller declares: `connect` claims `network`,
// and its helpers' `TcpStream` calls are `network`. The generic helper is
// given a `TcpStream`, which is charged at the call (rule 4).
fn write_frame(w: &mut impl Write, payload: &[u8]) -> io::Result<()> {
    w.write_all(&[payload.len() as u8])?;
    w.write_all(payload)
}

fn open(addr: &str) -> io::Result<TcpStream> {
    TcpStream::connect(addr)
}

#[warrant(effects(network))]
fn connect(addr: &str) -> io::Result<TcpStream> {
    let mut stream = open(addr)?;
    write_frame(&mut stream, b"hello")?;
    Ok(stream)
}

// The same generic helper given an in-memory buffer, from a `pure` function.
#[warrant(pure)]
fn encode(payload: &[u8]) -> Vec<u8> {
    let mut buf = Vec::new();
    let _ = write_frame(&mut buf, payload);
    buf
}

// `idempotent` through a helper that only reads.
fn lookup(id: u32) -> u32 {
    load(id)
}

#[warrant(idempotent, effects(db_read))]
fn fetch(id: u32) -> u32 {
    lookup(id)
}

fn main() {
    let _ = order_total(&[(1, 2)]);
    let _ = shape(12);
    let _ = measure(&Point { x: 1, y: -2 }, &[1]);
    let _ = connect("localhost:1");
    let _ = encode(b"x");
    let _ = fetch(1);
}
