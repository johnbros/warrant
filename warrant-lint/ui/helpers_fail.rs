// What a helper with no claims does beyond its caller's claims is reported
// at the call in the caller, with the chain to where it happens (#66).

use std::collections::HashMap;
use std::fs::File;
use std::io::{self, Write};
use std::net::TcpStream;
use std::time::Instant;

use warrant_macros::warrant;

#[warrant(effects(db_write))]
fn save(id: u32) {
    let _ = id;
}

// Foreign, so unknown: its body can't be followed.
unsafe extern "C" {
    #[link_name = "htonl"]
    safe fn checksum(x: u32) -> u32;
}

// One helper, one effect: `clock` is missing from `connect`'s claim.
fn stamp() -> Instant {
    Instant::now()
}

#[warrant(effects(network))]
fn connect(addr: &str) -> io::Result<TcpStream> {
    let _started = stamp();
    TcpStream::connect(addr)
}

// Two functions with claims that call the same helper are each told.
#[warrant(pure)]
fn started() -> Instant {
    stamp()
}

// A chain of two helpers.
fn persist(text: &str) {
    write_log(text);
}

fn write_log(text: &str) {
    let _ = std::fs::write("log", text);
}

#[warrant(pure)]
fn render(text: &str) -> String {
    persist(text);
    text.to_owned()
}

// Recursion, and helpers that call each other, one of which prints.
fn countdown(n: u32) {
    if n > 0 {
        println!("{n}");
        countdown(n - 1);
    }
}

fn ping(n: u32) -> u32 {
    if n == 0 { 0 } else { pong(n - 1) }
}

fn pong(n: u32) -> u32 {
    eprintln!("pong");
    ping(n)
}

#[warrant(pure)]
fn launch(n: u32) -> u32 {
    countdown(n);
    ping(n)
}

// A generic helper is given its types by the call (rule 4): a `TcpStream`
// here is `network`, a `File` `fs`.
fn write_frame<W: Write>(w: &mut W, payload: &[u8]) -> io::Result<()> {
    w.write_all(payload)
}

#[warrant(pure)]
fn send_frame(stream: &mut TcpStream) -> io::Result<()> {
    write_frame(stream, b"frame")
}

#[warrant(effects(network))]
fn save_frame(file: &mut File) -> io::Result<()> {
    write_frame(file, b"frame")
}

// A `deterministic` function whose helper iterates a `HashMap`.
fn sum_values(counts: &HashMap<String, u32>) -> u32 {
    let mut sum = 0u32;
    for value in counts.values() {
        sum = sum.wrapping_add(*value);
    }
    sum
}

#[warrant(pure, deterministic)]
fn total(counts: &HashMap<String, u32>) -> u32 {
    sum_values(counts)
}

// `idempotent` through a helper that writes: a retry may repeat the write.
fn record(id: u32) {
    save(id);
}

#[warrant(idempotent, effects(db_write))]
fn retry_record(id: u32) {
    record(id);
}

// An unknown call through a helper: a warning under `effects(...)`, an error
// under `pure`; a second call through the same helper points back to the
// first report.
fn digest(x: u32) -> u32 {
    checksum(x)
}

#[warrant(effects(db_write))]
fn store_digest(x: u32) {
    save(digest(x));
    save(digest(x + 1));
}

#[warrant(pure)]
fn pure_digest(x: u32) -> u32 {
    digest(x)
}

// A helper that does two things wrong is one report per cause.
fn noisy_digest(x: u32) -> u32 {
    println!("{x}");
    println!("{x}");
    checksum(x)
}

#[warrant(effects(db_write))]
fn store_noisy(x: u32) {
    save(noisy_digest(x));
}

// An `allow` at the call accepts what the helper does there.
#[warrant(pure)]
fn quietly_stamped() -> bool {
    #[allow(warrant_effects)]
    let _started = stamp();
    true
}

fn main() {
    let _ = connect("localhost:1");
    let _ = started();
    let _ = render("x");
    let _ = launch(3);
    let _ = total(&HashMap::new());
    retry_record(1);
    store_digest(1);
    let _ = pure_digest(1);
    store_noisy(1);
    let _ = quietly_stamped();
}
