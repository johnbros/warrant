// `roundtrip(PATH)` and `canonical(PATH)` claims (M4b) that name no one
// decoder, each reported by `warrant_wire` at the path: a constant, a
// `static`, a tuple struct's constructor, a module (named by a `use`
// item, #107), a trait method called through `dyn` (no one impl), the
// encoder itself. And a function with two of the
// items the attribute inserts for one claim, written by hand (the
// attribute refuses a second claim itself).

use warrant_macros::warrant;

pub const LIMIT: usize = 9;
pub static TABLE: [u8; 2] = [0, 1];

pub struct Frame(pub u8);

#[warrant(roundtrip(LIMIT))]
pub fn by_const(frame: &Frame) -> Vec<u8> {
    vec![frame.0]
}

#[warrant(pure, canonical(TABLE))]
pub fn by_static(frame: &Frame) -> Vec<u8> {
    vec![frame.0]
}

#[warrant(roundtrip(Frame))]
pub fn by_constructor(frame: &Frame) -> Vec<u8> {
    vec![frame.0]
}

pub mod decoders {}

#[warrant(roundtrip(decoders))]
pub fn by_module(frame: &Frame) -> Vec<u8> {
    vec![frame.0]
}

pub trait Read {
    fn read(&self, bytes: &[u8]) -> Option<Frame>;
}

impl Read for u8 {
    fn read(&self, bytes: &[u8]) -> Option<Frame> {
        decode_a(bytes)
    }
}

#[warrant(roundtrip(<dyn Read as Read>::read))]
pub fn by_dyn(frame: &Frame) -> Vec<u8> {
    vec![frame.0]
}

#[warrant(canonical(itself))]
pub fn itself(frame: &Frame) -> Vec<u8> {
    vec![frame.0]
}

pub fn decode_a(bytes: &[u8]) -> Option<Frame> {
    bytes.first().map(|tag| Frame(*tag))
}

pub fn decode_b(bytes: &[u8]) -> Option<Frame> {
    bytes.last().map(|tag| Frame(*tag))
}

pub fn twice(frame: &Frame) -> Vec<u8> {
    const _: () = {
        const __WARRANT_ROUNDTRIP: () = {
            let _ = decode_a;
        };
        __WARRANT_ROUNDTRIP
    };
    const _: () = {
        const __WARRANT_ROUNDTRIP: () = {
            let _ = decode_b;
        };
        __WARRANT_ROUNDTRIP
    };
    vec![frame.0]
}

// The level in force at the encoder counts.
#[allow(warrant_wire)]
#[warrant(roundtrip(LIMIT))]
pub fn allowed(frame: &Frame) -> Vec<u8> {
    vec![frame.0]
}

fn main() {
    let frame = Frame(1);
    let _ = (
        by_const(&frame),
        by_static(&frame),
        by_constructor(&frame),
        by_module(&frame),
        by_dyn(&frame),
        itself(&frame),
        twice(&frame),
        allowed(&frame),
    );
}
