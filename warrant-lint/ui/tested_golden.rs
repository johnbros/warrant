// Built with `--test`: `warrant_testing::golden` checks (M4c), each
// reported by `warrant_tested`, turned on here (it is allowed by default).
// A check is evidence for the wire group of each root its encode argument
// reaches (a function with a `wire(...)` claim), through a closure, a
// function item, or a local helper with no claims, with its file named by
// a string literal relative to the package. A check whose encode argument
// reaches no root, whose path is not a literal, or whose file is outside
// the workspace is evidence for nothing. The files are never read here.

#![warn(warrant_tested)]

use warrant_macros::warrant;
use warrant_testing::golden;

pub const PROTOCOL_VERSION: u16 = 3;
pub const LOG_VERSION: u16 = 1;

pub struct Frame {
    pub tag: u8,
}

#[warrant(pure, wire(version = PROTOCOL_VERSION))]
pub fn encode_frame(frame: &Frame, out: &mut Vec<u8>) {
    out.push(frame.tag);
}

#[warrant(wire(version = LOG_VERSION))]
pub fn encode_tick(tick: u32) -> Vec<u8> {
    tick.to_le_bytes().to_vec()
}

// No `wire(...)` claim: not a root.
pub fn encode_plain(frame: &Frame) -> Vec<u8> {
    vec![frame.tag]
}

// A helper with no claims: followed into.
fn frame_bytes(tag: u8) -> Vec<u8> {
    let mut out = Vec::new();
    encode_frame(&Frame { tag }, &mut out);
    out
}

const FILE: &str = "ui/golden/frames.hex";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn closures() {
        golden("ui/golden/frames.hex", [0u8, 7, 255], |tag| {
            let mut out = Vec::new();
            encode_frame(&Frame { tag }, &mut out);
            out
        })
        .unwrap();
    }

    #[test]
    fn items() {
        golden(
            "./ui/golden/../golden/ticks.hex",
            [0, 1, u32::MAX],
            encode_tick,
        )
        .unwrap();
    }

    #[test]
    fn helpers() {
        golden("ui/golden/frames.hex", [1, 2], frame_bytes).unwrap();
    }

    #[test]
    fn no_root() {
        golden("ui/golden/plain.hex", [1], |tag| {
            encode_plain(&Frame { tag })
        })
        .unwrap();
    }

    #[test]
    fn not_a_literal() {
        golden(FILE, [1], frame_bytes).unwrap();
    }

    #[test]
    fn outside() {
        golden("../../frames.hex", [1], frame_bytes).unwrap();
    }
}

fn main() {}
