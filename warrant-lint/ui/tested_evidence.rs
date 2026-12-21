// Built with `--test`: tests whose `warrant_testing` checks are evidence
// for a codec claim (M4b), each reported by `warrant_tested`, turned on
// here (it is allowed by default). The encode argument reaches the encoder
// and the decode argument the decoder the claim names: through closures
// that call them, function items passed as they are, a method call
// resolved to the impl's method, local helpers with no claims (followed as
// #66 follows them), and a check in a helper the test calls, inside a
// closure as a property-testing tool runs it. And a decoder generic over
// its input through an argument-position `impl Trait`, named by a plain
// path (#107), reached through a closure that calls it.

#![warn(warrant_tested)]

use warrant_macros::warrant;
use warrant_testing::{canonical, mutations, roundtrip};

#[derive(Debug, PartialEq)]
pub struct Frame {
    pub tag: u8,
}

pub trait Decode: Sized {
    fn decode(bytes: &[u8]) -> Option<Self>;
}

impl Decode for Frame {
    fn decode(bytes: &[u8]) -> Option<Frame> {
        decode_frame(bytes)
    }
}

#[warrant(pure, roundtrip(decode_frame), canonical(decode_frame))]
pub fn encode_frame(frame: &Frame) -> Vec<u8> {
    vec![frame.tag]
}

pub fn decode_frame(bytes: &[u8]) -> Option<Frame> {
    match bytes {
        [tag] => Some(Frame { tag: *tag }),
        _ => None,
    }
}

#[warrant(roundtrip(<Frame as Decode>::decode))]
pub fn write_frame(frame: &Frame) -> Vec<u8> {
    encode_frame(frame)
}

#[warrant(roundtrip(read_payload))]
pub fn write_payload(payload: &Vec<u8>) -> Vec<u8> {
    let mut out = vec![payload.len() as u8];
    out.extend_from_slice(payload);
    out
}

pub fn read_payload(r: &mut impl std::io::Read) -> std::io::Result<Vec<u8>> {
    let mut len = [0u8; 1];
    r.read_exact(&mut len)?;
    let mut payload = vec![0u8; usize::from(len[0])];
    r.read_exact(&mut payload)?;
    Ok(payload)
}

// A helper with no claims: followed into.
fn decode_exact(bytes: &[u8]) -> Option<Frame> {
    decode_frame(bytes).filter(|_| bytes.len() == 1)
}

// A stand-in for a property-testing tool's runner.
fn run_cases(cases: &[u8], mut case: impl FnMut(u8)) {
    for tag in cases {
        case(*tag);
    }
}

// A helper the tests call, which runs a check.
fn check_all(tags: &[u8]) {
    run_cases(tags, |tag| {
        roundtrip(
            &Frame { tag },
            |frame| encode_frame(frame),
            |bytes| decode_frame(bytes),
        )
        .unwrap();
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn closures() {
        roundtrip(
            &Frame { tag: 7 },
            |frame| encode_frame(frame),
            |bytes| decode_frame(bytes),
        )
        .unwrap();
    }

    #[test]
    fn items() {
        roundtrip(&Frame { tag: 7 }, encode_frame, decode_frame).unwrap();
        for bytes in mutations(&[7]) {
            canonical(&bytes, decode_exact, encode_frame).unwrap();
        }
    }

    #[test]
    fn methods() {
        roundtrip(
            &Frame { tag: 7 },
            |frame| write_frame(frame),
            |bytes| Frame::decode(bytes),
        )
        .unwrap();
    }

    #[test]
    fn helpers() {
        check_all(&[0, 1, 255]);
    }

    #[test]
    fn streams() {
        roundtrip(&vec![1, 2], write_payload, |b| read_payload(&mut &b[..])).unwrap();
    }
}

fn main() {}
