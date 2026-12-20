// Built with `--test`: `warrant_testing` checks that are evidence for no
// codec claim (M4b), each reported by `warrant_tested`, turned on here:
// a decode argument that reaches another decoder than the claim's, an
// encode argument that reaches no encoder, a closure held in a variable
// (the lint can't follow it), and a round trip over an encoder whose only
// claim is canonical form. Unknown is not evidence.

#![warn(warrant_tested)]

use warrant_macros::warrant;
use warrant_testing::roundtrip;

#[derive(Debug, PartialEq)]
pub struct Frame {
    pub tag: u8,
}

#[warrant(pure, roundtrip(decode_frame))]
pub fn encode_frame(frame: &Frame) -> Vec<u8> {
    vec![frame.tag]
}

pub fn decode_frame(bytes: &[u8]) -> Option<Frame> {
    match bytes {
        [tag] => Some(Frame { tag: *tag }),
        _ => None,
    }
}

pub fn decode_other(bytes: &[u8]) -> Option<Frame> {
    bytes.first().map(|tag| Frame { tag: *tag })
}

#[warrant(canonical(decode_frame))]
pub fn encode_canonical(frame: &Frame) -> Vec<u8> {
    vec![frame.tag]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn other_decoder() {
        roundtrip(
            &Frame { tag: 7 },
            |frame| encode_frame(frame),
            |bytes| decode_other(bytes),
        )
        .unwrap();
    }

    #[test]
    fn no_encoder() {
        roundtrip(
            &Frame { tag: 7 },
            |frame| vec![frame.tag],
            |bytes| decode_frame(bytes),
        )
        .unwrap();
    }

    #[test]
    fn variable() {
        let decode = |bytes: &[u8]| decode_frame(bytes);
        roundtrip(&Frame { tag: 7 }, encode_frame, decode).unwrap();
    }

    #[test]
    fn other_property() {
        roundtrip(&Frame { tag: 7 }, encode_canonical, decode_frame).unwrap();
    }
}

fn main() {}
