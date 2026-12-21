//! The protocol's round trip and canonical form, over frames `proptest`
//! generates: each frame read back as written, and each mutation of its
//! bytes (`warrant_testing::mutations`) refused or written back the same.
//! And the document's round trip, through a decoder that reads any `impl
//! Read` (#107).

use codec::{Doc, decode_frame, encode_doc, encode_frame, read_doc};
use proptest::prelude::*;
use types::Frame;
use warrant_testing::{canonical, mutations, roundtrip};

/// The encoder, returning its bytes: a helper the checks reach the encoder
/// through.
fn encode(frame: &Frame) -> Vec<u8> {
    let mut out = Vec::new();
    encode_frame(frame, &mut out);
    out
}

fn fail(failure: warrant_testing::Failure) -> TestCaseError {
    TestCaseError::fail(failure.to_string())
}

proptest! {
    #[test]
    fn roundtrip_frames(tag in 0u8..16, id: u32, len: u32) {
        roundtrip(&Frame { tag, id, len }, encode, decode_frame).map_err(fail)?;
    }

    #[test]
    fn roundtrip_docs(turn: u32, score: u16) {
        roundtrip(&Doc { turn, score }, encode_doc, |b| read_doc(&mut &b[..])).map_err(fail)?;
    }

    #[test]
    fn canonical_frames(tag in 0u8..16, id: u32, len: u32) {
        let bytes = encode(&Frame { tag, id, len });
        for mutated in mutations(&bytes) {
            canonical(&mutated, decode_frame, encode).map_err(fail)?;
        }
    }
}
