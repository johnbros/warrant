//! The protocol's and the save file's encoders and decoders, each with a
//! `wire(version = ...)` claim naming the constant its bytes are versioned
//! by.

use types::bytes::{get_u32, put_u32};
use types::{Frame, Save, Sink};
use warrant_macros::warrant;

/// The protocol's version: bump it whenever the bytes change.
pub const PROTOCOL_VERSION: u16 = 3;

/// The save file's version.
pub const SAVE_VERSION: u32 = 1;

/// The tag a frame starts with.
const TAG_FRAME: u8 = 0xF0;

#[warrant(pure, deterministic, wire(version = PROTOCOL_VERSION))]
pub fn encode_frame(frame: &Frame, out: &mut Vec<u8>) {
    out.push(TAG_FRAME | frame.tag);
    put_u32(out, frame.id);
    put_u32(out, frame.len);
}

#[warrant(wire(version = PROTOCOL_VERSION))]
pub fn decode_frame(bytes: &[u8]) -> Option<Frame> {
    let first = *bytes.first()?;
    if first & 0xF0 != TAG_FRAME {
        return None;
    }
    Some(Frame {
        tag: first & 0x0F,
        id: get_u32(bytes, 1)?,
        len: get_u32(bytes, 5)?,
    })
}

#[warrant(wire(version = SAVE_VERSION))]
pub fn encode_save(save: &Save, sink: &mut dyn Sink) {
    let mut body = Vec::new();
    put_u32(&mut body, save.level);
    le::put_u16(&mut body, save.score);
    sink.write(&body);
    sink.write(&adler2::adler32_slice(&body).to_le_bytes());
}
