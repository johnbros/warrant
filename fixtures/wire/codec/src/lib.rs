//! The protocol's, the index's, the save file's and the action log's
//! encoders and decoders, each with a `wire(version = ...)` claim naming the
//! constant its bytes are versioned by. The protocol's encoder also claims that its
//! decoder reads back what it writes and accepts nothing else, which the
//! tests here and in `tests/frames.rs` check (M4b); the action log's claims
//! a round trip no test checks.

use std::collections::BTreeMap;

use types::bytes::{get_u32, put_u32};
use types::{Entry, Frame, Key, Save, Sink};
use warrant_macros::warrant;

/// The protocol's version: bump it whenever the bytes change.
pub const PROTOCOL_VERSION: u16 = 3;

/// The index's version.
pub const INDEX_VERSION: u8 = 1;

/// The save file's version.
pub const SAVE_VERSION: u32 = 1;

/// The action log's version.
pub const LOG_VERSION: u8 = 1;

/// The tag a frame starts with.
const TAG_FRAME: u8 = 0xF0;

/// Writes `frame`; a tag above 15 does not fit, so frames are read back as
/// written only for tags 0 to 15.
#[warrant(
    pure,
    deterministic,
    wire(version = PROTOCOL_VERSION),
    roundtrip(decode_frame),
    canonical(decode_frame)
)]
pub fn encode_frame(frame: &Frame, out: &mut Vec<u8>) {
    out.push(TAG_FRAME | frame.tag);
    put_u32(out, frame.id);
    put_u32(out, frame.len);
}

#[warrant(wire(version = PROTOCOL_VERSION))]
pub fn decode_frame(bytes: &[u8]) -> Option<Frame> {
    if bytes.len() != 9 {
        return None;
    }
    let first = *bytes.first()?;
    same(first & 0xF0, TAG_FRAME)?;
    Some(Frame {
        tag: first & 0x0F,
        id: get_u32(bytes, 1)?,
        len: get_u32(bytes, 5)?,
    })
}

/// `Some(())` when `a` equals `b`. Generic, private, and only ever called
/// with `u8`: its open end at `PartialEq::eq` is resolved with `u8`, as the
/// call monomorphises, so the protocol's group stays closed and reaches no
/// other `PartialEq` impl of the workspace (#108).
fn same<T: PartialEq>(a: T, b: T) -> Option<()> {
    (a == b).then_some(())
}

/// Writes an index in key order, which `types::Key`'s `Ord` decides. No
/// call here names it (iterating a `BTreeMap` has no bound on its key);
/// the map's type does, so the impls are members (#109).
#[warrant(wire(version = INDEX_VERSION))]
pub fn encode_index(index: &BTreeMap<Key, u8>) -> Vec<u8> {
    let mut out = Vec::new();
    for (key, value) in index {
        out.extend_from_slice(&key.a.to_le_bytes());
        out.extend_from_slice(&key.b.to_le_bytes());
        out.push(*value);
    }
    out
}

/// Writes a save, its body passed through `scramble`, a function value
/// handed to std's `map`: what it points to is not known here, an open end
/// (#104).
#[warrant(wire(version = SAVE_VERSION))]
pub fn encode_save(save: &Save, sink: &mut dyn Sink, scramble: fn(u8) -> u8) {
    let mut body = Vec::new();
    put_u32(&mut body, save.level);
    le::put_u16(&mut body, save.score);
    let body: Vec<u8> = body.into_iter().map(scramble).collect();
    sink.write(&body);
    sink.write(&adler2::adler32_slice(&body).to_le_bytes());
}

/// Generic over what it logs and where it writes it: its calls on `entry`
/// and `out` resolve to no one function. The workspace's impls they can
/// run are members: `types::Entry`'s `From<Frame>`, through std's blanket
/// impl of `Into`, and the impls of `Write` of `types::Log` and of
/// `relay::Conn`, which `relay` hands to it.
#[warrant(wire(version = LOG_VERSION), roundtrip(decode_log::<Entry>))]
pub fn encode_log<E: Into<Entry>, W: std::io::Write>(entry: E, out: &mut W) -> std::io::Result<()> {
    let entry = entry.into();
    out.write_all(&entry.tick.to_le_bytes())?;
    out.write_all(&[entry.action])
}

/// Logs a frame to the action log.
pub fn log_frame(frame: Frame, log: &mut types::Log) -> std::io::Result<()> {
    encode_log(frame, log)
}

/// Reads an entry back as whatever the caller converts it to: `T::from` is
/// open, and reaches `types::Frame`'s `From<Entry>`.
#[warrant(wire(version = LOG_VERSION))]
pub fn decode_log<T: From<Entry>>(bytes: &[u8]) -> Option<T> {
    let tick = get_u32(bytes, 0)?;
    let action = *bytes.get(4)?;
    Some(Entry { tick, action }).map(T::from)
}

#[cfg(test)]
mod tests {
    use super::*;
    use warrant_testing::roundtrip;

    /// A hand-written list: the round trip of each frame.
    #[test]
    fn listed() {
        let frames = [
            Frame { tag: 0, id: 0, len: 0 },
            Frame { tag: 15, id: u32::MAX, len: 1 },
            Frame { tag: 7, id: 0x0102_0304, len: u32::MAX },
        ];
        for frame in &frames {
            roundtrip(
                frame,
                |frame| {
                    let mut out = Vec::new();
                    encode_frame(frame, &mut out);
                    out
                },
                decode_frame,
            )
            .unwrap();
        }
    }
}
