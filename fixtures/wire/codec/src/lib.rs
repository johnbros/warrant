//! The protocol's, the index's, the save file's, the action log's and the
//! document's encoders and decoders, each with a `wire(version = ...)`
//! claim naming the constant its bytes are versioned by. The protocol's
//! encoder also claims that its decoder reads back what it writes and
//! accepts nothing else, which the tests here and in `tests/frames.rs`
//! check (M4b); the action log's claims a round trip no test checks. The
//! document's header carries a second version, its rules', named with
//! `also` (#106), and its decoder reads from any `impl Read`, named by a
//! plain path in the encoder's round-trip claim (#107). The protocol's,
//! the index's and the action log's bytes for chosen values are committed
//! as golden bytes, `golden/frames.hex`, `golden/index.hex` and
//! `golden/log.hex`, which the tests here and in `tests/frames.rs` compare
//! them with (M4c). Golden bytes test what an encoder writes: the index's
//! encoder is its group's only root, and the protocol's and the action
//! log's groups have decoders no golden call covers.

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

/// The document's layout version.
pub const DOC_FORMAT: u16 = 1;

/// The document's rules version, written in its header beside the layout's
/// and checked by its decoder: bumped far more often than the layout, and
/// a version of the format all the same (#106).
pub const DOC_RULES: u32 = 7;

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

/// A saved document.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Doc {
    pub turn: u32,
    pub score: u16,
}

/// Writes a document under its two versions: a change to `DOC_RULES`
/// changes the bytes, and counts as a bump (#106).
#[warrant(wire(version = DOC_FORMAT, also = DOC_RULES), roundtrip(read_doc))]
pub fn encode_doc(doc: &Doc) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&DOC_FORMAT.to_le_bytes());
    out.extend_from_slice(&DOC_RULES.to_le_bytes());
    out.extend_from_slice(&doc.turn.to_le_bytes());
    out.extend_from_slice(&doc.score.to_le_bytes());
    out
}

/// Reads a document from any reader, refusing a header whose versions
/// differ. Generic over its input through an argument-position `impl
/// Trait`: the encoder's `roundtrip(read_doc)` names it by a plain path, so
/// no type is inferred (#107).
#[warrant(wire(version = DOC_FORMAT, also = DOC_RULES))]
pub fn read_doc(r: &mut impl std::io::Read) -> std::io::Result<Doc> {
    let mut bytes = [0u8; 12];
    r.read_exact(&mut bytes)?;
    let field =
        |at: usize| u32::from_le_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]]);
    if u16::from_le_bytes([bytes[0], bytes[1]]) != DOC_FORMAT || field(2) != DOC_RULES {
        return Err(std::io::ErrorKind::InvalidData.into());
    }
    Ok(Doc {
        turn: field(6),
        score: u16::from_le_bytes([bytes[10], bytes[11]]),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use warrant_testing::{golden, roundtrip};

    /// A hand-written list: the round trip of each frame.
    #[test]
    fn listed() {
        let frames = [
            Frame {
                tag: 0,
                id: 0,
                len: 0,
            },
            Frame {
                tag: 15,
                id: u32::MAX,
                len: 1,
            },
            Frame {
                tag: 7,
                id: 0x0102_0304,
                len: u32::MAX,
            },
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

    /// The index's bytes for chosen indexes, compared with the committed
    /// `golden/index.hex` (M4c).
    #[test]
    fn golden_index() {
        let indexes = [
            vec![],
            vec![((1, 2), 3)],
            vec![((2, 0), 9), ((1, u32::MAX), 0)],
        ];
        golden("golden/index.hex", indexes, |entries| {
            let index: BTreeMap<Key, u8> = entries
                .into_iter()
                .map(|((a, b), value)| (Key { a, b }, value))
                .collect();
            encode_index(&index)
        })
        .unwrap();
    }

    /// The action log's bytes for chosen entries, compared with the
    /// committed `golden/log.hex` (M4c).
    #[test]
    fn golden_log() {
        let entries = [(0, 0), (1, 7), (u32::MAX, 255)];
        golden("golden/log.hex", entries, |(tick, action)| {
            let mut out = Vec::new();
            encode_log(Entry { tick, action }, &mut out).unwrap();
            out
        })
        .unwrap();
    }
}
