//! The protocol's, the index's, the save file's and the action log's
//! types, and the byte helpers the encoders in `codec` share.

use warrant_macros::warrant;

pub mod bytes {
    use warrant_macros::warrant;

    /// Appends `value` little-endian. Both wire groups reach it, so a
    /// change here needs both versions bumped.
    #[warrant(pure, deterministic)]
    pub fn put_u32(out: &mut Vec<u8>, value: u32) {
        out.extend_from_slice(&value.to_le_bytes());
    }

    /// Reads a little-endian `u32` at `at`.
    #[warrant(pure, deterministic)]
    pub fn get_u32(bytes: &[u8], at: usize) -> Option<u32> {
        let end = at.checked_add(4)?;
        Some(u32::from_le_bytes(bytes.get(at..end)?.try_into().ok()?))
    }
}

pub mod be {
    use warrant_macros::warrant;

    /// Appends `value` big-endian. No encoder uses it: a copy of the
    /// fixture retargets a `use` to it.
    #[warrant(pure, deterministic)]
    pub fn put_u32(out: &mut Vec<u8>, value: u32) {
        out.extend_from_slice(&value.to_be_bytes());
    }
}

/// A message of the protocol.
#[derive(Debug, PartialEq)]
pub struct Frame {
    pub tag: u8,
    pub id: u32,
    pub len: u32,
}

/// A key of the index, ordered by `b`, then `a`. The index is written in
/// key order, so this `Ord` is part of its bytes, though no call of its
/// encoder names it (#109).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Key {
    pub a: u32,
    pub b: u32,
}

impl PartialOrd for Key {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for Key {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        (self.b, self.a).cmp(&(other.b, other.a))
    }
}

/// A save file's contents.
pub struct Save {
    pub level: u32,
    pub score: u16,
}

/// Where a save is written.
pub trait Sink {
    fn write(&mut self, bytes: &[u8]);
}

impl Sink for Vec<u8> {
    #[warrant(pure)]
    fn write(&mut self, bytes: &[u8]) {
        self.extend_from_slice(bytes);
    }
}

/// An entry of the action log.
pub struct Entry {
    pub tick: u32,
    pub action: u8,
}

/// A frame logged as an entry. `codec::encode_log` takes anything that
/// converts to an [`Entry`], so this impl runs through std's blanket impl
/// of `Into`.
impl From<Frame> for Entry {
    fn from(frame: Frame) -> Entry {
        Entry {
            tick: frame.id,
            action: frame.tag,
        }
    }
}

/// An entry read back as a frame: `codec::decode_log` converts what it
/// reads with `T::from`, a function named as a value.
impl From<Entry> for Frame {
    fn from(entry: Entry) -> Frame {
        Frame {
            tag: entry.action,
            id: entry.tick,
            len: 0,
        }
    }
}

/// Where the action log is written: it counts what it is given, through
/// its own impl of `std::io::Write`, which `codec::encode_log` calls
/// through its generic parameter.
pub struct Log {
    pub bytes: Vec<u8>,
    pub written: usize,
}

impl std::io::Write for Log {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.bytes.extend_from_slice(buf);
        self.written += buf.len();
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}
