//! The protocol's and the save file's types, and the byte helpers both
//! encoders in `codec` share.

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
pub struct Frame {
    pub tag: u8,
    pub id: u32,
    pub len: u32,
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
