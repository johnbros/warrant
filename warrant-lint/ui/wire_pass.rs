// `wire(version = PATH)` claims (M4a) that name an integer constant with one
// value: a `const` item, one in a module, a negative one, an inherent
// associated constant, alone or beside effects claims, on free functions
// and methods. The item the attribute inserts at the top of the body is
// the claim, not code: nothing here may be reported.

use warrant_macros::warrant;

pub const PROTOCOL_VERSION: u16 = 3;

pub mod versions {
    pub const SAVE: u32 = 7;
    pub const NEGATIVE: i8 = -2;
}

pub struct Frame {
    pub tag: u8,
    pub len: u32,
}

impl Frame {
    pub const VERSION: u64 = 1 << 40;

    // On a method, beside effects claims.
    #[warrant(pure, deterministic, wire(version = Frame::VERSION))]
    pub fn encode(&self, out: &mut Vec<u8>) {
        out.push(self.tag);
        put_u32(out, self.len);
    }
}

// Only a wire claim: no claims marker, so the body is not checked against
// claims, and the function is as unclaimed as one with no attribute.
#[warrant(wire(version = PROTOCOL_VERSION))]
pub fn encode_frame(frame: &Frame, out: &mut Vec<u8>) {
    frame.encode(out);
}

#[warrant(pure, deterministic)]
fn put_u32(out: &mut Vec<u8>, value: u32) {
    out.extend_from_slice(&value.to_le_bytes());
}

// Two roots of one group, and a constant in a module.
#[warrant(pure, wire(version = versions::SAVE))]
pub fn encode_save(level: u32, out: &mut Vec<u8>) {
    #![allow(clippy::needless_pass_by_ref_mut)]
    put_u32(out, level);
}

#[warrant(wire(version = versions::SAVE))]
pub fn decode_save(bytes: &[u8]) -> Option<u32> {
    Some(u32::from_le_bytes(bytes.get(..4)?.try_into().ok()?))
}

#[warrant(wire(version = versions::NEGATIVE))]
pub fn encode_legacy(out: &mut Vec<u8>) {
    out.push(0);
}

// The version constant is used only by the claims: it is not dead code.
// Nor is a further one named with `also` (#106).
mod quiet {
    #![deny(dead_code)]
    use warrant_macros::warrant;

    const ONLY_CLAIMED: u8 = 1;
    const ALSO_CLAIMED: u16 = 4;

    #[warrant(wire(version = ONLY_CLAIMED, also = ALSO_CLAIMED))]
    pub fn encode() {}
}

// Further version constants (#106): a rules version, negative, in a
// module, and another group's constant, beside effects claims.
#[warrant(
    pure,
    wire(version = PROTOCOL_VERSION, also = versions::NEGATIVE, also = Frame::VERSION)
)]
pub fn encode_ruled(out: &mut Vec<u8>) {
    out.push(versions::NEGATIVE as u8);
}

fn main() {
    let mut out = Vec::new();
    encode_frame(&Frame { tag: 1, len: 2 }, &mut out);
    encode_save(1, &mut out);
    let _ = decode_save(&out);
    encode_legacy(&mut out);
    quiet::encode();
    encode_ruled(&mut out);
}
