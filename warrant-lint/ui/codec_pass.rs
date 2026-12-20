// `roundtrip(PATH)` and `canonical(PATH)` claims (M4b) that name one
// decoder: a free function, a generic one with its arguments, an inherent
// method, a trait impl's method written as `<Type as Trait>::method` or
// through a trait the type implements, alone or beside effects and wire
// claims. The items the attribute inserts are the claim, not code: the
// decoder is named, never called, so a pure encoder may name a decoder that
// panics or allocates, and nothing here may be reported.

use warrant_macros::warrant;

pub const VERSION: u16 = 1;

#[derive(Debug, PartialEq)]
pub struct Frame {
    pub tag: u8,
}

pub trait Decode: Sized {
    fn decode(bytes: &[u8]) -> Option<Self>;
}

impl Decode for Frame {
    fn decode(bytes: &[u8]) -> Option<Frame> {
        Frame::read(bytes)
    }
}

impl Frame {
    #[warrant(pure, deterministic, roundtrip(Frame::read), canonical(Frame::read))]
    pub fn write(&self) -> Vec<u8> {
        vec![self.tag]
    }

    pub fn read(bytes: &[u8]) -> Option<Frame> {
        match bytes {
            [tag] => Some(Frame { tag: *tag }),
            _ => None,
        }
    }
}

// Beside effects and wire claims, naming the impl's method.
#[warrant(pure, deterministic, wire(version = VERSION), roundtrip(<Frame as Decode>::decode))]
pub fn encode_frame(frame: &Frame) -> Vec<u8> {
    frame.write()
}

// A decoder that panics and allocates, named by a pure encoder.
#[warrant(pure, canonical(decode_strict))]
pub fn encode_strict(frame: &Frame) -> Vec<u8> {
    frame.write()
}

pub fn decode_strict(bytes: &[u8]) -> Frame {
    let frame = Frame::read(bytes).expect("one byte");
    let _ = format!("{frame:?}");
    frame
}

// A generic decoder, with its arguments.
#[warrant(roundtrip(decode_as::<Frame>))]
pub fn encode_any(frame: &Frame) -> Vec<u8> {
    frame.write()
}

pub fn decode_as<T: Decode>(bytes: &[u8]) -> Option<T> {
    T::decode(bytes)
}

fn main() {
    let frame = Frame { tag: 1 };
    let _ = (
        encode_frame(&frame),
        encode_strict(&frame),
        encode_any(&frame),
        decode_strict(&[1]),
        decode_as::<Frame>(&[1]),
    );
}
