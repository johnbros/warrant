use warrant_macros::warrant;

fn decode_frame(bytes: &[u8]) -> Option<u8> {
    bytes.first().copied()
}

// A typo is rustc's error, at the path.
#[warrant(roundtrip(decode_fraem))]
fn encode_frame(byte: u8) -> Vec<u8> {
    vec![byte]
}

struct Frame(u8);

impl Frame {
    fn decode(bytes: &[u8]) -> Option<Frame> {
        decode_frame(bytes).map(Frame)
    }

    // The inserted item can't see `Self`: name the type.
    #[warrant(canonical(Self::decode))]
    fn encode(&self) -> Vec<u8> {
        vec![self.0]
    }
}

fn main() {
    let _ = encode_frame(1);
    let _ = Frame(1).encode();
}
