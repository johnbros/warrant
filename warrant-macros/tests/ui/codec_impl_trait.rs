use warrant_macros::warrant;

pub fn read_frame(r: &mut impl std::io::Read) -> std::io::Result<Vec<u8>> {
    let mut payload = Vec::new();
    r.read_to_end(&mut payload)?;
    Ok(payload)
}

// Named by a plain path, the decoder is imported by name: no type is
// inferred, so this compiles (#107). Named through a type, it is a value,
// whose argument-position `impl Trait` rustc can't infer: its own error.
#[warrant(roundtrip(read_frame))]
pub fn frame(payload: &[u8]) -> Vec<u8> {
    payload.to_vec()
}

pub struct Frame;

impl Frame {
    pub fn read(r: &mut impl std::io::Read) -> std::io::Result<Vec<u8>> {
        read_frame(r)
    }

    #[warrant(roundtrip(Frame::read))]
    pub fn write(payload: &[u8]) -> Vec<u8> {
        payload.to_vec()
    }
}

fn main() {}
