use warrant_macros::warrant;

fn decode(bytes: &[u8]) -> Option<u8> {
    bytes.first().copied()
}

#[warrant(roundtrip(decode), roundtrip(decode))]
fn twice(byte: u8) -> Vec<u8> {
    vec![byte]
}

// In two attributes, whatever each claims: merge them into one.
#[warrant(roundtrip(decode))]
#[warrant(canonical(decode))]
fn in_two_attributes(byte: u8) -> Vec<u8> {
    vec![byte]
}

fn main() {
    let _ = decode(&[]);
}
