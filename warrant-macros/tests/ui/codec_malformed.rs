use warrant_macros::warrant;

fn decode(bytes: &[u8]) -> Option<u8> {
    bytes.first().copied()
}

#[warrant(roundtrip)]
fn bare(byte: u8) -> Vec<u8> {
    vec![byte]
}

#[warrant(canonical())]
fn empty(byte: u8) -> Vec<u8> {
    vec![byte]
}

#[warrant(roundtrip(decode, decode))]
fn two(byte: u8) -> Vec<u8> {
    vec![byte]
}

#[warrant(canonical(decoder = decode))]
fn named(byte: u8) -> Vec<u8> {
    vec![byte]
}

#[warrant(roundtrip("decode"))]
fn literal(byte: u8) -> Vec<u8> {
    vec![byte]
}

fn main() {
    let _ = decode(&[]);
}
