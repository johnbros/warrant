use warrant_macros::warrant;

const PROTOCOL_VERSION: u16 = 3;

// A typo is rustc's error, at the path.
#[warrant(wire(version = PROTOCOL_VERSOIN))]
fn encode() {}

fn main() {
    let _ = PROTOCOL_VERSION;
    encode();
}
