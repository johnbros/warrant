use warrant_macros::warrant;

const PROTOCOL_VERSION: u16 = 3;

trait Encode {
    // A declaration has no body to hold the constant: put the claim on
    // each impl's method, or give the method a default body.
    #[warrant(wire(version = PROTOCOL_VERSION))]
    fn encode(&self) -> Vec<u8>;
}

fn main() {
    let _ = PROTOCOL_VERSION;
}
