use warrant_macros::warrant;

trait Codec: Sized {
    fn decode(bytes: &[u8]) -> Option<Self>;

    // A declaration has no body to hold the decoder's name: put the claim
    // on each impl's method.
    #[warrant(roundtrip(Self::decode))]
    fn encode(&self) -> Vec<u8>;
}

fn main() {}
