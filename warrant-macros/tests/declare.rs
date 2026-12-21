//! The macro must leave code compiling cleanly on stable, wherever a claim
//! can be written.

#![deny(warnings)]

use warrant_macros::warrant;

/// Adds two numbers.
#[warrant(pure)]
#[inline]
fn add(a: u32, b: u32) -> u32 {
    a + b
}

struct Store;

impl Store {
    #[warrant(idempotent, effects(db_write))]
    fn put(&self, value: u32) -> u32 {
        value
    }

    /// Inherent methods take qualifiers and generics too.
    #[warrant(pure)]
    pub(crate) const fn id<T>(&self, value: T) -> T
    where
        T: Copy,
    {
        value
    }
}

trait Fetch {
    #[warrant(effects(network))]
    fn fetch(&self) -> u32;

    /// A provided method with a body.
    #[warrant(effects(network))]
    fn fetch_twice(&self) -> u32 {
        self.fetch() * 2
    }
}

impl Fetch for Store {
    #[warrant(effects(network))]
    fn fetch(&self) -> u32 {
        7
    }
}

/// An asserted claim: nothing checks that this is safe to repeat.
#[warrant(assert(idempotent), effects(fs))]
fn overwrite(path: &str) -> usize {
    path.len()
}

/// The strongest claim, and determinism asserted on a leaf.
#[warrant(pure, deterministic)]
fn mix(seed: u64) -> u64 {
    seed.wrapping_mul(6_364_136_223_846_793_005)
}

#[warrant(assert(deterministic), effects(may_panic))]
fn first_sorted(mut ids: Vec<u32>) -> u32 {
    ids.sort();
    ids[0]
}

/// Visibility and every function qualifier, in front of the claim.
#[warrant(pure)]
pub const fn double(x: u32) -> u32 {
    x * 2
}

#[warrant(effects(network))]
pub(crate) async fn download() -> u32 {
    3
}

/// Exposed to C. `unsafe fn` is covered in `pass/unsafe_fns.rs`, because the
/// workspace forbids `unsafe_code`.
#[warrant(pure)]
pub extern "C" fn c_abs(x: i32) -> i32 {
    x.abs()
}

#[warrant(effects(fs))]
extern "C" fn c_noop() {}

/// Generics and a where clause, with the claim after other attributes.
#[must_use]
#[doc(alias = "largest")]
#[warrant(effects(may_panic))]
/// More docs after the claim.
fn max_of<T, const N: usize>(items: [T; N]) -> T
where
    T: Ord + Copy,
{
    *items.iter().max().expect("not empty")
}

/// Claims written through the full path and a renamed import.
mod paths {
    use warrant_macros::warrant as claim;

    #[warrant_macros::warrant(idempotent)]
    pub(super) fn by_path() -> u32 {
        5
    }

    #[claim(pure)]
    pub(in crate::paths) fn renamed() -> u32 {
        6
    }

    pub(super) fn both() -> u32 {
        by_path() + renamed()
    }
}

/// A claim in a function written by `macro_rules!`, whose fragments reach the
/// attribute wrapped in invisible groups.
macro_rules! declared {
    ($(#[$meta:meta])* $vis:vis fn $name:ident() -> $ret:ty $body:block) => {
        $(#[$meta])*
        #[warrant(pure)]
        $vis fn $name() -> $ret $body
    };
}

declared! {
    /// Made by a macro.
    pub(crate) fn from_macro() -> u32 { 8 }
}

/// Wire claims (M4a): alone, beside other claims, on methods, from a macro,
/// with inner attributes, and naming constants by any path to an item.
mod wire {
    use warrant_macros::warrant;

    pub const PROTOCOL_VERSION: u16 = 3;

    pub mod save {
        pub const VERSION: u32 = 1;
    }

    pub struct Frame(pub u8);

    impl Frame {
        pub const VERSION: u8 = 2;

        #[warrant(wire(version = PROTOCOL_VERSION))]
        pub fn encode(&self, buf: &mut Vec<u8>) {
            buf.push(self.0);
        }

        #[warrant(pure, wire(version = Frame::VERSION))]
        pub const fn tag(&self) -> u8 {
            self.0
        }
    }

    pub trait Encode {
        #[warrant(wire(version = save::VERSION))]
        fn encode(&self) -> Vec<u8> {
            Vec::new()
        }
    }

    impl Encode for Frame {}

    #[warrant(pure, deterministic, wire(version = crate::wire::PROTOCOL_VERSION))]
    pub fn decode(bytes: &[u8]) -> Option<Frame> {
        #![allow(clippy::get_first)]
        bytes.get(0).map(|&b| Frame(b))
    }

    #[warrant(wire(version = self::save::VERSION), effects(network))]
    pub async fn send(frame: Frame) -> u8 {
        frame.0
    }

    macro_rules! codec {
        ($vis:vis fn $name:ident() -> $ret:ty $body:block) => {
            #[warrant(wire(version = PROTOCOL_VERSION))]
            $vis fn $name() -> $ret $body
        };
    }

    codec! {
        pub fn header() -> u16 { PROTOCOL_VERSION }
    }

    /// A rules version in the header beside the layout's (#106).
    pub const RULES: u32 = 7;

    #[warrant(wire(version = PROTOCOL_VERSION, also = RULES, also = save::VERSION))]
    pub fn encode_ruled(frame: &Frame) -> Vec<u8> {
        let mut out = RULES.to_le_bytes().to_vec();
        out.push(frame.0);
        out
    }
}

/// Round-trip and canonical-form claims (M4b): each puts an item naming
/// the decoder into the encoder's body, and writes no marker on its own.
mod codec {
    use warrant_macros::warrant;

    pub const VERSION: u8 = 1;

    #[derive(Debug, PartialEq)]
    pub struct Frame(pub u8);

    impl Frame {
        #[warrant(roundtrip(Frame::decode), canonical(Frame::decode))]
        pub fn encode(&self) -> Vec<u8> {
            vec![self.0]
        }

        pub fn decode(bytes: &[u8]) -> Option<Frame> {
            match bytes {
                [b] => Some(Frame(*b)),
                _ => None,
            }
        }
    }

    pub trait Decode: Sized {
        fn decode(bytes: &[u8]) -> Option<Self>;
    }

    pub struct Pair(pub u8, pub u8);

    impl Decode for Pair {
        fn decode(bytes: &[u8]) -> Option<Pair> {
            match bytes {
                [a, b] => Some(Pair(*a, *b)),
                _ => None,
            }
        }
    }

    /// A trait method named through a type, beside the other claims.
    #[warrant(
        pure,
        roundtrip(<Pair as Decode>::decode),
        wire(version = VERSION),
        canonical(self::decode_pair)
    )]
    pub fn encode_pair(pair: &Pair) -> Vec<u8> {
        vec![pair.0, pair.1]
    }

    pub fn decode_pair(bytes: &[u8]) -> Option<Pair> {
        Pair::decode(bytes)
    }

    /// A generic decoder, named with its arguments.
    #[warrant(roundtrip(decode_as::<u8>))]
    pub fn encode_byte(byte: u8) -> Vec<u8> {
        vec![byte]
    }

    pub fn decode_as<T: From<u8>>(bytes: &[u8]) -> Option<T> {
        bytes.first().map(|&b| T::from(b))
    }

    /// A decoder generic over its input through an argument-position
    /// `impl Trait`, and a generic one named without its arguments:
    /// imported by name, so no type is inferred (#107).
    #[warrant(roundtrip(read_frame), canonical(decode_as))]
    pub fn frame(payload: &[u8]) -> Vec<u8> {
        let mut out = (payload.len() as u32).to_le_bytes().to_vec();
        out.extend_from_slice(payload);
        out
    }

    pub fn read_frame(r: &mut impl std::io::Read) -> std::io::Result<Vec<u8>> {
        let mut n = [0u8; 4];
        r.read_exact(&mut n)?;
        let mut payload = vec![0u8; u32::from_le_bytes(n) as usize];
        r.read_exact(&mut payload)?;
        Ok(payload)
    }

    /// A method generic over its input, through a named type parameter:
    /// a method path names it as a value, so the claim names the type.
    pub struct Packet(pub Vec<u8>);

    impl Packet {
        #[warrant(roundtrip(Packet::read::<&[u8]>))]
        pub fn write(&self) -> Vec<u8> {
            frame(&self.0)
        }

        pub fn read<R: std::io::Read>(mut r: R) -> std::io::Result<Packet> {
            read_frame(&mut r).map(Packet)
        }
    }
}

#[test]
fn annotated_items_behave_as_written() {
    assert_eq!(add(1, 2), 3);
    assert_eq!(Store.put(4), 4);
    assert_eq!(Store.fetch(), 7);
    assert_eq!(Store.fetch_twice(), 14);
    assert_eq!(Store.id(5), 5);
    assert_eq!(double(2), 4);
    assert_eq!(c_abs(-3), 3);
    assert_eq!(overwrite("a"), 1);
    assert_eq!(mix(1), 6_364_136_223_846_793_005);
    assert_eq!(first_sorted(vec![3, 1, 2]), 1);
    c_noop();
    assert_eq!(max_of([1, 9, 4]), 9);
    assert_eq!(paths::both(), 11);
    assert_eq!(from_macro(), 8);
    let mut buf = Vec::new();
    wire::Frame(4).encode(&mut buf);
    assert_eq!(buf, [4]);
    assert_eq!(wire::Frame(5).tag(), 5);
    assert_eq!(wire::Encode::encode(&wire::Frame(1)), Vec::<u8>::new());
    assert_eq!(wire::decode(&[6]).map(|frame| frame.0), Some(6));
    assert_eq!(wire::header(), 3);
    drop(wire::send(wire::Frame(7)));
    assert_eq!(
        codec::Frame::decode(&codec::Frame(2).encode()),
        Some(codec::Frame(2))
    );
    assert_eq!(codec::encode_pair(&codec::Pair(1, 2)), [1, 2]);
    assert_eq!(codec::decode_pair(&[1, 2]).map(|pair| pair.1), Some(2));
    assert_eq!(codec::encode_byte(3), [3]);
    assert_eq!(
        codec::read_frame(&mut &codec::frame(&[1, 2])[..]).unwrap(),
        [1, 2]
    );
    assert_eq!(wire::encode_ruled(&wire::Frame(1)), [7, 0, 0, 0, 1]);
    assert_eq!(codec::decode_as::<u16>(&[3]), Some(3));
    let packet = codec::Packet(vec![4]).write();
    assert_eq!(codec::Packet::read(&packet[..]).unwrap().0, [4]);
    // No executor needed: the future is built, not run.
    drop(download());
}
