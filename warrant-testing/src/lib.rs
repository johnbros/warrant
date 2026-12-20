//! Round-trip and canonical-form checks for codecs, whose calls back
//! Warrant's codec claims (Milestone 4, M4b, provisional; `docs/DESIGN.md`,
//! *Milestone 4*).
//!
//! An encoder declares what its decoder promises with
//! `#[warrant(roundtrip(decode_frame), canonical(decode_frame))]`. Nothing
//! can prove either for every value, so both are *tested*: a test runs one
//! of the checks below over the two functions, and `warrant-lint` links the
//! call to the claim when the encode closure reaches the encoder and the
//! decode closure reaches the decoder (directly, as a function item passed
//! in, or through a local helper with no claims of its own). `cargo warrant
//! wire` records which tests do, in the encoder crate's wire file.
//!
//! The crate ships the properties; the project's own generator supplies the
//! values. Each check takes one value or one byte string and returns a
//! [`Result`], so it runs inside `proptest!`, a quickcheck property, an
//! arbitrary-driven fuzz target, or a loop over a hand-written list:
//!
//! ```
//! # fn encode_frame(frame: &u16, out: &mut Vec<u8>) { out.extend(frame.to_le_bytes()) }
//! # fn decode_frame(bytes: &[u8]) -> Option<u16> { Some(u16::from_le_bytes(bytes.try_into().ok()?)) }
//! let encode = |frame: &u16| {
//!     let mut out = Vec::new();
//!     encode_frame(frame, &mut out);
//!     out
//! };
//! for frame in [0, 1, 0x1234, u16::MAX] {
//!     warrant_testing::roundtrip(&frame, encode, decode_frame).unwrap();
//!     let bytes = encode(&frame);
//!     for bytes in warrant_testing::mutations(&bytes) {
//!         warrant_testing::canonical(&bytes, decode_frame, encode).unwrap();
//!     }
//! }
//! ```
//!
//! The closures adapt the project's signatures. A decoder that returns the
//! rest of its input states its trailing-bytes policy in the closure
//! (`|b| decode(b).filter(|(_, rest)| rest.is_empty()).map(|(v, _)| v)`),
//! which is where canonical form decides it.
//!
//! [`Failure`] implements [`std::error::Error`], so `?` turns it into a
//! failed case inside `proptest!`.

use std::fmt;

/// What a decoder returns, read as the decoded value or a refusal: an
/// [`Option`], or a [`Result`] whose error is [`fmt::Debug`].
pub trait Decoded<T> {
    /// The value, or why the decoder refused, as its error's `Debug`
    /// (`refused` for `None`).
    fn decoded(self) -> Result<T, String>;
}

impl<T> Decoded<T> for Option<T> {
    fn decoded(self) -> Result<T, String> {
        self.ok_or_else(|| "refused".to_owned())
    }
}

impl<T, E: fmt::Debug> Decoded<T> for Result<T, E> {
    fn decoded(self) -> Result<T, String> {
        self.map_err(|error| format!("{error:?}"))
    }
}

/// Why a check failed: what each step gave, so the message says what
/// differed. Values are shown with their `Debug`, bytes in hex.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Failure {
    /// Round trip: the decoder refused the bytes the encoder wrote.
    Refused {
        /// The value, as `Debug` shows it.
        value: String,
        /// What the encoder wrote for it.
        bytes: Vec<u8>,
        /// The decoder's error, as `Debug` shows it (`refused` for `None`).
        error: String,
    },
    /// Round trip: the decoded value is not the value encoded.
    Differs {
        /// The value encoded.
        value: String,
        /// What the encoder wrote for it.
        bytes: Vec<u8>,
        /// What the decoder read back.
        decoded: String,
    },
    /// Round trip: re-encoding the decoded value gives other bytes.
    Reencoded {
        /// The value encoded.
        value: String,
        /// What the encoder wrote for it.
        bytes: Vec<u8>,
        /// What the decoder read back.
        decoded: String,
        /// What the encoder wrote for that.
        again: Vec<u8>,
    },
    /// Canonical form: the decoder accepts bytes the encoder never writes,
    /// so one value has two encodings.
    NotCanonical {
        /// The bytes the decoder accepted.
        bytes: Vec<u8>,
        /// What it read from them.
        decoded: String,
        /// What the encoder writes for that value.
        again: Vec<u8>,
    },
}

impl fmt::Display for Failure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Failure::Refused {
                value,
                bytes,
                error,
            } => write!(
                f,
                "round trip: {value} encodes to {}, which the decoder refuses: {error}",
                Hex(bytes)
            ),
            Failure::Differs {
                value,
                bytes,
                decoded,
            } => write!(
                f,
                "round trip: {value} encodes to {}, which decodes to {decoded}",
                Hex(bytes)
            ),
            Failure::Reencoded {
                value,
                bytes,
                decoded,
                again,
            } => write!(
                f,
                "round trip: {value} encodes to {}, which decodes to {decoded}, which encodes \
                 to {} ({})",
                Hex(bytes),
                Hex(again),
                difference(bytes, again)
            ),
            Failure::NotCanonical {
                bytes,
                decoded,
                again,
            } => write!(
                f,
                "canonical form: the decoder accepts {}, as {decoded}, which encodes to {} ({}): \
                 two encodings of one value",
                Hex(bytes),
                Hex(again),
                difference(bytes, again)
            ),
        }
    }
}

impl std::error::Error for Failure {}

/// Bytes in hex, `[f0 01 00 00 00]`.
struct Hex<'a>(&'a [u8]);

impl fmt::Display for Hex<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[")?;
        for (index, byte) in self.0.iter().enumerate() {
            if index > 0 {
                f.write_str(" ")?;
            }
            write!(f, "{byte:02x}")?;
        }
        f.write_str("]")
    }
}

/// Where two byte strings that differ first differ.
fn difference(a: &[u8], b: &[u8]) -> String {
    match a.iter().zip(b).position(|(x, y)| x != y) {
        Some(at) => format!("first difference at byte {at}"),
        None => format!("{} bytes, then {}", a.len(), b.len()),
    }
}

/// Checks `decode(encode(value)) == value`: encodes `value`, decodes the
/// bytes, compares the decoded value with it, and re-encodes the decoded
/// value to compare the bytes.
///
/// Comparing bytes catches a decoder that drops or misreads a field whose
/// type compares loosely. A value not equal to itself (one holding a NaN) is
/// compared by its bytes alone, since `==` can't say whether it came back:
/// a field the encoder never writes goes unseen in such a value.
///
/// `encode` returns the bytes; `decode` returns an [`Option`] or a
/// [`Result`] ([`Decoded`]). Calling this in a test is evidence for a
/// `roundtrip(decoder)` claim on the encoder when the closures reach both
/// functions.
pub fn roundtrip<T, B, R>(
    value: &T,
    mut encode: impl FnMut(&T) -> B,
    mut decode: impl FnMut(&[u8]) -> R,
) -> Result<(), Failure>
where
    T: PartialEq + fmt::Debug,
    B: AsRef<[u8]>,
    R: Decoded<T>,
{
    let bytes = encode(value).as_ref().to_vec();
    let decoded = match decode(&bytes).decoded() {
        Ok(decoded) => decoded,
        Err(error) => {
            return Err(Failure::Refused {
                value: format!("{value:?}"),
                bytes,
                error,
            });
        }
    };
    // `value != value` holds for a NaN, and for nothing that compares
    // as an equivalence: then only the bytes can say.
    #[allow(clippy::eq_op)]
    let comparable = value == value;
    if comparable && decoded != *value {
        return Err(Failure::Differs {
            value: format!("{value:?}"),
            bytes,
            decoded: format!("{decoded:?}"),
        });
    }
    let again = encode(&decoded).as_ref().to_vec();
    if again != bytes {
        return Err(Failure::Reencoded {
            value: format!("{value:?}"),
            bytes,
            decoded: format!("{decoded:?}"),
            again,
        });
    }
    Ok(())
}

/// Checks `encode(decode(bytes)) == bytes` for one byte string: passes
/// when `decode` refuses `bytes`, or when re-encoding what it accepts gives
/// `bytes` back. It fails where the decoder accepts bytes the encoder never
/// writes: a bool byte other than 0 or 1, padding bits ignored, a tag
/// beyond the last variant, trailing bytes after a complete value.
///
/// The byte strings worth trying look like encodings: [`mutations`] of
/// the encodings of the project's values. Calling this in a test is
/// evidence for a `canonical(decoder)` claim on the encoder when the
/// closures reach both functions.
pub fn canonical<T, B, R>(
    bytes: &[u8],
    mut decode: impl FnMut(&[u8]) -> R,
    mut encode: impl FnMut(&T) -> B,
) -> Result<(), Failure>
where
    T: fmt::Debug,
    B: AsRef<[u8]>,
    R: Decoded<T>,
{
    let Ok(decoded) = decode(bytes).decoded() else {
        return Ok(());
    };
    let again = encode(&decoded).as_ref().to_vec();
    if again != bytes {
        return Err(Failure::NotCanonical {
            bytes: bytes.to_vec(),
            decoded: format!("{decoded:?}"),
            again,
        });
    }
    Ok(())
}

/// The byte strings to try [`canonical`] on, made from one encoding, in a
/// fixed order: each bit flipped (byte by byte from the first, each byte's
/// bits from the lowest), each truncation (from the longest, one byte
/// short, to the empty string), then `0x00` appended. For `n` bytes that is
/// `9n + 1` strings.
pub fn mutations(bytes: &[u8]) -> Mutations {
    Mutations {
        bytes: bytes.to_vec(),
        next: 0,
    }
}

/// The iterator [`mutations`] returns.
#[derive(Clone, Debug)]
pub struct Mutations {
    bytes: Vec<u8>,
    next: usize,
}

impl Mutations {
    fn total(&self) -> usize {
        self.bytes.len() * 9 + 1
    }
}

impl Iterator for Mutations {
    type Item = Vec<u8>;

    fn next(&mut self) -> Option<Vec<u8>> {
        let n = self.bytes.len();
        let index = self.next;
        if index >= self.total() {
            return None;
        }
        self.next += 1;
        Some(if index < 8 * n {
            let mut flipped = self.bytes.clone();
            flipped[index / 8] ^= 1 << (index % 8);
            flipped
        } else if index < 9 * n {
            self.bytes[..n - 1 - (index - 8 * n)].to_vec()
        } else {
            let mut longer = self.bytes.clone();
            longer.push(0);
            longer
        })
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        let left = self.total() - self.next;
        (left, Some(left))
    }
}

impl ExactSizeIterator for Mutations {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mutations_in_order() {
        let all: Vec<Vec<u8>> = mutations(&[0x00, 0xff]).collect();
        assert_eq!(all.len(), 19);
        assert_eq!(mutations(&[0x00, 0xff]).len(), 19);
        assert_eq!(all[0], [0x01, 0xff]);
        assert_eq!(all[7], [0x80, 0xff]);
        assert_eq!(all[8], [0x00, 0xfe]);
        assert_eq!(all[15], [0x00, 0x7f]);
        assert_eq!(all[16], [0x00]);
        assert_eq!(all[17], Vec::<u8>::new());
        assert_eq!(all[18], [0x00, 0xff, 0x00]);
        assert_eq!(mutations(&[]).collect::<Vec<_>>(), [vec![0u8]]);
    }

    #[test]
    fn messages_say_what_differed() {
        let failure = Failure::Reencoded {
            value: "Pair { a: 1, b: 2 }".to_owned(),
            bytes: vec![1, 2],
            decoded: "Pair { a: 1, b: 0 }".to_owned(),
            again: vec![1, 0],
        };
        assert_eq!(
            failure.to_string(),
            "round trip: Pair { a: 1, b: 2 } encodes to [01 02], which decodes to Pair { a: 1, b: \
             0 }, which encodes to [01 00] (first difference at byte 1)"
        );
        let failure = Failure::NotCanonical {
            bytes: vec![1, 0],
            decoded: "true".to_owned(),
            again: vec![1],
        };
        assert_eq!(
            failure.to_string(),
            "canonical form: the decoder accepts [01 00], as true, which encodes to [01] (2 \
             bytes, then 1): two encodings of one value"
        );
    }
}
