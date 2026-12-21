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
//!
//! [`golden`] (M4c) compares the encodings of chosen values with a
//! committed file of hex lines, and rewrites the file when they differ, for
//! review. A test that calls it with an encode closure reaching a root of
//! a wire group is evidence for that group's kept fingerprint: a change
//! kept under the same version (`cargo warrant wire --keep`) whose golden
//! file did not change in the same diff reads as coverage, not as a
//! weakened warrant. It covers only the values in the file.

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
/// differed. Values are shown with their `Debug`, bytes in hex; in a long
/// byte string, `Display` and `Debug` show its first and last bytes and
/// those around where the two strings first differ, each run after a gap
/// marked with its offset, then the length: `[00 01 .. @40 7f 80 ..] (64
/// bytes)`.
#[derive(Clone, PartialEq, Eq)]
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
    /// Golden bytes (M4c): the encodings are not what the committed file
    /// holds, or there is no file to compare them with. The file is
    /// rewritten with the encodings as they are now.
    Golden {
        /// The file, as given to [`golden`].
        path: String,
        /// How many values there are now.
        values: usize,
        /// Why the file was not compared line by line: it is missing, or
        /// is not a golden file (and why); `None` when it was.
        unread: Option<String>,
        /// Each index whose line differs, in order.
        differs: Vec<GoldenDifference>,
        /// Why the file could not be rewritten; `None` when it was.
        unwritten: Option<String>,
    },
}

/// One value whose golden line differs (M4c): `(index, the file's bytes,
/// the encoding now)`, `None` where the file has no line for it or there is
/// no such value now.
pub type GoldenDifference = (usize, Option<Vec<u8>>, Option<Vec<u8>>);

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
                Hex::new(bytes, None)
            ),
            Failure::Differs {
                value,
                bytes,
                decoded,
            } => write!(
                f,
                "round trip: {value} encodes to {}, which decodes to {decoded}",
                Hex::new(bytes, None)
            ),
            Failure::Reencoded {
                value,
                bytes,
                decoded,
                again,
            } => {
                let at = first_difference(bytes, again);
                write!(
                    f,
                    "round trip: {value} encodes to {}, which decodes to {decoded}, which \
                     encodes to {} ({})",
                    Hex::new(bytes, at),
                    Hex::new(again, at),
                    difference(bytes, again)
                )
            }
            Failure::NotCanonical {
                bytes,
                decoded,
                again,
            } => {
                let at = first_difference(bytes, again);
                write!(
                    f,
                    "canonical form: the decoder accepts {}, as {decoded}, which encodes to {} \
                     ({}): two encodings of one value",
                    Hex::new(bytes, at),
                    Hex::new(again, at),
                    difference(bytes, again)
                )
            }
            Failure::Golden {
                path,
                values,
                unread,
                differs,
                unwritten,
            } => {
                match unread {
                    Some(why) => write!(f, "golden bytes: `{path}` {why}")?,
                    None => {
                        write!(
                            f,
                            "golden bytes: {} of {} differ from `{path}`: ",
                            differs.len(),
                            plural(*values, "value", "values")
                        )?;
                        for (index, (at, was, now)) in
                            differs.iter().take(SHOWN_DIFFERS).enumerate()
                        {
                            if index > 0 {
                                f.write_str("; ")?;
                            }
                            write_difference(f, *at, was.as_deref(), now.as_deref())?;
                        }
                        if differs.len() > SHOWN_DIFFERS {
                            write!(f, "; and {} more", differs.len() - SHOWN_DIFFERS)?;
                        }
                    }
                }
                let encodings = plural(*values, "encoding", "encodings");
                match unwritten {
                    None if unread.as_deref() == Some(MISSING) => write!(
                        f,
                        "; it is written with the {encodings} as they are now: review them, and \
                         commit it"
                    ),
                    None => write!(
                        f,
                        "; it is rewritten with the {encodings} as they are now: review the \
                         change, and commit it if the bytes are meant to change"
                    ),
                    Some(error) => write!(f, "; it could not be written: {error}"),
                }
            }
        }
    }
}

/// How many of a golden file's differing values a [`Failure::Golden`]
/// shows.
const SHOWN_DIFFERS: usize = 8;

/// One golden value that differs: ``value 2 encodes to [f1 00], and the
/// file holds [f0 00]``, or that only one side has.
fn write_difference(
    f: &mut fmt::Formatter<'_>,
    index: usize,
    was: Option<&[u8]>,
    now: Option<&[u8]>,
) -> fmt::Result {
    match (was, now) {
        (Some(was), Some(now)) => {
            let at = first_difference(was, now);
            write!(
                f,
                "value {index} encodes to {}, and the file holds {} ({})",
                Hex::new(now, at),
                Hex::new(was, at),
                difference(now, was)
            )
        }
        (None, Some(now)) => write!(
            f,
            "value {index} encodes to {}, and the file has no line for it",
            Hex::new(now, None)
        ),
        (Some(was), None) => write!(
            f,
            "the file holds {} for value {index}, and there is no such value",
            Hex::new(was, None)
        ),
        (None, None) => Ok(()),
    }
}

fn plural(count: usize, one: &str, many: &str) -> String {
    format!("{count} {}", if count == 1 { one } else { many })
}

/// As `Display`, field by field: the bytes in hex, abbreviated as there.
impl fmt::Debug for Failure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Failure::Refused {
                value,
                bytes,
                error,
            } => f
                .debug_struct("Refused")
                .field("value", value)
                .field("bytes", &Hex::new(bytes, None))
                .field("error", error)
                .finish(),
            Failure::Differs {
                value,
                bytes,
                decoded,
            } => f
                .debug_struct("Differs")
                .field("value", value)
                .field("bytes", &Hex::new(bytes, None))
                .field("decoded", decoded)
                .finish(),
            Failure::Reencoded {
                value,
                bytes,
                decoded,
                again,
            } => {
                let at = first_difference(bytes, again);
                f.debug_struct("Reencoded")
                    .field("value", value)
                    .field("bytes", &Hex::new(bytes, at))
                    .field("decoded", decoded)
                    .field("again", &Hex::new(again, at))
                    .finish()
            }
            Failure::NotCanonical {
                bytes,
                decoded,
                again,
            } => {
                let at = first_difference(bytes, again);
                f.debug_struct("NotCanonical")
                    .field("bytes", &Hex::new(bytes, at))
                    .field("decoded", decoded)
                    .field("again", &Hex::new(again, at))
                    .finish()
            }
            // Its `Display` already says each value's bytes in hex.
            Failure::Golden { .. } => write!(f, "Golden({:?})", self.to_string()),
        }
    }
}

impl std::error::Error for Failure {}

/// A byte string at most this long is shown whole.
const SHOWN_WHOLE: usize = 32;

/// How many bytes are shown at each end of a longer one, and on each side
/// of where two strings first differ.
const SHOWN_RUN: usize = 8;

/// Bytes in hex, `[f0 01 00 00 00]`; a long string abbreviated to its
/// first and last bytes and those around `at`, where it first differs from
/// the string it is compared with.
struct Hex<'a> {
    bytes: &'a [u8],
    at: Option<usize>,
}

impl<'a> Hex<'a> {
    fn new(bytes: &'a [u8], at: Option<usize>) -> Self {
        Hex { bytes, at }
    }

    /// The runs shown, as index ranges in order, apart from one another.
    fn runs(&self) -> Vec<std::ops::Range<usize>> {
        let len = self.bytes.len();
        if len <= SHOWN_WHOLE {
            return std::iter::once(0..len).collect();
        }
        let mut wanted = vec![0..SHOWN_RUN, len - SHOWN_RUN..len];
        if let Some(at) = self.at.filter(|&at| at < len) {
            wanted.push(at.saturating_sub(SHOWN_RUN)..(at + SHOWN_RUN).min(len));
        }
        wanted.sort_by_key(|run| run.start);
        let mut runs: Vec<std::ops::Range<usize>> = Vec::new();
        for run in wanted {
            match runs.last_mut() {
                Some(last) if run.start <= last.end => last.end = last.end.max(run.end),
                _ => runs.push(run),
            }
        }
        runs
    }
}

impl fmt::Display for Hex<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[")?;
        for (index, run) in self.runs().into_iter().enumerate() {
            if index > 0 {
                write!(f, " .. @{}", run.start)?;
            }
            for (offset, byte) in self.bytes[run.clone()].iter().enumerate() {
                if index > 0 || offset > 0 {
                    f.write_str(" ")?;
                }
                write!(f, "{byte:02x}")?;
            }
        }
        f.write_str("]")?;
        if self.bytes.len() > SHOWN_WHOLE {
            write!(f, " ({} bytes)", self.bytes.len())?;
        }
        Ok(())
    }
}

impl fmt::Debug for Hex<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

/// The first index at which two byte strings differ, or the shorter's
/// length when one is a prefix of the other; `None` for equal strings.
fn first_difference(a: &[u8], b: &[u8]) -> Option<usize> {
    match a.iter().zip(b).position(|(x, y)| x != y) {
        Some(at) => Some(at),
        None if a.len() != b.len() => Some(a.len().min(b.len())),
        None => None,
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

/// The first line of a golden file. `warrant-core`'s reader of the file
/// (`warrant_core::golden`) expects the same.
pub const GOLDEN_HEADER: &str = "# warrant golden v1: one line per value, `<index> <hex>`. \
    Written by warrant-testing; review a change before committing it.";

/// What a golden file writes for an encoding with no bytes.
const EMPTY: &str = "-";

/// Why a golden file was not compared, when there is none.
const MISSING: &str = "does not exist";

/// Compares the encodings of `values` with the committed file at `path`,
/// one line per value, `<index> <hex>` after a header line, and rewrites
/// the file when they differ or there is none, so the difference can be
/// reviewed with `git diff` and committed. Fails then, saying which values
/// differ, their bytes in hex (a long one abbreviated as [`Failure`]
/// abbreviates bytes). An encoding with no bytes is written `-`.
///
/// `path` is relative to the package's directory: `CARGO_MANIFEST_DIR` as
/// cargo sets it when it runs a test, else the current directory, which is
/// the package's under `cargo test` too. `encode` takes each value as
/// `values` yields it and returns the bytes:
///
/// ```no_run
/// # fn encode_frame(frame: &u16, out: &mut Vec<u8>) { out.extend(frame.to_le_bytes()) }
/// let frames = [0u16, 1, 0x1234];
/// warrant_testing::golden("golden/frames.hex", &frames, |frame| {
///     let mut out = Vec::new();
///     encode_frame(frame, &mut out);
///     out
/// })
/// .unwrap();
/// ```
///
/// Calling this in a test is evidence for the wire group (a
/// `wire(version = ...)` claim) of each root its encode argument reaches,
/// when `path` is a string literal: `cargo warrant wire` records the file
/// and its count of values under the group, and `cargo warrant diff`
/// counts a fingerprint kept under the same version as covered when the
/// file did not change. It covers only the values in the file: a change to
/// a variant none of them use passes.
pub fn golden<V, B>(
    path: &str,
    values: impl IntoIterator<Item = V>,
    mut encode: impl FnMut(V) -> B,
) -> Result<(), Failure>
where
    B: AsRef<[u8]>,
{
    let encodings: Vec<Vec<u8>> = values
        .into_iter()
        .map(|value| encode(value).as_ref().to_vec())
        .collect();
    let file = match std::env::var_os("CARGO_MANIFEST_DIR") {
        Some(dir) => std::path::Path::new(&dir).join(path),
        None => std::path::PathBuf::from(path),
    };
    let (unread, differs) = match std::fs::read_to_string(&file) {
        Ok(text) => match read_golden(&text) {
            Ok(was) => {
                let differs = golden_differences(&was, &encodings);
                if differs.is_empty() {
                    return Ok(());
                }
                (None, differs)
            }
            Err(why) => (Some(format!("is not a golden file: {why}")), Vec::new()),
        },
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            (Some(MISSING.to_owned()), Vec::new())
        }
        Err(error) => (Some(format!("can't be read: {error}")), Vec::new()),
    };
    let text = render_golden(&encodings);
    let written = file
        .parent()
        .map_or(Ok(()), std::fs::create_dir_all)
        .and_then(|()| std::fs::write(&file, text));
    Err(Failure::Golden {
        path: path.to_owned(),
        values: encodings.len(),
        unread,
        differs,
        unwritten: written.err().map(|error| error.to_string()),
    })
}

/// A golden file's text for `encodings`.
fn render_golden(encodings: &[Vec<u8>]) -> String {
    let mut text = format!("{GOLDEN_HEADER}\n");
    for (index, bytes) in encodings.iter().enumerate() {
        text.push_str(&index.to_string());
        text.push(' ');
        if bytes.is_empty() {
            text.push_str(EMPTY);
        }
        for byte in bytes {
            text.push_str(&format!("{byte:02x}"));
        }
        text.push('\n');
    }
    text
}

/// The encodings a golden file holds, in order, or why it is not one: a
/// header other than [`GOLDEN_HEADER`], or a line that is not the next
/// index and its bytes in hex.
fn read_golden(text: &str) -> Result<Vec<Vec<u8>>, String> {
    let mut lines = text.lines();
    if lines.next() != Some(GOLDEN_HEADER) {
        return Err("its first line is not the header".to_owned());
    }
    let mut encodings = Vec::new();
    for (index, line) in lines.enumerate() {
        let bad = || format!("line {} is not `{index} <hex>`", index + 2);
        let (at, hex) = line.split_once(' ').ok_or_else(bad)?;
        if at != index.to_string() {
            return Err(bad());
        }
        if hex == EMPTY {
            encodings.push(Vec::new());
            continue;
        }
        if hex.is_empty() || hex.len() % 2 != 0 {
            return Err(bad());
        }
        let bytes: Option<Vec<u8>> = (0..hex.len())
            .step_by(2)
            .map(|at| {
                let pair = hex.get(at..at + 2)?;
                pair.bytes()
                    .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
                    .then(|| u8::from_str_radix(pair, 16).ok())?
            })
            .collect();
        encodings.push(bytes.ok_or_else(bad)?);
    }
    Ok(encodings)
}

/// Each index at which `was` and `now` differ, with each side's bytes.
fn golden_differences(was: &[Vec<u8>], now: &[Vec<u8>]) -> Vec<GoldenDifference> {
    (0..was.len().max(now.len()))
        .filter_map(|index| {
            let (old, new) = (was.get(index), now.get(index));
            (old != new).then(|| (index, old.cloned(), new.cloned()))
        })
        .collect()
}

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
        assert_eq!(
            format!("{failure:?}"),
            "NotCanonical { bytes: [01 00], decoded: \"true\", again: [01] }"
        );
    }

    #[test]
    fn long_bytes_are_abbreviated() {
        let bytes: Vec<u8> = (0..=255).collect();
        let mut again = bytes.clone();
        again[100] = 0;
        let failure = Failure::Reencoded {
            value: "Page".to_owned(),
            bytes: bytes.clone(),
            decoded: "Page".to_owned(),
            again,
        };
        let shown = "[00 01 02 03 04 05 06 07 .. @92 5c 5d 5e 5f 60 61 62 63 64 65 66 67 68 69 6a \
                     6b .. @248 f8 f9 fa fb fc fd fe ff] (256 bytes)";
        let again = "[00 01 02 03 04 05 06 07 .. @92 5c 5d 5e 5f 60 61 62 63 00 65 66 67 68 69 6a \
                     6b .. @248 f8 f9 fa fb fc fd fe ff] (256 bytes)";
        assert_eq!(
            failure.to_string(),
            format!(
                "round trip: Page encodes to {shown}, which decodes to Page, which encodes to \
                 {again} (first difference at byte 100)"
            )
        );
        assert_eq!(
            format!("{failure:?}"),
            format!(
                "Reencoded {{ value: \"Page\", bytes: {shown}, decoded: \"Page\", again: \
                 {again} }}"
            )
        );
        // One a prefix of the other: the run is where the shorter ends;
        // with no other string, the ends alone.
        assert_eq!(
            Hex::new(&bytes[..40], first_difference(&bytes[..40], &bytes[..36])).to_string(),
            "[00 01 02 03 04 05 06 07 .. @28 1c 1d 1e 1f 20 21 22 23 24 25 26 27] (40 bytes)"
        );
        assert_eq!(
            Hex::new(&bytes[..33], None).to_string(),
            "[00 01 02 03 04 05 06 07 .. @25 19 1a 1b 1c 1d 1e 1f 20] (33 bytes)"
        );
        assert_eq!(
            Hex::new(&bytes[..32], None).to_string().len(),
            2 + 32 * 3 - 1
        );
    }
}
