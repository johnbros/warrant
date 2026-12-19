//! `[warrant_lint] pointer_widths` in `dylint.toml` (#72): the pointer
//! widths, in bits, of the machines a project replays its `deterministic`
//! code on, read the same way by the lint and by `cargo warrant diff`.
//!
//! ```toml
//! [warrant_lint]
//! pointer_widths = [32, 64]   # a wasm32 client and a 64-bit server
//! ```
//!
//! Unset, `deterministic` covers machines of the width of the target being
//! checked, as before #72. With more than one width listed, an `as` cast
//! that gives a value that exists at every width listed a different result
//! at two of them is not `deterministic` ([`PointerWidths::cast`]): `usize`
//! and `isize` are as wide as a pointer, so `hash as usize` keeps the low
//! 32 bits of a `u64` on a 32-bit target and all 64 on a 64-bit one. One
//! width listed checks no cast: every machine has the same `usize`.
//!
//! Other values that depend on the width are not checked: `usize::MAX`,
//! `size_of`, and `usize` arithmetic that overflows on one width and not
//! on another.

use std::collections::BTreeSet;
use std::fmt;

/// The widths a pointer can have, in bits.
pub const WIDTHS: [u32; 3] = [16, 32, 64];

/// What [`PointerWidths::parse`] reports for a value that is not a list:
/// completes "`warrant_lint.pointer_widths` ...".
pub const MUST: &str = "must be a list of the pointer widths, in bits, of the machines the \
     project's `deterministic` code must give the same results on, from 16, 32 and 64";

/// What `pointer_widths` says: the widths listed, and how they were
/// written. Two values are equal when they list the same widths, in any
/// order.
#[derive(Clone, Debug)]
pub struct PointerWidths {
    widths: BTreeSet<u32>,
    written: String,
}

impl PartialEq for PointerWidths {
    fn eq(&self, other: &Self) -> bool {
        self.widths == other.widths
    }
}

impl Eq for PointerWidths {}

/// A value of `pointer_widths` as `dylint.toml` gives it, for
/// [`PointerWidths::parse`] (this crate reads no TOML itself).
#[derive(Clone, Copy, Debug)]
pub enum Value<'a> {
    /// An array: each item's value if it is an integer, otherwise its TOML
    /// type's name.
    List(&'a [Result<i64, &'a str>]),
    /// Anything else, by its TOML type's name.
    Other(&'a str),
}

impl PointerWidths {
    /// A list of widths, written as given. Each must be one of [`WIDTHS`].
    pub fn list(widths: &[u32]) -> PointerWidths {
        let names: Vec<String> = widths.iter().map(u32::to_string).collect();
        PointerWidths {
            widths: widths.iter().copied().collect(),
            written: format!("[{}]", names.join(", ")),
        }
    }

    /// Reads a value of `pointer_widths`. On a value the lint rejects, says
    /// what is wrong, completing "`warrant_lint.pointer_widths` ...": not a
    /// list, an empty list, an item that is not an integer or not a pointer
    /// width, or a width listed twice.
    pub fn parse(value: Value<'_>) -> Result<PointerWidths, String> {
        let Value::List(items) = value else {
            return Err(MUST.to_owned());
        };
        if items.is_empty() {
            return Err(
                "lists no width; list the pointer widths of the machines that must \
                        agree, or leave it unset for the width of the target being checked"
                    .to_owned(),
            );
        }
        let mut widths = Vec::new();
        for item in items {
            let width = match item {
                Ok(width) => u32::try_from(*width)
                    .ok()
                    .filter(|width| WIDTHS.contains(width))
                    .ok_or_else(|| {
                        format!("lists `{width}`, which is not a pointer width: 16, 32 or 64")
                    })?,
                Err(ty) => {
                    return Err(format!(
                        "must list widths as integers, from 16, 32 and 64; found {} {ty} in the \
                         list",
                        article(ty)
                    ));
                }
            };
            if widths.contains(&width) {
                return Err(format!("lists `{width}` more than once"));
            }
            widths.push(width);
        }
        Ok(PointerWidths::list(&widths))
    }

    /// The widths listed, narrowest first.
    pub fn widths(&self) -> impl Iterator<Item = u32> + '_ {
        self.widths.iter().copied()
    }

    /// Whether it lists `width`.
    pub fn lists(&self, width: u32) -> bool {
        self.widths.contains(&width)
    }

    /// Whether casts are checked: more than one width is listed.
    pub fn checks_casts(&self) -> bool {
        self.widths.len() > 1
    }

    /// The value as `dylint.toml` wrote it: `[32, 64]`.
    pub fn written(&self) -> &str {
        &self.written
    }

    /// The widths, as a phrase: "32- and 64-bit", "16-, 32- and 64-bit".
    pub fn phrase(&self) -> String {
        width_phrase(&self.widths.iter().copied().collect::<Vec<_>>())
    }

    fn narrowest(&self) -> u32 {
        self.widths.first().copied().unwrap_or(64)
    }

    fn widest(&self) -> u32 {
        self.widths.last().copied().unwrap_or(64)
    }

    /// How an `as` cast from `from` to `to` differs between the widths
    /// listed, if it can: `None` if fewer than two are listed, or if every
    /// value of `from` that exists at every width listed gives the same
    /// result at each. The cases that differ, each with such a value:
    ///
    /// - To `usize` or `isize` from a fixed-width integer that does not
    ///   fit it at the narrowest width (wider, or of the other sign), or
    ///   from a float: `1 << 32` as a `u64`, `-1` as an `i32`, or `1e10` as
    ///   an `f64` to `usize`, `u32::MAX` to `isize`, with 32 listed.
    /// - Between `usize` and `isize`, or from an address to `isize`:
    ///   `3_000_000_000` as a `usize` is negative as an `isize` at 32 bits
    ///   and positive at 64, and `-1` as an `isize` is `u32::MAX` or
    ///   `u64::MAX` as a `usize`.
    ///
    /// An `as` cast between integer types is defined on the value alone:
    /// the result is the value modulo 2^N for a target N bits wide, read in
    /// two's complement, a signed source sign-extended. So a cast from
    /// `usize`, `isize` or an address to a fixed-width type (`len as u32`,
    /// `offset as i16`, `len as u64`) gives the same result at every width
    /// for the same value, and is not reported (#80): two machines can only
    /// disagree if the `usize` itself does, which started upstream, at a
    /// cast into `usize` (reported there) or in what is not checked
    /// (`usize::MAX`, `size_of`, overflow that depends on the width). An
    /// address is taken as the `usize` of its value: whether two machines
    /// have the same address at all is not a question of width. Nor is a
    /// cast between fixed-width types reported.
    pub fn cast(&self, from: Source, to: Int) -> Option<Differs> {
        // To a fixed-width type: by value, the same at every width.
        if !self.checks_casts() || to.bits.is_some() {
            return None;
        }
        let (narrow, wide) = (self.narrowest(), self.widest());
        let source = from.name();
        let differs = |how: String| Some(Differs { narrow, wide, how });
        let (bits, signed) = match from {
            // Between `usize` and `isize`, or an address to either.
            Source::Address | Source::Int(Int { bits: None, .. }) => {
                let from_signed = matches!(from, Source::Int(Int { signed: true, .. }));
                return match (from_signed, to.signed) {
                    (false, true) => differs(format!(
                        "reads {source} above `i{narrow}::MAX` as negative on a {narrow}-bit \
                         target and only one above `i{wide}::MAX` on a {wide}-bit one"
                    )),
                    (true, false) => differs(format!(
                        "turns `-1` into `u{narrow}::MAX` on a {narrow}-bit target and \
                         `u{wide}::MAX` on a {wide}-bit one"
                    )),
                    _ => None,
                };
            }
            Source::Bool => return None,
            Source::Float(_) => {
                return differs(if to.signed {
                    format!(
                        "saturates {source} at `i{narrow}::MIN` and `i{narrow}::MAX` on a \
                         {narrow}-bit target and at `i{wide}::MIN` and `i{wide}::MAX` on a \
                         {wide}-bit one"
                    )
                } else {
                    format!(
                        "saturates {source} at `u{narrow}::MAX` on a {narrow}-bit target and \
                         at `u{wide}::MAX` on a {wide}-bit one"
                    )
                });
            }
            // A `char` holds at most 21 bits.
            Source::Char => (21, false),
            Source::Int(Int {
                bits: Some(bits),
                signed,
            }) => (bits, signed),
        };
        // To `usize` or `isize` from a fixed-width type.
        if bits > narrow {
            // Truncated at the narrowest width.
            let at_wide = if bits > wide {
                format!("the low {wide}")
            } else if signed && !to.signed && bits < wide {
                format!("sign-extends it to {wide} bits")
            } else {
                format!("all {bits}")
            };
            return differs(format!(
                "keeps the low {narrow} bits of {source} on a {narrow}-bit target and \
                 {at_wide} on a {wide}-bit one"
            ));
        }
        match (signed, to.signed) {
            // A negative value becomes a large one, as large as the width
            // allows.
            (true, false) => differs(format!(
                "turns `-1` from {source} into `u{narrow}::MAX` on a {narrow}-bit target and \
                 `u{wide}::MAX` on a {wide}-bit one"
            )),
            // As wide as `isize` at the narrowest width: its top half reads
            // as negative there only.
            (false, true) if bits == narrow => differs(format!(
                "reads {source} above `i{narrow}::MAX` as negative on a {narrow}-bit target and \
                 keeps its value on a {wide}-bit one"
            )),
            _ => None,
        }
    }

    /// Whether every value of `from` is kept, unchanged, by a cast to `to`
    /// at every width listed: `u32` or `usize` to `u64`, `u16` to `usize`,
    /// `bool` to anything. A float or an address is not a value of an
    /// integer type, and is never kept.
    pub fn keeps_every_value(&self, from: Source, to: Int) -> bool {
        self.widths.iter().all(|&width| {
            let (bits, signed) = match from {
                Source::Bool => return true,
                Source::Char => (21, false),
                Source::Int(int) => (int.bits.unwrap_or(width), int.signed),
                Source::Float(_) | Source::Address => return false,
            };
            let to_bits = to.bits.unwrap_or(width);
            match (signed, to.signed) {
                (false, false) | (true, true) => to_bits >= bits,
                (false, true) => to_bits > bits,
                (true, false) => false,
            }
        })
    }

    /// Whether a constant `value` (negative if `negative`, by its
    /// magnitude), cast to `to`, gives the same result at every width
    /// listed: it fits `to` at each.
    pub fn fits(&self, negative: bool, magnitude: u128, to: Int) -> bool {
        self.widths.iter().all(|&width| {
            let bits = to.bits.unwrap_or(width).min(128);
            let fits_below = |exponent: u32| exponent >= 128 || magnitude < (1_u128 << exponent);
            match (to.signed, negative) {
                (false, true) => magnitude == 0,
                (false, false) => fits_below(bits),
                (true, false) => fits_below(bits - 1),
                (true, true) => bits >= 128 || magnitude <= (1_u128 << (bits - 1)),
            }
        })
    }
}

impl fmt::Display for PointerWidths {
    /// The value as written.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.written)
    }
}

/// An integer type: `bits` wide, or as wide as a pointer (`usize`,
/// `isize`) if `None`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Int {
    /// Its width in bits, `None` for `usize` and `isize`.
    pub bits: Option<u32>,
    /// Whether it is signed.
    pub signed: bool,
}

impl Int {
    /// Its name in Rust: `u64`, `isize`.
    pub fn name(self) -> String {
        let sign = if self.signed { 'i' } else { 'u' };
        match self.bits {
            Some(bits) => format!("{sign}{bits}"),
            None => format!("{sign}size"),
        }
    }
}

/// What an `as` cast to an integer type casts from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Source {
    /// An integer.
    Int(Int),
    /// A `char`.
    Char,
    /// A `bool`.
    Bool,
    /// A float of this many bits.
    Float(u32),
    /// A pointer or a function: its address, as wide as a pointer.
    Address,
}

impl Source {
    /// How a diagnostic names a value of it: "a `u64`", "an address".
    pub fn name(self) -> String {
        let ty = match self {
            Source::Int(int) => int.name(),
            Source::Char => "char".to_owned(),
            Source::Bool => "bool".to_owned(),
            Source::Float(bits) => format!("f{bits}"),
            Source::Address => return "an address".to_owned(),
        };
        // Read aloud: "an i32", "an f64", "a u64".
        let article = if ty.starts_with(['i', 'f']) {
            "an"
        } else {
            "a"
        };
        format!("{article} `{ty}`")
    }
}

/// How a cast differs between two of the widths listed: what it does at
/// the narrowest and the widest.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Differs {
    /// The narrowest width listed.
    pub narrow: u32,
    /// The widest width listed.
    pub wide: u32,
    /// What it does, completing "`x as usize` ...": "keeps the low 32 bits
    /// of a `u64` on a 32-bit target and all 64 on a 64-bit one".
    pub how: String,
}

/// Widths as a phrase: "64-bit", "32- and 64-bit", "16-, 32- and 64-bit".
pub fn width_phrase(widths: &[u32]) -> String {
    match widths {
        [] => String::new(),
        [one] => format!("{one}-bit"),
        [rest @ .., last] => {
            let rest: Vec<String> = rest.iter().map(|width| format!("{width}-")).collect();
            format!("{} and {last}-bit", rest.join(", "))
        }
    }
}

/// "a" or "an", for a TOML type's name.
fn article(word: &str) -> &'static str {
    if word.starts_with(['a', 'e', 'i', 'o', 'u']) {
        "an"
    } else {
        "a"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn widths(list: &[u32]) -> PointerWidths {
        PointerWidths::list(list)
    }

    const fn int(bits: u32, signed: bool) -> Int {
        Int {
            bits: Some(bits),
            signed,
        }
    }

    const USIZE: Int = Int {
        bits: None,
        signed: false,
    };
    const ISIZE: Int = Int {
        bits: None,
        signed: true,
    };

    fn how(list: &[u32], from: Source, to: Int) -> Option<String> {
        widths(list).cast(from, to).map(|differs| differs.how)
    }

    #[test]
    fn parses_a_list_of_widths() {
        let parse = |items: &[Result<i64, &str>]| PointerWidths::parse(Value::List(items));
        let listed = parse(&[Ok(64), Ok(32)]).unwrap();
        assert_eq!(listed.written(), "[64, 32]");
        assert_eq!(listed.widths().collect::<Vec<_>>(), [32, 64]);
        assert_eq!(listed, widths(&[32, 64]));
        assert!(listed.checks_casts());
        assert_eq!(listed.phrase(), "32- and 64-bit");
        assert!(!parse(&[Ok(64)]).unwrap().checks_casts());
        assert_eq!(widths(&[16, 32, 64]).phrase(), "16-, 32- and 64-bit");

        assert_eq!(
            PointerWidths::parse(Value::Other("integer")).unwrap_err(),
            MUST
        );
        assert_eq!(
            parse(&[]).unwrap_err(),
            "lists no width; list the pointer widths of the machines that must agree, or leave \
             it unset for the width of the target being checked"
        );
        assert_eq!(
            parse(&[Ok(32), Ok(128)]).unwrap_err(),
            "lists `128`, which is not a pointer width: 16, 32 or 64"
        );
        assert_eq!(
            parse(&[Ok(-32)]).unwrap_err(),
            "lists `-32`, which is not a pointer width: 16, 32 or 64"
        );
        assert_eq!(
            parse(&[Ok(32), Ok(64), Ok(32)]).unwrap_err(),
            "lists `32` more than once"
        );
        assert_eq!(
            parse(&[Err("string")]).unwrap_err(),
            "must list widths as integers, from 16, 32 and 64; found a string in the list"
        );
    }

    #[test]
    fn casts_to_usize_and_isize() {
        let w = [32, 64];
        assert_eq!(
            how(&w, Source::Int(int(64, false)), USIZE).unwrap(),
            "keeps the low 32 bits of a `u64` on a 32-bit target and all 64 on a 64-bit one"
        );
        assert_eq!(
            how(&w, Source::Int(int(128, false)), USIZE).unwrap(),
            "keeps the low 32 bits of a `u128` on a 32-bit target and the low 64 on a 64-bit one"
        );
        assert_eq!(
            how(&[16, 64], Source::Int(int(32, true)), USIZE).unwrap(),
            "keeps the low 16 bits of an `i32` on a 16-bit target and sign-extends it to 64 \
             bits on a 64-bit one"
        );
        assert_eq!(
            how(&w, Source::Int(int(32, true)), USIZE).unwrap(),
            "turns `-1` from an `i32` into `u32::MAX` on a 32-bit target and `u64::MAX` on a \
             64-bit one"
        );
        assert_eq!(
            how(&w, Source::Int(int(32, false)), ISIZE).unwrap(),
            "reads a `u32` above `i32::MAX` as negative on a 32-bit target and keeps its value \
             on a 64-bit one"
        );
        assert_eq!(
            how(&w, Source::Float(64), USIZE).unwrap(),
            "saturates an `f64` at `u32::MAX` on a 32-bit target and at `u64::MAX` on a 64-bit \
             one"
        );
        assert!(how(&[16, 32], Source::Char, USIZE).is_some());
        // Lossless at every width listed.
        for from in [int(32, false), int(16, true), int(8, false)] {
            assert_eq!(how(&w, Source::Int(from), USIZE.max_signed(from)), None);
        }
        assert_eq!(how(&w, Source::Int(int(32, true)), ISIZE), None);
        assert_eq!(how(&w, Source::Int(int(16, false)), ISIZE), None);
        assert_eq!(how(&w, Source::Char, USIZE), None);
        assert_eq!(how(&w, Source::Bool, ISIZE), None);
        // One width, or none: nothing differs.
        assert_eq!(how(&[32], Source::Int(int(64, false)), USIZE), None);
    }

    impl Int {
        /// `usize`, or `isize` for a signed source, for the lossless cases.
        fn max_signed(self, from: Int) -> Int {
            Int {
                signed: from.signed,
                ..self
            }
        }
    }

    #[test]
    fn casts_from_usize_isize_and_addresses() {
        let w = [32, 64];
        // To a fixed-width type, narrower or not: by value, the same at
        // every width for a value that exists at each (#80).
        for list in [&[32, 64][..], &[16, 64], &[16, 32, 64]] {
            for from in [Source::Int(USIZE), Source::Int(ISIZE), Source::Address] {
                for to in [
                    int(8, false),
                    int(16, true),
                    int(32, false),
                    int(32, true),
                    int(64, false),
                    int(64, true),
                    int(128, false),
                ] {
                    assert_eq!(how(list, from, to), None, "{from:?} as {}", to.name());
                }
            }
        }
        assert_eq!(how(&w, Source::Address, USIZE), None);
        assert_eq!(how(&w, Source::Int(ISIZE), ISIZE), None);

        assert_eq!(
            how(&w, Source::Int(USIZE), ISIZE).unwrap(),
            "reads a `usize` above `i32::MAX` as negative on a 32-bit target and only one above \
             `i64::MAX` on a 64-bit one"
        );
        assert_eq!(
            how(&w, Source::Int(ISIZE), USIZE).unwrap(),
            "turns `-1` into `u32::MAX` on a 32-bit target and `u64::MAX` on a 64-bit one"
        );
        assert_eq!(
            how(&w, Source::Address, ISIZE).unwrap(),
            "reads an address above `i32::MAX` as negative on a 32-bit target and only one \
             above `i64::MAX` on a 64-bit one"
        );
        assert_eq!(how(&w, Source::Int(USIZE), USIZE), None);
        // Between fixed-width types.
        assert_eq!(how(&w, Source::Int(int(64, false)), int(32, false)), None);
    }

    /// The rule against a model of `as` between integer types, which is
    /// defined on the value alone (#80): a cast is reported exactly when
    /// some value of its source type that exists at every width listed
    /// gives different results at two of them. An address is the `usize`
    /// of its value; a float saturates, and is left to the tests above.
    #[test]
    fn reported_exactly_when_a_shared_value_casts_differently() {
        // A value as its 128-bit two's complement pattern, read by a
        // source type `bits` wide that is `signed` or not: whether it
        // exists in that type.
        fn exists(value: u128, bits: u32, signed: bool) -> bool {
            match (signed, bits) {
                (_, 128) => true,
                (false, _) => value < 1 << bits,
                (true, _) => {
                    let value = value as i128;
                    (-(1 << (bits - 1))..1 << (bits - 1)).contains(&value)
                }
            }
        }
        // `as` to a type `bits` wide: the low bits, extended by its sign.
        fn cast(value: u128, bits: u32, signed: bool) -> u128 {
            if bits == 128 {
                return value;
            }
            let low = value & ((1 << bits) - 1);
            if signed && low >> (bits - 1) == 1 {
                low | !((1 << bits) - 1)
            } else {
                low
            }
        }
        let mut samples = vec![0_u128];
        for k in 0..128 {
            let power = 1_u128 << k;
            for value in [power, power - 1, power + 1] {
                samples.extend([value, value.wrapping_neg()]);
            }
        }
        samples.push(u128::MAX);
        let mut types = vec![USIZE, ISIZE];
        for bits in [8, 16, 32, 64, 128] {
            types.extend([int(bits, false), int(bits, true)]);
        }
        let mut sources: Vec<Source> = types.iter().map(|&ty| Source::Int(ty)).collect();
        sources.extend([Source::Char, Source::Bool, Source::Address]);
        for list in [&[16, 32][..], &[32, 64], &[16, 64], &[16, 32, 64]] {
            for &from in &sources {
                // Its width and sign at `width`.
                let source = |width: u32| match from {
                    Source::Int(int) => (int.bits.unwrap_or(width), int.signed),
                    Source::Address => (width, false),
                    Source::Char => (21, false),
                    Source::Bool => (1, false),
                    Source::Float(_) => unreachable!(),
                };
                for &to in &types {
                    let differs = samples.iter().any(|&value| {
                        let shared = list.iter().all(|&width| {
                            let (bits, signed) = source(width);
                            exists(value, bits, signed)
                        });
                        let mut results = list
                            .iter()
                            .map(|&width| cast(value, to.bits.unwrap_or(width), to.signed));
                        let first = results.next();
                        shared && results.any(|result| Some(result) != first)
                    });
                    assert_eq!(
                        how(list, from, to).is_some(),
                        differs,
                        "{from:?} as {} with {list:?}",
                        to.name()
                    );
                }
            }
        }
    }

    #[test]
    fn values_kept_at_every_width() {
        let w = widths(&[32, 64]);
        assert!(w.keeps_every_value(Source::Int(USIZE), int(64, false)));
        assert!(w.keeps_every_value(Source::Int(int(32, false)), USIZE));
        assert!(w.keeps_every_value(Source::Int(int(16, true)), ISIZE));
        assert!(w.keeps_every_value(Source::Bool, int(8, false)));
        assert!(w.keeps_every_value(Source::Char, USIZE));
        assert!(!w.keeps_every_value(Source::Int(int(64, false)), USIZE));
        assert!(!w.keeps_every_value(Source::Int(USIZE), int(32, false)));
        assert!(!w.keeps_every_value(Source::Int(int(32, false)), ISIZE));
        assert!(!w.keeps_every_value(Source::Int(ISIZE), USIZE));
        assert!(!w.keeps_every_value(Source::Address, USIZE));
        assert!(!w.keeps_every_value(Source::Float(32), USIZE));
    }

    #[test]
    fn constants_that_fit_every_width() {
        let w = widths(&[32, 64]);
        assert!(w.fits(false, 4_000_000_000, USIZE));
        assert!(!w.fits(false, 5_000_000_000, USIZE));
        assert!(!w.fits(true, 1, USIZE));
        assert!(w.fits(true, 1 << 31, ISIZE));
        assert!(!w.fits(false, 1 << 31, ISIZE));
        assert!(w.fits(false, 255, int(8, false)));
        assert!(!w.fits(false, 256, int(8, false)));
        assert!(w.fits(true, 0, USIZE));
    }
}
