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
//! whose result can differ between them is not `deterministic`
//! ([`PointerWidths::cast`]): `usize` and `isize` are as wide as a pointer,
//! so `hash as usize` keeps the low 32 bits of a `u64` on a 32-bit target
//! and all 64 on a 64-bit one. One width listed checks no cast: every
//! machine has the same `usize`.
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
    /// listed, if it can: `None` if fewer than two are listed, or if it
    /// gives the same result at each. The cases:
    ///
    /// - To `usize` or `isize` from a type that does not fit it at the
    ///   narrowest width (wider, or of the other sign): `u64`, `i32` or a
    ///   float to `usize`, `u32` to `isize` with 32 listed.
    /// - From `usize`, `isize` or an address to a type narrower than the
    ///   widest width: `usize` to `u32` with 64 listed.
    /// - Between `usize` and `isize`, or from an address to `isize`.
    ///
    /// A cast from `usize` to a type at least as wide as the widest width
    /// (`len as u64`) keeps every value at every width, and is not
    /// reported, nor is one between fixed-width types.
    pub fn cast(&self, from: Source, to: Int) -> Option<Differs> {
        if !self.checks_casts() {
            return None;
        }
        let (narrow, wide) = (self.narrowest(), self.widest());
        let source = from.name();
        let differs = |how: String| {
            Some(Differs {
                narrow,
                wide,
                how,
                into_size: to.bits.is_none(),
            })
        };
        let sized_from = matches!(from, Source::Address | Source::Int(Int { bits: None, .. }));
        match (to.bits, sized_from) {
            // Between `usize` and `isize`, or an address to either.
            (None, true) => {
                let from_signed = matches!(from, Source::Int(Int { signed: true, .. }));
                match (from_signed, to.signed) {
                    (false, true) => differs(format!(
                        "reads {source} above `i{narrow}::MAX` as negative on a {narrow}-bit \
                         target and only one above `i{wide}::MAX` on a {wide}-bit one"
                    )),
                    (true, false) => differs(format!(
                        "turns `-1` into `u{narrow}::MAX` on a {narrow}-bit target and \
                         `u{wide}::MAX` on a {wide}-bit one"
                    )),
                    _ => None,
                }
            }
            // From `usize`, `isize` or an address to a fixed-width type
            // narrower than the widest width.
            (Some(bits), true) => {
                if bits >= wide {
                    return None;
                }
                let at_narrow = if bits >= narrow {
                    format!("all {narrow} bits")
                } else {
                    format!("the low {bits} of {narrow} bits")
                };
                differs(format!(
                    "keeps {at_narrow} of {source} on a {narrow}-bit target and the low {bits} \
                     of {wide} on a {wide}-bit one"
                ))
            }
            // Between fixed-width types: the same everywhere.
            (Some(_), false) => None,
            // To `usize` or `isize` from anything else.
            (None, false) => {
                let (bits, signed) = match from {
                    Source::Bool => return None,
                    Source::Float(_) => {
                        return differs(if to.signed {
                            format!(
                                "saturates {source} at `i{narrow}::MIN` and `i{narrow}::MAX` on \
                                 a {narrow}-bit target and at `i{wide}::MIN` and \
                                 `i{wide}::MAX` on a {wide}-bit one"
                            )
                        } else {
                            format!(
                                "saturates {source} at `u{narrow}::MAX` on a {narrow}-bit \
                                 target and at `u{wide}::MAX` on a {wide}-bit one"
                            )
                        });
                    }
                    // A `char` holds at most 21 bits.
                    Source::Char => (21, false),
                    Source::Int(Int {
                        bits: Some(bits),
                        signed,
                    }) => (bits, signed),
                    Source::Int(Int { bits: None, .. }) | Source::Address => {
                        unreachable!("handled above")
                    }
                };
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
                    // A negative value becomes a large one, as large as
                    // the width allows.
                    (true, false) => differs(format!(
                        "turns `-1` from {source} into `u{narrow}::MAX` on a {narrow}-bit target \
                         and `u{wide}::MAX` on a {wide}-bit one"
                    )),
                    // As wide as `isize` at the narrowest width: its top
                    // half reads as negative there only.
                    (false, true) if bits == narrow => differs(format!(
                        "reads {source} above `i{narrow}::MAX` as negative on a {narrow}-bit \
                         target and keeps its value on a {wide}-bit one"
                    )),
                    _ => None,
                }
            }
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
    /// Whether it casts to `usize` or `isize` (else from one, or from an
    /// address).
    pub into_size: bool,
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
        assert_eq!(
            how(&w, Source::Int(USIZE), int(32, false)).unwrap(),
            "keeps all 32 bits of a `usize` on a 32-bit target and the low 32 of 64 on a 64-bit \
             one"
        );
        assert_eq!(
            how(&w, Source::Int(ISIZE), int(8, true)).unwrap(),
            "keeps the low 8 of 32 bits of an `isize` on a 32-bit target and the low 8 of 64 on \
             a 64-bit one"
        );
        assert_eq!(
            how(&w, Source::Address, int(32, false)).unwrap(),
            "keeps all 32 bits of an address on a 32-bit target and the low 32 of 64 on a \
             64-bit one"
        );
        // As wide as the widest width: every value kept.
        assert_eq!(how(&w, Source::Int(USIZE), int(64, false)), None);
        assert_eq!(how(&w, Source::Int(ISIZE), int(64, false)), None);
        assert_eq!(how(&w, Source::Address, USIZE), None);
        assert_eq!(how(&[16, 32], Source::Int(USIZE), int(32, false)), None);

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
