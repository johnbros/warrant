//! `[warrant_lint] implicit_panics` in `dylint.toml` (#57, #70): which
//! implicit panics the lint charges as `may_panic`, read the same way by the
//! lint and by `cargo warrant diff`.
//!
//! ```toml
//! [warrant_lint]
//! implicit_panics = "ignore"   # the default: none
//! implicit_panics = "charge"   # the same as ["calls", "bounds", "division"]
//! implicit_panics = ["calls", "bounds", "division", "overflow"]
//! ```
//!
//! The kinds ([`PanicKind`]):
//!
//! - `calls`: std functions that panic implicitly, from the lint's
//!   `implicit_panics.toml` (#57): `i32::pow`, `Vec` indexing, `Duration`
//!   arithmetic.
//! - `bounds`: rustc's bounds check on built-in indexing of an array or a
//!   slice (`AssertKind::BoundsCheck`).
//! - `division`: rustc's checks on built-in integer `/` and `%`: a zero
//!   divisor, and `MIN / -1` (`DivisionByZero`, `RemainderByZero`, and the
//!   `Overflow` assert of `/` and `%`). They panic in every build.
//! - `overflow`: rustc's overflow checks on `+`, `-`, `*`, unary `-` and
//!   shifts (`Overflow`, `OverflowNeg`), which exist only where overflow
//!   checks are on (the dev profile's default).
//!
//! `"charge"` selects the panics that happen in every build and take a
//! server down; `overflow`, a wrong result rather than a panic in a release
//! build, and where the noise is, is opt-in. An empty list is `"ignore"`.

use std::collections::BTreeSet;
use std::fmt;

/// One kind of implicit panic `implicit_panics` can select.
///
/// Declared in the order `"charge"` lists them, then `overflow`; the
/// derived `Ord` keeps that order wherever kinds are listed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PanicKind {
    /// Std functions that panic implicitly, from `implicit_panics.toml`.
    Calls,
    /// Built-in indexing of an array or slice out of bounds.
    Bounds,
    /// Built-in integer division or remainder by zero, or `MIN / -1`.
    Division,
    /// Built-in integer arithmetic that overflows, or shifts too far.
    Overflow,
}

impl PanicKind {
    /// Every kind, in order.
    pub const ALL: [PanicKind; 4] = [
        PanicKind::Calls,
        PanicKind::Bounds,
        PanicKind::Division,
        PanicKind::Overflow,
    ];

    /// The kinds `"charge"` selects.
    pub const CHARGE: [PanicKind; 3] = [PanicKind::Calls, PanicKind::Bounds, PanicKind::Division];

    /// The name `implicit_panics` lists it by.
    pub const fn name(self) -> &'static str {
        match self {
            PanicKind::Calls => "calls",
            PanicKind::Bounds => "bounds",
            PanicKind::Division => "division",
            PanicKind::Overflow => "overflow",
        }
    }

    /// Looks a kind up by its name.
    pub fn from_name(name: &str) -> Option<PanicKind> {
        PanicKind::ALL.into_iter().find(|kind| kind.name() == name)
    }

    /// What it charges, completing "rules out ...".
    pub const fn describes(self) -> &'static str {
        match self {
            PanicKind::Calls => {
                "the panics of std functions that overflow, divide by zero or index out of range"
            }
            PanicKind::Bounds => "indexing an array or slice out of bounds",
            PanicKind::Division => "integer division or remainder by zero and `MIN / -1`",
            PanicKind::Overflow => {
                "integer overflow in `+`, `-`, `*` and negation, and shifts too far"
            }
        }
    }
}

impl fmt::Display for PanicKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// What `implicit_panics` says: the kinds it selects, and how it was
/// written. Two values are equal when they select the same kinds, however
/// written: `"charge"` and `["calls", "bounds", "division"]` are the same
/// setting, and so are `"ignore"` and `[]`.
#[derive(Clone, Debug)]
pub struct ImplicitPanics {
    kinds: BTreeSet<PanicKind>,
    written: String,
}

impl PartialEq for ImplicitPanics {
    fn eq(&self, other: &Self) -> bool {
        self.kinds == other.kinds
    }
}

impl Eq for ImplicitPanics {}

impl Default for ImplicitPanics {
    /// `"ignore"`.
    fn default() -> Self {
        ImplicitPanics::ignore()
    }
}

/// A value of `implicit_panics` as `dylint.toml` gives it, for
/// [`ImplicitPanics::parse`] (this crate reads no TOML itself).
#[derive(Clone, Copy, Debug)]
pub enum Value<'a> {
    /// A string.
    Str(&'a str),
    /// An array: each item's text if it is a string, otherwise its TOML
    /// type's name.
    List(&'a [Result<&'a str, &'a str>]),
    /// Anything else, by its TOML type's name.
    Other(&'a str),
}

/// What [`ImplicitPanics::parse`] reports for a value the lint rejects:
/// completes "`warrant_lint.implicit_panics` ...".
pub const MUST: &str = "must be `\"charge\"`, `\"ignore\"` (the default) or a list of the kinds to \
     charge, from `\"calls\"`, `\"bounds\"`, `\"division\"` and `\"overflow\"`";

/// The kind besides `calls` that charges the entry of `warrant-lint/implicit_panics.toml`
/// for `key`, if any: the operators a crate's own code uses that run std's
/// code, not a check rustc builds into the body. An integer operator on a
/// reference (`&a / b`, `xs.iter().map(|x| x / d)`) calls std's impl, which
/// does the built-in one there: `division` for `/` and `%` (and
/// `Wrapping`'s and `Saturating`'s, which still divide by zero), `overflow`
/// for `+`, `-`, `*`, negation and shifts. `bounds` for indexing a slice,
/// an array, a `str` or the containers that index like them with a range or
/// on a `Vec`, which is std's `Index` impl (`&s[1..]`, `v[i]`); not a map's
/// missing key.
pub fn operator_kind(key: &str) -> Option<PanicKind> {
    let (ty, name) = key.rsplit_once("::")?;
    let integer = [
        "i8", "i16", "i32", "i64", "i128", "isize", "u8", "u16", "u32", "u64", "u128", "usize",
    ]
    .contains(&ty);
    let wrapper = ["std::num::Wrapping", "std::num::Saturating"].contains(&ty);
    let indexed = [
        "array",
        "slice",
        "str",
        "std::vec::Vec",
        "std::collections::VecDeque",
        "std::string::String",
    ]
    .contains(&ty);
    let name = name.strip_suffix("_assign").unwrap_or(name);
    match name {
        "div" | "rem" if integer || wrapper => Some(PanicKind::Division),
        "add" | "sub" | "mul" | "neg" | "shl" | "shr" if integer => Some(PanicKind::Overflow),
        "index" | "index_mut" if indexed => Some(PanicKind::Bounds),
        _ => None,
    }
}

impl ImplicitPanics {
    /// The kind for which this setting layers the entry of
    /// `warrant-lint/implicit_panics.toml` with key `key` over `std.toml`,
    /// if it does: `calls` layers every entry, and otherwise each of
    /// `bounds`, `division` and `overflow` its operators' ([`operator_kind`]).
    pub fn layers(&self, key: &str) -> Option<PanicKind> {
        if self.charges(PanicKind::Calls) {
            return Some(PanicKind::Calls);
        }
        operator_kind(key).filter(|&kind| self.charges(kind))
    }

    /// `"ignore"`, the default: nothing charged.
    pub fn ignore() -> ImplicitPanics {
        ImplicitPanics {
            kinds: BTreeSet::new(),
            written: "\"ignore\"".to_owned(),
        }
    }

    /// `"charge"`: [`PanicKind::CHARGE`].
    pub fn charge() -> ImplicitPanics {
        ImplicitPanics {
            kinds: PanicKind::CHARGE.into_iter().collect(),
            written: "\"charge\"".to_owned(),
        }
    }

    /// A list of kinds, written as given.
    pub fn list(kinds: &[PanicKind]) -> ImplicitPanics {
        let names: Vec<String> = kinds
            .iter()
            .map(|kind| format!("\"{}\"", kind.name()))
            .collect();
        ImplicitPanics {
            kinds: kinds.iter().copied().collect(),
            written: format!("[{}]", names.join(", ")),
        }
    }

    /// Reads a value of `implicit_panics`. On a value the lint rejects, says
    /// what is wrong, completing "`warrant_lint.implicit_panics` ...": a
    /// string other than `"charge"` or `"ignore"`, a kind that is not one
    /// (or not a string), a kind listed twice, or neither a string nor a
    /// list.
    pub fn parse(value: Value<'_>) -> Result<ImplicitPanics, String> {
        match value {
            Value::Str("ignore") => Ok(ImplicitPanics::ignore()),
            Value::Str("charge") => Ok(ImplicitPanics::charge()),
            Value::Str(_) | Value::Other(_) => Err(MUST.to_owned()),
            Value::List(items) => {
                let mut kinds = Vec::new();
                for item in items {
                    let kind = match item {
                        Ok(name) => PanicKind::from_name(name).ok_or_else(|| {
                            format!(
                                "lists an unknown kind `\"{name}\"`; the kinds are `\"calls\"`, \
                                 `\"bounds\"`, `\"division\"` and `\"overflow\"`"
                            )
                        })?,
                        Err(ty) => {
                            return Err(format!(
                                "must list kinds as strings, from `\"calls\"`, `\"bounds\"`, \
                                 `\"division\"` and `\"overflow\"`; found {} {ty} in the list",
                                article(ty)
                            ));
                        }
                    };
                    if kinds.contains(&kind) {
                        return Err(format!("lists `\"{kind}\"` more than once"));
                    }
                    kinds.push(kind);
                }
                Ok(ImplicitPanics::list(&kinds))
            }
        }
    }

    /// Whether it selects `kind`.
    pub fn charges(&self, kind: PanicKind) -> bool {
        self.kinds.contains(&kind)
    }

    /// The kinds it selects, in order.
    pub fn kinds(&self) -> impl Iterator<Item = PanicKind> + '_ {
        self.kinds.iter().copied()
    }

    /// Whether it selects nothing (`"ignore"`, or an empty list).
    pub fn is_ignore(&self) -> bool {
        self.kinds.is_empty()
    }

    /// The value as `dylint.toml` wrote it: `"charge"`, `["bounds"]`.
    pub fn written(&self) -> &str {
        &self.written
    }
}

impl fmt::Display for ImplicitPanics {
    /// The value as written.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.written)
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

    fn list(items: &[Result<&str, &str>]) -> Result<ImplicitPanics, String> {
        ImplicitPanics::parse(Value::List(items))
    }

    #[test]
    fn charge_is_calls_bounds_and_division() {
        let charge = ImplicitPanics::parse(Value::Str("charge")).unwrap();
        assert_eq!(
            charge.kinds().collect::<Vec<_>>(),
            [PanicKind::Calls, PanicKind::Bounds, PanicKind::Division]
        );
        assert_eq!(charge.written(), "\"charge\"");
        let explicit = list(&[Ok("division"), Ok("calls"), Ok("bounds")]).unwrap();
        assert_eq!(charge, explicit);
        assert_eq!(explicit.written(), "[\"division\", \"calls\", \"bounds\"]");
        assert!(!charge.charges(PanicKind::Overflow));
        assert!(
            list(&[Ok("overflow")])
                .unwrap()
                .charges(PanicKind::Overflow)
        );
    }

    #[test]
    fn ignore_and_an_empty_list_are_the_same() {
        let ignore = ImplicitPanics::parse(Value::Str("ignore")).unwrap();
        assert!(ignore.is_ignore());
        assert_eq!(ignore, list(&[]).unwrap());
        assert_eq!(ignore, ImplicitPanics::default());
        assert_eq!(list(&[]).unwrap().written(), "[]");
    }

    #[test]
    fn bad_values_say_what_is_wrong() {
        assert_eq!(ImplicitPanics::parse(Value::Str("yes")).unwrap_err(), MUST);
        assert_eq!(
            ImplicitPanics::parse(Value::Other("boolean")).unwrap_err(),
            MUST
        );
        assert_eq!(
            list(&[Ok("bounds"), Ok("indexing")]).unwrap_err(),
            "lists an unknown kind `\"indexing\"`; the kinds are `\"calls\"`, `\"bounds\"`, \
             `\"division\"` and `\"overflow\"`"
        );
        assert_eq!(
            list(&[Ok("bounds"), Ok("division"), Ok("bounds")]).unwrap_err(),
            "lists `\"bounds\"` more than once"
        );
        assert_eq!(
            list(&[Err("integer")]).unwrap_err(),
            "must list kinds as strings, from `\"calls\"`, `\"bounds\"`, `\"division\"` and \
             `\"overflow\"`; found an integer in the list"
        );
    }
}
