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
//!
//! Or as a table, per crate or module (#113, provisional), keyed as
//! `[warrant_lint.default]` is: the longest module path that is a
//! function's module or contains it decides, and `default` is the value
//! everywhere else ([`Scoped`]):
//!
//! ```toml
//! [warrant_lint.implicit_panics]
//! default = "charge"
//! "app::ops" = ["calls", "bounds", "division", "overflow"]
//! ```
//!
//! TOML holds one value for a key, so the plain form and the table can't
//! both be given: a `dylint.toml` with both is not valid TOML.

use std::collections::{BTreeMap, BTreeSet};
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

    /// The kinds it selects as a set of bits, one per kind in
    /// [`PanicKind::ALL`]'s order: a small key for caches.
    pub fn bits(&self) -> u8 {
        self.kinds
            .iter()
            .fold(0, |bits, &kind| bits | kind_bit(kind))
    }
}

/// The bit [`ImplicitPanics::bits`] and [`Panics`] give `kind`.
const fn kind_bit(kind: PanicKind) -> u8 {
    1 << kind as u8
}

/// The kinds of panic behind a `may_panic` charge, or behind those a proof
/// discharged, as a claims snapshot's `by(flux[...])` mark lists them
/// (#120): the kinds of `implicit_panics` that charge it, and
/// [`Panics::ALWAYS`], for what is charged whatever it selects.
///
/// A set of kinds is what selects the charge, not what happens at run time:
/// `v[i]` on a `Vec` is charged under `calls` and under `bounds`
/// ([`operator_kind`]), so it is of both.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Panics(u8);

impl Panics {
    /// None.
    pub const NONE: Panics = Panics(0);

    /// A panic charged whatever `implicit_panics` selects: an explicit one
    /// (`panic!`, `unwrap`, `assert!`, by their claims-table entries) or a
    /// call to a function that claims `may_panic`.
    pub const ALWAYS: Panics = Panics(1 << PanicKind::ALL.len());

    /// The name [`Panics::ALWAYS`] is listed by: the effect's, which such a
    /// callee has whoever calls it.
    pub const ALWAYS_NAME: &'static str = "may_panic";

    /// Those charged under `kind`.
    pub const fn of(kind: PanicKind) -> Panics {
        Panics(kind_bit(kind))
    }

    /// Those of a call charged by the entry of
    /// `warrant-lint/implicit_panics.toml` for `key`: `calls`, and the
    /// operator's kind if it has one ([`ImplicitPanics::layers`]).
    pub fn of_entry(key: &str) -> Panics {
        operator_kind(key).map_or(Panics::NONE, Panics::of) | Panics::of(PanicKind::Calls)
    }

    /// Those charged in a function whose module's value is `selected`.
    pub fn charged_under(selected: &ImplicitPanics) -> Panics {
        Panics(selected.bits()) | Panics::ALWAYS
    }

    /// Whether there are none.
    pub fn is_empty(self) -> bool {
        self.0 == 0
    }

    /// Whether [`Panics::ALWAYS`] is among them.
    pub fn always(self) -> bool {
        self.0 & Panics::ALWAYS.0 != 0
    }

    /// Those of both.
    pub fn and(self, other: Panics) -> Panics {
        Panics(self.0 & other.0)
    }

    /// Those not in `other`.
    pub fn without(self, other: Panics) -> Panics {
        Panics(self.0 & !other.0)
    }

    /// The kinds of `implicit_panics` among them, in order.
    pub fn kinds(self) -> impl Iterator<Item = PanicKind> {
        PanicKind::ALL
            .into_iter()
            .filter(move |&kind| self.0 & kind_bit(kind) != 0)
    }

    /// Their names, [`Panics::ALWAYS_NAME`] first, then the kinds in order.
    pub fn names(self) -> impl Iterator<Item = &'static str> {
        self.always()
            .then_some(Panics::ALWAYS_NAME)
            .into_iter()
            .chain(self.kinds().map(PanicKind::name))
    }

    /// Reads a list as `Display` writes it. `None` for anything else: an
    /// empty list, an unknown name, names out of order or repeated.
    pub fn parse(text: &str) -> Option<Panics> {
        let mut found = Panics::NONE;
        for name in text.split(", ") {
            found = found
                | match name {
                    Panics::ALWAYS_NAME => Panics::ALWAYS,
                    name => Panics::of(PanicKind::from_name(name)?),
                };
        }
        (found.to_string() == text).then_some(found)
    }
}

impl std::ops::BitOr for Panics {
    type Output = Panics;

    /// Those of either.
    fn bitor(self, other: Panics) -> Panics {
        Panics(self.0 | other.0)
    }
}

impl fmt::Display for Panics {
    /// The names, `, `-separated: `may_panic, overflow`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.names().collect::<Vec<_>>().join(", "))
    }
}

/// `[warrant_lint.implicit_panics]`'s entries for crates and modules
/// (#113), each a value as the plain form takes, by module path.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Modules {
    entries: BTreeMap<String, ImplicitPanics>,
}

impl Modules {
    /// No entries.
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds the entry for module `key`, replacing one for the same module.
    /// On a key that is not a module's path, says what is wrong,
    /// completing "`[warrant_lint.implicit_panics]` has an invalid key
    /// `\"key\"`: ...".
    pub fn insert(&mut self, key: &str, value: ImplicitPanics) -> Result<(), String> {
        let ident = |segment: &str| {
            !segment.is_empty()
                && !segment.starts_with(|c: char| c.is_ascii_digit())
                && segment.chars().all(|c| c == '_' || c.is_alphanumeric())
        };
        if key.ends_with("::*") {
            return Err(format!(
                "an entry covers the module it names and everything in it, so write the \
                 module's path without `::*`, e.g. `\"{}\"`",
                key.strip_suffix("::*").unwrap_or_default()
            ));
        }
        if !key.split("::").all(ident) {
            return Err(
                "a key names a crate or a module: its path, the crate's name first, as in \
                 `\"app::ops\"`, or `default` for everywhere else"
                    .to_owned(),
            );
        }
        self.entries.insert(key.to_owned(), value);
        Ok(())
    }

    /// The entry for a function defined in `module` (`app::ops`, the
    /// crate's name first), if any: the one for the longest module path
    /// that is `module` or contains it, with its key.
    pub fn lookup(&self, module: &str) -> Option<(&str, &ImplicitPanics)> {
        let mut end = module.len();
        loop {
            if let Some((key, value)) = self.entries.get_key_value(&module[..end]) {
                return Some((key, value));
            }
            end = module[..end].rfind("::")?;
        }
    }

    /// Every entry, ordered by module path.
    pub fn entries(&self) -> impl Iterator<Item = (&str, &ImplicitPanics)> {
        self.entries
            .iter()
            .map(|(key, value)| (key.as_str(), value))
    }

    /// Whether there are no entries.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

/// `implicit_panics` whichever way it is written (#113): the plain form's
/// value, or the table's `default`, and the table's entries for modules.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Scoped {
    /// The plain form's value or the table's `default`; `None` if unset,
    /// which is `"ignore"`.
    pub default: Option<ImplicitPanics>,
    /// The table's entries other than `default`; empty for the plain form.
    pub modules: Modules,
    /// Whether it is written as the table, `[warrant_lint.implicit_panics]`.
    pub table: bool,
}

impl Scoped {
    /// The plain form, `implicit_panics = ...`.
    pub fn plain(value: ImplicitPanics) -> Scoped {
        Scoped {
            default: Some(value),
            ..Scoped::default()
        }
    }

    /// What is charged in `module` (the crate's name first), with the key
    /// of the entry that decides it, `None` for the default.
    pub fn for_module(&self, module: &str) -> (Option<&str>, ImplicitPanics) {
        match self.modules.lookup(module) {
            Some((key, value)) => (Some(key), value.clone()),
            None => (None, self.default.clone().unwrap_or_default()),
        }
    }

    /// The value of entry `key` (`None` for the default) if it is set.
    pub fn value(&self, key: Option<&str>) -> Option<&ImplicitPanics> {
        match key {
            None => self.default.as_ref(),
            Some(key) => self.modules.entries.get(key),
        }
    }

    /// Every value given: the default's, then each entry's.
    pub fn values(&self) -> impl Iterator<Item = &ImplicitPanics> {
        self.default.iter().chain(self.modules.entries.values())
    }

    /// The kinds charged anywhere: the default's and each entry's.
    pub fn union(&self) -> ImplicitPanics {
        let kinds: Vec<PanicKind> = PanicKind::ALL
            .into_iter()
            .filter(|&kind| self.values().any(|value| value.charges(kind)))
            .collect();
        match (&self.default, self.modules.is_empty()) {
            (Some(value), true) => value.clone(),
            _ => ImplicitPanics::list(&kinds),
        }
    }

    /// Whether nothing is charged anywhere.
    pub fn is_ignore(&self) -> bool {
        self.values().all(ImplicitPanics::is_ignore)
    }

    /// Entry `key` (`None` for the default) as `dylint.toml` gives it, in
    /// code quotes: `` `implicit_panics = "charge"` ``, or ``"`\"app::ops\"
    /// = [\"overflow\"]` in `[warrant_lint.implicit_panics]`"``, or
    /// `` `implicit_panics` unset ``.
    pub fn quote(&self, key: Option<&str>) -> String {
        let value = self.value(key);
        match (key, value, self.table) {
            (None, None, false) => "`implicit_panics` unset".to_owned(),
            (None, Some(value), false) => format!("`implicit_panics = {value}`"),
            (None, None, true) => {
                "no `default` in `[warrant_lint.implicit_panics]`, so `\"ignore\"`".to_owned()
            }
            (None, Some(value), true) => {
                format!("`default = {value}` in `[warrant_lint.implicit_panics]`")
            }
            (Some(key), Some(value), _) => {
                format!("`\"{key}\" = {value}` in `[warrant_lint.implicit_panics]`")
            }
            (Some(key), None, _) => {
                format!("no `\"{key}\"` in `[warrant_lint.implicit_panics]`")
            }
        }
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

    #[test]
    fn the_longest_module_decides() {
        let mut modules = Modules::new();
        modules
            .insert("app", ImplicitPanics::list(&[PanicKind::Bounds]))
            .unwrap();
        modules
            .insert(
                "app::ops",
                ImplicitPanics::list(&[PanicKind::Bounds, PanicKind::Overflow]),
            )
            .unwrap();
        let scoped = Scoped {
            default: Some(ImplicitPanics::charge()),
            modules,
            table: true,
        };
        let key = |module: &str| scoped.for_module(module).0.map(str::to_owned);
        assert_eq!(key("app"), Some("app".to_owned()));
        assert_eq!(key("app::ops"), Some("app::ops".to_owned()));
        assert_eq!(key("app::ops::wide"), Some("app::ops".to_owned()));
        assert_eq!(key("app::opsx"), Some("app".to_owned()));
        assert_eq!(key("application"), None);
        assert_eq!(scoped.for_module("store").1, ImplicitPanics::charge());
        assert!(scoped.for_module("app::ops").1.charges(PanicKind::Overflow));
        assert_eq!(scoped.union(), ImplicitPanics::list(&PanicKind::ALL));
        assert_eq!(
            scoped.quote(Some("app")),
            "`\"app\" = [\"bounds\"]` in `[warrant_lint.implicit_panics]`"
        );
        assert_eq!(
            scoped.quote(None),
            "`default = \"charge\"` in `[warrant_lint.implicit_panics]`"
        );
        let plain = Scoped::plain(ImplicitPanics::charge());
        assert_eq!(plain.quote(None), "`implicit_panics = \"charge\"`");
        assert_eq!(plain.union().written(), "\"charge\"");
        assert_eq!(Scoped::default().quote(None), "`implicit_panics` unset");
        assert!(Scoped::default().is_ignore());
    }

    #[test]
    fn keys_name_modules() {
        let mut modules = Modules::new();
        assert!(modules.insert("app::ops", ImplicitPanics::charge()).is_ok());
        assert_eq!(
            modules.insert("app::*", ImplicitPanics::charge()),
            Err(
                "an entry covers the module it names and everything in it, so write the \
                 module's path without `::*`, e.g. `\"app\"`"
                    .to_owned()
            )
        );
        for bad in ["", "app::", "app::ops::fn()", "<a as b>::c", "1app"] {
            assert!(
                modules.insert(bad, ImplicitPanics::charge()).is_err(),
                "{bad}"
            );
        }
    }

    /// The kinds a proof discharged, as the snapshot's mark lists them
    /// (#120).
    #[test]
    fn panics_by_kind() {
        let overflow = Panics::of(PanicKind::Overflow);
        let both = overflow | Panics::ALWAYS;
        assert_eq!(both.to_string(), "may_panic, overflow");
        assert_eq!(Panics::parse("may_panic, overflow"), Some(both));
        for bad in [
            "",
            "overflow, may_panic",
            "overflow, overflow",
            "division, bounds",
            "overflow,bounds",
            "shifts",
        ] {
            assert_eq!(Panics::parse(bad), None, "{bad}");
        }
        // `v[i]` is charged under either kind, `x.pow(2)` under `calls`.
        assert_eq!(
            Panics::of_entry("std::vec::Vec::index").to_string(),
            "calls, bounds"
        );
        assert_eq!(Panics::of_entry("i32::pow").to_string(), "calls");
        // What a caller answers for: the kinds its module selects, and what
        // is always charged.
        let charge = Panics::charged_under(&ImplicitPanics::charge());
        assert_eq!(charge.to_string(), "may_panic, calls, bounds, division");
        assert!(overflow.and(charge).is_empty());
        assert_eq!(both.and(charge), Panics::ALWAYS);
        assert_eq!(both.without(charge), overflow);
        let ignore = Panics::charged_under(&ImplicitPanics::ignore());
        assert_eq!(ignore, Panics::ALWAYS);
        assert!(Panics::NONE.is_empty() && !Panics::NONE.always());
    }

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
