//! The claims table: the built-in entries for the standard library, then the
//! user's entries from `dylint.toml`, in one format.
//!
//! ```toml
//! [warrant_lint.claims]
//! "sqlx::query" = "effects(db_read, db_write)"
//! "my_http_client::*" = "effects(network)"
//! ```
//!
//! Keys are path patterns and values are claims in the attribute's grammar;
//! both are parsed by `warrant-core`. The built-in table (`std.toml`) is
//! written in exactly this format and loaded by the same code.
//!
//! The section also turns on the claims snapshot (#13), naming a directory
//! relative to the workspace root:
//!
//! ```toml
//! [warrant_lint]
//! snapshot = "warrant"
//! ```
//!
//! And it gives default claims to whole crates or modules (#23,
//! provisional): every function defined there with no `#[warrant]` of its
//! own is checked as if it carried the default. Keys name a crate or a
//! module in it; the most specific wins (see `warrant_core::Defaults`):
//!
//! ```toml
//! [warrant_lint.default]
//! "sim" = "pure, deterministic"
//! "sim::debug" = "effects(console)"
//! ```
//!
//! And it says which pointer widths `deterministic` covers (#72,
//! `warrant_core::widths`): with more than one listed, an `as` cast whose
//! result differs between them is not `deterministic`. Unset, it covers the
//! width of the target being checked, and no cast is checked:
//!
//! ```toml
//! [warrant_lint]
//! pointer_widths = [32, 64]
//! ```
//!
//! And it can charge implicit panics (#57, #70), by kind
//! (`warrant_core::implicit`). With `calls`, the entries in
//! `implicit_panics.toml` (integer methods that overflow or divide by zero,
//! indexing std's containers, `Duration` arithmetic, ...) are layered over
//! the built-in table, before the user's own entries, so those functions
//! are `may_panic`; `bounds`, `division` and `overflow` charge rustc's own
//! checks on built-in operators in the bodies the lint walks. `"charge"` is
//! `["calls", "bounds", "division"]`; the default, `"ignore"`, charges
//! none:
//!
//! ```toml
//! [warrant_lint]
//! implicit_panics = "charge"
//! # or: implicit_panics = ["calls", "bounds", "division", "overflow"]
//! ```
//!
//! Or per crate or module (#113), keyed as `[warrant_lint.default]` is,
//! the longest module path deciding and `default` everywhere else. Each
//! function is charged by its own module's value, with a claims table
//! layered for that value ([`Config::table_for`]):
//!
//! ```toml
//! [warrant_lint.implicit_panics]
//! default = "charge"
//! "app::ops" = ["calls", "bounds", "division", "overflow"]
//! ```
//!
//! And it names the verifier whose proofs the lint reads (M3c,
//! `warrant_core::proofs`): with it set, the lint reads each crate's
//! proofs file from the snapshot directory, and a fresh proof discharges
//! the `may_panic` charges in its function's body. Unset, no proofs file is
//! read:
//!
//! ```toml
//! [warrant_lint]
//! verifier = "flux"
//! ```
//!
//! The built-in table also says which of its decisions are deliberate
//! (#71): `[warrant_lint.withheld]` in `std.toml` gives a reason for each
//! key whose missing property, or missing entry, was decided, so the help
//! explains it instead of offering a `dylint.toml` line that overrides it.
//!
//! And `implicit_panics.toml` marks the entries whose only implicit panic
//! is their divisor (#74), in `[warrant_lint.divisor]`, with the divisors
//! that make them panic: a call to one by a constant that is none of those
//! can't panic, and is not charged ([`Divisor`]).
//!
//! And `std.toml` marks the entries whose only documented panic is ruled
//! out by the shape of an argument (#83): in `[warrant_lint.index]`, those
//! whose only panic is their index, the argument after `self`, past the end
//! or off a char boundary, which an index of `0` never is ([`IndexPanic`]);
//! in `[warrant_lint.range]`, those whose only panic is their range, the
//! argument after `self`, with its bounds out of order (or also past the
//! end), which a range with one bound (or none) never has ([`RangePanic`]).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use warrant_core::implicit::{self, ImplicitPanics, PanicKind, Scoped};
use warrant_core::proofs::Verifier;
use warrant_core::widths::{self, PointerWidths};
use warrant_core::{Defaults, Table};

/// The built-in table, compiled into the lint.
pub const BUILTIN: &str = include_str!("../std.toml");

/// The built-in entries that charge implicit panics, layered over
/// [`BUILTIN`] when `dylint.toml`'s `implicit_panics` selects `calls` (and
/// the operators' entries when it selects their kind, [`implicit::operator_kind`]).
pub const IMPLICIT_PANICS: &str = include_str!("../implicit_panics.toml");

/// The library's section in `dylint.toml`.
pub const SECTION: &str = "warrant_lint";

/// The key for the claims table.
const CLAIMS: &str = "claims";

/// The key for the snapshot directory. Only the user's `dylint.toml` may set
/// it.
const SNAPSHOT: &str = "snapshot";

/// The key for default claims. Only the user's `dylint.toml` may set them.
const DEFAULT: &str = "default";

/// The key that selects the implicit panics charged, [`IMPLICIT_PANICS`]
/// among them. Only the user's `dylint.toml` may set it.
const IMPLICIT: &str = "implicit_panics";

/// The key for the pointer widths `deterministic` covers (#72). Only the
/// user's `dylint.toml` may set it.
const WIDTHS: &str = "pointer_widths";

/// The key that names the verifier whose proofs files the lint reads (M3c).
/// Only the user's `dylint.toml` may set it.
const VERIFIER: &str = "verifier";

/// The key of `verifier`'s table form that names the verifier.
const VERIFIER_NAME: &str = "name";

/// The key of `verifier`'s table form that pins the commit the verifier is
/// built from, for `cargo warrant prove` (M3c-3).
const VERIFIER_COMMIT: &str = "commit";

/// What a `verifier` naming another verifier says.
const NO_SUCH_VERIFIER: &str =
    "names no verifier Warrant reads proofs from; the one it reads is `flux`";

/// The key for the built-in table's deliberate decisions (#71): only the
/// built-in table may set it.
const WITHHELD: &str = "withheld";

/// The key for the implicit table's entries whose only implicit panic is
/// their divisor (#74): only `implicit_panics.toml` may set it.
const DIVISOR: &str = "divisor";

/// The key for the built-in table's entries whose only panic is their
/// index (#83): only `std.toml` may set it.
const INDEX: &str = "index";

/// The key for the built-in table's entries whose only panic is their
/// range (#83): only `std.toml` may set it.
const RANGE: &str = "range";

/// A value of one of the tables that mark entries by what makes them panic
/// (`[warrant_lint.divisor]`, `index`, `range`), spelled as in the file.
pub trait Mark: Copy + Sized + 'static {
    /// Each value's spelling, in the order an error lists them.
    const VALUES: &'static [(&'static str, Self)];

    /// Reads a value.
    fn parse(text: &str) -> Option<Self> {
        Self::VALUES
            .iter()
            .find(|(spelling, _)| *spelling == text)
            .map(|&(_, mark)| mark)
    }

    /// How the file spells it.
    fn spelling(self) -> &'static str
    where
        Self: PartialEq,
    {
        Self::VALUES
            .iter()
            .find(|(_, mark)| *mark == self)
            .map_or("", |(spelling, _)| spelling)
    }
}

/// Which divisors make a call panic, for an entry of `implicit_panics.toml`
/// whose only implicit panic is its divisor, the argument after `self`
/// (#74): `[warrant_lint.divisor]` there, `"i64::div_euclid" = "zero or
/// -1"`. A call whose divisor folds to a constant that is none of these
/// can't panic, and is not charged.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Divisor {
    /// `"zero"`: only a zero divisor (`wrapping_div`, which wraps
    /// `MIN / -1`, and every method of an unsigned type).
    Zero,
    /// `"zero or -1"`: a zero divisor, and on a signed type `-1`, which
    /// overflows for `MIN` (`div_euclid`, `i32::div`).
    ZeroOrMinusOne,
}

impl Mark for Divisor {
    const VALUES: &'static [(&'static str, Divisor)] = &[
        ("zero", Divisor::Zero),
        ("zero or -1", Divisor::ZeroOrMinusOne),
    ];
}

/// Which indices make a call panic, for an entry of `std.toml` whose only
/// documented panic is its index, the argument after `self` (#83):
/// `[warrant_lint.index]` there, `"std::vec::Vec::insert" = "past the
/// end"`. An index of `0` is neither, so a call whose index folds to `0`
/// can't panic, and is not charged.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IndexPanic {
    /// `"past the end"`: greater than the length (`Vec::insert`).
    PastEnd,
    /// `"off a char boundary"`: inside a character's UTF-8 encoding
    /// (`String::truncate`, which ignores an index past the end).
    OffCharBoundary,
    /// `"past the end or off a char boundary"` (`String::insert`).
    PastEndOrOffCharBoundary,
}

impl Mark for IndexPanic {
    const VALUES: &'static [(&'static str, IndexPanic)] = &[
        ("past the end", IndexPanic::PastEnd),
        ("off a char boundary", IndexPanic::OffCharBoundary),
        (
            "past the end or off a char boundary",
            IndexPanic::PastEndOrOffCharBoundary,
        ),
    ];
}

/// Which ranges make a call panic, for an entry of `std.toml` whose only
/// documented panic is its range, the argument after `self` (#83):
/// `[warrant_lint.range]` there, `"std::collections::BTreeMap::range" =
/// "out of order"`. Which ranges can't panic follows: with bounds that can
/// only be out of order, a range with one bound or none (`a..`, `..b`,
/// `..=b`, `..`); with bounds that can also be past the end, only `..`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RangePanic {
    /// `"out of order"`: the start after the end, or both excluded and
    /// equal (`BTreeMap::range`).
    OutOfOrder,
    /// `"out of order or past the end"` (`Vec::drain`).
    OutOfOrderOrPastEnd,
    /// `"out of order, past the end or off a char boundary"`
    /// (`String::drain`).
    OutOfOrderPastEndOrOffCharBoundary,
}

impl RangePanic {
    /// Whether a range with one bound (`a..`, `..b`, `..=b`) can't panic:
    /// it has no pair of bounds to be out of order, and nothing else panics.
    pub fn one_bound_accepted(self) -> bool {
        self == RangePanic::OutOfOrder
    }
}

impl Mark for RangePanic {
    const VALUES: &'static [(&'static str, RangePanic)] = &[
        ("out of order", RangePanic::OutOfOrder),
        (
            "out of order or past the end",
            RangePanic::OutOfOrderOrPastEnd,
        ),
        (
            "out of order, past the end or off a char boundary",
            RangePanic::OutOfOrderPastEndOrOffCharBoundary,
        ),
    ];
}

/// Where a table entry came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Origin {
    /// `warrant-lint/std.toml`, shipped with the lint.
    Builtin,
    /// `warrant-lint/implicit_panics.toml`, shipped with the lint and read
    /// when `dylint.toml`'s `implicit_panics` selects a kind: all of it for
    /// `calls`, the entries [`implicit::operator_kind`] gives the kind otherwise.
    ImplicitPanics,
    /// The user's `dylint.toml`.
    DylintToml,
}

impl fmt::Display for Origin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Origin::Builtin => "the built-in table",
            Origin::ImplicitPanics => {
                "the built-in table's implicit panics (`implicit_panics` in `dylint.toml`)"
            }
            Origin::DylintToml => "`dylint.toml`",
        })
    }
}

/// A value of `implicit_panics` (or of an entry of its table), read as
/// `warrant_core::implicit` reads it; on a bad one, what is wrong.
fn parse_implicit(value: &toml::Value) -> Result<ImplicitPanics, String> {
    let items: Vec<Result<&str, &str>>;
    let read = match value {
        toml::Value::String(text) => implicit::Value::Str(text),
        toml::Value::Array(array) => {
            items = array
                .iter()
                .map(|item| item.as_str().ok_or(item.type_str()))
                .collect();
            implicit::Value::List(&items)
        }
        other => implicit::Value::Other(other.type_str()),
    };
    ImplicitPanics::parse(read)
}

/// Which entries of [`IMPLICIT_PANICS`] a value layers, as a key for
/// [`Config::tables`]: all of them with `calls`, otherwise those of the
/// operators of the kinds it selects ([`ImplicitPanics::layers`]).
pub fn layer_key(implicit: &ImplicitPanics) -> u8 {
    if implicit.charges(PanicKind::Calls) {
        ImplicitPanics::list(&[PanicKind::Calls]).bits()
    } else {
        implicit.bits()
    }
}

/// The merged table, plus every problem found reading it. Problems are
/// reported as errors; the entries that could be read still apply.
#[derive(Debug, Default)]
pub struct Config {
    pub table: Table<Origin>,
    /// Default claims for crates and modules, from `[warrant_lint.default]`.
    /// Empty unless `dylint.toml` sets some.
    pub defaults: Defaults<Origin>,
    /// Where to write the claims snapshot, relative to the workspace root.
    /// `None` (the default) writes nothing.
    pub snapshot: Option<String>,
    /// The implicit panics `dylint.toml` selects where no entry of
    /// `[warrant_lint.implicit_panics]` does: the plain form's value or the
    /// table's `default`. [`IMPLICIT_PANICS`], or the part of it they
    /// select, was added to `table`.
    pub implicit_panics: ImplicitPanics,
    /// `implicit_panics` as written, with the table's entries for modules
    /// (#113); its default is `implicit_panics`.
    pub implicit: Scoped,
    /// For the table form, the claims table layered for each other value
    /// a function's module can be charged by, by [`layer_key`]: `table`
    /// is the default's (#113).
    pub tables: BTreeMap<u8, Table<Origin>>,
    /// The pointer widths `deterministic` covers, if `dylint.toml` lists
    /// them; unset, the width of the target being checked (#72).
    pub pointer_widths: Option<PointerWidths>,
    /// The verifier whose proofs files the lint reads from the snapshot
    /// directory (M3c); `None` (the default) reads none.
    pub verifier: Option<Verifier>,
    /// The commit `verifier`'s table form pins it at, if it pins one: a
    /// proofs file proven with another is not honoured (#102).
    pub verifier_commit: Option<String>,
    /// The built-in table's reasons for what it withholds on purpose: a
    /// property a listed key lacks, or a key left unlisted (#71). By
    /// pattern, as table keys are; see [`Config::withheld`].
    pub withheld: Vec<(String, String)>,
    /// The entries of `implicit_panics.toml` whose only implicit panic is
    /// their divisor, by exact key, with the divisors that make them panic
    /// (#74). Only looked up.
    pub divisors: BTreeMap<String, Divisor>,
    /// The entries of `std.toml` whose only documented panic is their
    /// index, by exact key, with what makes it panic (#83). Only looked up.
    pub indices: BTreeMap<String, IndexPanic>,
    /// The entries of `std.toml` whose only documented panic is their
    /// range, by exact key, with what makes it panic (#83). Only looked up.
    pub ranges: BTreeMap<String, RangePanic>,
    pub errors: Vec<String>,
}

impl Config {
    /// Reads the built-in table, then the user's section of `dylint.toml`.
    /// `init_config` must have been called.
    pub fn load() -> Config {
        let mut config = Config::default();
        config.add_builtin();
        match dylint_linting::config_toml(SECTION) {
            Ok(Some(section)) => config.add_section(&section, Origin::DylintToml),
            Ok(None) => {}
            Err(error) => config.errors.push(format!(
                "could not read `[{SECTION}]` in `dylint.toml`: {error}"
            )),
        }
        config
    }

    fn add_builtin(&mut self) {
        self.add_file(BUILTIN, Origin::Builtin);
    }

    /// Adds a table shipped with the lint.
    fn add_file(&mut self, text: &str, origin: Origin) {
        match text.parse::<toml::Table>() {
            Ok(file) => match file.get(SECTION) {
                Some(section) => self.add_section(section, origin),
                None => self
                    .errors
                    .push(format!("{origin} has no `[{SECTION}]` section")),
            },
            Err(error) => self
                .errors
                .push(format!("{origin} is not valid TOML: {error}")),
        }
    }

    /// Adds the entries in a `[warrant_lint]` section. Entries added later
    /// replace earlier ones with the same pattern. A section whose
    /// `implicit_panics` selects `calls` adds [`IMPLICIT_PANICS`] before its
    /// own entries, so those replace them.
    pub fn add_section(&mut self, section: &toml::Value, origin: Origin) {
        let Some(section) = section.as_table() else {
            self.errors
                .push(format!("in {origin}, `{SECTION}` must be a table"));
            return;
        };
        for key in section.keys().filter(|key| {
            ![CLAIMS, DEFAULT, IMPLICIT, SNAPSHOT, VERIFIER, WIDTHS].contains(&key.as_str())
                && !([WITHHELD, INDEX, RANGE].contains(&key.as_str()) && origin == Origin::Builtin)
                && !(key.as_str() == DIVISOR && origin == Origin::ImplicitPanics)
        }) {
            self.errors.push(format!(
                "in {origin}, `[{SECTION}]` has an unknown key `{key}`; expected `{CLAIMS}`, \
                 `{DEFAULT}`, `{IMPLICIT}`, `{WIDTHS}`, `{SNAPSHOT}` or `{VERIFIER}`"
            ));
        }
        if let Some(verifier) = section.get(VERIFIER) {
            self.set_verifier(verifier, origin);
        }
        if let Some(snapshot) = section.get(SNAPSHOT) {
            self.set_snapshot(snapshot, origin);
        }
        // The table before this section's entries, for the tables layered
        // per module (#113).
        let before = section
            .get(IMPLICIT)
            .filter(|implicit| implicit.is_table() && origin == Origin::DylintToml)
            .map(|_| self.table.clone());
        if let Some(implicit) = section.get(IMPLICIT) {
            self.set_implicit_panics(implicit, origin);
        }
        if let Some(widths) = section.get(WIDTHS) {
            self.set_pointer_widths(widths, origin);
        }
        if let Some(defaults) = section.get(DEFAULT) {
            self.add_defaults(defaults, origin);
        }
        if origin == Origin::Builtin
            && let Some(withheld) = section.get(WITHHELD)
        {
            self.add_withheld(withheld);
        }
        if origin == Origin::ImplicitPanics
            && let Some(divisors) = section.get(DIVISOR)
        {
            self.divisors = self.marks(DIVISOR, divisors, origin);
        }
        if origin == Origin::Builtin {
            if let Some(indices) = section.get(INDEX) {
                self.indices = self.marks(INDEX, indices, origin);
            }
            if let Some(ranges) = section.get(RANGE) {
                self.ranges = self.marks(RANGE, ranges, origin);
            }
        }
        if let Some(claims) = section.get(CLAIMS) {
            self.add_claims(claims, origin);
        }
        if let Some(before) = before {
            self.layer_modules(before, section.get(CLAIMS));
        }
    }

    /// The claims table for a function charged with `implicit`: the one
    /// layered for it, or `table` (#113).
    pub fn table_for(&self, implicit: &ImplicitPanics) -> &Table<Origin> {
        let key = layer_key(implicit);
        if key == layer_key(&self.implicit_panics) {
            return &self.table;
        }
        self.tables.get(&key).unwrap_or(&self.table)
    }

    /// Builds the claims tables of the table form's values (#113), and of
    /// the kinds two of them share (a callee's, where only its caller's
    /// kinds count, [`ImplicitPanics::within`]), other than the default's:
    /// `before`, the table before the section, with the entries of
    /// [`IMPLICIT_PANICS`] the value layers, then the section's `claims`.
    fn layer_modules(&mut self, before: Table<Origin>, claims: Option<&toml::Value>) {
        let mut masks: BTreeSet<u8> = self.implicit.values().map(ImplicitPanics::bits).collect();
        masks.insert(self.implicit_panics.bits());
        loop {
            let more: BTreeSet<u8> = masks
                .iter()
                .flat_map(|a| masks.iter().map(move |b| a & b))
                .filter(|bits| !masks.contains(bits))
                .collect();
            if more.is_empty() {
                break;
            }
            masks.extend(more);
        }
        let all = ImplicitPanics::list(&PanicKind::ALL);
        let default = layer_key(&self.implicit_panics);
        for mask in masks {
            let implicit = all.within(mask);
            let key = layer_key(&implicit);
            if key == default || self.tables.contains_key(&key) {
                continue;
            }
            let mut layer = Config {
                table: before.clone(),
                ..Config::default()
            };
            if !implicit.is_ignore() {
                layer.add_implicit_panics(&implicit);
            }
            if let Some(claims) = claims {
                layer.add_claims(claims, Origin::DylintToml);
            }
            if self.divisors.is_empty() {
                self.divisors = std::mem::take(&mut layer.divisors);
            }
            for error in layer.errors {
                if !self.errors.contains(&error) {
                    self.errors.push(error);
                }
            }
            self.tables.insert(key, layer.table);
        }
    }

    /// Adds the entries of a `[warrant_lint.claims]` table.
    fn add_claims(&mut self, claims: &toml::Value, origin: Origin) {
        let Some(claims) = claims.as_table() else {
            self.errors.push(format!(
                "in {origin}, `{SECTION}.{CLAIMS}` must be a table of \"path\" = \"claims\""
            ));
            return;
        };
        for (key, value) in claims {
            let Some(value) = value.as_str() else {
                self.errors.push(format!(
                    "in {origin}, `[{SECTION}.{CLAIMS}]` entry `\"{key}\"` must be a string of \
                     claims, e.g. `\"{key}\" = \"effects(fs)\"`; found `{value}`"
                ));
                continue;
            };
            if let Err(error) = self.table.insert(key, value, origin) {
                self.errors.push(format!(
                    "in {origin}, `[{SECTION}.{CLAIMS}]` has an invalid entry {error}"
                ));
            }
        }
    }

    /// Reads `[warrant_lint.default]`: `"module" = "claims"` entries.
    fn add_defaults(&mut self, defaults: &toml::Value, origin: Origin) {
        if origin != Origin::DylintToml {
            self.errors.push(format!(
                "in {origin}, `[{SECTION}.{DEFAULT}]` can only be set in `dylint.toml`"
            ));
            return;
        }
        let Some(defaults) = defaults.as_table() else {
            self.errors.push(format!(
                "in {origin}, `{SECTION}.{DEFAULT}` must be a table of \"crate or module\" = \
                 \"claims\", e.g. `[{SECTION}.{DEFAULT}]` then `\"sim\" = \"pure, deterministic\"`"
            ));
            return;
        };
        for (key, value) in defaults {
            let Some(value) = value.as_str() else {
                self.errors.push(format!(
                    "in {origin}, `[{SECTION}.{DEFAULT}]` entry `\"{key}\"` must be a string of \
                     claims, e.g. `\"{key}\" = \"pure, deterministic\"`; found `{value}`"
                ));
                continue;
            };
            // The standard library is never linted, so nothing would check a
            // default for it, and it would override the built-in table.
            let krate = key.split("::").next().unwrap_or_default();
            if ["std", "core", "alloc", "proc_macro", "test"].contains(&krate) {
                self.errors.push(format!(
                    "in {origin}, `[{SECTION}.{DEFAULT}]` has an invalid entry `\"{key}\" = \
                     \"{value}\"`: a default is checked against the functions it covers when \
                     their crate is linted, and `{krate}` never is; give its functions claims in \
                     `[{SECTION}.{CLAIMS}]` instead"
                ));
                continue;
            }
            if let Err(error) = self.defaults.insert(key, value, origin) {
                self.errors.push(format!(
                    "in {origin}, `[{SECTION}.{DEFAULT}]` has an invalid entry {error}"
                ));
            }
        }
    }

    /// Reads `implicit_panics`: `"charge"`, `"ignore"` or a list of kinds
    /// (`warrant_core::implicit`), or a table of them by module (#113),
    /// and if the value (the table's `default`) selects a kind adds
    /// [`IMPLICIT_PANICS`], or the part of it the kinds select (once).
    fn set_implicit_panics(&mut self, value: &toml::Value, origin: Origin) {
        let problem = if origin != Origin::DylintToml {
            "can only be set in `dylint.toml`".to_owned()
        } else if let toml::Value::Table(entries) = value {
            return self.set_implicit_table(entries);
        } else {
            match parse_implicit(value) {
                Ok(implicit) => {
                    if self.implicit_panics.is_ignore() && !implicit.is_ignore() {
                        self.add_implicit_panics(&implicit);
                    }
                    self.implicit_panics = implicit.clone();
                    self.implicit = Scoped::plain(implicit);
                    return;
                }
                Err(problem) => problem,
            }
        };
        self.errors.push(format!(
            "in {origin}, `{SECTION}.{IMPLICIT}` {problem}, e.g. `{IMPLICIT} = \"charge\"`; \
             found `{value}`"
        ));
    }

    /// Reads `[warrant_lint.implicit_panics]` (#113): `default` and
    /// `"module" = value` entries, each value as the plain form takes.
    fn set_implicit_table(&mut self, entries: &toml::Table) {
        let origin = Origin::DylintToml;
        let mut scoped = Scoped {
            table: true,
            ..Scoped::default()
        };
        for (key, value) in entries {
            let name = if key == "default" {
                key.clone()
            } else {
                format!("\"{key}\"")
            };
            let implicit = match parse_implicit(value) {
                Ok(implicit) => implicit,
                Err(problem) => {
                    self.errors.push(format!(
                        "in {origin}, `[{SECTION}.{IMPLICIT}]` entry `{name}` {problem}, e.g. \
                         `{name} = \"charge\"`; found `{value}`"
                    ));
                    continue;
                }
            };
            if key == "default" {
                scoped.default = Some(implicit);
            } else if let Err(problem) = scoped.modules.insert(key, implicit) {
                self.errors.push(format!(
                    "in {origin}, `[{SECTION}.{IMPLICIT}]` has an invalid key `{name}`: {problem}"
                ));
            }
        }
        let default = scoped.default.clone().unwrap_or_default();
        if self.implicit_panics.is_ignore() && !default.is_ignore() {
            self.add_implicit_panics(&default);
        }
        self.implicit_panics = default;
        self.implicit = scoped;
    }

    /// Reads `pointer_widths`: a list of the pointer widths, from 16, 32 and
    /// 64, each once (`warrant_core::widths`).
    fn set_pointer_widths(&mut self, value: &toml::Value, origin: Origin) {
        let problem = if origin != Origin::DylintToml {
            "can only be set in `dylint.toml`".to_owned()
        } else {
            let items: Vec<Result<i64, &str>>;
            let read = match value {
                toml::Value::Array(array) => {
                    items = array
                        .iter()
                        .map(|item| item.as_integer().ok_or(item.type_str()))
                        .collect();
                    widths::Value::List(&items)
                }
                other => widths::Value::Other(other.type_str()),
            };
            match PointerWidths::parse(read) {
                Ok(widths) => {
                    self.pointer_widths = Some(widths);
                    return;
                }
                Err(problem) => problem,
            }
        };
        self.errors.push(format!(
            "in {origin}, `{SECTION}.{WIDTHS}` {problem}, e.g. `{WIDTHS} = [32, 64]`; found \
             `{value}`"
        ));
    }

    /// Adds the entries of [`IMPLICIT_PANICS`] that `implicit` selects: all
    /// of them with `calls`, and otherwise those for the operators of the
    /// kinds it selects ([`implicit::operator_kind`]).
    fn add_implicit_panics(&mut self, implicit: &ImplicitPanics) {
        if implicit.charges(PanicKind::Calls) {
            self.add_file(IMPLICIT_PANICS, Origin::ImplicitPanics);
            return;
        }
        let Ok(mut file) = IMPLICIT_PANICS.parse::<toml::Table>() else {
            return self.add_file(IMPLICIT_PANICS, Origin::ImplicitPanics);
        };
        if let Some(claims) = file
            .get_mut(SECTION)
            .and_then(|section| section.get_mut(CLAIMS))
            .and_then(toml::Value::as_table_mut)
        {
            claims.retain(|key, _| implicit.layers(key).is_some());
        }
        if let Some(section) = file.get(SECTION) {
            self.add_section(section, Origin::ImplicitPanics);
        }
    }

    /// Reads `[warrant_lint.withheld]` in the built-in table: `"pattern" =
    /// "reason"`, a reason for each key whose missing property (or missing
    /// entry) is a decision, not a gap (#71).
    fn add_withheld(&mut self, withheld: &toml::Value) {
        let Some(withheld) = withheld.as_table() else {
            self.errors.push(format!(
                "in {}, `{SECTION}.{WITHHELD}` must be a table of \"path\" = \"reason\"",
                Origin::Builtin
            ));
            return;
        };
        for (key, value) in withheld {
            match value.as_str() {
                Some(reason) => self.withheld.push((key.clone(), reason.to_owned())),
                None => self.errors.push(format!(
                    "in {}, `[{SECTION}.{WITHHELD}]` entry `\"{key}\"` must be a string",
                    Origin::Builtin
                )),
            }
        }
    }

    /// Reads `[warrant_lint.<name>]` in a table shipped with the lint,
    /// which marks entries by what makes them panic: `"key" = "<value>"`,
    /// one of `M`'s values (`[warrant_lint.divisor]`, #74; `index` and
    /// `range`, #83).
    fn marks<M: Mark>(
        &mut self,
        name: &str,
        marks: &toml::Value,
        origin: Origin,
    ) -> BTreeMap<String, M> {
        let spellings: Vec<String> = M::VALUES
            .iter()
            .map(|(spelling, _)| format!("\"{spelling}\""))
            .collect();
        let (last, rest) = spellings.split_last().expect("a value");
        let one_of = |quote: &str| {
            let rest: Vec<String> = rest.iter().map(|s| format!("{quote}{s}{quote}")).collect();
            format!("{} or {quote}{last}{quote}", rest.join(", "))
        };
        let mut read = BTreeMap::new();
        let Some(marks) = marks.as_table() else {
            self.errors.push(format!(
                "in {origin}, `{SECTION}.{name}` must be a table of \"path\" = {}",
                one_of("")
            ));
            return read;
        };
        for (key, value) in marks {
            match value.as_str().and_then(M::parse) {
                Some(mark) => {
                    read.insert(key.clone(), mark);
                }
                None => self.errors.push(format!(
                    "in {origin}, `[{SECTION}.{name}]` entry `\"{key}\"` must be {}; found \
                     `{value}`",
                    one_of("`")
                )),
            }
        }
        read
    }

    /// The built-in table's reason for withholding something from `key`, a
    /// table key (#71), and whether it is given for `key` exactly: that of
    /// an exact pattern for it, or else of the longest `prefix::*` pattern
    /// that covers it, as table entries match.
    pub fn withheld(&self, key: &str) -> Option<(&str, bool)> {
        let mut best: Option<(usize, &str)> = None;
        for (pattern, reason) in &self.withheld {
            let rank = if pattern == key {
                usize::MAX
            } else if let Some(prefix) = pattern.strip_suffix("::*")
                && key.len() > prefix.len() + 2
                && key.starts_with(prefix)
                && key[prefix.len()..].starts_with("::")
            {
                prefix.len()
            } else {
                continue;
            };
            if best.is_none_or(|(so_far, _)| rank > so_far) {
                best = Some((rank, reason));
            }
        }
        best.map(|(rank, reason)| (reason, rank == usize::MAX))
    }

    /// The module of the type in `key`, a table key for a method on a type
    /// (`tokio::io::util::write_all::WriteAll::poll`), if a `dylint.toml`
    /// entry `"<module>::*"` would cover it without touching a decision of
    /// the built-in table (#65, #71): the module is not the crate root,
    /// `avoid` (the trait method's own key, `std::future::Future::poll`, an
    /// entry for which would cover every future) is not under it, and no
    /// built-in entry or `[warrant_lint.withheld]` pattern is under it or
    /// covers it. `None` otherwise: then only the exact key is offered.
    pub fn module_prefix(&self, key: &str, avoid: &str) -> Option<String> {
        // An impl key (#78) is always exact.
        if key.starts_with('<') {
            return None;
        }
        let (ty, _) = key.rsplit_once("::")?;
        let (module, _) = ty.rsplit_once("::")?;
        if !module.contains("::") {
            return None;
        }
        let overlaps = |pattern: &str| {
            let prefix = pattern.strip_suffix("::*");
            let pattern = prefix.unwrap_or(pattern);
            pattern == module
                || pattern
                    .strip_prefix(module)
                    .is_some_and(|rest| rest.starts_with("::"))
                || (prefix.is_some()
                    && module
                        .strip_prefix(pattern)
                        .is_some_and(|rest| rest.starts_with("::")))
        };
        let builtin = self
            .table
            .entries()
            .filter(|entry| entry.source != Origin::DylintToml)
            .map(|entry| entry.pattern.as_str());
        let withheld = self.withheld.iter().map(|(pattern, _)| pattern.as_str());
        if overlaps(avoid) || builtin.chain(withheld).any(overlaps) {
            return None;
        }
        Some(module.to_owned())
    }

    /// Reads `verifier = "flux"`, or `verifier = { name = "flux", commit =
    /// "<commit>" }`: the verifier whose proofs files are read (M3c), which
    /// needs the snapshot directory they are in. The table's `commit` pins
    /// the Flux `cargo warrant prove` must run (M3c-3): the lint only checks
    /// that it is a full commit, since what proved an entry is the proofs
    /// file's header, not this.
    fn set_verifier(&mut self, value: &toml::Value, origin: Origin) {
        let problem = match value {
            _ if origin != Origin::DylintToml => "can only be set in `dylint.toml`".to_owned(),
            toml::Value::String(name) => match Verifier::from_name(name) {
                Some(verifier) => {
                    self.verifier = Some(verifier);
                    return;
                }
                None => NO_SUCH_VERIFIER.to_owned(),
            },
            toml::Value::Table(table) => {
                let name = table.get(VERIFIER_NAME).map(|name| name.as_str());
                let commit = table.get(VERIFIER_COMMIT).map(|commit| commit.as_str());
                let other = table
                    .keys()
                    .find(|key| *key != VERIFIER_NAME && *key != VERIFIER_COMMIT);
                match (name, commit, other) {
                    (_, _, Some(key)) => format!(
                        "has a key `{key}`; it takes `{VERIFIER_NAME}` and `{VERIFIER_COMMIT}`"
                    ),
                    (None, ..) => format!("has no `{VERIFIER_NAME}`"),
                    (Some(None), ..) => format!("has a `{VERIFIER_NAME}` that is not a string"),
                    (_, Some(commit), _)
                        if !commit.is_some_and(warrant_core::proofs::is_commit) =>
                    {
                        format!(
                            "has a `{VERIFIER_COMMIT}` that is not a full git commit, 40 or 64 \
                             lowercase hex digits"
                        )
                    }
                    (Some(Some(name)), commit, _) => match Verifier::from_name(name) {
                        Some(verifier) => {
                            self.verifier = Some(verifier);
                            self.verifier_commit = commit.flatten().map(str::to_owned);
                            return;
                        }
                        None => NO_SUCH_VERIFIER.to_owned(),
                    },
                }
            }
            _ => "must be a string or a table naming a verifier".to_owned(),
        };
        self.errors.push(format!(
            "in {origin}, `{SECTION}.{VERIFIER}` {problem}, e.g. `{VERIFIER} = \"flux\"`, or \
             `{VERIFIER} = {{ {VERIFIER_NAME} = \"flux\", {VERIFIER_COMMIT} = \"<the commit Flux \
             is built from>\" }}` for `cargo warrant prove`; found `{value}`"
        ));
    }

    /// Reads `snapshot = "dir"`: a relative path, so the snapshot lands in
    /// the same place on every machine.
    fn set_snapshot(&mut self, value: &toml::Value, origin: Origin) {
        let problem = match value.as_str() {
            _ if origin != Origin::DylintToml => "can only be set in `dylint.toml`",
            None => "must be a string naming a directory",
            Some("") => "must not be empty",
            Some(dir) if std::path::Path::new(dir).has_root() => {
                "must be relative to the workspace root, not absolute"
            }
            Some(dir) => {
                self.snapshot = Some(dir.to_owned());
                return;
            }
        };
        self.errors.push(format!(
            "in {origin}, `{SECTION}.{SNAPSHOT}` {problem}, e.g. `{SNAPSHOT} = \"warrant\"`; \
             found `{value}`"
        ));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use warrant_core::Effect;

    fn section(text: &str) -> toml::Value {
        let file: toml::Table = text.parse().unwrap();
        file[SECTION].clone()
    }

    /// The module prefix the await help offers (#65): only where an entry
    /// for it touches no decision of the built-in table, and not for
    /// `std::future`, where it would cover every future.
    #[test]
    fn module_prefix_avoids_builtin_decisions() {
        let mut config = Config::default();
        config.add_builtin();
        let poll = "std::future::Future::poll";
        assert_eq!(
            config.module_prefix("tokio::io::util::write_all::WriteAll::poll", poll),
            Some("tokio::io::util::write_all".to_owned())
        );
        // It would cover `Future::poll` itself.
        assert_eq!(config.module_prefix("std::future::Ready::poll", poll), None);
        // Under a withheld prefix, `std::panic::*`.
        assert_eq!(
            config.module_prefix("std::panic::AssertUnwindSafe::poll", poll),
            None
        );
        // Over built-in entries (`std::io::...`).
        assert_eq!(config.module_prefix("std::io::Fut::poll", poll), None);
        // A crate root is not a module prefix to offer.
        assert_eq!(config.module_prefix("ext::Fut::poll", poll), None);
        assert_eq!(config.module_prefix("poll", poll), None);
    }

    #[test]
    fn builtin_table_is_valid() {
        let mut config = Config::default();
        config.add_builtin();
        assert_eq!(config.errors, Vec::<String>::new());
        assert!(config.table.len() > 100, "{}", config.table.len());
    }

    #[test]
    fn user_entries_override_builtin_ones() {
        let mut config = Config::default();
        config.add_builtin();
        assert_eq!(
            config.table.lookup("std::fs::read").unwrap().source,
            Origin::Builtin
        );
        config.add_section(
            &section(
                r#"
                [warrant_lint.claims]
                "std::fs::read" = "idempotent, effects(fs)"
                "#,
            ),
            Origin::DylintToml,
        );
        let entry = config.table.lookup("std::fs::read").unwrap();
        assert_eq!(entry.source, Origin::DylintToml);
        assert_eq!(entry.text, "idempotent, effects(fs)");
        assert!(config.errors.is_empty());
    }

    #[test]
    fn bad_user_entries_are_errors_that_name_the_entry() {
        let mut config = Config::default();
        config.add_section(
            &section(
                r#"
                [warrant_lint]
                claim = 1
                snapshot = "/abs"

                [warrant_lint.claims]
                "ok::fine" = "pure"
                "std::fs::read" = "efects(fs)"
                "std::vec::Vec::<T>::new" = "pure"
                "number" = 3
                "#,
            ),
            Origin::DylintToml,
        );
        assert_eq!(
            config.errors,
            [
                "in `dylint.toml`, `[warrant_lint]` has an unknown key `claim`; expected `claims`, \
                 `default`, `implicit_panics`, `pointer_widths`, `snapshot` or `verifier`",
                "in `dylint.toml`, `warrant_lint.snapshot` must be relative to the workspace \
                 root, not absolute, e.g. `snapshot = \"warrant\"`; found `\"/abs\"`",
                "in `dylint.toml`, `[warrant_lint.claims]` entry `\"number\"` must be a string of \
                 claims, e.g. `\"number\" = \"effects(fs)\"`; found `3`",
                "in `dylint.toml`, `[warrant_lint.claims]` has an invalid entry \
                 `\"std::fs::read\" = \"efects(fs)\"`: invalid claims: unknown claim `efects`; \
                 expected `effects(...)` or one of: deterministic, idempotent, pure",
                "in `dylint.toml`, `[warrant_lint.claims]` has an invalid entry \
                 `\"std::vec::Vec::<T>::new\" = \"pure\"`: invalid path: `<T>` is not a path \
                 segment; write plain names without generic arguments or spaces, e.g. \
                 `std::vec::Vec::new`",
            ]
        );
        // The good entry still applies.
        assert!(config.table.lookup("ok::fine").is_some());
        assert_eq!(config.snapshot, None);
    }

    /// `pointer_widths` (#72): unset by default; a list of widths, or a
    /// configuration error naming the key.
    #[test]
    fn pointer_widths_are_unset_by_default_and_a_list_when_set() {
        let mut config = Config::default();
        config.add_builtin();
        assert_eq!(config.pointer_widths, None);
        let read = |value: &str| {
            let mut config = Config::default();
            config.add_section(
                &section(&format!("[warrant_lint]\npointer_widths = {value}\n")),
                Origin::DylintToml,
            );
            (config.pointer_widths, config.errors)
        };
        assert_eq!(
            read("[64, 32]"),
            (Some(PointerWidths::list(&[32, 64])), Vec::new())
        );
        assert_eq!(
            read("[32, 32]"),
            (
                None,
                vec![
                    "in `dylint.toml`, `warrant_lint.pointer_widths` lists `32` more than once, \
                     e.g. `pointer_widths = [32, 64]`; found `[32, 32]`"
                        .to_owned()
                ]
            )
        );
        assert_eq!(read("[]").1.len(), 1);
        assert_eq!(read("[8, 32]").1.len(), 1);
        assert_eq!(read("64").1.len(), 1);
        let mut builtin = Config::default();
        builtin.add_section(
            &section("[warrant_lint]\npointer_widths = [32, 64]\n"),
            Origin::Builtin,
        );
        assert_eq!(builtin.pointer_widths, None);
        assert_eq!(
            builtin.errors,
            [
                "in the built-in table, `warrant_lint.pointer_widths` can only be set in \
                 `dylint.toml`, e.g. `pointer_widths = [32, 64]`; found `[32, 64]`"
            ]
        );
    }

    #[test]
    fn snapshot_is_off_by_default_and_set_by_a_relative_directory() {
        let mut config = Config::default();
        config.add_builtin();
        assert_eq!(config.snapshot, None);
        config.add_section(
            &section(
                r#"
                [warrant_lint]
                snapshot = "contracts/claims"
                "#,
            ),
            Origin::DylintToml,
        );
        assert!(config.errors.is_empty(), "{:?}", config.errors);
        assert_eq!(config.snapshot.as_deref(), Some("contracts/claims"));

        let mut config = Config::default();
        config.add_section(
            &section(
                r#"
                [warrant_lint]
                snapshot = 1
                "#,
            ),
            Origin::DylintToml,
        );
        assert_eq!(
            config.errors,
            [
                "in `dylint.toml`, `warrant_lint.snapshot` must be a string naming a directory, \
                 e.g. `snapshot = \"warrant\"`; found `1`"
            ]
        );
        assert_eq!(config.snapshot, None);
    }

    /// `verifier` (M3c): unset by default; `"flux"` when set, as a string or
    /// as a table with a pinned commit (M3c-3); anything else, or set
    /// outside `dylint.toml`, is an error.
    #[test]
    fn verifier_is_unset_by_default_and_flux_when_set() {
        let mut config = Config::default();
        config.add_builtin();
        assert_eq!(config.verifier, None);
        let read = |text: &str, origin: Origin| {
            let mut config = Config::default();
            config.add_section(&section(text), origin);
            (config.verifier, config.errors)
        };
        let commit = "94a22733fc198adc88b5f84855c2846dea4874d6";
        assert_eq!(
            read("[warrant_lint]\nverifier = \"flux\"\n", Origin::DylintToml),
            (Some(Verifier::Flux), Vec::new())
        );
        assert_eq!(
            read(
                &format!(
                    "[warrant_lint]\nverifier = {{ name = \"flux\", commit = \"{commit}\" }}\n"
                ),
                Origin::DylintToml
            ),
            (Some(Verifier::Flux), Vec::new())
        );
        let mut config = Config::default();
        config.add_section(
            &section(&format!(
                "[warrant_lint]\nverifier = {{ name = \"flux\", commit = \"{commit}\" }}\n"
            )),
            Origin::DylintToml,
        );
        assert_eq!(config.verifier_commit.as_deref(), Some(commit));
        // Without a commit, the table reads as the string does: only
        // `cargo warrant prove` needs the pin.
        assert_eq!(
            read(
                "[warrant_lint]\nverifier = { name = \"flux\" }\n",
                Origin::DylintToml
            ),
            (Some(Verifier::Flux), Vec::new())
        );
        let help = "e.g. `verifier = \"flux\"`, or `verifier = { name = \"flux\", commit = \"<the \
                    commit Flux is built from>\" }` for `cargo warrant prove`";
        assert_eq!(
            read("[warrant_lint]\nverifier = \"kani\"\n", Origin::DylintToml),
            (
                None,
                vec![format!(
                    "in `dylint.toml`, `warrant_lint.verifier` names no verifier Warrant reads \
                     proofs from; the one it reads is `flux`, {help}; found `\"kani\"`"
                )]
            )
        );
        assert_eq!(
            read("[warrant_lint]\nverifier = 1\n", Origin::DylintToml).1,
            [format!(
                "in `dylint.toml`, `warrant_lint.verifier` must be a string or a table naming a \
                 verifier, {help}; found `1`"
            )]
        );
        for (table, problem) in [
            (
                "{ name = \"flux\", commit = \"94a2273\" }",
                "has a `commit` that is not a full git commit, 40 or 64 lowercase hex digits",
            ),
            (
                "{ name = \"flux\", commit = 1 }",
                "has a `commit` that is not a full git commit, 40 or 64 lowercase hex digits",
            ),
            ("{ commit = \"x\" }", "has no `name`"),
            ("{ name = 1 }", "has a `name` that is not a string"),
            (
                "{ name = \"flux\", rev = \"x\" }",
                "has a key `rev`; it takes `name` and `commit`",
            ),
        ] {
            let (verifier, errors) = read(
                &format!("[warrant_lint]\nverifier = {table}\n"),
                Origin::DylintToml,
            );
            assert_eq!(verifier, None, "{table}");
            assert_eq!(errors.len(), 1, "{table}");
            assert!(
                errors[0].starts_with(&format!(
                    "in `dylint.toml`, `warrant_lint.verifier` {problem}, {help}; found `"
                )),
                "{table}: {}",
                errors[0]
            );
        }
        assert_eq!(
            read("[warrant_lint]\nverifier = \"flux\"\n", Origin::Builtin),
            (
                None,
                vec![format!(
                    "in the built-in table, `warrant_lint.verifier` can only be set in \
                     `dylint.toml`, {help}; found `\"flux\"`"
                )]
            )
        );
    }

    #[test]
    fn implicit_panics_are_ignored_by_default_and_charged_when_set() {
        let claims = |config: &Config, path: &str| {
            let entry = config.table.lookup(path).unwrap();
            (entry.to_string(), entry.source)
        };
        let mut config = Config::default();
        config.add_builtin();
        assert!(config.implicit_panics.is_ignore());
        assert_eq!(
            claims(&config, "i32::pow"),
            (
                "\"i32::*\" = \"pure, deterministic\"".to_owned(),
                Origin::Builtin
            )
        );
        // `"ignore"` is the default, written out.
        config.add_section(
            &section(
                r#"
                [warrant_lint]
                implicit_panics = "ignore"
                "#,
            ),
            Origin::DylintToml,
        );
        assert!(config.errors.is_empty(), "{:?}", config.errors);
        assert!(config.implicit_panics.is_ignore());
        assert_eq!(
            config.table.lookup("i32::pow").unwrap().source,
            Origin::Builtin
        );

        // `"charge"` layers the implicit table over the built-in one, and
        // the section's own entries over both.
        config.add_section(
            &section(
                r#"
                [warrant_lint]
                implicit_panics = "charge"

                [warrant_lint.claims]
                "std::vec::Vec::index" = "pure, deterministic"
                "#,
            ),
            Origin::DylintToml,
        );
        assert!(config.errors.is_empty(), "{:?}", config.errors);
        assert_eq!(config.implicit_panics, ImplicitPanics::charge());
        assert_eq!(
            claims(&config, "i32::pow"),
            (
                "\"i32::pow\" = \"deterministic, effects(may_panic)\"".to_owned(),
                Origin::ImplicitPanics
            )
        );
        assert_eq!(claims(&config, "slice::index").1, Origin::ImplicitPanics);
        assert_eq!(
            claims(&config, "std::vec::Vec::index"),
            (
                "\"std::vec::Vec::index\" = \"pure, deterministic\"".to_owned(),
                Origin::DylintToml
            )
        );
        // What can't panic keeps its built-in entry.
        assert_eq!(claims(&config, "i32::checked_pow").1, Origin::Builtin);
        assert_eq!(claims(&config, "u32::wrapping_add").1, Origin::Builtin);
        assert_eq!(claims(&config, "u32::isqrt").1, Origin::Builtin);
    }

    /// Every built-in entry that leaves out `deterministic` without an
    /// effect to explain it (where the help would otherwise offer a line
    /// saying it is) gives a reason in `[warrant_lint.withheld]` (#71),
    /// except the float prefixes, which stand for methods not read yet. And
    /// every reason is for something: an exact key is listed or one of the
    /// keys left unlisted on purpose, a prefix covers a listed entry.
    #[test]
    fn withheld_reasons_cover_every_decision() {
        let mut config = Config::default();
        config.add_builtin();
        assert_eq!(config.errors, Vec::<String>::new());
        let mut missing = Vec::new();
        for entry in config.table.entries() {
            let key = entry.pattern.as_str();
            let has_effect = entry.claims.effects.iter().any(|e| *e != Effect::MayPanic);
            if entry.claims.is_deterministic() || has_effect || ["f32::*", "f64::*"].contains(&key)
            {
                continue;
            }
            if config.withheld(key).is_none() {
                missing.push(key.to_owned());
            }
        }
        assert_eq!(missing, Vec::<String>::new(), "entries without a reason");
        let unlisted = [
            "std::collections::HashMap::new",
            "std::collections::HashMap::with_capacity",
            "std::collections::HashSet::new",
            "std::collections::HashSet::with_capacity",
            "std::hash::RandomState::new",
            "std::io::Error::last_os_error",
            "std::thread::available_parallelism",
            // Drops left unknown (#64).
            "std::io::PipeReader::drop",
            "std::io::PipeWriter::drop",
            "std::os::fd::OwnedFd::drop",
            "std::os::windows::io::HandleOrInvalid::drop",
            "std::os::windows::io::HandleOrNull::drop",
            "std::os::windows::io::OwnedHandle::drop",
            // Pipes, and `Stdio`s made from what the type doesn't say
            // (#78): left unknown, though a prefix entry or the trait's
            // would match some of them.
            "std::io::pipe",
            "std::io::PipeReader::try_clone",
            "std::io::PipeWriter::try_clone",
            "<std::process::Stdio as std::convert::From<std::io::PipeReader>>::from",
            "<std::process::Stdio as std::convert::From<std::io::PipeWriter>>::from",
            "<std::process::Stdio as std::convert::From<std::os::fd::OwnedFd>>::from",
            "<std::process::Stdio as std::convert::From<std::os::windows::io::OwnedHandle>>::from",
            "std::process::Stdio::from",
            "std::process::Stdio::from_raw_fd",
            "std::process::Stdio::from_raw_handle",
            // Forcing a lazy value (#85): checked through its initialiser
            // where the lint sees it, unknown elsewhere, though the trait's
            // entry would match `deref`.
            "std::cell::LazyCell::deref",
            "std::cell::LazyCell::deref_mut",
            "std::cell::LazyCell::force",
            "std::cell::LazyCell::force_mut",
            "std::sync::LazyLock::deref",
            "std::sync::LazyLock::deref_mut",
            "std::sync::LazyLock::force",
            "std::sync::LazyLock::force_mut",
        ];
        for (pattern, reason) in &config.withheld {
            assert!(!reason.is_empty(), "{pattern}");
            if let Some(prefix) = pattern.strip_suffix("::*") {
                let under = format!("{prefix}::");
                assert!(
                    config
                        .table
                        .entries()
                        .any(|entry| entry.pattern.as_str().starts_with(&under)),
                    "{pattern} covers no entry"
                );
            } else if unlisted.contains(&pattern.as_str()) {
                assert!(
                    config
                        .table
                        .lookup(pattern)
                        .is_none_or(|entry| entry.pattern.is_prefix()),
                    "{pattern} is listed"
                );
            } else {
                assert!(
                    config.table.lookup(pattern).is_some(),
                    "{pattern} is neither listed nor left out"
                );
            }
        }
        // An exact reason beats a prefix's; an unlisted key needs an exact one.
        assert_eq!(
            config
                .withheld("std::collections::HashMap::new")
                .map(|(r, exact)| (&r[..9], exact)),
            Some(("it seeds ", true))
        );
        assert_eq!(
            config
                .withheld("std::collections::HashMap::values")
                .map(|(_, exact)| exact),
            Some(false)
        );
        assert_eq!(config.withheld("f64::to_owned"), None);
        assert!(config.withheld("f64::sin").is_some());
    }

    /// The implicit table only trades `pure` for `may_panic`: every entry is
    /// `deterministic, effects(may_panic)`, and where the built-in table
    /// already answers for its key, it says `pure, deterministic` (a key with
    /// no built-in entry is a type's method under a trait entry that says
    /// so, `Instant + Duration`).
    #[test]
    fn implicit_panics_only_add_may_panic() {
        let mut builtin = Config::default();
        builtin.add_builtin();
        let mut implicit = Config::default();
        implicit.add_file(IMPLICIT_PANICS, Origin::ImplicitPanics);
        assert_eq!(implicit.errors, Vec::<String>::new());
        assert!(implicit.table.len() > 600, "{}", implicit.table.len());
        let mut unlisted = Vec::new();
        for entry in implicit.table.entries() {
            let key = entry.pattern.as_str();
            assert!(!entry.pattern.is_prefix(), "{entry}: exact keys only");
            assert_eq!(entry.text, "deterministic, effects(may_panic)", "{entry}");
            match builtin.table.lookup(key) {
                Some(was) => assert_eq!(was.text, "pure, deterministic", "{entry} replaces {was}"),
                None => unlisted.push(key.to_owned()),
            }
        }
        unlisted.sort();
        assert_eq!(
            unlisted,
            [
                "std::ops::RangeFrom::next",
                "std::ops::RangeFrom::nth",
                "std::time::Instant::add",
                "std::time::Instant::add_assign",
                "std::time::Instant::sub",
                "std::time::Instant::sub_assign",
                "std::time::SystemTime::add",
                "std::time::SystemTime::add_assign",
                "std::time::SystemTime::sub",
                "std::time::SystemTime::sub_assign",
            ]
        );
        for ty in [
            "std::ops::RangeFrom",
            "std::time::Instant",
            "std::time::SystemTime",
        ] {
            for (method, trait_method) in [
                ("next", "std::iter::Iterator::next"),
                ("nth", "std::iter::Iterator::nth"),
                ("add", "std::ops::Add::add"),
                ("add_assign", "std::ops::AddAssign::add_assign"),
                ("sub", "std::ops::Sub::sub"),
                ("sub_assign", "std::ops::SubAssign::sub_assign"),
            ] {
                let key = format!("{ty}::{method}");
                if !unlisted.contains(&key) {
                    continue;
                }
                let found = builtin
                    .table
                    .lookup_method(Some(&key), Some(trait_method))
                    .unwrap();
                assert_eq!(found.claims.to_string(), "deterministic, pure", "{key}");
            }
        }
    }

    /// `[warrant_lint.divisor]` marks exactly the entries whose only
    /// implicit panic is their divisor (#74), each with the divisors that
    /// make it panic, and only entries the implicit table lists. The set is
    /// spelled out here, not derived from method names, so a key added to
    /// or dropped from the file fails the test.
    #[test]
    fn divisor_entries_are_the_division_family() {
        let mut implicit = Config::default();
        implicit.add_file(IMPLICIT_PANICS, Origin::ImplicitPanics);
        assert_eq!(implicit.errors, Vec::<String>::new());
        // Panic on a zero divisor, and on a signed type's `MIN / -1`.
        let zero_or_minus_one = [
            "div",
            "div_assign",
            "div_ceil",
            "div_euclid",
            "div_exact",
            "div_floor",
            "rem",
            "rem_assign",
            "rem_euclid",
            "strict_div",
            "strict_div_euclid",
            "strict_rem",
            "strict_rem_euclid",
        ];
        // Wrap or saturate `MIN / -1`: only zero panics.
        let zero = [
            "overflowing_div",
            "overflowing_div_euclid",
            "overflowing_rem",
            "overflowing_rem_euclid",
            "saturating_div",
            "wrapping_div",
            "wrapping_div_euclid",
            "wrapping_rem",
            "wrapping_rem_euclid",
        ];
        let mut expected = BTreeMap::new();
        for ty in [
            "i8", "i16", "i32", "i64", "i128", "isize", "u8", "u16", "u32", "u64", "u128", "usize",
        ] {
            let signed = ty.starts_with('i');
            for method in zero_or_minus_one {
                let divisor = if signed {
                    Divisor::ZeroOrMinusOne
                } else {
                    Divisor::Zero
                };
                expected.insert(format!("{ty}::{method}"), divisor);
            }
            for method in zero {
                expected.insert(format!("{ty}::{method}"), Divisor::Zero);
            }
        }
        for (key, divisor) in [
            ("std::num::Wrapping::div", Divisor::Zero),
            ("std::num::Wrapping::div_assign", Divisor::Zero),
            ("std::num::Wrapping::rem", Divisor::Zero),
            ("std::num::Wrapping::rem_assign", Divisor::Zero),
            ("std::num::Saturating::div", Divisor::Zero),
            ("std::num::Saturating::div_assign", Divisor::Zero),
            // `Saturating`'s `%` is the built-in one.
            ("std::num::Saturating::rem", Divisor::ZeroOrMinusOne),
            ("std::num::Saturating::rem_assign", Divisor::ZeroOrMinusOne),
        ] {
            expected.insert(key.to_owned(), divisor);
        }
        assert_eq!(implicit.divisors, expected);
        for key in implicit.divisors.keys() {
            let entry = implicit.table.lookup(key).expect("listed in the claims");
            assert_eq!(entry.pattern.as_str(), key);
            assert!(entry.claims.effects.contains(&Effect::MayPanic), "{key}");
        }
        // It overflows past the maximum for any divisor.
        assert!(!implicit.divisors.contains_key("u8::next_multiple_of"));
        assert!(implicit.table.lookup("u8::next_multiple_of").is_some());

        // Only the implicit table may say it.
        let mut config = Config::default();
        config.add_section(
            &section("[warrant_lint.divisor]\n\"i32::div\" = \"zero\""),
            Origin::DylintToml,
        );
        assert_eq!(
            config.errors,
            [
                "in `dylint.toml`, `[warrant_lint]` has an unknown key `divisor`; expected \
                 `claims`, `default`, `implicit_panics`, `pointer_widths`, `snapshot` or `verifier`"
            ]
        );
        assert!(config.divisors.is_empty());
        let mut config = Config::default();
        config.add_section(
            &section("[warrant_lint.divisor]\n\"i32::div\" = \"nonzero\""),
            Origin::ImplicitPanics,
        );
        assert_eq!(
            config.errors,
            [
                "in the built-in table's implicit panics (`implicit_panics` in `dylint.toml`), \
                 `[warrant_lint.divisor]` entry `\"i32::div\"` must be `\"zero\"` or `\"zero or \
                 -1\"`; found `\"nonzero\"`"
            ]
        );
    }

    /// `[warrant_lint.index]` and `[warrant_lint.range]` mark exactly the
    /// built-in entries whose only documented panic an index of `0`, or a
    /// range with one bound or none, rules out (#83), each read against the
    /// pinned nightly's std. Spelled out here, so a key added to or dropped
    /// from `std.toml` fails the test; and only `std.toml` may set them.
    #[test]
    fn index_and_range_entries_are_the_families() {
        let mut builtin = Config::default();
        builtin.add_builtin();
        assert_eq!(builtin.errors, Vec::<String>::new());
        let past_end = IndexPanic::PastEnd;
        let both = IndexPanic::PastEndOrOffCharBoundary;
        let expected: BTreeMap<String, IndexPanic> = [
            ("slice::rotate_left", past_end),
            ("slice::rotate_right", past_end),
            ("slice::split_at", past_end),
            ("slice::split_at_mut", past_end),
            ("std::collections::VecDeque::insert", past_end),
            ("std::collections::VecDeque::rotate_left", past_end),
            ("std::collections::VecDeque::rotate_right", past_end),
            ("std::collections::VecDeque::split_off", past_end),
            ("std::vec::Vec::insert", past_end),
            ("std::vec::Vec::split_off", past_end),
            ("std::string::String::insert", both),
            ("std::string::String::insert_str", both),
            ("std::string::String::split_off", both),
            ("std::string::String::truncate", IndexPanic::OffCharBoundary),
            ("str::split_at", both),
            ("str::split_at_mut", both),
        ]
        .into_iter()
        .map(|(key, mark)| (key.to_owned(), mark))
        .collect();
        assert_eq!(builtin.indices, expected);
        let order = RangePanic::OutOfOrder;
        let past_end = RangePanic::OutOfOrderOrPastEnd;
        let chars = RangePanic::OutOfOrderPastEndOrOffCharBoundary;
        let expected: BTreeMap<String, RangePanic> = [
            ("std::collections::BTreeMap::range", order),
            ("std::collections::BTreeMap::range_mut", order),
            ("std::collections::BTreeSet::range", order),
            ("std::collections::VecDeque::drain", past_end),
            ("std::collections::VecDeque::range", past_end),
            ("std::vec::Vec::drain", past_end),
            ("std::vec::Vec::extend_from_within", past_end),
            ("std::vec::Vec::splice", past_end),
            ("std::string::String::drain", chars),
            ("std::string::String::replace_range", chars),
        ]
        .into_iter()
        .map(|(key, mark)| (key.to_owned(), mark))
        .collect();
        assert_eq!(builtin.ranges, expected);
        // Each is an exact entry of the table, whose only effect is
        // `may_panic`, so taking it leaves `pure, deterministic`.
        for key in builtin.indices.keys().chain(builtin.ranges.keys()) {
            let entry = builtin.table.lookup(key).expect("listed in the claims");
            assert_eq!(entry.pattern.as_str(), key);
            assert_eq!(
                entry.claims.to_string(),
                "deterministic, effects(may_panic)",
                "{key}"
            );
        }
        // An index of `0` does not help these: they panic on an empty one.
        for key in [
            "std::vec::Vec::remove",
            "std::vec::Vec::swap_remove",
            "std::string::String::remove",
        ] {
            assert!(builtin.table.lookup(key).is_some(), "{key}");
            assert!(!builtin.indices.contains_key(key), "{key}");
        }

        // Only the built-in table may say it.
        let mut config = Config::default();
        config.add_section(
            &section(
                "[warrant_lint.index]\n\"my::insert\" = \"past the end\"\n\
                 [warrant_lint.range]\n\"my::range\" = \"out of order\"",
            ),
            Origin::DylintToml,
        );
        assert_eq!(
            config.errors,
            [
                "in `dylint.toml`, `[warrant_lint]` has an unknown key `index`; expected `claims`, \
                 `default`, `implicit_panics`, `pointer_widths`, `snapshot` or `verifier`",
                "in `dylint.toml`, `[warrant_lint]` has an unknown key `range`; expected `claims`, \
                 `default`, `implicit_panics`, `pointer_widths`, `snapshot` or `verifier`",
            ]
        );
        assert!(config.indices.is_empty() && config.ranges.is_empty());
        let mut config = Config::default();
        config.add_section(
            &section(
                "[warrant_lint.index]\n\"my::insert\" = \"zero\"\n\
                 [warrant_lint]\nrange = 3",
            ),
            Origin::Builtin,
        );
        assert_eq!(
            config.errors,
            [
                "in the built-in table, `[warrant_lint.index]` entry `\"my::insert\"` must be \
                 `\"past the end\"`, `\"off a char boundary\"` or `\"past the end or off a char \
                 boundary\"`; found `\"zero\"`",
                "in the built-in table, `warrant_lint.range` must be a table of \"path\" = \"out \
                 of order\", \"out of order or past the end\" or \"out of order, past the end or \
                 off a char boundary\"",
            ]
        );
    }

    /// A list selects kinds; `calls` layers the whole implicit table, and
    /// `bounds`, `division` and `overflow` only the entries of their
    /// operators (`&a / b` calls std's `u32::div`); the lint charges the
    /// rest at rustc's checks.
    #[test]
    fn implicit_panics_by_kind() {
        let read = |value: &str| {
            let mut config = Config::default();
            config.add_builtin();
            config.add_section(
                &section(&format!("[warrant_lint]\nimplicit_panics = {value}")),
                Origin::DylintToml,
            );
            assert!(config.errors.is_empty(), "{:?}", config.errors);
            config
        };
        let ops = read("[\"bounds\", \"division\", \"overflow\"]");
        assert!(ops.implicit_panics.charges(PanicKind::Overflow));
        assert!(!ops.implicit_panics.charges(PanicKind::Calls));
        assert_eq!(
            ops.table.lookup("i32::pow").unwrap().source,
            Origin::Builtin
        );
        let source = |config: &Config, key: &str| config.table.lookup(key).unwrap().source;
        let division = read("[\"division\"]");
        for key in ["u32::div", "i8::rem_assign", "std::num::Wrapping::div"] {
            assert_eq!(source(&division, key), Origin::ImplicitPanics, "{key}");
        }
        for key in ["u32::add", "u32::div_euclid", "slice::index", "u8::sum"] {
            assert_eq!(source(&division, key), Origin::Builtin, "{key}");
        }
        for key in ["u32::add", "i64::neg", "usize::shl_assign"] {
            assert_eq!(source(&ops, key), Origin::ImplicitPanics, "{key}");
        }
        for key in ["slice::index", "std::vec::Vec::index_mut", "str::index"] {
            assert_eq!(source(&ops, key), Origin::ImplicitPanics, "{key}");
        }
        assert_eq!(
            source(&ops, "std::collections::HashMap::index"),
            Origin::Builtin
        );
        let calls = read("[\"calls\"]");
        assert_eq!(
            calls.table.lookup("i32::pow").unwrap().source,
            Origin::ImplicitPanics
        );
        assert!(!calls.implicit_panics.charges(PanicKind::Bounds));
        assert!(read("[]").implicit_panics.is_ignore());
        assert_eq!(
            read("[\"division\", \"bounds\", \"calls\"]").implicit_panics,
            ImplicitPanics::charge()
        );
    }

    /// `[warrant_lint.implicit_panics]` (#113): a claims table layered for
    /// each value, and for the kinds two values share; the section's own
    /// entries over each.
    #[test]
    fn implicit_panics_by_module() {
        let mut config = Config::default();
        config.add_builtin();
        config.add_section(
            &section(
                r#"
                [warrant_lint.implicit_panics]
                default = "charge"
                "app::ops" = ["bounds", "overflow"]
                "app::quiet" = "ignore"

                [warrant_lint.claims]
                "std::vec::Vec::index" = "pure, deterministic"
                "#,
            ),
            Origin::DylintToml,
        );
        assert!(config.errors.is_empty(), "{:?}", config.errors);
        assert_eq!(config.implicit_panics, ImplicitPanics::charge());
        assert!(config.implicit.table);
        let source = |table: &Table<Origin>, key: &str| table.lookup(key).map(|entry| entry.source);
        let ops = ImplicitPanics::list(&[PanicKind::Bounds, PanicKind::Overflow]);
        let bounds = ImplicitPanics::list(&[PanicKind::Bounds]);
        // The default's table is `table`, with `calls` layered.
        assert!(std::ptr::eq(
            config.table_for(&ImplicitPanics::charge()),
            &config.table
        ));
        assert_eq!(
            source(&config.table, "i32::pow"),
            Some(Origin::ImplicitPanics)
        );
        let table = config.table_for(&ops);
        assert_eq!(source(table, "i32::pow"), Some(Origin::Builtin));
        assert_eq!(source(table, "i32::add"), Some(Origin::ImplicitPanics));
        assert_eq!(source(table, "slice::index"), Some(Origin::ImplicitPanics));
        assert_eq!(
            source(table, "std::vec::Vec::index"),
            Some(Origin::DylintToml)
        );
        let table = config.table_for(&ImplicitPanics::ignore());
        assert_ne!(source(table, "slice::index"), Some(Origin::ImplicitPanics));
        assert_eq!(
            source(table, "std::vec::Vec::index"),
            Some(Origin::DylintToml)
        );
        // What `"app::ops"` and the default share, for a `requires` callee
        // in one called from the other.
        assert!(config.tables.contains_key(&layer_key(&bounds)));
        let table = config.table_for(&bounds);
        assert_eq!(source(table, "i32::add"), Some(Origin::Builtin));
        assert_eq!(source(table, "slice::index"), Some(Origin::ImplicitPanics));
        assert_eq!(config.tables.len(), 3);
        assert!(!config.divisors.is_empty());
    }

    #[test]
    fn bad_implicit_panics_tables_are_errors() {
        let mut config = Config::default();
        config.add_section(
            &section(
                r#"
                [warrant_lint.implicit_panics]
                default = true
                "app::*" = "charge"
                "app ops" = "charge"
                "app::x" = ["index"]
                "app::y" = ["overflow"]
                "#,
            ),
            Origin::DylintToml,
        );
        assert_eq!(
            config.errors,
            [
                "in `dylint.toml`, `[warrant_lint.implicit_panics]` has an invalid key \
                 `\"app ops\"`: a key names a crate or a module: its path, the crate's name \
                 first, as in `\"app::ops\"`, or `default` for everywhere else",
                "in `dylint.toml`, `[warrant_lint.implicit_panics]` has an invalid key \
                 `\"app::*\"`: an entry covers the module it names and everything in it, so \
                 write the module's path without `::*`, e.g. `\"app\"`",
                "in `dylint.toml`, `[warrant_lint.implicit_panics]` entry `\"app::x\"` lists an \
                 unknown kind `\"index\"`; the kinds are `\"calls\"`, `\"bounds\"`, \
                 `\"division\"` and `\"overflow\"`, e.g. `\"app::x\" = \"charge\"`; found \
                 `[\"index\"]`",
                "in `dylint.toml`, `[warrant_lint.implicit_panics]` entry `default` must be \
                 `\"charge\"`, `\"ignore\"` (the default) or a list of the kinds to charge, \
                 from `\"calls\"`, `\"bounds\"`, `\"division\"` and `\"overflow\"`, e.g. \
                 `default = \"charge\"`; found `true`",
            ]
        );
        assert!(config.implicit_panics.is_ignore());
        let (key, value) = config.implicit.for_module("app::y::z");
        assert_eq!(key, Some("app::y"));
        assert!(value.charges(PanicKind::Overflow));
    }

    #[test]
    fn bad_implicit_panics_are_errors() {
        const MUST: &str = "must be `\"charge\"`, `\"ignore\"` (the default) or a list of the \
                            kinds to charge, from `\"calls\"`, `\"bounds\"`, `\"division\"` and \
                            `\"overflow\"`";
        for (value, problem) in [
            ("true", MUST.to_owned()),
            ("\"Charge\"", MUST.to_owned()),
            (
                "[\"charge\"]",
                "lists an unknown kind `\"charge\"`; the kinds are `\"calls\"`, `\"bounds\"`, \
                 `\"division\"` and `\"overflow\"`"
                    .to_owned(),
            ),
            (
                "[\"bounds\", \"division\", \"bounds\"]",
                "lists `\"bounds\"` more than once".to_owned(),
            ),
            (
                "[1]",
                "must list kinds as strings, from `\"calls\"`, `\"bounds\"`, `\"division\"` and \
                 `\"overflow\"`; found an integer in the list"
                    .to_owned(),
            ),
        ] {
            let mut config = Config::default();
            config.add_section(
                &section(&format!("[warrant_lint]\nimplicit_panics = {value}")),
                Origin::DylintToml,
            );
            assert_eq!(
                config.errors,
                [format!(
                    "in `dylint.toml`, `warrant_lint.implicit_panics` {problem}, e.g. \
                     `implicit_panics = \"charge\"`; found `{value}`"
                )]
            );
            assert!(config.implicit_panics.is_ignore());
            assert!(config.table.is_empty());
        }
        let mut config = Config::default();
        config.add_section(
            &section("[warrant_lint]\nimplicit_panics = \"charge\""),
            Origin::Builtin,
        );
        assert_eq!(
            config.errors,
            [
                "in the built-in table, `warrant_lint.implicit_panics` can only be set in \
                 `dylint.toml`, e.g. `implicit_panics = \"charge\"`; found `\"charge\"`"
            ]
        );
        assert!(config.implicit_panics.is_ignore());
    }

    #[test]
    fn defaults_are_off_by_default_and_read_from_dylint_toml() {
        let mut config = Config::default();
        config.add_builtin();
        assert!(config.defaults.is_empty());
        config.add_section(
            &section(
                r#"
                [warrant_lint.default]
                "sim" = "pure, deterministic"
                "sim::debug" = "effects(console)"
                "app::rules" = "pure"
                "#,
            ),
            Origin::DylintToml,
        );
        assert!(config.errors.is_empty(), "{:?}", config.errors);
        let found = |module: &str| {
            config
                .defaults
                .lookup(module)
                .map(|entry| entry.to_string())
        };
        // The most specific module wins.
        assert_eq!(
            found("sim::world").as_deref(),
            Some("\"sim\" = \"pure, deterministic\"")
        );
        assert_eq!(
            found("sim::debug::dump").as_deref(),
            Some("\"sim::debug\" = \"effects(console)\"")
        );
        assert_eq!(
            found("app::rules::score").as_deref(),
            Some("\"app::rules\" = \"pure\"")
        );
        assert_eq!(found("app"), None);
        assert_eq!(found("app::main"), None);
        // Defaults and the claims table are separate: no table entry appears.
        assert!(config.table.lookup("sim::world::step").is_none());
    }

    #[test]
    fn bad_defaults_are_errors_that_name_the_entry() {
        let mut config = Config::default();
        config.add_section(
            &section(
                r#"
                [warrant_lint.default]
                "sim" = "pure, deterministic"
                "app::*" = "pure"
                "app::Vec<T>" = "pure"
                "gen" = "pure, determinstic"
                "net" = "assert(idempotent), effects(network)"
                "num" = 3
                "std::collections" = "pure"
                "#,
            ),
            Origin::DylintToml,
        );
        assert_eq!(
            config.errors,
            [
                "in `dylint.toml`, `[warrant_lint.default]` has an invalid entry `\"app::*\" = \
                 \"pure\"`: invalid path: a default covers the module it names and everything in \
                 it, so write the module's path without `::*`, e.g. `\"app\"`",
                "in `dylint.toml`, `[warrant_lint.default]` has an invalid entry `\"app::Vec<T>\" \
                 = \"pure\"`: invalid path: `Vec<T>` is not a path segment; write plain names \
                 without generic arguments or spaces, e.g. `std::vec::Vec::new`",
                "in `dylint.toml`, `[warrant_lint.default]` has an invalid entry `\"gen\" = \
                 \"pure, determinstic\"`: invalid claims: unknown claim `determinstic`; expected \
                 `effects(...)` or one of: deterministic, idempotent, pure",
                "in `dylint.toml`, `[warrant_lint.default]` has an invalid entry `\"net\" = \
                 \"assert(idempotent), effects(network)\"`: invalid claims: a default is checked \
                 against every function it covers, never asserted; write `idempotent`, and give a \
                 function that can only assert it its own `#[warrant(assert(idempotent), ...)]`",
                "in `dylint.toml`, `[warrant_lint.default]` entry `\"num\"` must be a string of \
                 claims, e.g. `\"num\" = \"pure, deterministic\"`; found `3`",
                "in `dylint.toml`, `[warrant_lint.default]` has an invalid entry \
                 `\"std::collections\" = \"pure\"`: a default is checked against the functions it \
                 covers when their crate is linted, and `std` never is; give its functions claims \
                 in `[warrant_lint.claims]` instead",
            ]
        );
        // The good entry still applies.
        assert!(config.defaults.lookup("sim").is_some());

        let mut config = Config::default();
        config.add_section(
            &section(
                r#"
                [warrant_lint]
                default = "pure"
                "#,
            ),
            Origin::DylintToml,
        );
        assert_eq!(
            config.errors,
            [
                "in `dylint.toml`, `warrant_lint.default` must be a table of \"crate or module\" \
                 = \"claims\", e.g. `[warrant_lint.default]` then `\"sim\" = \"pure, \
                 deterministic\"`"
            ]
        );
        // The built-in table can't set defaults.
        let mut config = Config::default();
        config.add_section(
            &section(
                r#"
                [warrant_lint.default]
                "core" = "pure"
                "#,
            ),
            Origin::Builtin,
        );
        assert_eq!(
            config.errors,
            ["in the built-in table, `[warrant_lint.default]` can only be set in `dylint.toml`"]
        );
        assert!(config.defaults.is_empty());
    }
}
