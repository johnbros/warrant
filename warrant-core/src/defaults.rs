//! Default claims for whole crates or modules (#23, provisional): every
//! function defined there with no `#[warrant]` of its own is checked as if it
//! carried the default, and is seen with it by its callers.
//!
//! ```text
//! "sim"         = "pure, deterministic"   the crate `sim` and every module in it
//! "app::rules"  = "pure"                  the module `app::rules` and below
//! ```
//!
//! A key names a module: a crate's name (as rustc spells it, with
//! underscores) or a path to a module in it. A default always covers the
//! module and everything below, so there is no `::*` form, and no key for one
//! function, which carries a `#[warrant]` instead. The most specific default
//! wins: a longer module path beats a shorter one.
//!
//! A value is a claim in the attribute's grammar. `assert(...)` is rejected:
//! a default is checked against the body of every function it covers, never
//! asserted.

use std::collections::BTreeMap;
use std::fmt;

use crate::{Claims, Entry, Pattern, PatternError, Property, SyntaxError};

/// Default claims for modules, looked up by the most specific module.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Defaults<S> {
    entries: BTreeMap<String, Entry<S>>,
}

impl<S> Default for Defaults<S> {
    fn default() -> Self {
        Defaults {
            entries: BTreeMap::new(),
        }
    }
}

/// Why a default could not be read. Names the entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DefaultError {
    /// The key as written.
    pub key: String,
    /// The value as written.
    pub value: String,
    /// What is wrong with it.
    pub kind: DefaultErrorKind,
}

/// What is wrong with a default.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DefaultErrorKind {
    /// The key is not a valid path.
    Path(PatternError),
    /// The key ends in `::*`.
    Wildcard,
    /// The value is not a valid list of claims.
    Claims(SyntaxError),
    /// The value uses `assert(...)`. The first property it asserts.
    Asserted(Property),
}

impl fmt::Display for DefaultError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let entry = format!("`\"{}\" = \"{}\"`", self.key, self.value);
        match &self.kind {
            DefaultErrorKind::Path(error) => write!(f, "{entry}: invalid path: {error}"),
            DefaultErrorKind::Wildcard => write!(
                f,
                "{entry}: invalid path: a default covers the module it names and everything in \
                 it, so write the module's path without `::*`, e.g. `\"{}\"`",
                self.key.strip_suffix("::*").unwrap_or("my_crate")
            ),
            DefaultErrorKind::Claims(error) => write!(f, "{entry}: invalid claims: {error}"),
            DefaultErrorKind::Asserted(property) => write!(
                f,
                "{entry}: invalid claims: a default is checked against every function it covers, \
                 never asserted; write `{property}`, and give a function that can only assert it \
                 its own `#[warrant(assert({property}), ...)]`"
            ),
        }
    }
}

impl std::error::Error for DefaultError {}

impl<S> Defaults<S> {
    /// No defaults.
    pub fn new() -> Self {
        Self::default()
    }

    /// Parses `"module" = "claims"` and adds it, replacing any default for
    /// the same module. Returns the default it replaced.
    pub fn insert(
        &mut self,
        key: &str,
        value: &str,
        source: S,
    ) -> Result<Option<Entry<S>>, DefaultError> {
        let error = |kind| DefaultError {
            key: key.to_owned(),
            value: value.to_owned(),
            kind,
        };
        if key.starts_with('<') {
            return Err(error(DefaultErrorKind::Path(PatternError::BadImpl(
                "a default names a module, not one impl's method; give the impl's method its own \
                 `#[warrant(...)]`, or name the module it is in"
                    .into(),
            ))));
        }
        let pattern = Pattern::parse(key).map_err(|e| {
            error(match e {
                PatternError::BareWildcard => DefaultErrorKind::Wildcard,
                e => DefaultErrorKind::Path(e),
            })
        })?;
        if pattern.is_prefix() {
            return Err(error(DefaultErrorKind::Wildcard));
        }
        let claims = Claims::parse(value).map_err(|e| error(DefaultErrorKind::Claims(e)))?;
        if let Some(&property) = claims.asserted.iter().next() {
            return Err(error(DefaultErrorKind::Asserted(property)));
        }
        let entry = Entry {
            pattern,
            claims,
            text: value.to_owned(),
            source,
        };
        Ok(self.entries.insert(key.to_owned(), entry))
    }

    /// The default for a function defined in `module` (`sim::world`, the
    /// crate's name first), if any: the one for the longest module path
    /// that is `module` or contains it.
    ///
    /// ```
    /// use warrant_core::Defaults;
    ///
    /// let mut defaults = Defaults::new();
    /// defaults.insert("sim", "pure, deterministic", ()).unwrap();
    /// defaults.insert("sim::debug", "effects(console)", ()).unwrap();
    ///
    /// assert_eq!(defaults.lookup("sim").unwrap().text, "pure, deterministic");
    /// assert_eq!(defaults.lookup("sim::world").unwrap().text, "pure, deterministic");
    /// assert_eq!(defaults.lookup("sim::debug::dump").unwrap().text, "effects(console)");
    /// assert!(defaults.lookup("simulation").is_none());
    /// assert!(defaults.lookup("app").is_none());
    /// ```
    pub fn lookup(&self, module: &str) -> Option<&Entry<S>> {
        let mut end = module.len();
        loop {
            if let Some(entry) = self.entries.get(&module[..end]) {
                return Some(entry);
            }
            end = module[..end].rfind("::")?;
        }
    }

    /// The defaults for modules of crate `krate`, ordered by module path.
    pub fn for_crate<'a>(&'a self, krate: &'a str) -> impl Iterator<Item = &'a Entry<S>> + 'a {
        self.entries.values().filter(move |entry| {
            let key = entry.pattern.as_str();
            key == krate
                || key
                    .strip_prefix(krate)
                    .is_some_and(|rest| rest.starts_with("::"))
        })
    }

    /// Every default, ordered by module path.
    pub fn entries(&self) -> impl Iterator<Item = &Entry<S>> {
        self.entries.values()
    }

    /// Whether there are no defaults.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn defaults(entries: &[(&str, &str)]) -> Defaults<()> {
        let mut defaults = Defaults::new();
        for (key, value) in entries {
            defaults.insert(key, value, ()).unwrap();
        }
        defaults
    }

    fn found<'d>(defaults: &'d Defaults<()>, module: &str) -> Option<&'d str> {
        defaults.lookup(module).map(|e| e.pattern.as_str())
    }

    #[test]
    fn the_most_specific_module_wins_whatever_the_order() {
        let entries = [
            ("sim", "pure, deterministic"),
            ("sim::debug", "effects(console)"),
            ("sim::debug::trace", "effects(console, fs)"),
            ("app::rules", "pure"),
        ];
        let forward = defaults(&entries);
        let mut reversed = entries;
        reversed.reverse();
        let backward = defaults(&reversed);
        for d in [&forward, &backward] {
            assert_eq!(found(d, "sim"), Some("sim"));
            assert_eq!(found(d, "sim::world"), Some("sim"));
            assert_eq!(found(d, "sim::debug"), Some("sim::debug"));
            assert_eq!(found(d, "sim::debug::fmt"), Some("sim::debug"));
            assert_eq!(found(d, "sim::debug::trace"), Some("sim::debug::trace"));
            assert_eq!(found(d, "sim::debugger"), Some("sim"));
            assert_eq!(found(d, "app"), None);
            assert_eq!(found(d, "app::rules"), Some("app::rules"));
            assert_eq!(found(d, "app::rules::scoring"), Some("app::rules"));
            assert_eq!(found(d, "app::rulesx"), None);
            assert_eq!(found(d, "simx"), None);
        }
    }

    #[test]
    fn for_crate_lists_that_crates_defaults_in_order() {
        let d = defaults(&[
            ("sim::debug", "effects(console)"),
            ("sim", "pure, deterministic"),
            ("simx", "pure"),
            ("app::rules", "pure"),
        ]);
        let keys: Vec<&str> = d.for_crate("sim").map(|e| e.pattern.as_str()).collect();
        assert_eq!(keys, ["sim", "sim::debug"]);
        let keys: Vec<&str> = d.for_crate("app").map(|e| e.pattern.as_str()).collect();
        assert_eq!(keys, ["app::rules"]);
        assert_eq!(d.for_crate("store").count(), 0);
    }

    #[test]
    fn bad_defaults_name_the_entry() {
        let mut d: Defaults<()> = Defaults::new();
        let error = |d: &mut Defaults<()>, key: &str, value: &str| {
            d.insert(key, value, ()).unwrap_err().to_string()
        };
        assert_eq!(
            error(&mut d, "sim::*", "pure"),
            "`\"sim::*\" = \"pure\"`: invalid path: a default covers the module it names and \
             everything in it, so write the module's path without `::*`, e.g. `\"sim\"`"
        );
        assert_eq!(
            error(&mut d, "*", "pure"),
            "`\"*\" = \"pure\"`: invalid path: a default covers the module it names and \
             everything in it, so write the module's path without `::*`, e.g. `\"my_crate\"`"
        );
        assert_eq!(
            error(&mut d, "sim::Vec<T>", "pure"),
            "`\"sim::Vec<T>\" = \"pure\"`: invalid path: `Vec<T>` is not a path segment; write \
             plain names without generic arguments or spaces, e.g. `std::vec::Vec::new`"
        );
        // A table's key for one impl (#78) names no module.
        assert_eq!(
            error(&mut d, "<sim::A as std::convert::From<u8>>::from", "pure"),
            "`\"<sim::A as std::convert::From<u8>>::from\" = \"pure\"`: invalid path: a default \
             names a module, not one impl's method; give the impl's method its own \
             `#[warrant(...)]`, or name the module it is in"
        );
        assert_eq!(
            error(&mut d, "sim", "pure, determinstic"),
            "`\"sim\" = \"pure, determinstic\"`: invalid claims: unknown claim `determinstic`; \
             expected `effects(...)` or one of: deterministic, idempotent, pure"
        );
        assert_eq!(
            error(&mut d, "sim", "pure, assert(deterministic)"),
            "`\"sim\" = \"pure, assert(deterministic)\"`: invalid claims: a default is checked \
             against every function it covers, never asserted; write `deterministic`, and give a \
             function that can only assert it its own `#[warrant(assert(deterministic), ...)]`"
        );
        assert!(error(&mut d, "sim", "").contains("invalid claims"));
        assert!(error(&mut d, "sim", "deterministic, effects(fs)").contains("invalid claims"));
        assert!(d.is_empty());
    }

    #[test]
    fn a_later_default_for_the_same_module_replaces_it() {
        let mut d: Defaults<u8> = Defaults::new();
        d.insert("sim", "pure", 1).unwrap();
        let replaced = d.insert("sim", "pure, deterministic", 2).unwrap();
        assert_eq!(replaced.map(|e| e.source), Some(1));
        assert_eq!(d.lookup("sim::x").unwrap().source, 2);
    }
}
