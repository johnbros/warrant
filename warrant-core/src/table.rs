//! Claims for code that carries no `#[warrant]` attribute: the standard
//! library, third-party crates, anything the user can't edit.
//!
//! A table maps path patterns to claims written in the attribute's grammar:
//!
//! ```text
//! "std::fs::read"       = "effects(fs)"    exact: this function only
//! "std::fs::*"          = "effects(fs)"    prefix: everything under `std::fs`
//! "std::fs::Metadata::*" = "pure"          a longer prefix wins over a shorter one
//! ```
//!
//! An entry may not use `assert(...)`. Nothing checks a table entry against
//! the code it describes, so every entry is asserted by nature: write
//! `idempotent`, not `assert(idempotent)`, and `deterministic`, not
//! `assert(deterministic)`. Accepting both would give one claim two
//! spellings. A `pure` entry does not imply `deterministic`: an entry that
//! is both says so, as `pure, deterministic`.
//!
//! Lookup is by the most specific matching pattern: an exact pattern beats
//! any prefix, and a prefix with more segments beats one with fewer. The
//! result depends only on the set of entries, never on the order they were
//! added in.

use std::collections::BTreeMap;
use std::fmt;

use crate::{Claims, Property, SyntaxError};

/// A path pattern: `a::b::c` matches exactly that path; `a::b::*` matches
/// every path strictly below `a::b`.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Pattern {
    /// The pattern as written. Patterns allow no optional syntax, so this is
    /// also its canonical form.
    text: String,
}

/// Why a pattern is not valid.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PatternError {
    /// The pattern is empty, or has an empty segment (`a::::b`, `::a`, `a::`).
    EmptySegment,
    /// A segment is not a plain identifier, e.g. it has generic arguments.
    BadSegment(String),
    /// `*` appears other than as the last segment.
    WildcardNotLast,
    /// The pattern is only `*`.
    BareWildcard,
}

impl fmt::Display for PatternError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PatternError::EmptySegment => f.write_str(
                "a path needs non-empty segments separated by `::`, e.g. `std::fs::read`",
            ),
            PatternError::BadSegment(segment) => write!(
                f,
                "`{segment}` is not a path segment; write plain names without generic \
                 arguments or spaces, e.g. `std::vec::Vec::new`"
            ),
            PatternError::WildcardNotLast => {
                f.write_str("`*` may only be the last segment, e.g. `std::fs::*`")
            }
            PatternError::BareWildcard => f.write_str(
                "`*` alone would give every function the same claims; name a crate or module, \
                 e.g. `std::fs::*`",
            ),
        }
    }
}

impl std::error::Error for PatternError {}

impl Pattern {
    /// Parses a pattern.
    pub fn parse(text: &str) -> Result<Pattern, PatternError> {
        let segments: Vec<&str> = text.split("::").collect();
        let last = segments.len() - 1;
        for (i, segment) in segments.iter().enumerate() {
            if segment.is_empty() {
                return Err(PatternError::EmptySegment);
            }
            if *segment == "*" {
                if i != last {
                    return Err(PatternError::WildcardNotLast);
                }
                if last == 0 {
                    return Err(PatternError::BareWildcard);
                }
                continue;
            }
            if !is_identifier(segment) {
                return Err(PatternError::BadSegment((*segment).to_owned()));
            }
        }
        Ok(Pattern {
            text: text.to_owned(),
        })
    }

    /// Whether this is a prefix pattern ending in `::*`.
    pub fn is_prefix(&self) -> bool {
        self.text.ends_with("::*")
    }

    /// The pattern as written.
    pub fn as_str(&self) -> &str {
        &self.text
    }
}

impl fmt::Display for Pattern {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.text)
    }
}

fn is_identifier(segment: &str) -> bool {
    let mut chars = segment.chars();
    chars.next().is_some_and(|c| c == '_' || c.is_alphabetic())
        && chars.all(|c| c == '_' || c.is_alphanumeric())
}

/// One entry of a table: a pattern, its claims, and where it came from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry<S> {
    /// The pattern the entry matches.
    pub pattern: Pattern,
    /// The claims, parsed.
    pub claims: Claims,
    /// The claims as written, for diagnostics.
    pub text: String,
    /// Where the entry came from.
    pub source: S,
}

impl<S> fmt::Display for Entry<S> {
    /// The entry as it would be written in TOML: `"pattern" = "claims"`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "\"{}\" = \"{}\"", self.pattern, self.text)
    }
}

/// Why a table entry could not be read. Names the entry, so a mistake in a
/// long table can be found.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EntryError {
    /// The key as written.
    pub key: String,
    /// The value as written.
    pub value: String,
    /// What is wrong with it.
    pub kind: EntryErrorKind,
}

/// What is wrong with a table entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EntryErrorKind {
    /// The key is not a valid pattern.
    Pattern(PatternError),
    /// The value is not a valid list of claims.
    Claims(SyntaxError),
    /// The value uses `assert(...)`, which a table entry does not need. The
    /// first property it asserts.
    Asserted(Property),
}

impl fmt::Display for EntryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (what, reason): (&str, &dyn fmt::Display) = match &self.kind {
            EntryErrorKind::Pattern(error) => ("path", error),
            EntryErrorKind::Claims(error) => ("claims", error),
            EntryErrorKind::Asserted(property) => {
                return write!(
                    f,
                    "`\"{}\" = \"{}\"`: invalid claims: every table entry is asserted already, \
                     since nothing checks it; write `{property}`, not `assert({property})`",
                    self.key, self.value
                );
            }
        };
        write!(
            f,
            "`\"{}\" = \"{}\"`: invalid {what}: {reason}",
            self.key, self.value
        )
    }
}

impl std::error::Error for EntryError {}

/// Claims for paths, looked up by the most specific matching pattern.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Table<S> {
    entries: BTreeMap<String, Entry<S>>,
}

impl<S> Default for Table<S> {
    fn default() -> Self {
        Table {
            entries: BTreeMap::new(),
        }
    }
}

impl<S> Table<S> {
    /// An empty table.
    pub fn new() -> Self {
        Self::default()
    }

    /// Parses `"key" = "value"` and adds it, replacing any entry with the
    /// same pattern. Returns the entry it replaced.
    ///
    /// Tables are layered by adding the overriding layer last: an entry in it
    /// replaces one with the same pattern, and otherwise the most specific
    /// pattern still wins whichever layer it came from.
    pub fn insert(
        &mut self,
        key: &str,
        value: &str,
        source: S,
    ) -> Result<Option<Entry<S>>, EntryError> {
        let error = |kind| EntryError {
            key: key.to_owned(),
            value: value.to_owned(),
            kind,
        };
        let pattern = Pattern::parse(key).map_err(|e| error(EntryErrorKind::Pattern(e)))?;
        let claims = Claims::parse(value).map_err(|e| error(EntryErrorKind::Claims(e)))?;
        if let Some(&property) = claims.asserted.iter().next() {
            return Err(error(EntryErrorKind::Asserted(property)));
        }
        let entry = Entry {
            pattern,
            claims,
            text: value.to_owned(),
            source,
        };
        Ok(self.entries.insert(key.to_owned(), entry))
    }

    /// The entry whose pattern matches `path` most specifically, if any.
    ///
    /// `path` is a `::`-separated path such as `std::fs::read`.
    ///
    /// ```
    /// use warrant_core::Table;
    ///
    /// let mut table = Table::new();
    /// table.insert("std::fs::*", "effects(fs)", ()).unwrap();
    /// table.insert("std::fs::Metadata::*", "pure", ()).unwrap();
    ///
    /// assert_eq!(table.lookup("std::fs::read").unwrap().text, "effects(fs)");
    /// assert_eq!(table.lookup("std::fs::Metadata::len").unwrap().text, "pure");
    /// assert!(table.lookup("std::fs").is_none());
    /// assert!(table.lookup("std::env::var").is_none());
    /// ```
    pub fn lookup(&self, path: &str) -> Option<&Entry<S>> {
        if let Some(entry) = self.entries.get(path) {
            return Some(entry);
        }
        // Prefixes from longest to shortest: `a::b::*`, then `a::*`. A prefix
        // never matches the whole path, so `a::*` does not match `a`.
        let mut end = path.len();
        while let Some(i) = path[..end].rfind("::") {
            end = i;
            let mut key = String::with_capacity(end + 3);
            key.push_str(&path[..end]);
            key.push_str("::*");
            if let Some(entry) = self.entries.get(&key) {
                return Some(entry);
            }
        }
        None
    }

    /// Every entry, ordered by pattern.
    pub fn entries(&self) -> impl Iterator<Item = &Entry<S>> {
        self.entries.values()
    }

    /// Number of entries.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether the table has no entries.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Effect, Property};

    fn table(entries: &[(&str, &str)]) -> Table<usize> {
        let mut table = Table::new();
        for (i, (key, value)) in entries.iter().enumerate() {
            table.insert(key, value, i).unwrap();
        }
        table
    }

    /// The pattern of the entry `path` resolves to.
    fn found<'t>(table: &'t Table<usize>, path: &str) -> Option<&'t str> {
        table.lookup(path).map(|e| e.pattern.as_str())
    }

    #[test]
    fn patterns() {
        for ok in [
            "std",
            "std::fs::read",
            "std::fs::*",
            "a::*",
            "_a::b1",
            "str::len",
        ] {
            assert!(Pattern::parse(ok).is_ok(), "{ok}");
        }
        assert!(Pattern::parse("std::fs::*").unwrap().is_prefix());
        assert!(!Pattern::parse("std::fs::read").unwrap().is_prefix());

        let bad = [
            ("", PatternError::EmptySegment),
            ("::std::fs", PatternError::EmptySegment),
            ("std::fs::", PatternError::EmptySegment),
            ("std::::fs", PatternError::EmptySegment),
            ("*", PatternError::BareWildcard),
            ("std::*::read", PatternError::WildcardNotLast),
            (
                "std::vec::Vec::<T>::new",
                PatternError::BadSegment("<T>".into()),
            ),
            (
                "std::vec::Vec<T>::new",
                PatternError::BadSegment("Vec<T>".into()),
            ),
            ("std::fs::read*", PatternError::BadSegment("read*".into())),
            ("std:: fs", PatternError::BadSegment(" fs".into())),
            (
                "std.fs.read",
                PatternError::BadSegment("std.fs.read".into()),
            ),
            ("1st::x", PatternError::BadSegment("1st".into())),
            ("r#type::x", PatternError::BadSegment("r#type".into())),
        ];
        for (text, error) in bad {
            assert_eq!(Pattern::parse(text), Err(error), "{text:?}");
        }
    }

    #[test]
    fn exact_beats_prefix_and_longer_prefix_beats_shorter() {
        let t = table(&[
            ("std::*", "effects(network)"),
            ("std::fs::*", "effects(fs)"),
            ("std::fs::Metadata::*", "pure"),
            ("std::fs::Metadata::accessed", "effects(may_panic)"),
        ]);
        assert_eq!(found(&t, "std::fs::read"), Some("std::fs::*"));
        assert_eq!(
            found(&t, "std::fs::Metadata::len"),
            Some("std::fs::Metadata::*")
        );
        assert_eq!(
            found(&t, "std::fs::Metadata::accessed"),
            Some("std::fs::Metadata::accessed")
        );
        assert_eq!(found(&t, "std::env::var"), Some("std::*"));
        assert_eq!(found(&t, "core::mem::swap"), None);
    }

    #[test]
    fn prefixes_match_strictly_below_and_on_segment_boundaries() {
        let t = table(&[("std::fs::*", "effects(fs)")]);
        assert_eq!(found(&t, "std::fs"), None);
        assert_eq!(found(&t, "std::fs::File::open"), Some("std::fs::*"));
        assert_eq!(found(&t, "std::fsx::read"), None);
        assert_eq!(found(&t, "std::f"), None);
        assert_eq!(found(&t, "xstd::fs::read"), None);
    }

    #[test]
    fn order_of_insertion_does_not_matter() {
        let entries = [
            ("core::*", "pure"),
            ("core::panicking::*", "effects(may_panic)"),
            ("core::panicking::panic", "effects(may_panic)"),
            ("std::fs::*", "effects(fs)"),
            ("std::fs::read", "idempotent, effects(fs)"),
        ];
        let forward = table(&entries);
        let mut reversed = entries;
        reversed.reverse();
        let backward = table(&reversed);
        for path in [
            "core::panicking::panic",
            "core::panicking::assert_failed",
            "core::mem::swap",
            "std::fs::read",
            "std::fs::write",
            "std::env::var",
        ] {
            assert_eq!(
                forward.lookup(path).map(|e| (&e.pattern, &e.claims)),
                backward.lookup(path).map(|e| (&e.pattern, &e.claims)),
                "{path}"
            );
        }
    }

    #[test]
    fn later_layer_replaces_same_pattern_only() {
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        enum Layer {
            Builtin,
            User,
        }
        let mut t = Table::new();
        t.insert("std::fs::*", "effects(fs)", Layer::Builtin)
            .unwrap();
        t.insert("std::fs::read", "effects(fs)", Layer::Builtin)
            .unwrap();
        let replaced = t
            .insert("std::fs::*", "idempotent, effects(fs)", Layer::User)
            .unwrap();
        assert_eq!(replaced.map(|e| e.source), Some(Layer::Builtin));

        let prefix = t.lookup("std::fs::write").unwrap();
        assert_eq!(prefix.source, Layer::User);
        assert!(prefix.claims.properties.contains(&Property::Idempotent));
        // The built-in exact entry is still more specific than the user's prefix.
        assert_eq!(t.lookup("std::fs::read").unwrap().source, Layer::Builtin);
    }

    #[test]
    fn entries_parse_claims_with_the_attribute_grammar() {
        let t = table(&[("sqlx::query", "effects(db_read, db_write)")]);
        let claims = &t.lookup("sqlx::query").unwrap().claims;
        assert_eq!(
            claims.effects.iter().copied().collect::<Vec<_>>(),
            [Effect::DbRead, Effect::DbWrite]
        );
    }

    #[test]
    fn bad_entries_name_the_entry() {
        let mut t: Table<()> = Table::new();
        let error = t.insert("std::fs::read", "efects(fs)", ()).unwrap_err();
        assert_eq!(
            error.to_string(),
            "`\"std::fs::read\" = \"efects(fs)\"`: invalid claims: unknown claim `efects`; \
             expected `effects(...)` or one of: deterministic, idempotent, pure"
        );
        let error = t
            .insert("std::fs::read", "pure, effects(fs)", ())
            .unwrap_err();
        assert!(error.to_string().contains("`pure` contradicts"), "{error}");
        let error = t
            .insert("std::fs::write", "assert(idempotent), effects(fs)", ())
            .unwrap_err();
        assert_eq!(error.kind, EntryErrorKind::Asserted(Property::Idempotent));
        assert_eq!(
            error.to_string(),
            "`\"std::fs::write\" = \"assert(idempotent), effects(fs)\"`: invalid claims: every \
             table entry is asserted already, since nothing checks it; write `idempotent`, not \
             `assert(idempotent)`"
        );
        // A bad `assert(...)` is a syntax error like any other.
        let error = t.insert("std::fs::write", "assert(pure)", ()).unwrap_err();
        assert!(
            matches!(
                error.kind,
                EntryErrorKind::Claims(SyntaxError::NotAssertable(_))
            ),
            "{error}"
        );
        let error = t.insert("std::vec::Vec::<T>::new", "pure", ()).unwrap_err();
        assert_eq!(
            error.to_string(),
            "`\"std::vec::Vec::<T>::new\" = \"pure\"`: invalid path: `<T>` is not a path \
             segment; write plain names without generic arguments or spaces, e.g. \
             `std::vec::Vec::new`"
        );
        assert!(t.is_empty());
    }

    #[test]
    fn entries_may_say_deterministic() {
        let mut t: Table<()> = Table::new();
        t.insert("fixed::*", "deterministic", ()).unwrap();
        t.insert("std::vec::Vec::push", "pure, deterministic", ())
            .unwrap();
        t.insert("std::vec::Vec::len", "pure", ()).unwrap();
        t.insert(
            "std::option::Option::unwrap",
            "deterministic, effects(may_panic)",
            (),
        )
        .unwrap();
        let claims = |path| &t.lookup(path).unwrap().claims;
        assert!(claims("fixed::I32F32::mul").is_deterministic());
        assert!(claims("std::vec::Vec::push").is_deterministic());
        assert!(claims("std::vec::Vec::push").is_pure());
        // `pure` does not imply `deterministic`.
        assert!(!claims("std::vec::Vec::len").is_deterministic());
        assert!(claims("std::option::Option::unwrap").is_deterministic());

        let error = t
            .insert("fixed::*", "assert(deterministic)", ())
            .unwrap_err();
        assert_eq!(
            error.kind,
            EntryErrorKind::Asserted(Property::Deterministic)
        );
        assert_eq!(
            error.to_string(),
            "`\"fixed::*\" = \"assert(deterministic)\"`: invalid claims: every table entry is \
             asserted already, since nothing checks it; write `deterministic`, not \
             `assert(deterministic)`"
        );
        let error = t
            .insert("std::fs::read", "deterministic, effects(fs)", ())
            .unwrap_err();
        assert!(
            matches!(
                error.kind,
                EntryErrorKind::Claims(SyntaxError::Contradiction(
                    crate::ClaimError::DeterministicWithEffects(_)
                ))
            ),
            "{error}"
        );
    }

    #[test]
    fn entries_display_as_toml() {
        let t = table(&[("std::fs::*", "effects(fs)")]);
        assert_eq!(
            t.lookup("std::fs::read").unwrap().to_string(),
            "\"std::fs::*\" = \"effects(fs)\""
        );
    }
}
