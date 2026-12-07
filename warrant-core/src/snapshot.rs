//! The claims snapshot: one sorted line per function that declares claims,
//! written to a file that is committed with the code (#13, provisional).
//!
//! ```text
//! # warrant claims v3: crate `store` (lib). Written by warrant-lint; do not edit.
//! cart::Cart::add = pure
//! db::export_prices = assert(idempotent), effects(fs)
//! ```
//!
//! The defaults that cover the crate's modules (#23, provisional) follow the
//! first line, one per module, sorted. A function covered by one with no
//! `#[warrant]` of its own has no line; one with its own (an exception) does:
//!
//! ```text
//! # warrant claims v3: crate `sim` (lib). Written by warrant-lint; do not edit.
//! # default `sim` = deterministic, pure
//! # default `sim::debug` = effects(console)
//! sim::world::checksum = pure, assert(deterministic)
//! ```
//!
//! The lint collects the entries and writes the file; this module only says
//! what the file contains, so the format is testable on stable. The text
//! depends only on the set of entries: no line numbers, file names, absolute
//! paths or timestamps, and the order entries are added in does not matter.

use crate::Claims;

/// The version in a snapshot's first line. Bump it when the line format
/// changes in a way a reader could misread. `3` added the lines for
/// defaults (#23), which a reader of `2` would take for a function's line.
pub const SNAPSHOT_VERSION: u32 = 3;

/// The separator between a function's path and its claims. Claims never
/// contain `=`, so a reader splits a line at its last ` = `.
pub const SNAPSHOT_SEPARATOR: &str = " = ";

/// The claims declared in one crate, ready to be written as a snapshot.
#[derive(Clone, Debug, Default)]
pub struct Snapshot {
    /// `(path, claims)` pairs, in no particular order.
    entries: Vec<(String, String)>,
    /// `(module, claims)` for each default that covers a module of the
    /// crate, in no particular order.
    defaults: Vec<(String, String)>,
}

impl Snapshot {
    /// An empty snapshot.
    pub fn new() -> Snapshot {
        Snapshot::default()
    }

    /// Records that the function printed as `path` declares `claims`.
    pub fn add(&mut self, path: impl Into<String>, claims: &Claims) {
        self.entries.push((path.into(), claims.to_string()));
    }

    /// Records that functions in `module` (the crate's name first) with no
    /// `#[warrant]` of their own have the default `claims`.
    pub fn add_default(&mut self, module: impl Into<String>, claims: &Claims) {
        self.defaults.push((module.into(), claims.to_string()));
    }

    /// Whether no function declares claims and no default covers the crate.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty() && self.defaults.is_empty()
    }

    /// Paths that more than one entry has, sorted. A reader can't tell such
    /// lines apart; they are still written, each in its sorted place.
    pub fn duplicate_paths(&self) -> Vec<&str> {
        let mut paths: Vec<&str> = self.entries.iter().map(|(path, _)| path.as_str()).collect();
        paths.sort_unstable();
        let mut duplicates: Vec<&str> = paths
            .windows(2)
            .filter(|pair| pair[0] == pair[1])
            .map(|pair| pair[0])
            .collect();
        duplicates.dedup();
        duplicates
    }

    /// The file's text: a header naming the format version, the crate and
    /// what kind of target it is (`lib`, `bin`), then one line per default,
    /// ``# default `module` = claims``, sorted by module, then one line per
    /// entry, `path = claims`, sorted by path (then by claims, so the order
    /// is total even when two paths are the same). Ends with a newline.
    pub fn render(&self, crate_name: &str, kind: &str) -> String {
        let mut entries: Vec<&(String, String)> = self.entries.iter().collect();
        entries.sort_unstable();
        let mut defaults: Vec<&(String, String)> = self.defaults.iter().collect();
        defaults.sort_unstable();
        let mut text = format!(
            "# warrant claims v{SNAPSHOT_VERSION}: crate `{crate_name}` ({kind}). \
             Written by warrant-lint; do not edit.\n"
        );
        for (module, claims) in defaults {
            text.push_str(&format!(
                "# default `{module}`{SNAPSHOT_SEPARATOR}{claims}\n"
            ));
        }
        for (path, claims) in entries {
            text.push_str(&format!("{path}{SNAPSHOT_SEPARATOR}{claims}\n"));
        }
        text
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn claims(text: &str) -> Claims {
        Claims::parse(text).unwrap()
    }

    fn sample() -> Snapshot {
        let mut snapshot = Snapshot::new();
        snapshot.add("pricing::quote", &claims("effects(db_read)"));
        snapshot.add("cart::Cart::add", &claims("pure"));
        snapshot.add(
            "db::export_prices",
            &claims("effects(fs), assert(idempotent)"),
        );
        snapshot.add(
            "<cart::Cart as std::default::Default>::default",
            &claims("pure"),
        );
        snapshot.add("db::set_price", &claims("effects(db_write), idempotent"));
        snapshot
    }

    #[test]
    fn renders_a_header_then_sorted_lines_in_attribute_syntax() {
        assert_eq!(
            sample().render("store", "lib"),
            "# warrant claims v3: crate `store` (lib). Written by warrant-lint; do not edit.\n\
             <cart::Cart as std::default::Default>::default = pure\n\
             cart::Cart::add = pure\n\
             db::export_prices = assert(idempotent), effects(fs)\n\
             db::set_price = idempotent, effects(db_write)\n\
             pricing::quote = effects(db_read)\n"
        );
    }

    #[test]
    fn asserted_and_checked_idempotent_print_differently() {
        let mut checked = Snapshot::new();
        checked.add("f", &claims("idempotent, effects(fs)"));
        let mut asserted = Snapshot::new();
        asserted.add("f", &claims("assert(idempotent), effects(fs)"));
        assert_ne!(checked.render("c", "lib"), asserted.render("c", "lib"));
    }

    #[test]
    fn asserted_and_checked_deterministic_print_differently() {
        let mut snapshot = Snapshot::new();
        snapshot.add("sim::step", &claims("pure, deterministic"));
        snapshot.add(
            "sim::sorted_ids",
            &claims("effects(may_panic), assert(deterministic)"),
        );
        snapshot.add("sim::hash", &claims("assert(deterministic), pure"));
        assert_eq!(
            snapshot.render("sim", "lib"),
            "# warrant claims v3: crate `sim` (lib). Written by warrant-lint; do not edit.\n\
             sim::hash = pure, assert(deterministic)\n\
             sim::sorted_ids = assert(deterministic), effects(may_panic)\n\
             sim::step = deterministic, pure\n"
        );
    }

    /// Defaults are listed after the first line, sorted, as comments; a
    /// function a default covers has no line, and an exception has one.
    #[test]
    fn defaults_are_listed_in_the_header_sorted() {
        let mut snapshot = Snapshot::new();
        snapshot.add(
            "sim::world::checksum",
            &claims("pure, assert(deterministic)"),
        );
        snapshot.add_default("sim::debug", &claims("effects(console)"));
        snapshot.add_default("sim", &claims("pure, deterministic"));
        assert!(!snapshot.is_empty());
        assert_eq!(
            snapshot.render("sim", "lib"),
            "# warrant claims v3: crate `sim` (lib). Written by warrant-lint; do not edit.\n\
             # default `sim` = deterministic, pure\n\
             # default `sim::debug` = effects(console)\n\
             sim::world::checksum = pure, assert(deterministic)\n"
        );
        let mut only_default = Snapshot::new();
        only_default.add_default("sim", &claims("pure, deterministic"));
        assert!(!only_default.is_empty());
        assert_eq!(
            only_default.render("sim", "lib"),
            "# warrant claims v3: crate `sim` (lib). Written by warrant-lint; do not edit.\n\
             # default `sim` = deterministic, pure\n"
        );
    }

    #[test]
    fn order_of_adding_does_not_matter() {
        let mut reversed = Snapshot::new();
        let forward = sample();
        for (path, text) in forward.entries.iter().rev() {
            reversed.add(path.clone(), &claims(text));
        }
        assert_eq!(
            forward.render("store", "lib"),
            reversed.render("store", "lib")
        );
    }

    #[test]
    fn empty_snapshot_is_only_the_header() {
        assert_eq!(
            Snapshot::new().render("app", "bin"),
            "# warrant claims v3: crate `app` (bin). Written by warrant-lint; do not edit.\n"
        );
    }

    /// Widening one claim shows up as exactly one changed line, so a review
    /// of the snapshot's diff sees it and nothing else.
    #[test]
    fn changing_one_claim_changes_exactly_one_line() {
        let before = sample().render("store", "lib");
        let mut widened = Snapshot::new();
        for (path, text) in &sample().entries {
            let text = if path == "db::set_price" {
                "assert(idempotent), effects(db_write, network)"
            } else {
                text
            };
            widened.add(path.clone(), &claims(text));
        }
        let after = widened.render("store", "lib");

        let before: Vec<&str> = before.lines().collect();
        let after: Vec<&str> = after.lines().collect();
        assert_eq!(before.len(), after.len());
        let changed: Vec<(&str, &str)> = before
            .iter()
            .zip(&after)
            .filter(|(a, b)| a != b)
            .map(|(a, b)| (*a, *b))
            .collect();
        assert_eq!(
            changed,
            [(
                "db::set_price = idempotent, effects(db_write)",
                "db::set_price = assert(idempotent), effects(db_write, network)"
            )]
        );
    }

    #[test]
    fn duplicate_paths_are_reported_and_still_ordered() {
        let mut snapshot = Snapshot::new();
        snapshot.add("outer::inner", &claims("effects(fs)"));
        snapshot.add("other", &claims("pure"));
        snapshot.add("outer::inner", &claims("pure"));
        snapshot.add("outer::inner", &claims("pure"));
        assert_eq!(snapshot.duplicate_paths(), ["outer::inner"]);
        assert_eq!(
            snapshot.render("c", "lib"),
            "# warrant claims v3: crate `c` (lib). Written by warrant-lint; do not edit.\n\
             other = pure\n\
             outer::inner = effects(fs)\n\
             outer::inner = pure\n\
             outer::inner = pure\n"
        );
    }

    /// Impl paths as the lint prints them (#21): no lifetimes, arguments
    /// only where they tell impls apart, the impl's parameters as `_`. They
    /// sort with the other lines and split back like them.
    #[test]
    fn impl_paths_with_arguments_sort_and_split_back() {
        let mut snapshot = Snapshot::new();
        snapshot.add("units::Prices::over", &claims("pure"));
        snapshot.add(
            "<units::Cents as std::convert::From<u64>>::from",
            &claims("pure"),
        );
        snapshot.add(
            "<units::Cents as std::convert::From<u32>>::from",
            &claims("pure"),
        );
        snapshot.add(
            "<std::vec::Vec<units::Qty<_>> as units::Unit>::unit",
            &claims("pure"),
        );
        snapshot.add("units::Qty::<u8>::small", &claims("pure"));
        let text = snapshot.render("store", "lib");
        assert_eq!(
            text,
            "# warrant claims v3: crate `store` (lib). Written by warrant-lint; do not edit.\n\
             <std::vec::Vec<units::Qty<_>> as units::Unit>::unit = pure\n\
             <units::Cents as std::convert::From<u32>>::from = pure\n\
             <units::Cents as std::convert::From<u64>>::from = pure\n\
             units::Prices::over = pure\n\
             units::Qty::<u8>::small = pure\n"
        );
        assert!(snapshot.duplicate_paths().is_empty());
        for line in text.lines().skip(1) {
            let (path, rest) = line.rsplit_once(SNAPSHOT_SEPARATOR).unwrap();
            assert!(!path.contains(SNAPSHOT_SEPARATOR), "{line}");
            assert_eq!(rest, "pure");
        }
    }

    #[test]
    fn every_line_splits_back_at_the_last_separator() {
        let text = sample().render("store", "lib");
        for line in text.lines().skip(1) {
            let (path, rest) = line.rsplit_once(SNAPSHOT_SEPARATOR).unwrap();
            assert!(!path.is_empty());
            assert!(Claims::parse(rest).is_ok(), "{line}");
        }
    }
}
