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

use std::fmt;

use warrant_core::{Defaults, Table};

/// The built-in table, compiled into the lint.
pub const BUILTIN: &str = include_str!("../std.toml");

/// The library's section in `dylint.toml`.
pub const SECTION: &str = "warrant_lint";

/// The key for the claims table.
const CLAIMS: &str = "claims";

/// The key for the snapshot directory. Only the user's `dylint.toml` may set
/// it.
const SNAPSHOT: &str = "snapshot";

/// The key for default claims. Only the user's `dylint.toml` may set them.
const DEFAULT: &str = "default";

/// Where a table entry came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Origin {
    /// `warrant-lint/std.toml`, shipped with the lint.
    Builtin,
    /// The user's `dylint.toml`.
    DylintToml,
}

impl fmt::Display for Origin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Origin::Builtin => "the built-in table",
            Origin::DylintToml => "`dylint.toml`",
        })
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
        match BUILTIN.parse::<toml::Table>() {
            Ok(file) => match file.get(SECTION) {
                Some(section) => self.add_section(section, Origin::Builtin),
                None => self
                    .errors
                    .push(format!("the built-in table has no `[{SECTION}]` section")),
            },
            Err(error) => self
                .errors
                .push(format!("the built-in table is not valid TOML: {error}")),
        }
    }

    /// Adds the entries in a `[warrant_lint]` section. Entries added later
    /// replace earlier ones with the same pattern.
    pub fn add_section(&mut self, section: &toml::Value, origin: Origin) {
        let Some(section) = section.as_table() else {
            self.errors
                .push(format!("in {origin}, `{SECTION}` must be a table"));
            return;
        };
        for key in section
            .keys()
            .filter(|key| ![CLAIMS, DEFAULT, SNAPSHOT].contains(&key.as_str()))
        {
            self.errors.push(format!(
                "in {origin}, `[{SECTION}]` has an unknown key `{key}`; expected `{CLAIMS}`, \
                 `{DEFAULT}` or `{SNAPSHOT}`"
            ));
        }
        if let Some(snapshot) = section.get(SNAPSHOT) {
            self.set_snapshot(snapshot, origin);
        }
        if let Some(defaults) = section.get(DEFAULT) {
            self.add_defaults(defaults, origin);
        }
        let Some(claims) = section.get(CLAIMS) else {
            return;
        };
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

    fn section(text: &str) -> toml::Value {
        let file: toml::Table = text.parse().unwrap();
        file[SECTION].clone()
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
                 `default` or `snapshot`",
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
