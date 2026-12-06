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

use std::fmt;

use warrant_core::Table;

/// The built-in table, compiled into the lint.
pub const BUILTIN: &str = include_str!("../std.toml");

/// The library's section in `dylint.toml`.
pub const SECTION: &str = "warrant_lint";

/// The only key allowed in the section.
const CLAIMS: &str = "claims";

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
        for key in section.keys().filter(|key| *key != CLAIMS) {
            self.errors.push(format!(
                "in {origin}, `[{SECTION}]` has an unknown key `{key}`; expected `{CLAIMS}`"
            ));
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
                "in `dylint.toml`, `[warrant_lint]` has an unknown key `claim`; expected `claims`",
                "in `dylint.toml`, `[warrant_lint.claims]` entry `\"number\"` must be a string of \
                 claims, e.g. `\"number\" = \"effects(fs)\"`; found `3`",
                "in `dylint.toml`, `[warrant_lint.claims]` has an invalid entry \
                 `\"std::fs::read\" = \"efects(fs)\"`: invalid claims: unknown claim `efects`; \
                 expected `effects(...)` or one of: idempotent, pure",
                "in `dylint.toml`, `[warrant_lint.claims]` has an invalid entry \
                 `\"std::vec::Vec::<T>::new\" = \"pure\"`: invalid path: `<T>` is not a path \
                 segment; write plain names without generic arguments or spaces, e.g. \
                 `std::vec::Vec::new`",
            ]
        );
        // The good entry still applies.
        assert!(config.table.lookup("ok::fine").is_some());
    }
}
