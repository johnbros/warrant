//! Keys of `dylint.toml`'s `[warrant_lint.default]` and
//! `[warrant_lint.implicit_panics]` that name nothing (#22, #119, #126,
//! provisional), and what is said of one.
//!
//! The lint reports them in the build of one crate (its
//! `warrant_unmatched_default`), which is all a plain `cargo dylint` run
//! has. That warning is part of the crate's cached output, while whether it
//! is true depends on the other crates too: which one a key's first segment
//! names, and whether a package has a binary beside its library. When those
//! change and the crate itself does not, cargo prints an old warning again,
//! or none. So `cargo-warrant` drops the lint's warnings and decides for
//! itself ([`report`]), from `cargo metadata` and the modules in the facts
//! of the units it checked; the wording is one ([`no_module`],
//! [`no_crate`]).

use std::collections::BTreeSet;

use crate::Defaults;
use crate::facts::{Facts, KeyLevel};
use crate::implicit::Modules;

/// The lint's name, as rustc prints it.
pub const LINT: &str = "warrant_unmatched_default";

/// A key of one of the two tables.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Key {
    /// The key: a crate's name, or a module's path.
    pub key: String,
    /// How a report names its entry.
    entry: String,
    /// What comes of it when it names nothing.
    so: &'static str,
}

impl Key {
    /// The crate it names.
    pub fn krate(&self) -> &str {
        self.key.split("::").next().unwrap_or(&self.key)
    }

    /// Whether it names a module, not a whole crate.
    pub fn is_module(&self) -> bool {
        self.key.contains("::")
    }
}

/// The keys of the two tables: the defaults' in key order, then those of
/// `implicit_panics`.
pub fn keys<S>(defaults: &Defaults<S>, implicit: &Modules) -> Vec<Key> {
    defaults
        .entries()
        .map(|entry| Key {
            key: entry.pattern.as_str().to_owned(),
            entry: format!("the default `{entry}` in `dylint.toml`"),
            so: "so it covers nothing",
        })
        .chain(implicit.entries().map(|(key, value)| Key {
            key: key.to_owned(),
            entry: format!(
                "the key `\"{key}\" = {value}` in `[warrant_lint.implicit_panics]` in \
                 `dylint.toml`"
            ),
            so: "so it charges nothing",
        }))
        .collect()
}

/// A library (proc-macro crates included) or binary of a workspace member.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Crate {
    /// Its crate name, with `_` for `-`.
    pub name: String,
    /// Whether it is a binary.
    pub bin: bool,
    /// The directory of its package, to order two of one name and kind.
    pub dir: String,
    /// Its package's name, as `Cargo.toml` gives it.
    pub package: String,
}

/// The crate whose build speaks for the workspace about a key that names no
/// crate: the first library by name, or binary; its root is where the lint
/// can be allowed for them.
pub fn speaker(crates: &[Crate]) -> Option<&Crate> {
    crates.iter().min()
}

/// What is said of a key that names nothing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Unmatched {
    /// The message.
    pub message: String,
    /// Each `= note: ` line.
    pub notes: Vec<String>,
    /// Each `= help: ` line.
    pub helps: Vec<String>,
}

/// What is said of `key`, a module path, if none of `modules`, the paths of
/// the modules of the crate it names (the crate itself among them), is it.
/// `crates` are the workspace's.
pub fn no_module(key: &Key, modules: &BTreeSet<String>, crates: &[Crate]) -> Option<Unmatched> {
    if modules.contains(&key.key) {
        return None;
    }
    // The longest part of the key that exists.
    let mut parent = key.key.as_str();
    while let Some((up, _)) = parent.rsplit_once("::") {
        parent = up;
        if modules.contains(parent) {
            break;
        }
    }
    let children: Vec<String> = modules
        .iter()
        .filter_map(|module| module.strip_prefix(parent)?.strip_prefix("::"))
        .filter(|rest| !rest.contains("::"))
        .map(|name| format!("`{parent}::{name}`"))
        .collect();
    let mut helps: Vec<String> = library(key, crates).into_iter().collect();
    helps.push(if children.is_empty() {
        format!("`{parent}` has no modules; a key for it is `\"{parent}\"`")
    } else {
        format!("the modules in `{parent}` are {}", list(&children))
    });
    Some(Unmatched {
        message: format!(
            "{} names no module of crate `{}`, {}",
            key.entry,
            key.krate(),
            key.so
        ),
        notes: vec![format!(
            "a module compiled out by `cfg` in this build is not seen; if that is why, allow \
             `{LINT}` in this crate's root"
        )],
        helps,
    })
}

/// What is said of `key` when the crate it names is neither in the
/// workspace nor among its dependencies.
pub fn no_crate(key: &Key, crates: &[Crate]) -> Unmatched {
    let names: BTreeSet<String> = crates
        .iter()
        .map(|krate| format!("`{}`", krate.name))
        .collect();
    let names: Vec<String> = names.into_iter().collect();
    let mut helps: Vec<String> = library(key, crates).into_iter().collect();
    helps.push(format!(
        "a key starts with a crate's name as rustc spells it, with `_` for `-`; the workspace's \
         crates are {}",
        list(&names)
    ));
    Unmatched {
        message: format!(
            "{} names crate `{}`, which is not in the workspace or among its dependencies, {}",
            key.entry,
            key.krate(),
            key.so
        ),
        notes: Vec::new(),
        helps,
    }
}

/// The help for a key whose first segment is the name of a package whose
/// library is a crate of another name (`[lib] name`).
fn library(key: &Key, crates: &[Crate]) -> Option<String> {
    let library = crates.iter().filter(|krate| !krate.bin).find(|krate| {
        krate.package.replace('-', "_") == key.krate() && krate.name != key.krate()
    })?;
    Some(format!(
        "the library of package `{}` is crate `{}`, so a key for its code starts with `{1}`, as in \
         `\"{1}{}\"`",
        library.package,
        library.name,
        key.key.strip_prefix(key.krate()).unwrap_or_default()
    ))
}

/// `` `a`, `b` and `c` ``.
fn list(items: &[String]) -> String {
    match items {
        [] => String::new(),
        [one] => one.clone(),
        [init @ .., last] => format!("{} and {last}", init.join(", ")),
    }
}

/// The keys that name nothing in the workspace, whatever cargo had cached,
/// each with whether it is an error (the lint is denied where it is
/// looked up). `crates` are the workspace's libraries and binaries; `known`
/// the names of every target of its members and of every library they
/// depend on, or `None` if cargo could not say, and then no crate's name is
/// reported; `units` the facts of the units this run checked.
///
/// A module path is looked up in every library and binary of the crate's
/// name, a package's library and binary having one name as often as not. It
/// is reported only when all of them were checked in this run, so a run
/// over part of the workspace (`-p`, `--since`), or one that stopped at an
/// error, says nothing of what it did not look at. One of them that allows
/// the lint in its root silences the key; one that denies it makes it an
/// error. For a crate's name it is the first crate's root ([`speaker`]), as
/// it is in the lint, and that crate must have been checked too.
pub fn report(
    keys: &[Key],
    crates: &[Crate],
    known: Option<&BTreeSet<String>>,
    units: &[Facts],
) -> Vec<(bool, Unmatched)> {
    // The units of the libraries or binaries named `name`.
    let of = |name: &str, bin: bool| -> Vec<&Facts> {
        units
            .iter()
            .filter(|unit| unit.crate_name == name && unit.kind == if bin { "bin" } else { "lib" })
            .collect()
    };
    let mut found = Vec::new();
    for key in keys {
        let named: Vec<&Crate> = crates
            .iter()
            .filter(|krate| krate.name == key.krate())
            .collect();
        let (levels, unmatched) = if !named.is_empty() {
            if !key.is_module() {
                continue;
            }
            let mut checked = Vec::new();
            let mut all = true;
            for bin in [false, true] {
                let expected = named.iter().filter(|krate| krate.bin == bin).count();
                let units = of(key.krate(), bin);
                all &= units.len() >= expected;
                if expected > 0 {
                    checked.extend(units);
                }
            }
            if !all {
                continue;
            }
            let modules: BTreeSet<String> = checked
                .iter()
                .flat_map(|unit| unit.modules.iter().cloned())
                .collect();
            let Some(unmatched) = no_module(key, &modules, crates) else {
                continue;
            };
            let levels: Vec<KeyLevel> = checked.iter().map(|unit| unit.key_level).collect();
            (levels, unmatched)
        } else {
            let Some(known) = known else { continue };
            let Some(speaker) = speaker(crates) else {
                continue;
            };
            if known.contains(key.krate()) {
                continue;
            }
            let levels: Vec<KeyLevel> = of(&speaker.name, speaker.bin)
                .iter()
                .map(|unit| unit.key_level)
                .collect();
            if levels.is_empty() {
                continue;
            }
            (levels, no_crate(key, crates))
        };
        if levels.contains(&KeyLevel::Allow) {
            continue;
        }
        found.push((levels.contains(&KeyLevel::Deny), unmatched));
    }
    found
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::implicit::ImplicitPanics;

    fn krate(name: &str, bin: bool, package: &str) -> Crate {
        Crate {
            name: name.to_owned(),
            bin,
            dir: format!("/w/{package}"),
            package: package.to_owned(),
        }
    }

    fn unit(name: &str, kind: &str, modules: &[&str]) -> Facts {
        Facts {
            crate_name: name.to_owned(),
            kind: kind.to_owned(),
            modules: std::iter::once(name.to_owned())
                .chain(modules.iter().map(|module| format!("{name}::{module}")))
                .collect(),
            ..Facts::default()
        }
    }

    fn tables(defaults: &[&str], implicit: &[&str]) -> Vec<Key> {
        let mut read: Defaults<()> = Defaults::new();
        for key in defaults {
            read.insert(key, "pure", ()).unwrap();
        }
        let mut modules = Modules::new();
        for key in implicit {
            modules.insert(key, ImplicitPanics::charge()).unwrap();
        }
        keys(&read, &modules)
    }

    fn messages(found: &[(bool, Unmatched)]) -> Vec<&str> {
        found
            .iter()
            .map(|(_, unmatched)| unmatched.message.as_str())
            .collect()
    }

    /// The issue's package `demo`: its library is `fixed`, and its binary
    /// `demo` comes and goes.
    #[test]
    fn a_library_of_another_name() {
        let keys = tables(&[], &["demo::kernel"]);
        let library = krate("fixed", false, "demo");
        let known = BTreeSet::from(["fixed".to_owned(), "demo".to_owned()]);
        let fixed = unit("fixed", "lib", &["kernel"]);

        let crates = [library.clone(), krate("demo", true, "demo")];
        let units = [fixed.clone(), unit("demo", "bin", &[])];
        let with_binary = report(&keys, &crates, Some(&known), &units);
        let entry = "the key `\"demo::kernel\" = \"charge\"` in `[warrant_lint.implicit_panics]` \
                     in `dylint.toml`";
        let library_help = "the library of package `demo` is crate `fixed`, so a key for its code \
                            starts with `fixed`, as in `\"fixed::kernel\"`";
        assert_eq!(
            with_binary,
            [(
                false,
                Unmatched {
                    message: format!(
                        "{entry} names no module of crate `demo`, so it charges nothing"
                    ),
                    notes: vec![
                        "a module compiled out by `cfg` in this build is not seen; if that is \
                         why, allow `warrant_unmatched_default` in this crate's root"
                            .to_owned()
                    ],
                    helps: vec![
                        library_help.to_owned(),
                        "`demo` has no modules; a key for it is `\"demo\"`".to_owned(),
                    ],
                }
            )]
        );

        let crates = [library];
        let known = BTreeSet::from(["fixed".to_owned()]);
        assert_eq!(
            report(&keys, &crates, Some(&known), std::slice::from_ref(&fixed)),
            [(
                false,
                Unmatched {
                    message: format!(
                        "{entry} names crate `demo`, which is not in the workspace or among its \
                         dependencies, so it charges nothing"
                    ),
                    notes: Vec::new(),
                    helps: vec![
                        library_help.to_owned(),
                        "a key starts with a crate's name as rustc spells it, with `_` for `-`; \
                         the workspace's crates are `fixed`"
                            .to_owned(),
                    ],
                }
            )]
        );
        // The library's own name is right either way.
        for key in ["fixed", "fixed::kernel"] {
            assert_eq!(
                report(
                    &tables(&[key], &[key]),
                    &crates,
                    Some(&known),
                    std::slice::from_ref(&fixed)
                ),
                []
            );
        }
    }

    /// Both tables, a library and a binary of one name, crates not checked,
    /// and the lint's level.
    #[test]
    fn keys_against_what_was_checked() {
        let crates = [
            krate("app", false, "app"),
            krate("app", true, "app"),
            krate("sim", false, "sim"),
        ];
        let known: BTreeSet<String> = ["app", "sim", "serde", "bench"]
            .map(str::to_owned)
            .into_iter()
            .collect();
        let units = [
            unit("app", "bin", &["cli"]),
            unit("app", "lib", &["rules"]),
            unit("sim", "lib", &["world", "world::map"]),
        ];
        let keys = tables(
            &["app::cli", "app::rules", "sim::wrold", "smi"],
            &["app::ruels", "bench::x", "serde::de", "sim::world::mpa"],
        );
        let found = report(&keys, &crates, Some(&known), &units);
        assert_eq!(
            messages(&found),
            [
                "the default `\"sim::wrold\" = \"pure\"` in `dylint.toml` names no module of \
                 crate `sim`, so it covers nothing",
                "the default `\"smi\" = \"pure\"` in `dylint.toml` names crate `smi`, which is \
                 not in the workspace or among its dependencies, so it covers nothing",
                "the key `\"app::ruels\" = \"charge\"` in `[warrant_lint.implicit_panics]` in \
                 `dylint.toml` names no module of crate `app`, so it charges nothing",
                "the key `\"sim::world::mpa\" = \"charge\"` in `[warrant_lint.implicit_panics]` \
                 in `dylint.toml` names no module of crate `sim`, so it charges nothing",
            ]
        );
        assert!(found.iter().all(|(error, _)| !error));
        assert_eq!(
            found[2].1.helps,
            ["the modules in `app` are `app::cli` and `app::rules`"]
        );
        assert_eq!(
            found[3].1.helps,
            ["the modules in `sim::world` are `sim::world::map`"]
        );

        // Not checked, not judged: the binary's modules are not known, nor
        // is whether `app`, which speaks for the workspace, allows the
        // lint.
        assert_eq!(
            messages(&report(&keys, &crates, Some(&known), &units[1..])).len(),
            3
        );
        assert_eq!(
            messages(&report(&keys, &crates, Some(&known), &units[2..])).len(),
            2
        );
        assert_eq!(report(&keys, &crates, Some(&known), &[]), []);
        // Cargo could not say what the dependencies are.
        assert!(
            messages(&report(&keys, &crates, None, &units))
                .iter()
                .all(|message| !message.contains("`smi`"))
        );

        // Allowed in either root of `app`: silent there, and for `smi`,
        // which is looked up in the library's.
        for (index, silent) in [(0, 1), (1, 2)] {
            let mut units = units.clone();
            units[index].key_level = KeyLevel::Allow;
            let found = report(&keys, &crates, Some(&known), &units);
            assert_eq!(found.len(), 4 - silent, "{found:?}");
            assert!(!messages(&found).iter().any(|m| m.contains("app::ruels")));
        }
        let mut denied = units.clone();
        denied[2].key_level = KeyLevel::Deny;
        let errors: Vec<bool> = report(&keys, &crates, Some(&known), &denied)
            .iter()
            .map(|(error, _)| *error)
            .collect();
        assert_eq!(errors, [true, false, false, true]);
    }
}
