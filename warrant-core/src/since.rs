//! Which workspace members `cargo warrant check --since <base>` checks
//! (#59, provisional): a pure function of what `cargo-warrant` reads
//! without building, so it is tested on stable and the same on every
//! machine.
//!
//! A member is checked when it changed since the base or could hold a body
//! the lint checks against claims; cargo then checks the members it depends
//! on too. Every other member is skipped. *Why it is sound* in
//! `docs/DESIGN.md` (*Checking part of a workspace since a revision*) is
//! the argument; in short, the lint checks a body against claims only when
//! the function has a `#[warrant]`, a default covers it, or it is an impl
//! method held to a trait method's declared claims. In a crate with none of
//! those the lint can only warn, its facts matter only to the crates that
//! depend on it, and it has no snapshot file. Each [`Reason`] is one way
//! such a body can come to be, read from the member's own files, the
//! claims snapshot, `dylint.toml` and the dependency graph, erring towards
//! checking.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use crate::SnapshotFile;

/// A workspace member, as the selection sees it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Member {
    /// The package's name.
    pub name: String,
    /// Its directory, relative to the workspace root, `/`-separated; empty
    /// for a package at the root.
    pub dir: String,
    /// `(crate, kind)` of its library and binary targets (`lib` or `bin`),
    /// which name its snapshot files.
    pub targets: Vec<(String, String)>,
    /// Whether it is a proc-macro crate.
    pub proc_macro: bool,
    /// Its Rust sources and manifests, `(path from the workspace root,
    /// text)`: every `.rs` file and `Cargo.toml` under its directory, but
    /// not under another member's.
    pub files: Vec<(String, String)>,
    /// Why some of its code may not be in `files`, if `cargo-warrant` found
    /// a reason (a symbolic link in its directory, a target whose source is
    /// outside it).
    pub outside: Option<String>,
    /// The members it depends on, directly or not, normally or to build
    /// (and for its tests when tests are checked); not itself.
    pub depends_on: BTreeSet<String>,
    /// A package outside the workspace that it depends on, directly or not,
    /// and that depends on Warrant (`warrant-macros` or `warrant-core`), if
    /// there is one: such a package can declare claimed traits or write
    /// claims with its macros, and has no snapshot here.
    pub warrant_package: Option<String>,
}

/// What the selection reads besides the changed paths.
#[derive(Clone, Debug, Default)]
pub struct Workspace {
    /// Every member.
    pub members: Vec<Member>,
    /// The snapshot directory `dylint.toml` names, relative to the root.
    pub snapshot_dir: String,
    /// The working tree's snapshot files, `(file name, text)`.
    pub snapshot_files: Vec<(String, String)>,
    /// The keys of `dylint.toml`'s `[warrant_lint.default]` and
    /// `[warrant_lint.claims]`.
    pub keys: Vec<String>,
}

/// What to check.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Selection {
    /// The whole workspace, and why.
    Whole(String),
    /// These members (sorted by name, each with the first reason found),
    /// and what they depend on.
    Members(Vec<(String, Reason)>),
}

/// Why a member is checked, in the order they are looked for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Reason {
    /// A file in its directory, or its snapshot file, changed since the
    /// base.
    Changed,
    /// It has a snapshot file: it has claims.
    Snapshot,
    /// A key in `dylint.toml` names it: a default may cover it, or an entry
    /// give a function of it claims.
    Configured,
    /// Its files mention `warrant`: an attribute, a lint level, the
    /// dependency on the attribute's crate.
    Mentions,
    /// Some of its code may not be in its files, so they can't vouch for
    /// it: why.
    Outside(String),
    /// It depends on this package outside the workspace, which depends on
    /// Warrant.
    Package(String),
    /// It depends on this member, whose macros could write claims or an
    /// impl of a trait with claims into it.
    Macros(String),
    /// It may implement this trait (`crate::path::Trait`), whose methods
    /// have claims that an impl with none of its own is held to; or, with
    /// no trait, some trait of this member that can't be read from its
    /// snapshot.
    Implements {
        /// The member that declares it.
        member: String,
        /// The trait's path in that member, if its snapshot says.
        name: Option<String>,
    },
}

impl fmt::Display for Reason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Reason::Changed => f.write_str("changed"),
            Reason::Snapshot => f.write_str("has claims"),
            Reason::Configured => f.write_str("named in `dylint.toml`"),
            Reason::Mentions => f.write_str("mentions `warrant`"),
            Reason::Outside(why) => f.write_str(why),
            Reason::Package(package) => {
                write!(f, "depends on `{package}`, which depends on Warrant")
            }
            Reason::Macros(member) => write!(f, "may expand macros of `{member}`"),
            Reason::Implements {
                member,
                name: Some(name),
            } => write!(f, "may implement `{member}::{name}`"),
            Reason::Implements { member, name: None } => {
                write!(f, "may implement a trait with claims in `{member}`")
            }
        }
    }
}

/// The files whose change makes a selection unsound to reason about from
/// the members alone: they configure the lint or every crate's build.
const WHOLE: [&str; 5] = [
    "dylint.toml",
    "Cargo.lock",
    "Cargo.toml",
    "rust-toolchain",
    "rust-toolchain.toml",
];

/// The members to check, given the paths (relative to the workspace root,
/// `/`-separated) that differ between the base and the working tree.
pub fn select(workspace: &Workspace, changed: &[String]) -> Selection {
    let mut changed: Vec<&String> = changed.iter().collect();
    changed.sort();
    for path in &changed {
        if WHOLE.contains(&path.as_str()) || path.starts_with(".cargo/") {
            return Selection::Whole(format!("`{path}` changed"));
        }
    }
    let members: BTreeMap<&str, &Member> = workspace
        .members
        .iter()
        .map(|member| (member.name.as_str(), member))
        .collect();

    // Changed members: by directory (the innermost that holds the path), and
    // by snapshot file.
    let mut touched = BTreeSet::new();
    let snapshot_prefix = format!("{}/", workspace.snapshot_dir.trim_end_matches('/'));
    for path in &changed {
        let owner = members
            .values()
            .filter(|member| member.dir.is_empty() || path.starts_with(&format!("{}/", member.dir)))
            .max_by_key(|member| member.dir.len());
        if let Some(owner) = owner {
            touched.insert(owner.name.as_str());
        }
        if let Some(file) = path.strip_prefix(&snapshot_prefix) {
            for member in members.values() {
                if member
                    .targets
                    .iter()
                    .any(|(name, kind)| file == format!("{name}.{kind}.claims"))
                {
                    touched.insert(member.name.as_str());
                }
            }
        }
    }

    // The claimed trait method declarations, by member: the trait's path
    // and name, or `None` for a file that can't say (unreadable, or older
    // than the `trait` mark).
    let files: BTreeMap<&str, &str> = workspace
        .snapshot_files
        .iter()
        .map(|(name, text)| (name.as_str(), text.as_str()))
        .collect();
    let mut traits: BTreeMap<&str, BTreeSet<Option<(String, String)>>> = BTreeMap::new();
    for member in members.values() {
        for (name, kind) in &member.targets {
            let Some(text) = files.get(format!("{name}.{kind}.claims").as_str()) else {
                continue;
            };
            let declared = traits.entry(member.name.as_str()).or_default();
            match SnapshotFile::parse(text) {
                Ok(file) if file.version >= 6 => {
                    for line in file.lines.iter().filter(|line| line.marks.is_trait()) {
                        declared.insert(trait_of(&line.path));
                    }
                }
                _ => {
                    declared.insert(None);
                }
            }
        }
    }

    let mut selected = Vec::new();
    for member in members.values() {
        let reason = reason(member, &members, &touched, &files, &traits, workspace);
        if let Some(reason) = reason {
            selected.push((member.name.clone(), reason));
        }
    }
    if selected.is_empty() {
        return Selection::Whole(
            "no member has changed or could have claims, and there is nothing to select".to_owned(),
        );
    }
    Selection::Members(selected)
}

/// Why `member` is checked, if it is.
fn reason(
    member: &Member,
    members: &BTreeMap<&str, &Member>,
    touched: &BTreeSet<&str>,
    files: &BTreeMap<&str, &str>,
    traits: &BTreeMap<&str, BTreeSet<Option<(String, String)>>>,
    workspace: &Workspace,
) -> Option<Reason> {
    if touched.contains(member.name.as_str()) {
        return Some(Reason::Changed);
    }
    if member
        .targets
        .iter()
        .any(|(name, kind)| files.contains_key(format!("{name}.{kind}.claims").as_str()))
    {
        return Some(Reason::Snapshot);
    }
    if workspace.keys.iter().any(|key| {
        member
            .targets
            .iter()
            .any(|(name, _)| contains_word(key, name))
    }) {
        return Some(Reason::Configured);
    }
    if mentions(member, "warrant") {
        return Some(Reason::Mentions);
    }
    if let Some(why) = &member.outside {
        return Some(Reason::Outside(why.clone()));
    }
    if let Some((path, _)) = member
        .files
        .iter()
        .find(|(_, text)| includes(text) || has_path_attribute(text))
    {
        return Some(Reason::Outside(format!(
            "`{path}` includes code from elsewhere (`include!` or `#[path]`)"
        )));
    }
    if let Some(package) = &member.warrant_package {
        return Some(Reason::Package(package.clone()));
    }
    let dependencies: Vec<&Member> = member
        .depends_on
        .iter()
        .filter_map(|name| members.get(name.as_str()).copied())
        .collect();
    // The claimed traits it could implement: those of the members it
    // depends on.
    let reachable: Vec<(&Member, &Option<(String, String)>)> = dependencies
        .iter()
        .flat_map(|declarer| {
            traits
                .get(declarer.name.as_str())
                .into_iter()
                .flatten()
                .map(move |declared| (*declarer, declared))
        })
        .collect();
    for macros in &dependencies {
        let defines =
            macros.proc_macro || mentions(macros, "macro_rules") || mentions(macros, "decl_macro");
        let writes = mentions(macros, "warrant")
            || reachable.iter().any(|(_, declared)| match declared {
                Some((_, name)) => names(macros, name),
                None => true,
            });
        if defines && writes {
            return Some(Reason::Macros(macros.name.clone()));
        }
    }
    for (declarer, declared) in &reachable {
        let implements = match declared {
            // Its own files, or those of a member that could hand it the
            // trait under another name or write the impl (a re-export, a
            // derive): any member it depends on but the one declaring it.
            Some((_, name)) => {
                names(member, name)
                    || dependencies
                        .iter()
                        .any(|other| other.name != declarer.name && names(other, name))
            }
            None => true,
        };
        if implements {
            return Some(Reason::Implements {
                member: declarer.name.clone(),
                name: declared.as_ref().map(|(path, _)| path.clone()),
            });
        }
    }
    None
}

/// The path and name of the trait a trait method declaration's snapshot
/// path is in (`orders::Notifier::notify` gives `orders::Notifier` and
/// `Notifier`), or `None` if it does not read as one.
fn trait_of(path: &str) -> Option<(String, String)> {
    let (trait_path, _) = path.rsplit_once("::")?;
    let name = trait_path.rsplit("::").next()?;
    let identifier = trait_path
        .split("::")
        .all(|segment| !segment.is_empty() && segment.chars().all(is_identifier_char));
    identifier.then(|| (trait_path.to_owned(), name.to_owned()))
}

/// Whether any of `member`'s files contains `text`.
fn mentions(member: &Member, text: &str) -> bool {
    member.files.iter().any(|(_, file)| file.contains(text))
}

/// Whether any of `member`'s files contains `word` as a whole word.
fn names(member: &Member, word: &str) -> bool {
    member
        .files
        .iter()
        .any(|(_, file)| contains_word(file, word))
}

fn is_identifier_char(c: char) -> bool {
    c == '_' || c.is_alphanumeric()
}

/// Whether `text` contains `word` with no identifier character on either
/// side.
fn contains_word(text: &str, word: &str) -> bool {
    word_ends(text, word).next().is_some()
}

/// Where each whole-word occurrence of `word` in `text` ends.
fn word_ends<'a>(text: &'a str, word: &'a str) -> impl Iterator<Item = usize> + 'a {
    text.match_indices(word).filter_map(move |(start, _)| {
        let end = start + word.len();
        let before = text[..start].chars().next_back();
        let after = text[end..].chars().next();
        (!before.is_some_and(is_identifier_char) && !after.is_some_and(is_identifier_char))
            .then_some(end)
    })
}

/// Whether `text` calls `include!` (not `include_str!` or
/// `include_bytes!`, which bring in data, not code).
fn includes(text: &str) -> bool {
    word_ends(text, "include").any(|end| text[end..].trim_start().starts_with('!'))
}

/// Whether `text` has an attribute that sets a module's file (`#[path =
/// ...]`, also inside `cfg_attr`).
fn has_path_attribute(text: &str) -> bool {
    text.match_indices('#').any(|(start, _)| {
        let rest = text[start + 1..].trim_start();
        let rest = rest.strip_prefix('!').unwrap_or(rest).trim_start();
        let Some(attribute) = rest.strip_prefix('[') else {
            return false;
        };
        let attribute = attribute.split(']').next().unwrap_or(attribute);
        word_ends(attribute, "path").any(|end| attribute[end..].trim_start().starts_with('='))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn member(name: &str, files: &[(&str, &str)]) -> Member {
        Member {
            name: name.to_owned(),
            dir: name.to_owned(),
            targets: vec![(name.replace('-', "_"), "lib".to_owned())],
            files: files
                .iter()
                .map(|(path, text)| (format!("{name}/{path}"), (*text).to_owned()))
                .collect(),
            ..Member::default()
        }
    }

    fn depends(mut member: Member, on: &[&str]) -> Member {
        member.depends_on = on.iter().map(|name| (*name).to_owned()).collect();
        member
    }

    const SIM: &str = "\
# warrant claims v7: crate `sim` (lib). Written by warrant-lint; do not edit.
# default `sim` = deterministic, pure
Rule::apply = deterministic, pure  # trait, default `sim`
step = deterministic, pure  # default `sim`
";

    /// A workspace like a game's: `sim` has claims (from a default, and a
    /// trait), `client` uses it and has none, `tool` depends on nothing.
    fn game() -> Workspace {
        Workspace {
            members: vec![
                member(
                    "sim",
                    &[("src/lib.rs", "pub trait Rule { fn apply(&self); }")],
                ),
                depends(
                    member(
                        "client",
                        &[
                            ("Cargo.toml", "[dependencies]\nsim.workspace = true\n"),
                            ("src/main.rs", "fn main() { sim::step(); } // Rules apply"),
                        ],
                    ),
                    &["sim"],
                ),
                member("tool", &[("src/lib.rs", "pub fn f() {}")]),
            ],
            snapshot_dir: "warrant".to_owned(),
            snapshot_files: vec![("sim.lib.claims".to_owned(), SIM.to_owned())],
            keys: vec!["sim".to_owned()],
        }
    }

    fn select_in(workspace: &Workspace, changed: &[&str]) -> Selection {
        let changed: Vec<String> = changed.iter().map(|path| (*path).to_owned()).collect();
        select(workspace, &changed)
    }

    fn members(selected: &[(&str, Reason)]) -> Selection {
        Selection::Members(
            selected
                .iter()
                .map(|(name, reason)| ((*name).to_owned(), reason.clone()))
                .collect(),
        )
    }

    #[test]
    fn unchanged_crates_without_claims_are_skipped() {
        let game = game();
        // Only `sim` changed: `client` depends on it but has no claims and
        // names none of its claimed traits, and `tool` is unrelated.
        assert_eq!(
            select_in(&game, &["sim/src/lib.rs"]),
            members(&[("sim", Reason::Changed)])
        );
        // Nothing changed: `sim` is still checked, for its claims.
        assert_eq!(select_in(&game, &[]), members(&[("sim", Reason::Snapshot)]));
        // A change to `client`, or to its snapshot file, brings it in.
        for path in ["client/src/main.rs", "warrant/client.lib.claims"] {
            assert_eq!(
                select_in(&game, &[path, "sim/src/lib.rs"]),
                members(&[("client", Reason::Changed), ("sim", Reason::Changed)]),
                "{path}"
            );
        }
        // Files outside every member (docs, assets) change nothing.
        assert_eq!(
            select_in(&game, &["README.md", "assets/map.png"]),
            members(&[("sim", Reason::Snapshot)])
        );
    }

    #[test]
    fn some_changes_check_the_whole_workspace() {
        let game = game();
        for (path, why) in [
            ("dylint.toml", "`dylint.toml` changed"),
            ("Cargo.lock", "`Cargo.lock` changed"),
            ("Cargo.toml", "`Cargo.toml` changed"),
            ("rust-toolchain.toml", "`rust-toolchain.toml` changed"),
            (".cargo/config.toml", "`.cargo/config.toml` changed"),
        ] {
            assert_eq!(
                select_in(&game, &["sim/src/lib.rs", path]),
                Selection::Whole(why.to_owned())
            );
        }
        // A member's own manifest is the member's.
        assert_eq!(
            select_in(&game, &["tool/Cargo.toml"]),
            members(&[("sim", Reason::Snapshot), ("tool", Reason::Changed)])
        );
        // With nothing to select, everything is checked.
        let mut bare = game.clone();
        bare.members.retain(|member| member.name == "tool");
        assert!(matches!(select_in(&bare, &[]), Selection::Whole(_)));
    }

    #[test]
    fn claims_of_its_own() {
        let mut game = game();
        game.snapshot_files.clear();
        // A default key names `sim`.
        assert_eq!(
            select_in(&game, &[]),
            members(&[("sim", Reason::Configured)])
        );
        // So does a claims-table key, typed or not, but not a key that only
        // starts the same.
        game.keys = vec!["<tool::Thing as std::fmt::Display>::fmt".to_owned()];
        game.members[0].files[0]
            .1
            .push_str("\n#[warrant(pure)] fn f() {}");
        game.members.push(member("tools", &[]));
        assert_eq!(
            select_in(&game, &[]),
            members(&[("sim", Reason::Mentions), ("tool", Reason::Configured)])
        );
        // A lint level in the manifest mentions it too.
        let mut game = self::game();
        game.members[2].files.push((
            "tool/Cargo.toml".to_owned(),
            "[lints.rust]\nwarrant_effects = \"deny\"\n".to_owned(),
        ));
        assert_eq!(
            select_in(&game, &[]),
            members(&[("sim", Reason::Snapshot), ("tool", Reason::Mentions)])
        );
    }

    #[test]
    fn impls_of_a_claimed_trait() {
        // `client` names `Rule`: it may implement it, and be held to its
        // claims.
        let mut game = game();
        game.members[1].files[1].1 =
            "struct W;\nimpl sim::Rule for W { fn apply(&self) {} }".to_owned();
        let implements = Reason::Implements {
            member: "sim".to_owned(),
            name: Some("Rule".to_owned()),
        };
        assert_eq!(
            select_in(&game, &[]),
            members(&[("client", implements.clone()), ("sim", Reason::Snapshot)])
        );
        assert_eq!(implements.to_string(), "may implement `sim::Rule`");

        // Under another name, from a member that re-exports it.
        let mut game = self::game();
        game.members.push(depends(
            member(
                "rules",
                &[("src/lib.rs", "pub use sim::Rule as Behaviour;")],
            ),
            &["sim"],
        ));
        game.members[1].depends_on.insert("rules".to_owned());
        game.members[1].files[1].1 = "impl rules::Behaviour for W {}".to_owned();
        let selected = select_in(&game, &[]);
        assert_eq!(
            selected,
            members(&[
                ("client", implements.clone()),
                ("rules", implements.clone()),
                ("sim", Reason::Snapshot),
            ])
        );

        // A snapshot that can't say which traits it declares (v5, before
        // the `trait` mark) counts every member that depends on it.
        let mut game = self::game();
        game.snapshot_files[0].1 = "# warrant claims v5: crate `sim` (lib). Written by \
                                    warrant-lint; do not edit.\nstep = pure\n"
            .to_owned();
        assert_eq!(
            select_in(&game, &[]),
            members(&[
                (
                    "client",
                    Reason::Implements {
                        member: "sim".to_owned(),
                        name: None
                    }
                ),
                ("sim", Reason::Snapshot)
            ])
        );
    }

    #[test]
    fn macros_that_could_write_claims() {
        // A derive crate that writes `impl sim::Rule`, which `client` uses.
        let mut game = game();
        let mut derive = member(
            "derive",
            &[("src/lib.rs", "quote! { impl ::sim::Rule for #name {} }")],
        );
        derive.proc_macro = true;
        game.members.push(derive);
        game.members[1].depends_on.insert("derive".to_owned());
        assert_eq!(
            select_in(&game, &[]),
            members(&[
                ("client", Reason::Macros("derive".to_owned())),
                ("sim", Reason::Snapshot),
            ])
        );
        // A `macro_rules!` in `sim` itself could write the impl.
        let mut game = self::game();
        game.members[0].files[0].1.push_str(
            "\n#[macro_export] macro_rules! rule { ($t:ty) => { impl $crate::Rule for $t {} } }",
        );
        assert_eq!(
            select_in(&game, &[]),
            members(&[
                ("client", Reason::Macros("sim".to_owned())),
                ("sim", Reason::Snapshot),
            ])
        );
    }

    #[test]
    fn code_the_files_do_not_show() {
        for (text, selected) in [
            ("include!(concat!(env!(\"OUT_DIR\"), \"/gen.rs\"));", true),
            ("include !(\"../shared.rs\");", true),
            ("#[path = \"../shared.rs\"] mod shared;", true),
            ("#[cfg_attr(unix, path = \"unix.rs\")]\nmod os;", true),
            (
                "const S: &str = include_str!(\"x.txt\"); fn path() {}",
                false,
            ),
            ("let path = \"x\"; // include_bytes!", false),
        ] {
            let mut game = game();
            game.members[2].files[0].1 = text.to_owned();
            let expected = if selected {
                members(&[
                    ("sim", Reason::Snapshot),
                    (
                        "tool",
                        Reason::Outside(
                            "`tool/src/lib.rs` includes code from elsewhere (`include!` or \
                             `#[path]`)"
                                .to_owned(),
                        ),
                    ),
                ])
            } else {
                members(&[("sim", Reason::Snapshot)])
            };
            assert_eq!(select_in(&game, &[]), expected, "{text}");
        }
        let mut game = game();
        game.members[2].outside = Some("has a symbolic link, `tool/src/shared`".to_owned());
        game.members[1].warrant_package = Some("claimed-ext".to_owned());
        let selected = select_in(&game, &[]);
        assert_eq!(
            selected,
            members(&[
                ("client", Reason::Package("claimed-ext".to_owned())),
                ("sim", Reason::Snapshot),
                (
                    "tool",
                    Reason::Outside("has a symbolic link, `tool/src/shared`".to_owned())
                ),
            ])
        );
    }

    #[test]
    fn words_and_traits() {
        assert!(contains_word("impl sim::Rule for W", "Rule"));
        assert!(contains_word("Rule", "Rule"));
        assert!(!contains_word("RuleSet Rules _Rule", "Rule"));
        assert_eq!(
            trait_of("orders::Notifier::notify"),
            Some(("orders::Notifier".to_owned(), "Notifier".to_owned()))
        );
        assert_eq!(
            trait_of("Rule::apply"),
            Some(("Rule".to_owned(), "Rule".to_owned()))
        );
        assert_eq!(trait_of("apply"), None);
        assert_eq!(trait_of("<T as Tr>::m"), None);
    }
}
