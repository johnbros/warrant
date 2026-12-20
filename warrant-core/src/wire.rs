//! The wire file (M4a, provisional; `docs/DESIGN.md`, *Milestone 4*): for
//! each version constant a `wire(version = PATH)` claim names, the
//! fingerprint of the code that writes or reads the encoding under it,
//! committed beside the claims snapshot as `<dir>/<crate>.<lib|bin>.wire`
//! in the crate that defines the constant.
//!
//! ```text
//! # warrant wire v1: crate `codec` (lib). Written by cargo-warrant; do not edit.
//! version codec::PROTOCOL_VERSION = 3, fp 426f95157b008742
//!   roots: codec::decode_frame, codec::encode_frame
//!   fn codec::decode_frame 3f1d0c79f8891707
//!   fn codec::encode_frame 7ea474de35932e30
//!   fn types::bytes::put_u32 0a0eb511b329db7e
//!   macro codec::put 21624d3ff29c327c
//!   type types::Frame 0324c2505498e7af
//!   const codec::TAG_JOIN 4b7a3d2e29b989f0
//!   end core::<u32>::to_le_bytes
//!   package adler2 2.0.1 registry
//!   open types::Sink::write: dynamic dispatch, or a generic parameter whose type is not known
//!   # kept from fp 0123456789abcdef
//! ```
//!
//! Every function naming one constant is a *root* of its *wire group*, and
//! the group's fingerprint is [`crate::fingerprint::Joined::closure`] over
//! all its roots, in the workspace scope, leaving out the constant itself.
//! A block lists the constant, its value and the fingerprint, the roots,
//! then what the fingerprint is computed from: the members, each with its
//! kind and own digest, in the order `fn`, `macro`, `type`, `const`,
//! `static`, each sorted by name; the written ends; the packages; the open
//! ends with why each is open. Items are named by their crate, then their
//! path in it (`codec::<Dir as std::clone::Clone>::clone`). A block may end
//! with `# kept from fp <hex>`: the fingerprint changed under the same
//! version and a person said the bytes did not (`cargo warrant wire
//! --keep`), naming the fingerprint the version was first recorded with.
//! Blocks are sorted by constant and separated by a blank line.
//!
//! `cargo warrant wire` writes the files ([`write`]), `cargo warrant check`
//! compares them with what the code is now ([`check`]), and `diff` and
//! `risk` read them at a revision ([`WireFile::parse`]). The text depends
//! only on the groups.

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use crate::check::Diagnostic;
use crate::facts::{DefHash, Facts};
use crate::fingerprint::{Digest, Joined, Kind, NO_CRATE, Origins, WideClosure};

/// The version in a wire file's first line.
pub const WIRE_VERSION: u32 = 1;

/// What a wire file's name ends with, after `<crate>.<lib|bin>`.
pub const WIRE_EXTENSION: &str = "wire";

/// What a wire file's first line says after its version and crate.
const HEADER_END: &str = ". Written by cargo-warrant; do not edit.";

/// What starts a block's mark of a kept fingerprint.
const KEPT: &str = "# kept from fp ";

/// Why an open end is open, as the file says after it.
const OPEN_TRAIT: &str = "dynamic dispatch, or a generic parameter whose type is not known";
const OPEN_VALUE: &str = "a call through a function value";
const OPEN_CRATE: &str = "no version identifies its code (a path dependency outside the workspace)";

/// One version constant's group, as a block of a wire file says it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Block {
    /// The constant, by crate and path (`codec::PROTOCOL_VERSION`).
    pub constant: String,
    /// Its value, in decimal.
    pub version: String,
    /// The group's fingerprint.
    pub fingerprint: Digest,
    /// The roots, by crate and path, sorted.
    pub roots: Vec<String>,
    /// The members: kind, name by crate and path, own digest; in file
    /// order.
    pub members: Vec<(Kind, String, Digest)>,
    /// The written ends, as the file names them, sorted.
    pub ends: Vec<String>,
    /// The packages, `<name> <version> <source>`, sorted.
    pub packages: Vec<String>,
    /// The open ends, `<name>: <why>`, sorted.
    pub open: Vec<String>,
    /// The fingerprint the version was first recorded with, when a person
    /// kept a changed one under it.
    pub kept_from: Option<Digest>,
}

/// A wire file: the blocks of the version constants one crate defines.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WireFile {
    /// The crate.
    pub crate_name: String,
    /// `lib` or `bin`.
    pub kind: String,
    /// Its blocks, sorted by constant.
    pub blocks: Vec<Block>,
}

/// Why [`WireFile::parse`] could not read a file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WireError {
    /// The line it is about, counted from 1.
    pub line: usize,
    /// What is wrong with it.
    pub kind: WireErrorKind,
}

/// What [`WireError`] found wrong.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WireErrorKind {
    /// The first line is not a wire file's header.
    NotAHeader,
    /// The header names a version this reader does not read.
    Version(u32),
    /// A line that is not `version <constant> = <value>, fp <hex>`.
    NotAVersion,
    /// A block whose second line is not its roots.
    NoRoots,
    /// A line in a block that is none of the lines a block has.
    NotALine,
    /// Two blocks for one constant.
    Repeated(String),
}

impl fmt::Display for WireErrorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            WireErrorKind::NotAHeader => write!(
                f,
                "not a wire file's header, which reads ``# warrant wire v{WIRE_VERSION}: crate \
                 `name` (lib){HEADER_END}``"
            ),
            WireErrorKind::Version(version) => write!(
                f,
                "the wire file is format v{version}, and this reader reads v{WIRE_VERSION}"
            ),
            WireErrorKind::NotAVersion => f.write_str(
                "a block starts with `version <constant> = <value>, fp <16 hex digits>`",
            ),
            WireErrorKind::NoRoots => f.write_str("a block's second line is `  roots: ...`"),
            WireErrorKind::NotALine => f.write_str(
                "not a line of a block: a member (`  <kind> <name> <digest>`), `  end`, \
                 `  package`, `  open`, or `  # kept from fp <digest>`",
            ),
            WireErrorKind::Repeated(constant) => {
                write!(f, "a second block for `{constant}`")
            }
        }
    }
}

impl fmt::Display for WireError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "line {}: {}", self.line, self.kind)
    }
}

impl std::error::Error for WireError {}

/// The order members are listed in: `fn`, `macro`, `type`, `const`,
/// `static`.
fn kind_rank(kind: Kind) -> u8 {
    match kind {
        Kind::Fn => 0,
        Kind::Macro => 1,
        Kind::Type => 2,
        Kind::Const => 3,
        Kind::Static => 4,
    }
}

/// An item's name in a wire file: its crate, then its path in the crate.
pub fn name(crate_name: &str, path: &str) -> String {
    format!("{crate_name}::{path}")
}

/// An end's name in a wire file: its path, which starts with its crate
/// when rustc prints it so, or its crate then its path
/// (`core::<u32>::to_le_bytes`).
fn end_name(crate_name: &str, path: &str) -> String {
    if path
        .strip_prefix(crate_name)
        .is_some_and(|rest| rest.starts_with("::"))
    {
        path.to_owned()
    } else {
        name(crate_name, path)
    }
}

/// Compares two versions as integers, written in decimal ([`crate::facts`]'s
/// `wire` record). Text that is not an integer compares as text, after
/// every integer.
pub fn compare_versions(a: &str, b: &str) -> Ordering {
    let read = |text: &str| -> Option<(bool, u128)> {
        let negative = text.starts_with('-');
        let digits = text.strip_prefix('-').unwrap_or(text);
        digits.parse::<u128>().ok().map(|n| (negative && n != 0, n))
    };
    match (read(a), read(b)) {
        (Some((an, a)), Some((bn, b))) => match (an, bn) {
            (true, false) => Ordering::Less,
            (false, true) => Ordering::Greater,
            (false, false) => a.cmp(&b),
            (true, true) => b.cmp(&a),
        },
        (Some(_), None) => Ordering::Less,
        (None, Some(_)) => Ordering::Greater,
        (None, None) => a.cmp(b),
    }
}

impl Block {
    /// The block for a group's closure: `constant` with `version`, its
    /// `roots`' names, and what `closure` is computed from.
    pub fn of(
        constant: String,
        version: String,
        roots: BTreeSet<String>,
        closure: &WideClosure,
    ) -> Block {
        let mut members: Vec<(Kind, String, Digest)> = closure
            .members
            .iter()
            .map(|member| {
                (
                    member.kind,
                    name(&member.crate_name, &member.path),
                    member.digest,
                )
            })
            .collect();
        members.sort_by(|a, b| (kind_rank(a.0), &a.1, a.2).cmp(&(kind_rank(b.0), &b.1, b.2)));
        members.dedup();
        let ends: BTreeSet<String> = closure
            .ends
            .iter()
            .map(|(krate, path)| end_name(krate, path))
            .collect();
        let packages: BTreeSet<String> = closure
            .packages
            .iter()
            .map(|package| format!("{} {} {}", package.name, package.version, package.source))
            .collect();
        let mut open: BTreeSet<String> = closure
            .open
            .iter()
            .map(|(krate, path)| {
                if krate == NO_CRATE {
                    format!("{path}: {OPEN_VALUE}")
                } else {
                    format!("{}: {OPEN_TRAIT}", end_name(krate, path))
                }
            })
            .collect();
        open.extend(
            closure
                .unidentified
                .iter()
                .map(|krate| format!("{krate}: {OPEN_CRATE}")),
        );
        Block {
            constant,
            version,
            fingerprint: closure.fingerprint,
            roots: roots.into_iter().collect(),
            members,
            ends: ends.into_iter().collect(),
            packages: packages.into_iter().collect(),
            open: open.into_iter().collect(),
            kept_from: None,
        }
    }

    /// The block's first line: `version <constant> = <value>, fp <hex>`.
    pub fn title(&self) -> String {
        format!(
            "version {} = {}, fp {}",
            self.constant, self.version, self.fingerprint
        )
    }

    /// The block's text, each line ending in a newline.
    pub fn render(&self) -> String {
        let mut text = format!("{}\n  roots: {}\n", self.title(), self.roots.join(", "));
        for (kind, name, digest) in &self.members {
            text.push_str(&format!("  {kind} {name} {digest}\n"));
        }
        for end in &self.ends {
            text.push_str(&format!("  end {end}\n"));
        }
        for package in &self.packages {
            text.push_str(&format!("  package {package}\n"));
        }
        for open in &self.open {
            text.push_str(&format!("  open {open}\n"));
        }
        if let Some(kept) = self.kept_from {
            text.push_str(&format!("  {KEPT}{kept}\n"));
        }
        text
    }

    /// The crates the block names its roots and members by: their first
    /// segments.
    pub fn crates(&self) -> BTreeSet<&str> {
        self.roots
            .iter()
            .chain(self.members.iter().map(|(_, name, _)| name))
            .filter_map(|name| name.split("::").next())
            .collect()
    }
}

/// What moved between two blocks for one constant, each line completing
/// nothing: `changed: fn codec::encode_frame`, `added: fn types::be::put_u32`,
/// `end removed: core::<u32>::to_le_bytes`. The members whose own digest
/// moved, then those added or removed (which is how a retargeted `use`
/// shows), then the roots, ends, packages and open ends added or removed.
pub fn moved(old: &Block, new: &Block) -> Vec<String> {
    let mut lines = Vec::new();
    let members = |block: &Block| -> BTreeMap<(u8, String, Kind), Digest> {
        block
            .members
            .iter()
            .map(|(kind, name, digest)| ((kind_rank(*kind), name.clone(), *kind), *digest))
            .collect()
    };
    let (was, now) = (members(old), members(new));
    for (key, digest) in &now {
        if was.get(key).is_some_and(|old| old != digest) {
            lines.push(format!("changed: {} {}", key.2, key.1));
        }
    }
    for key in now.keys().filter(|key| !was.contains_key(*key)) {
        lines.push(format!("added: {} {}", key.2, key.1));
    }
    for key in was.keys().filter(|key| !now.contains_key(*key)) {
        lines.push(format!("removed: {} {}", key.2, key.1));
    }
    let mut sets = |what: &str, old: &[String], new: &[String]| {
        let (old, new): (BTreeSet<&String>, BTreeSet<&String>) =
            (old.iter().collect(), new.iter().collect());
        for added in new.difference(&old) {
            lines.push(format!("{what} added: {added}"));
        }
        for removed in old.difference(&new) {
            lines.push(format!("{what} removed: {removed}"));
        }
    };
    sets("root", &old.roots, &new.roots);
    sets("end", &old.ends, &new.ends);
    sets("package", &old.packages, &new.packages);
    sets("open end", &old.open, &new.open);
    lines
}

impl WireFile {
    /// The file's name, `<crate>.<kind>.wire`.
    pub fn file_name(crate_name: &str, kind: &str) -> String {
        format!("{crate_name}.{kind}.{WIRE_EXTENSION}")
    }

    /// The file's text: the header, then each block, with a blank line
    /// between blocks. Ends with a newline.
    pub fn render(&self) -> String {
        let mut text = format!(
            "# warrant wire v{WIRE_VERSION}: crate `{}` ({}){HEADER_END}\n",
            self.crate_name, self.kind
        );
        for (index, block) in self.blocks.iter().enumerate() {
            if index > 0 {
                text.push('\n');
            }
            text.push_str(&block.render());
        }
        text
    }

    /// Reads a file [`WireFile::render`] wrote.
    pub fn parse(text: &str) -> Result<WireFile, WireError> {
        let error = |line: usize, kind: WireErrorKind| WireError { line, kind };
        let mut lines = text
            .lines()
            .enumerate()
            .map(|(index, line)| (index + 1, line));
        let (_, header) = lines
            .next()
            .ok_or_else(|| error(1, WireErrorKind::NotAHeader))?;
        let (version, rest) = header
            .strip_prefix("# warrant wire v")
            .and_then(|rest| rest.split_once(':'))
            .and_then(|(version, rest)| Some((version.parse::<u32>().ok()?, rest)))
            .ok_or_else(|| error(1, WireErrorKind::NotAHeader))?;
        if version != WIRE_VERSION {
            return Err(error(1, WireErrorKind::Version(version)));
        }
        let (crate_name, kind) = rest
            .strip_prefix(" crate `")
            .and_then(|rest| rest.strip_suffix(HEADER_END))
            .and_then(|rest| rest.split_once("` ("))
            .and_then(|(crate_name, kind)| Some((crate_name, kind.strip_suffix(')')?)))
            .filter(|(crate_name, kind)| !crate_name.is_empty() && matches!(*kind, "lib" | "bin"))
            .ok_or_else(|| error(1, WireErrorKind::NotAHeader))?;
        let mut file = WireFile {
            crate_name: crate_name.to_owned(),
            kind: kind.to_owned(),
            blocks: Vec::new(),
        };
        let mut seen: BTreeSet<String> = BTreeSet::new();
        let mut lines = lines.peekable();
        while let Some((number, line)) = lines.next() {
            if line.is_empty() {
                continue;
            }
            let (constant, rest) = line
                .strip_prefix("version ")
                .and_then(|rest| rest.split_once(" = "))
                .ok_or_else(|| error(number, WireErrorKind::NotAVersion))?;
            let (version, fp) = rest
                .split_once(", fp ")
                .ok_or_else(|| error(number, WireErrorKind::NotAVersion))?;
            let fingerprint =
                Digest::parse(fp).ok_or_else(|| error(number, WireErrorKind::NotAVersion))?;
            if constant.is_empty() || !crate::facts::is_integer(version) {
                return Err(error(number, WireErrorKind::NotAVersion));
            }
            if !seen.insert(constant.to_owned()) {
                return Err(error(number, WireErrorKind::Repeated(constant.to_owned())));
            }
            let (number, roots) = lines
                .next()
                .and_then(|(number, line)| Some((number, line.strip_prefix("  roots: ")?)))
                .ok_or_else(|| error(number + 1, WireErrorKind::NoRoots))?;
            if roots.is_empty() {
                return Err(error(number, WireErrorKind::NoRoots));
            }
            let mut block = Block {
                constant: constant.to_owned(),
                version: version.to_owned(),
                fingerprint,
                roots: roots.split(", ").map(str::to_owned).collect(),
                members: Vec::new(),
                ends: Vec::new(),
                packages: Vec::new(),
                open: Vec::new(),
                kept_from: None,
            };
            while let Some(&(number, line)) = lines.peek() {
                let Some(body) = line.strip_prefix("  ") else {
                    break;
                };
                lines.next();
                let bad = || error(number, WireErrorKind::NotALine);
                if block.kept_from.is_some() {
                    return Err(bad());
                }
                if let Some(kept) = body.strip_prefix(KEPT) {
                    block.kept_from = Some(Digest::parse(kept).ok_or_else(bad)?);
                } else if let Some(end) = body.strip_prefix("end ") {
                    block.ends.push(end.to_owned());
                } else if let Some(package) = body.strip_prefix("package ") {
                    block.packages.push(package.to_owned());
                } else if let Some(open) = body.strip_prefix("open ") {
                    block.open.push(open.to_owned());
                } else {
                    let (kind, rest) = body.split_once(' ').ok_or_else(bad)?;
                    let kind = Kind::parse(kind).ok_or_else(bad)?;
                    let (name, digest) = rest.rsplit_once(' ').ok_or_else(bad)?;
                    let digest = Digest::parse(digest).ok_or_else(bad)?;
                    if name.is_empty() {
                        return Err(bad());
                    }
                    block.members.push((kind, name.to_owned(), digest));
                }
            }
            file.blocks.push(block);
        }
        file.blocks.sort_by(|a, b| a.constant.cmp(&b.constant));
        Ok(file)
    }

    /// The block for `constant`, if the file has one.
    pub fn block(&self, constant: &str) -> Option<&Block> {
        self.blocks.iter().find(|block| block.constant == constant)
    }
}

/// One wire group, computed from the facts of a run.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Group {
    /// The version constant's hash.
    pub hash: DefHash,
    /// Its crate.
    pub crate_name: String,
    /// The wire file of the crate that defines it, `<crate>.<kind>.wire`;
    /// `None` when it is no item of a unit of the run (a constant of a
    /// crate outside the workspace).
    pub file: Option<String>,
    /// The block the file should hold.
    pub block: Block,
}

/// The wire groups of a run's units, by constant: every root naming one
/// constant, with the fingerprint over all of them in the workspace scope,
/// `origins` saying what the crates of its ends are. Sorted by constant.
pub fn groups(units: &[Facts], origins: &Origins) -> Vec<Group> {
    let joined = Joined::new(units);
    struct Found<'a> {
        crate_name: &'a str,
        path: &'a str,
        value: &'a str,
        roots: BTreeSet<DefHash>,
    }
    let mut found: BTreeMap<DefHash, Found> = BTreeMap::new();
    for unit in units {
        for root in &unit.wire {
            found
                .entry(root.constant)
                .or_insert_with(|| Found {
                    crate_name: &root.crate_name,
                    path: &root.path,
                    value: &root.value,
                    roots: BTreeSet::new(),
                })
                .roots
                .insert(root.root);
        }
    }
    let mut groups: Vec<Group> = found
        .into_iter()
        .map(|(hash, found)| {
            let roots: Vec<DefHash> = found.roots.iter().copied().collect();
            let closure = joined.closure(&roots, &BTreeSet::from([hash]), origins);
            let names: BTreeSet<String> = roots
                .iter()
                .filter_map(|root| joined.item(*root))
                .map(|(krate, item)| name(krate, &item.path))
                .collect();
            // The constant's own unit: the library, if the crate has both.
            let file = units
                .iter()
                .filter(|unit| unit.items.iter().any(|item| item.hash == hash))
                .map(|unit| (unit.kind != "lib", &unit.crate_name, &unit.kind))
                .min()
                .map(|(_, krate, kind)| WireFile::file_name(krate, kind));
            // Named as its own unit names it, if it is an item of one:
            // another crate may print a path through a re-export.
            let (crate_name, path) = joined
                .item(hash)
                .map(|(krate, item)| (krate, item.path.as_str()))
                .unwrap_or((found.crate_name, found.path));
            Group {
                hash,
                crate_name: crate_name.to_owned(),
                file,
                block: Block::of(
                    name(crate_name, path),
                    found.value.to_owned(),
                    names,
                    &closure,
                ),
            }
        })
        .collect();
    groups.sort_by(|a, b| a.block.constant.cmp(&b.block.constant));
    groups
}

/// The help for a fingerprint changed under the same version.
fn bump_help(constant: &str, place: &str) -> String {
    format!(
        "bump `{constant}` and run `cargo warrant wire`, or, if the bytes really are the same \
         (a refactor, a rename), run `cargo warrant wire --keep {constant}`; then commit \
         `{place}`"
    )
}

/// What [`write`] did with one group or block.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// The same version and fingerprint: nothing to write.
    Unchanged,
    /// A group with no block: written.
    Added,
    /// A higher version: written, with the members as they are now.
    Bumped {
        /// The version the file recorded.
        from: String,
    },
    /// The same version and another fingerprint, kept (`--keep`): written,
    /// marked kept from the fingerprint first recorded.
    Kept {
        /// The fingerprint the version was first recorded with.
        from: Digest,
    },
    /// A block with no group: removed.
    Removed,
    /// Not written: the reason, as an error.
    Refused(Diagnostic),
}

/// What [`write`] decided.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Written {
    /// The files to write, by name, with their new text, or `None` to
    /// remove one; only those that change.
    pub files: Vec<(String, Option<String>)>,
    /// What happened to each group or block: its file, its constant and
    /// version as now, and the outcome. By file, then constant.
    pub outcomes: Vec<(String, String, String, Outcome)>,
    /// Notes: a `--keep` that kept nothing.
    pub notes: Vec<String>,
}

impl Written {
    /// Whether a group was refused.
    pub fn refused(&self) -> bool {
        self.outcomes
            .iter()
            .any(|(.., outcome)| matches!(outcome, Outcome::Refused(_)))
    }
}

/// What `cargo warrant wire` writes, against the files it is about to
/// replace (`existing`, `(file name, text)` in the snapshot directory
/// `dir`), keeping the changed fingerprints of the constants in `keep`.
/// Fails on a file that does not read, a `keep` naming no group, or a
/// group whose constant is no item of a unit of the run (all before
/// anything is decided).
pub fn write(
    groups: &[Group],
    existing: &[(String, String)],
    dir: &str,
    keep: &[String],
) -> Result<Written, String> {
    let mut files: BTreeMap<String, WireFile> = BTreeMap::new();
    for (name, text) in existing {
        let file = WireFile::parse(text).map_err(|error| format!("`{dir}/{name}`: {error}"))?;
        files.insert(name.clone(), file);
    }
    for constant in keep {
        if !groups.iter().any(|group| group.block.constant == *constant) {
            let known: Vec<String> = groups
                .iter()
                .map(|group| format!("`{}`", group.block.constant))
                .collect();
            return Err(format!(
                "`--keep {constant}` names no version constant a `wire(...)` claim names; they \
                 are: {}",
                if known.is_empty() {
                    "none".to_owned()
                } else {
                    known.join(", ")
                }
            ));
        }
    }
    if let Some(group) = groups.iter().find(|group| group.file.is_none()) {
        return Err(format!(
            "the version constant `{}` is not an item of a workspace crate checked in this run, \
             so no wire file can record its group; name a constant the workspace defines",
            group.block.constant
        ));
    }
    let mut written = Written::default();
    let mut new_files: BTreeMap<String, Vec<Block>> = BTreeMap::new();
    for group in groups {
        let file = group.file.clone().expect("checked above");
        let place = format!("{dir}/{file}");
        let new = &group.block;
        let constant = new.constant.clone();
        let old = files.get(&file).and_then(|f| f.block(&constant));
        let kept = keep.contains(&constant);
        let (block, outcome) = match old {
            None => (new.clone(), Outcome::Added),
            Some(old) => match compare_versions(&new.version, &old.version) {
                Ordering::Greater => (
                    new.clone(),
                    Outcome::Bumped {
                        from: old.version.clone(),
                    },
                ),
                Ordering::Equal if old.fingerprint == new.fingerprint => {
                    // The members are the same; keep the mark.
                    let mut block = new.clone();
                    block.kept_from = old.kept_from;
                    (block, Outcome::Unchanged)
                }
                Ordering::Equal if kept => {
                    let from = old.kept_from.unwrap_or(old.fingerprint);
                    let mut block = new.clone();
                    block.kept_from = Some(from);
                    (block, Outcome::Kept { from })
                }
                Ordering::Equal => (
                    old.clone(),
                    Outcome::Refused(Diagnostic {
                        message: format!(
                            "the code that encodes under `{constant}` changed and it is still {}",
                            old.version
                        ),
                        at: None,
                        notes: moved(old, new),
                        helps: vec![bump_help(&constant, &place)],
                    }),
                ),
                Ordering::Less => (
                    old.clone(),
                    Outcome::Refused(Diagnostic {
                        message: format!(
                            "`{constant}` is {}, lower than the {} `{place}` records",
                            new.version, old.version
                        ),
                        at: None,
                        notes: vec![
                            "a number that old peers or old files may already hold would be \
                             reused for another encoding"
                                .to_owned(),
                        ],
                        helps: vec![format!(
                            "raise `{constant}` above {}; if a bump was undone, restore \
                             `{place}` from git instead",
                            old.version
                        )],
                    }),
                ),
            },
        };
        if kept && !matches!(outcome, Outcome::Kept { .. }) {
            written.notes.push(format!(
                "`--keep {constant}` kept nothing: {}",
                match &outcome {
                    Outcome::Unchanged => "its fingerprint did not change",
                    Outcome::Added => "it had no block, so it is written as it is",
                    Outcome::Bumped { .. } => "its version was bumped, so it is written as it is",
                    _ => "its version is lower than the file's",
                }
            ));
        }
        written
            .outcomes
            .push((file.clone(), constant, new.version.clone(), outcome));
        new_files.entry(file).or_default().push(block);
    }
    // Blocks with no group are removed.
    for (name, file) in &files {
        for block in &file.blocks {
            let grouped = groups.iter().any(|group| {
                group.file.as_deref() == Some(name.as_str())
                    && group.block.constant == block.constant
            });
            if !grouped {
                written.outcomes.push((
                    name.clone(),
                    block.constant.clone(),
                    block.version.clone(),
                    Outcome::Removed,
                ));
            }
        }
    }
    written
        .outcomes
        .sort_by(|a, b| (&a.0, &a.1).cmp(&(&b.0, &b.1)));
    let names: BTreeSet<&String> = files.keys().chain(new_files.keys()).collect();
    for name in names {
        let text = new_files.get(name).map(|blocks| {
            let (crate_name, kind) = name
                .strip_suffix(&format!(".{WIRE_EXTENSION}"))
                .and_then(|stem| stem.rsplit_once('.'))
                .map(|(krate, kind)| (krate.to_owned(), kind.to_owned()))
                .unwrap_or_default();
            let mut blocks = blocks.clone();
            blocks.sort_by(|a, b| a.constant.cmp(&b.constant));
            WireFile {
                crate_name,
                kind,
                blocks,
            }
            .render()
        });
        let was = existing
            .iter()
            .find(|(file, _)| file == name)
            .map(|(_, text)| text);
        if was != text.as_ref() {
            written.files.push((name.clone(), text));
        }
    }
    Ok(written)
}

impl fmt::Display for Written {
    /// One line per group or block, ``codec.lib.wire: `codec::V` = 3:
    /// unchanged``, with a refusal's error after it, then the notes.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (file, constant, version, outcome) in &self.outcomes {
            let what = match outcome {
                Outcome::Unchanged => "unchanged".to_owned(),
                Outcome::Added => "added".to_owned(),
                Outcome::Bumped { from } => format!("written, version {from} -> {version}"),
                Outcome::Kept { from } => {
                    format!(
                        "kept under {version}: a person says the bytes did not change (first recorded as fp {from})"
                    )
                }
                Outcome::Removed => "removed: no `wire(...)` claim names it any more".to_owned(),
                Outcome::Refused(_) => "refused".to_owned(),
            };
            writeln!(f, "{file}: `{constant}` = {version}: {what}")?;
        }
        for (.., outcome) in &self.outcomes {
            if let Outcome::Refused(diagnostic) = outcome {
                writeln!(f)?;
                write!(f, "{diagnostic}")?;
            }
        }
        for note in &self.notes {
            writeln!(f, "note: {note}")?;
        }
        Ok(())
    }
}

/// What `cargo warrant check` finds wrong with the wire files as they were
/// before the run (`files`, `(file name, text)` in the snapshot directory
/// `dir`), against the groups of the run. `checked` says whether a crate
/// was checked in the run: a block naming a root or member of a crate that
/// was not, or a group whose constant's crate was not, is not compared.
pub fn check(
    groups: &[Group],
    files: &[(String, String)],
    dir: &str,
    checked: &dyn Fn(&str) -> bool,
) -> Vec<Diagnostic> {
    let mut found = Vec::new();
    let mut read: BTreeMap<&str, WireFile> = BTreeMap::new();
    for (name, text) in files {
        match WireFile::parse(text) {
            Ok(file) => {
                read.insert(name, file);
            }
            Err(error) => found.push(Diagnostic {
                message: format!("`{dir}/{name}` can't be read: {error}"),
                at: None,
                notes: Vec::new(),
                helps: vec!["run `cargo warrant wire` to write it again, and commit it".to_owned()],
            }),
        }
    }
    let run_wire = |place: &str| format!("run `cargo warrant wire`, and commit `{place}`");
    for group in groups {
        let new = &group.block;
        let constant = &new.constant;
        if !checked(&group.crate_name) {
            continue;
        }
        let Some(file) = &group.file else {
            found.push(Diagnostic {
                message: format!(
                    "the version constant `{constant}` is not an item of a workspace crate \
                     checked in this run, so no wire file can record its group"
                ),
                at: None,
                notes: vec![format!("roots: {}", new.roots.join(", "))],
                helps: vec!["name a constant the workspace defines".to_owned()],
            });
            continue;
        };
        let place = format!("{dir}/{file}");
        let Some(old) = read.get(file.as_str()).and_then(|f| f.block(constant)) else {
            if files.iter().any(|(name, _)| name == file) && !read.contains_key(file.as_str()) {
                continue;
            }
            found.push(Diagnostic {
                message: format!(
                    "`{place}` has no block for `{constant}`, which `wire(...)` claims name"
                ),
                at: None,
                notes: vec![format!("roots: {}", new.roots.join(", "))],
                helps: vec![run_wire(&place)],
            });
            continue;
        };
        if !old.crates().into_iter().all(checked) {
            continue;
        }
        match compare_versions(&new.version, &old.version) {
            Ordering::Equal if old.fingerprint == new.fingerprint => {}
            Ordering::Equal => found.push(Diagnostic {
                message: format!(
                    "the code that encodes under `{constant}` changed and it is still {}",
                    old.version
                ),
                at: None,
                notes: moved(old, new),
                helps: vec![bump_help(constant, &place)],
            }),
            Ordering::Greater => found.push(Diagnostic {
                message: format!(
                    "`{place}` is stale: `{constant}` is {} and the file records {}",
                    new.version, old.version
                ),
                at: None,
                notes: moved(old, new),
                helps: vec![run_wire(&place)],
            }),
            Ordering::Less => found.push(Diagnostic {
                message: format!(
                    "`{constant}` is {}, lower than the {} `{place}` records",
                    new.version, old.version
                ),
                at: None,
                notes: vec![
                    "a number that old peers or old files may already hold would be reused for \
                     another encoding"
                        .to_owned(),
                ],
                helps: vec![format!(
                    "raise `{constant}` above {}; if a bump was undone, restore `{place}` from git \
                     instead",
                    old.version
                )],
            }),
        }
    }
    for (name, file) in &read {
        let place = format!("{dir}/{name}");
        for block in &file.blocks {
            let grouped = groups.iter().any(|group| {
                group.file.as_deref() == Some(*name) && group.block.constant == block.constant
            });
            if grouped || !block.crates().into_iter().all(checked) {
                continue;
            }
            found.push(Diagnostic {
                message: format!(
                    "`{place}` is stale: it has a block for `{}`, which no `wire(...)` claim names",
                    block.constant
                ),
                at: None,
                notes: Vec::new(),
                helps: vec![run_wire(&place)],
            });
        }
    }
    found
}

/// The level of a block in the risk map: *asserted* when kept, else
/// *conditional* with open ends, else *proven*.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Level {
    /// Kept: a person said the bytes did not change.
    Asserted,
    /// Proven apart from its open ends.
    Conditional,
    /// The fingerprint covers all of it.
    Proven,
}

impl Block {
    /// Its level in the risk map.
    pub fn level(&self) -> Level {
        if self.kept_from.is_some() {
            Level::Asserted
        } else if !self.open.is_empty() {
            Level::Conditional
        } else {
            Level::Proven
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::facts::{ImplOf, WireRoot};
    use crate::fingerprint::{End, EndKind, Item, Package, item_digest};

    fn h(n: u128) -> DefHash {
        DefHash(n)
    }

    fn item(n: u128, path: &str, kind: Kind, text: &str) -> Item {
        Item {
            hash: h(n),
            path: path.to_owned(),
            kind,
            digest: item_digest(text),
        }
    }

    fn end(from: u128, krate: &str, path: &str, kind: EndKind) -> End {
        End {
            from: h(from),
            crate_name: krate.to_owned(),
            path: path.to_owned(),
            kind,
        }
    }

    fn root(root: u128, constant: u128, path: &str, value: &str) -> WireRoot {
        WireRoot {
            root: h(root),
            constant: h(constant),
            crate_name: "codec".to_owned(),
            path: path.to_owned(),
            value: value.to_owned(),
        }
    }

    /// A two-crate workspace: `types` with a type, a shared helper and a
    /// `Sink` impl; `codec` with the protocol's encoder and decoder, a save
    /// encoder through `dyn Sink`, a tag, the two version constants, and
    /// a package and a path dependency.
    fn units(protocol: &str, save: &str) -> Vec<Facts> {
        let types = Facts {
            crate_name: "types".to_owned(),
            kind: "lib".to_owned(),
            items: vec![
                item(10, "Join", Kind::Type, "pub struct Join { pub id: u32 }"),
                item(11, "bytes::put_u32", Kind::Fn, "pub fn put_u32() {}"),
                item(12, "Sink::write", Kind::Fn, "fn write(&mut self);"),
                item(13, "<Vec<u8> as Sink>::write", Kind::Fn, "fn write() {}"),
            ],
            ends: vec![end(11, "core", "<u32>::to_le_bytes", EndKind::Written)],
            impls: vec![ImplOf {
                impl_fn: h(13),
                trait_fn: h(12),
                inherits: false,
            }],
            ..Facts::default()
        };
        let codec = Facts {
            crate_name: "codec".to_owned(),
            kind: "lib".to_owned(),
            items: vec![
                item(1, "encode_frame", Kind::Fn, "pub fn encode_frame() {}"),
                item(2, "decode_frame", Kind::Fn, "pub fn decode_frame() {}"),
                item(3, "encode_save", Kind::Fn, "pub fn encode_save() {}"),
                item(4, "PROTOCOL_VERSION", Kind::Const, "const P: u16 = 3;"),
                item(5, "SAVE_VERSION", Kind::Const, "const S: u32 = 1;"),
                item(6, "TAG_JOIN", Kind::Const, "const TAG_JOIN: u8 = 1;"),
            ],
            calls: vec![(h(1), h(11)), (h(3), h(11))],
            uses: vec![(h(1), h(10)), (h(2), h(10)), (h(1), h(6)), (h(1), h(4))],
            ends: vec![
                end(1, "types", "types::bytes::put_u32", EndKind::Written),
                end(3, "types", "types::Sink::write", EndKind::Open),
                end(3, "adler2", "adler2::adler32_slice", EndKind::Written),
                end(3, "le", "le::put", EndKind::Written),
            ],
            wire: vec![
                root(1, 4, "PROTOCOL_VERSION", protocol),
                root(2, 4, "PROTOCOL_VERSION", protocol),
                root(3, 5, "SAVE_VERSION", save),
            ],
            ..Facts::default()
        };
        vec![types, codec]
    }

    fn origins() -> Origins {
        let mut origins = Origins::default();
        origins
            .workspace
            .extend(["types".to_owned(), "codec".to_owned()]);
        origins.packages.insert(
            "adler2".to_owned(),
            BTreeSet::from([Package {
                name: "adler2".to_owned(),
                version: "2.0.1".to_owned(),
                source: "registry".to_owned(),
            }]),
        );
        origins
    }

    fn file_text(units: &[Facts]) -> String {
        let groups = groups(units, &origins());
        let written = write(&groups, &[], "warrant", &[]).unwrap();
        assert_eq!(written.files.len(), 1);
        written.files[0].1.clone().unwrap()
    }

    #[test]
    fn groups_and_the_file() {
        let units = units("3", "1");
        let groups = groups(&units, &origins());
        assert_eq!(groups.len(), 2);
        assert_eq!(groups[0].file.as_deref(), Some("codec.lib.wire"));
        let text = file_text(&units);
        let d = |n: usize, i: usize| units[n].items[i].digest;
        assert_eq!(
            text,
            format!(
                "# warrant wire v1: crate `codec` (lib). Written by cargo-warrant; do not edit.\n\
                 version codec::PROTOCOL_VERSION = 3, fp {}\n  \
                 roots: codec::decode_frame, codec::encode_frame\n  \
                 fn codec::decode_frame {}\n  \
                 fn codec::encode_frame {}\n  \
                 fn types::bytes::put_u32 {}\n  \
                 type types::Join {}\n  \
                 const codec::TAG_JOIN {}\n  \
                 end core::<u32>::to_le_bytes\n\
                 \n\
                 version codec::SAVE_VERSION = 1, fp {}\n  \
                 roots: codec::encode_save\n  \
                 fn codec::encode_save {}\n  \
                 fn types::<Vec<u8> as Sink>::write {}\n  \
                 fn types::bytes::put_u32 {}\n  \
                 end adler2::adler32_slice\n  \
                 end core::<u32>::to_le_bytes\n  \
                 end le::put\n  \
                 package adler2 2.0.1 registry\n  \
                 open le: {OPEN_CRATE}\n  \
                 open types::Sink::write: {OPEN_TRAIT}\n",
                groups[0].block.fingerprint,
                d(1, 1),
                d(1, 0),
                d(0, 1),
                d(0, 0),
                d(1, 5),
                groups[1].block.fingerprint,
                d(1, 2),
                d(0, 3),
                d(0, 1),
            )
        );
        // It reads back, and renders the same.
        let read = WireFile::parse(&text).unwrap();
        assert_eq!(read.render(), text);
        assert_eq!(read.blocks[0], groups[0].block);
        assert_eq!(read.blocks[1].level(), Level::Conditional);
        assert_eq!(read.blocks[0].level(), Level::Proven);
    }

    #[test]
    fn parse_errors() {
        let header =
            "# warrant wire v1: crate `codec` (lib). Written by cargo-warrant; do not edit.\n";
        let fp = "0123456789abcdef";
        for (text, line, kind) in [
            ("", 1, WireErrorKind::NotAHeader),
            (
                "# warrant wire v2: crate `c` (lib). Written by cargo-warrant; do not edit.\n",
                1,
                WireErrorKind::Version(2),
            ),
            (
                "# warrant wire v1: crate `c` (dylib). Written by cargo-warrant; do not edit.\n",
                1,
                WireErrorKind::NotAHeader,
            ),
            (
                &format!("{header}version V = x, fp {fp}\n  roots: a\n"),
                2,
                WireErrorKind::NotAVersion,
            ),
            (
                &format!("{header}version V = 1, fp {fp}\n"),
                3,
                WireErrorKind::NoRoots,
            ),
            (
                &format!("{header}version V = 1, fp {fp}\n  roots: a\n  thing\n"),
                4,
                WireErrorKind::NotALine,
            ),
            (
                &format!("{header}version V = 1, fp {fp}\n  roots: a\n  fn a 12\n"),
                4,
                WireErrorKind::NotALine,
            ),
            (
                &format!(
                    "{header}version V = 1, fp {fp}\n  roots: a\n  # kept from fp {fp}\n  fn a {fp}\n"
                ),
                5,
                WireErrorKind::NotALine,
            ),
            (
                &format!(
                    "{header}version V = 1, fp {fp}\n  roots: a\n\nversion V = 2, fp {fp}\n  roots: a\n"
                ),
                5,
                WireErrorKind::Repeated("V".to_owned()),
            ),
        ] {
            assert_eq!(
                WireFile::parse(text),
                Err(WireError { line, kind }),
                "{text}"
            );
        }
    }

    #[test]
    fn versions_compare_as_integers() {
        assert_eq!(compare_versions("9", "10"), Ordering::Less);
        assert_eq!(compare_versions("-1", "0"), Ordering::Less);
        assert_eq!(compare_versions("-2", "-10"), Ordering::Greater);
        assert_eq!(
            compare_versions("340282366920938463463374607431768211455", "1"),
            Ordering::Greater
        );
        assert_eq!(compare_versions("7", "7"), Ordering::Equal);
    }

    /// Each change class of `cargo warrant wire` (*Milestone 4*'s design).
    #[test]
    fn what_wire_writes() {
        let base = units("3", "1");
        let committed = vec![("codec.lib.wire".to_owned(), file_text(&base))];
        let run = |units: &[Facts], keep: &[&str]| {
            let keep: Vec<String> = keep.iter().map(|k| (*k).to_owned()).collect();
            write(&groups(units, &origins()), &committed, "warrant", &keep).unwrap()
        };
        let outcome = |written: &Written, constant: &str| {
            written
                .outcomes
                .iter()
                .find(|(_, c, ..)| c == constant)
                .map(|(.., outcome)| outcome.clone())
                .unwrap()
        };

        // The same version, the same fingerprint: nothing changes.
        let same = run(&base, &[]);
        assert!(same.files.is_empty() && !same.refused());
        assert_eq!(
            outcome(&same, "codec::PROTOCOL_VERSION"),
            Outcome::Unchanged
        );

        // A helper in the other crate changed: both groups move, and are
        // refused at the same version, each naming the member.
        let mut changed = units("3", "1");
        changed[0].items[1].digest = item_digest("pub fn put_u32() { x(); }");
        let refused = run(&changed, &[]);
        assert!(refused.refused() && refused.files.is_empty());
        let Outcome::Refused(diagnostic) = outcome(&refused, "codec::PROTOCOL_VERSION") else {
            panic!("refused");
        };
        assert_eq!(
            diagnostic.to_string(),
            "error: the code that encodes under `codec::PROTOCOL_VERSION` changed and it is \
             still 3\n  = note: changed: fn types::bytes::put_u32\n  = help: bump \
             `codec::PROTOCOL_VERSION` and run `cargo warrant wire`, or, if the bytes really \
             are the same (a refactor, a rename), run `cargo warrant wire --keep \
             codec::PROTOCOL_VERSION`; then commit `warrant/codec.lib.wire`\n"
        );

        // A bump writes that group; the other is still refused.
        let mut bumped = changed.clone();
        bumped[1].wire = vec![
            root(1, 4, "PROTOCOL_VERSION", "4"),
            root(2, 4, "PROTOCOL_VERSION", "4"),
            root(3, 5, "SAVE_VERSION", "1"),
        ];
        let written = run(&bumped, &[]);
        assert_eq!(
            outcome(&written, "codec::PROTOCOL_VERSION"),
            Outcome::Bumped {
                from: "3".to_owned()
            }
        );
        assert!(matches!(
            outcome(&written, "codec::SAVE_VERSION"),
            Outcome::Refused(_)
        ));
        let text = written.files[0].1.as_deref().unwrap();
        assert!(text.contains("version codec::PROTOCOL_VERSION = 4, fp "));
        // The refused block stays as it was.
        assert!(
            text.contains(&committed[0].1[committed[0].1.find("version codec::SAVE").unwrap()..])
        );

        // `--keep` writes it under the same version, marked.
        let kept = run(&bumped, &["codec::SAVE_VERSION"]);
        let first = WireFile::parse(&committed[0].1).unwrap().blocks[1].fingerprint;
        assert_eq!(
            outcome(&kept, "codec::SAVE_VERSION"),
            Outcome::Kept { from: first }
        );
        let kept_text = kept.files[0].1.clone().unwrap();
        assert!(kept_text.ends_with(&format!("  # kept from fp {first}\n")));
        // Kept again from the kept file: still the first fingerprint.
        let rekept = {
            let mut again = bumped.clone();
            again[0].items[0].digest = item_digest("pub struct Join { pub id: u64 }");
            let keep = vec![
                "codec::SAVE_VERSION".to_owned(),
                "codec::PROTOCOL_VERSION".to_owned(),
            ];
            write(
                &groups(&again, &origins()),
                &[("codec.lib.wire".to_owned(), kept_text.clone())],
                "warrant",
                &keep,
            )
            .unwrap()
        };
        assert!(matches!(
            outcome(&rekept, "codec::PROTOCOL_VERSION"),
            Outcome::Kept { .. }
        ));
        assert_eq!(
            rekept.notes,
            ["`--keep codec::SAVE_VERSION` kept nothing: its fingerprint did not change"]
        );
        assert!(
            rekept.files[0]
                .1
                .as_deref()
                .unwrap()
                .contains(&format!("# kept from fp {first}"))
        );

        // A lower version is refused.
        let mut lower = base.clone();
        lower[1].wire[2].value = "0".to_owned();
        let refused = run(&lower, &[]);
        let Outcome::Refused(diagnostic) = outcome(&refused, "codec::SAVE_VERSION") else {
            panic!("refused");
        };
        assert!(diagnostic.message.contains("is 0, lower than the 1"));

        // A group removed: its block goes; a group added: written.
        let mut fewer = base.clone();
        fewer[1].wire.truncate(2);
        let removed = run(&fewer, &[]);
        assert_eq!(outcome(&removed, "codec::SAVE_VERSION"), Outcome::Removed);
        assert!(
            !removed.files[0]
                .1
                .as_deref()
                .unwrap()
                .contains("SAVE_VERSION")
        );
        let added = write(&groups(&base, &origins()), &[], "warrant", &[]).unwrap();
        assert_eq!(outcome(&added, "codec::SAVE_VERSION"), Outcome::Added);
        // No group at all: the file goes.
        let mut none = base.clone();
        none[1].wire.clear();
        let gone = run(&none, &[]);
        assert_eq!(gone.files, [("codec.lib.wire".to_owned(), None)]);

        // A `--keep` naming no group is an error.
        assert!(
            write(
                &groups(&base, &origins()),
                &committed,
                "warrant",
                &["codec::X".to_owned()]
            )
            .unwrap_err()
            .contains("names no version constant")
        );
    }

    /// Each finding of `cargo warrant check` (*Milestone 4*'s design).
    #[test]
    fn what_check_finds() {
        let base = units("3", "1");
        let committed = vec![("codec.lib.wire".to_owned(), file_text(&base))];
        let all = |_: &str| true;
        let find = |units: &[Facts]| check(&groups(units, &origins()), &committed, "warrant", &all);
        assert_eq!(find(&base), []);

        // A field reordered in a type in the other crate: an error listing
        // the member, with the help.
        let mut changed = units("3", "1");
        changed[0].items[0].digest = item_digest("pub struct Join { pub b: u8, pub id: u32 }");
        let found = find(&changed);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].notes, ["changed: type types::Join"]);
        assert!(found[0].helps[0].contains("--keep codec::PROTOCOL_VERSION"));

        // A retargeted helper: one member removed, one added.
        let mut retargeted = units("3", "1");
        retargeted[0]
            .items
            .push(item(14, "be::put_u32", Kind::Fn, "pub fn put_u32() {}"));
        retargeted[1].calls = vec![(h(1), h(14)), (h(3), h(11))];
        let found = find(&retargeted);
        assert_eq!(
            found[0].notes,
            [
                "added: fn types::be::put_u32",
                "removed: fn types::bytes::put_u32",
                "end removed: core::<u32>::to_le_bytes"
            ]
        );

        // A bump not yet written: stale; a lower version: an error.
        let mut bumped = changed.clone();
        bumped[1].wire[0].value = "4".to_owned();
        bumped[1].wire[1].value = "4".to_owned();
        let found = find(&bumped);
        assert_eq!(
            found[0].message,
            "`warrant/codec.lib.wire` is stale: `codec::PROTOCOL_VERSION` is 4 and the file records 3"
        );
        let mut lower = base.clone();
        lower[1].wire[2].value = "0".to_owned();
        assert!(find(&lower)[0].message.contains("lower than the 1"));

        // A group with no block, a block with no group: stale.
        let found = check(&groups(&base, &origins()), &[], "warrant", &all);
        assert_eq!(found.len(), 2);
        assert!(
            found[0]
                .message
                .contains("has no block for `codec::PROTOCOL_VERSION`")
        );
        let mut fewer = base.clone();
        fewer[1].wire.truncate(2);
        let found = find(&fewer);
        assert_eq!(
            found[0].message,
            "`warrant/codec.lib.wire` is stale: it has a block for `codec::SAVE_VERSION`, which \
             no `wire(...)` claim names"
        );
        // Not when a crate the block names was not checked.
        let some = |krate: &str| krate != "types";
        assert_eq!(
            check(&groups(&fewer, &origins()), &committed, "warrant", &some),
            []
        );

        // A kept block is fresh while its fingerprint holds.
        let kept = write(
            &groups(&changed, &origins()),
            &committed,
            "warrant",
            &["codec::PROTOCOL_VERSION".to_owned()],
        )
        .unwrap();
        let kept_files = vec![(
            "codec.lib.wire".to_owned(),
            kept.files[0].1.clone().unwrap(),
        )];
        assert!(
            check(&groups(&changed, &origins()), &kept_files, "warrant", &all)
                .iter()
                .all(|d| !d.message.contains("PROTOCOL"))
        );
    }

    /// The same records in any order give the same file.
    #[test]
    fn deterministic() {
        let expected = file_text(&units("3", "1"));
        let mut units = units("3", "1");
        units.reverse();
        for unit in &mut units {
            unit.items.reverse();
            unit.ends.reverse();
            unit.wire.reverse();
        }
        assert_eq!(file_text(&units), expected);
    }
}
