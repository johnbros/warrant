//! The contract diff (Milestone 2, #48, provisional): what changed between
//! two sets of claims snapshots, classified by what it means for the
//! callers of each function.
//!
//! [`diff`] takes the snapshot files of two revisions, `(file name, text)`,
//! and returns a [`Report`] whose `Display` is the output of
//! `cargo warrant diff`:
//!
//! ```text
//! store (lib)
//!   voided:
//!     orders::Notifier::notify = effects(network) -> effects(console, network)  # trait
//!       effect added: console (callers through the trait)
//!     pricing::quote = effects(db_read) -> effects(db_read, network)
//!       effect added: network
//!   warrant weakened:
//!     db::set_price = idempotent, effects(db_write) -> assert(idempotent), effects(db_write)
//!       idempotent: checked -> asserted
//!   coverage:
//!     added: cart::Cart::clear = pure
//! ```
//!
//! A line is keyed by its crate file and its path: the same path on both
//! sides is the same function, and a rename is a removed line and an added
//! one, never guessed. Each changed line is listed once, under the most
//! severe [`Class`] any of its changes has, with every change on its own
//! indented line. The text depends only on the two sets of files: files are
//! listed by name, classes in a fixed order, lines by path.
//!
//! What callers see is compared, by the model the lint checks with: the
//! effects bound, and the properties closed under implication (`pure` and
//! `deterministic` each imply `idempotent`), each *checked* or *asserted*.
//! A trait method's declaration (marked `trait`) binds callers through the
//! trait and every impl at once, so narrowing it is voided too, for its
//! implementors. A changed default is reported once, with the number of
//! lines that carry it; the lines whose only change is the default's are
//! not listed again. A line whose claims come from a claims-table entry
//! (marked `table`, #52) is diffed like any other, so an entry widened in
//! `dylint.toml` voids the lines it gives claims to; a line whose claims
//! move to such an entry from its own `#[warrant]` or a default, which are
//! checked against the body, is warrant weakened, and the reverse
//! strengthened (M3a, #61), the rule [`crate::risk`] ranks items by. A
//! lint newly in one of a line's silencing marks, `allow(...)`,
//! `expect(...)` or `warn(...)` (#41, #61), voids it: the lint found the
//! claims false and the build passed.
//!
//! A `dylint.toml` setting that changes what lines were checked against
//! without changing a line, `[warrant_lint] implicit_panics` (#57, #70), is
//! compared too when each side's [`Settings`] are given
//! ([`diff_with_settings`]), by the kinds of panic it selects: a kind
//! dropped is voided, a kind added strengthened. It is reported once, in a
//! section headed `dylint.toml` before the crate files, with the number of
//! lines whose claims it bears on:
//!
//! ```text
//! dylint.toml
//!   voided:
//!     [warrant_lint] implicit_panics = ["bounds", "division"] -> ["bounds"]  (4 functions)
//!       implicit panics no longer charged: `division`; a line without `may_panic` no longer rules out integer division or remainder by zero and `MIN / -1`
//!       lines without `may_panic`: app (bin) 1, store (lib) 3
//! ```
//!
//! `[warrant_lint] pointer_widths` (#72) is compared the same way, by the
//! widths `deterministic` covers ([`Settings::covered_widths`]): a width
//! dropped is voided, one added strengthened, counting the lines that check
//! `deterministic`.
//!
//! So are the project's own entries (#71): `[warrant_lint.claims]` entries
//! no `table` line comes from, at either revision, and
//! `[warrant_lint.default]` entries for crates with no snapshot file at
//! either revision (the others show through their lines). Nothing checks
//! them, so one added, or changed to claim more, is warrant weakened, and
//! one removed, or claiming less, is strengthened. An entry that claims
//! more than the entry warrant-lint's built-in table ([`Builtin`]) has for
//! its key overrides what Warrant knows, and is voided:
//!
//! ```text
//! dylint.toml
//!   voided:
//!     added: [warrant_lint.claims] "std::collections::HashMap::values" = "deterministic, pure"
//!       overrides the built-in table's "std::collections::HashMap::values" = "pure"
//!       beyond the built-in entry: property added: deterministic
//! ```
//!
//! [`Report::markdown`] renders the same report as Markdown, for a pull
//! request comment (#77): a summary line with the verdict, then a section
//! per class (`diff/markdown.rs`).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use crate::fingerprint::Digest;
use crate::proofs::{PROOFS_EXTENSION, ProofsFile};
use crate::wire::{Block, Evidence, GoldenEvidence, WIRE_EXTENSION, WireFile};
use crate::{
    Claims, Defaults, Effect, Marks, Panics, ProofMark, Property, ReadError, SnapshotFile,
    SnapshotLine, Table,
};

pub use crate::implicit::{ImplicitPanics, Modules, PanicKind, Scoped};
pub use crate::widths::PointerWidths;
pub use markdown::{COLLAPSE_OVER, MARKDOWN_LIMIT};

pub(crate) mod markdown;

/// What one revision's `dylint.toml` says that the diff compares besides
/// the snapshot files: settings that change what its lines were checked
/// against without changing a line, and the project's own entries. The
/// default is a `dylint.toml` that sets none of them, or no `dylint.toml`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Settings {
    /// `[warrant_lint] implicit_panics`, or the `default` of its table,
    /// `None` if unset.
    pub implicit_panics: Option<ImplicitPanics>,
    /// The entries for modules of `[warrant_lint.implicit_panics]`, the
    /// table form (#113); empty for the plain form.
    pub implicit_modules: Modules,
    /// Whether `implicit_panics` is written as the table (#113).
    pub implicit_table: bool,
    /// `[warrant_lint] pointer_widths` (#72), `None` if unset.
    pub pointer_widths: Option<PointerWidths>,
    /// `[warrant_lint.claims]`, read as the lint reads it.
    pub claims: Table<()>,
    /// `[warrant_lint.default]`, read as the lint reads it.
    pub defaults: Defaults<()>,
}

impl Settings {
    /// The implicit panics that were charged: `"ignore"` if unset.
    pub fn implicit(&self) -> ImplicitPanics {
        self.implicit_panics.clone().unwrap_or_default()
    }

    /// `implicit_panics` whichever way it is written, with its entries for
    /// modules (#113).
    pub fn scoped(&self) -> Scoped {
        Scoped {
            default: self.implicit_panics.clone(),
            modules: self.implicit_modules.clone(),
            table: self.implicit_table,
        }
    }

    /// The pointer widths `deterministic` covers beyond the target being
    /// checked: those listed, if more than one is; otherwise none, since
    /// one width, or none listed, checks no cast (#72).
    pub fn covered_widths(&self) -> BTreeSet<u32> {
        match &self.pointer_widths {
            Some(widths) if widths.checks_casts() => widths.widths().collect(),
            _ => BTreeSet::new(),
        }
    }
}

/// The claims table built into warrant-lint, which a project's
/// `[warrant_lint.claims]` entries are layered over: `std.toml`, and the
/// entries `implicit_panics = "charge"` layers over it
/// (`implicit_panics.toml`, #57). The default is empty, so that no entry
/// overrides it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Builtin {
    /// `std.toml`'s entries.
    pub table: Table<()>,
    /// `implicit_panics.toml`'s entries.
    pub implicit_panics: Table<()>,
}

impl Builtin {
    /// The built-in entry a project's entry with pattern `key` overrides,
    /// and the layer it is in: the one the lint would use for `key`
    /// without the project's entry ([`Table::lookup`] of the pattern, so an
    /// exact key overrides the most specific built-in prefix that covers
    /// it, and a prefix key one with the same pattern or a shorter one).
    /// The implicit panics `implicit` selects are layered over `std.toml`
    /// as the lint layers them ([`ImplicitPanics::layers`]): the most
    /// specific pattern wins, and on the same pattern the implicit panics'
    /// entry.
    ///
    /// A type-qualified key for a trait method (`i64::clamp`) also replaces
    /// the trait's entry for calls on that type (#17), which can't be told
    /// from the key alone, so only the entries that match the key are
    /// compared. An impl key (#78) overrides the built-in entry with the
    /// same key, or, with none, what the lint would use for its method on
    /// its type (`std::process::Stdio::from` for
    /// `<std::process::Stdio as std::convert::From<std::fs::File>>::from`),
    /// since an entry for an impl key decides alone.
    ///
    /// Returns the entry and, if it is one of the implicit panics, the kind
    /// that layers it.
    pub(crate) fn overridden(
        &self,
        key: &str,
        implicit: &ImplicitPanics,
    ) -> Option<(&crate::Entry<()>, Option<PanicKind>)> {
        if self.table.lookup(key).is_none()
            && self.implicit_panics.lookup(key).is_none()
            && let Some(typed) = crate::impl_type_key(key)
        {
            return self.overridden(&typed, implicit);
        }
        let std = self.table.lookup(key);
        let layered = self.implicit_panics.lookup(key).and_then(|entry| {
            implicit
                .layers(entry.pattern.as_str())
                .map(|kind| (entry, kind))
        });
        let rank = |entry: &crate::Entry<()>| {
            let pattern = entry.pattern.as_str();
            (pattern == key, pattern.len())
        };
        match (std, layered) {
            (Some(std), Some((entry, _))) if rank(std) > rank(entry) => Some((std, None)),
            (_, Some((entry, kind))) => Some((entry, Some(kind))),
            (Some(std), None) => Some((std, None)),
            (None, None) => None,
        }
    }
}

/// Which of the two revisions a file comes from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Side {
    /// The revision compared against.
    Base,
    /// The revision compared.
    Head,
}

/// A snapshot file that could not be read, so no diff was made.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DiffError {
    /// The side the file is on.
    pub side: Side,
    /// The file's name, as given to [`diff`].
    pub file: String,
    /// What is wrong with it.
    pub error: ReadError,
}

impl fmt::Display for DiffError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.file, self.error)
    }
}

impl std::error::Error for DiffError {}

/// What a change means for the callers of a function, from the most severe
/// to the least. A changed line is listed under the most severe class any
/// of its changes has.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Class {
    /// Breaks callers (or, for a trait method's declaration, implementors)
    /// that rely on the claim: an effect added, a property removed, a lint
    /// silenced, a parameter the claims hold apart from added, a default
    /// removed, lines that can't be told apart.
    Voided,
    /// The claim reads the same to callers, but more of it rests on an
    /// assertion: a property went from checked to asserted, a line's claims
    /// now come from a claims-table entry (M3a), or a `dylint.toml` entry
    /// no line shows was added or claims more (#71).
    Weakened,
    /// Safe for callers: the reverse of each voiding change, and a property
    /// going from asserted to checked.
    Strengthened,
    /// What is covered changed: a line or a crate file added or removed, a
    /// default added, a covered function turned exception or the reverse.
    /// Also where a line goes whose changes change no claim (a lint moved
    /// between `allow`, `expect` and `warn`).
    Coverage,
}

impl Class {
    /// Every class, in the order the report lists them.
    pub const ALL: [Class; 4] = [
        Class::Voided,
        Class::Weakened,
        Class::Strengthened,
        Class::Coverage,
    ];

    /// The heading the report lists the class under.
    pub const fn name(self) -> &'static str {
        match self {
            Class::Voided => "voided",
            Class::Weakened => "warrant weakened",
            Class::Strengthened => "strengthened",
            Class::Coverage => "coverage",
        }
    }
}

impl fmt::Display for Class {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// The result of [`diff`]. Its `Display` is the report's text, which ends
/// with a newline.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Report {
    /// The `dylint.toml` settings and entries that changed, listed before
    /// the files under the heading `dylint.toml`; sorted by class, then key.
    pub(crate) config: Vec<Entry>,
    pub(crate) files: Vec<FileReport>,
    /// Said before everything else, each as `warning: ...`.
    pub(crate) warnings: Vec<String>,
    /// Said after the warnings, each as `note: ...`.
    pub(crate) notes: Vec<String>,
    /// For each crate file on both sides with lines that did not change,
    /// its heading and how many: what the Markdown report counts as kept
    /// (#77). In file-name order; the text report does not show it.
    pub(crate) kept: Vec<(String, usize)>,
}

/// What changed in one crate file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct FileReport {
    /// The file's name, `store.lib.claims`.
    pub(crate) name: String,
    /// `crate (kind)`.
    pub(crate) heading: String,
    /// Said under the heading, before the classes, each as `note: ...`.
    notes: Vec<String>,
    /// Sorted by class, then key.
    pub(crate) entries: Vec<Entry>,
}

/// One changed line (of a function or a default), or the file itself.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Entry {
    pub(crate) class: Class,
    /// What the entry is (the file, a default, a function), then its path
    /// or module: the order within a class.
    pub(crate) key: (u8, String),
    /// What changed.
    pub(crate) what: What,
    /// One indented line per change.
    pub(crate) changes: Vec<Change>,
    /// Who is affected, when asked for (`--consumers`), rendered after the
    /// changes.
    pub(crate) consumers: Option<crate::consumers::Affected>,
}

/// What an [`Entry`] is about, as its first line says.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum What {
    /// A crate file added or removed.
    File { name: String, added: bool },
    /// A default added, removed or changed. `count` says how many lines it
    /// covers; `covered` are the paths of those whose only change is the
    /// default's, which are not listed on their own.
    Default {
        module: String,
        old: Option<Claims>,
        new: Option<Claims>,
        count: String,
        covered: Vec<String>,
    },
    /// A function's line added, removed or changed. Boxed, as the largest
    /// variant by far.
    Function {
        path: String,
        old: Option<Box<SnapshotLine>>,
        new: Option<Box<SnapshotLine>>,
    },
    /// Lines that share a path and can't be told apart.
    Duplicates { path: String },
    /// A `dylint.toml` setting, `[warrant_lint] key`, changed: its value on
    /// each side (`None` if unset, which means `default`). `count` says
    /// how many lines it bears on.
    Setting {
        section: &'static str,
        key: String,
        old: Option<String>,
        new: Option<String>,
        default: Unset,
        count: String,
    },
    /// A wire file's block (M4a), by its version constant: its version,
    /// its further version constants with their values (#106), and its
    /// fingerprint on each side.
    Wire {
        constant: String,
        old: Option<WireSide>,
        new: Option<WireSide>,
    },
    /// A wire file's evidence line (M4b), by what it is about
    /// (`roundtrip a::encode -> a::decode`): its state on each side
    /// (`not tested`, ``tested by `a::tests::t` ``).
    Evidence {
        subject: String,
        old: Option<String>,
        new: Option<String>,
    },
    /// An entry of the project's `dylint.toml`, `"key" = "claims"` in
    /// `section`, added, removed or changed: its claims on each side.
    Config {
        section: Section,
        key: String,
        old: Option<Claims>,
        new: Option<Claims>,
    },
}

/// What a setting left unset means: a value it could be set to
/// (`"ignore"`), or something no value says (the target's width).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Unset {
    /// The value, as written in `dylint.toml`.
    Value(String),
    /// What it means, in words.
    Means(String),
}

/// A table of entries in `dylint.toml`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Section {
    /// `[warrant_lint.claims]`.
    Claims,
    /// `[warrant_lint.default]`.
    Default,
}

impl Section {
    const fn name(self) -> &'static str {
        match self {
            Section::Claims => "[warrant_lint.claims]",
            Section::Default => "[warrant_lint.default]",
        }
    }
}

/// One change to a line: its class (`None` for one that changes no
/// claim), its text, and whose reliance on the claim it breaks.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Change {
    pub(crate) class: Option<Class>,
    pub(crate) text: String,
    pub(crate) affects: Affects,
}

/// Whose reliance on a claim a change breaks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Affects {
    /// Nobody's.
    Nobody,
    /// Callers' (through the trait, for a trait method's declaration).
    Callers,
    /// The implementors' of a trait method's declaration.
    Implementors,
}

impl Change {
    fn new(class: Option<Class>, text: String) -> Change {
        Change {
            class,
            text,
            affects: Affects::Nobody,
        }
    }

    pub(crate) fn affecting(class: Class, text: String, affects: Affects) -> Change {
        Change {
            class: Some(class),
            text,
            affects,
        }
    }
}

impl fmt::Display for What {
    /// The entry's first line.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            What::File { name, added: true } => write!(f, "file added: {name}"),
            What::File { name, added: false } => write!(f, "file removed: {name}"),
            What::Default {
                module,
                old,
                new,
                count,
                ..
            } => match (old, new) {
                (Some(old), Some(new)) => {
                    write!(f, "default `{module}` = {old} -> {new}  ({count})")
                }
                (None, Some(new)) => write!(f, "added: default `{module}` = {new}  ({count})"),
                (Some(old), None) => {
                    write!(f, "removed: default `{module}` = {old}  ({count})")
                }
                (None, None) => unreachable!("a default is on at least one side"),
            },
            What::Function { path, old, new } => match (old, new) {
                (Some(old), Some(new)) => {
                    let claims = if old.claims == new.claims {
                        old.claims.to_string()
                    } else {
                        format!("{} -> {}", old.claims, new.claims)
                    };
                    let marks = if old.marks == new.marks {
                        if old.marks.is_empty() {
                            String::new()
                        } else {
                            format!("  # {}", old.marks)
                        }
                    } else {
                        format!(
                            "  # {} -> {}",
                            marks_text(&old.marks),
                            marks_text(&new.marks)
                        )
                    };
                    write!(f, "{path} = {claims}{marks}")
                }
                (None, Some(line)) => write!(f, "added: {line}"),
                (Some(line), None) => write!(f, "removed: {line}"),
                (None, None) => unreachable!("a line is on at least one side"),
            },
            What::Duplicates { path } => write!(
                f,
                "{path}: more than one line, can't be told apart; compare by hand"
            ),
            What::Setting {
                section,
                key,
                old,
                new,
                default,
                count,
            } => {
                let value = |value: &Option<String>| match (value, default) {
                    (Some(value), _) => value.clone(),
                    (None, Unset::Value(default) | Unset::Means(default)) => {
                        format!("unset ({default})")
                    }
                };
                write!(
                    f,
                    "{section} {key} = {} -> {}  ({count})",
                    value(old),
                    value(new)
                )
            }
            What::Wire { constant, old, new } => match (old, new) {
                (Some((old_version, old_also, old_fp)), Some((new_version, new_also, new_fp))) => {
                    let arrow = |was: &String, is: &String| {
                        if was == is {
                            was.clone()
                        } else {
                            format!("{was} -> {is}")
                        }
                    };
                    let mut version = arrow(old_version, new_version);
                    let names: BTreeSet<&String> = old_also
                        .iter()
                        .chain(new_also)
                        .map(|(name, _)| name)
                        .collect();
                    if !names.is_empty() {
                        let value = |side: &[(String, String)], name: &String| {
                            side.iter().find(|(n, _)| n == name).map(|(_, v)| v.clone())
                        };
                        let also: Vec<String> = names
                            .into_iter()
                            .map(
                                |name| match (value(old_also, name), value(new_also, name)) {
                                    (Some(was), Some(is)) => {
                                        format!("{name} = {}", arrow(&was, &is))
                                    }
                                    (None, Some(is)) => format!("{name} = {is} (added)"),
                                    (Some(was), None) => format!("{name} = {was} (removed)"),
                                    (None, None) => unreachable!("named on a side"),
                                },
                            )
                            .collect();
                        version = format!("{version} (also {})", also.join(", "));
                    }
                    let fp = arrow(&old_fp.to_string(), &new_fp.to_string());
                    write!(f, "version {constant} = {version}, fp {fp}")
                }
                (None, Some(side)) => {
                    write!(f, "added: version {constant} = {}", side_text(side))
                }
                (Some(side), None) => {
                    write!(f, "removed: version {constant} = {}", side_text(side))
                }
                (None, None) => unreachable!("a block is on at least one side"),
            },
            What::Evidence { subject, old, new } => match (old, new) {
                (Some(old), Some(new)) => write!(f, "{subject}: {old} -> {new}"),
                (None, Some(new)) => write!(f, "added: {subject}: {new}"),
                (Some(old), None) => write!(f, "removed: {subject}: {old}"),
                (None, None) => unreachable!("a line is on at least one side"),
            },
            What::Config {
                section,
                key,
                old,
                new,
            } => {
                let section = section.name();
                match (old, new) {
                    (Some(old), Some(new)) => {
                        write!(f, "{section} \"{key}\" = \"{old}\" -> \"{new}\"")
                    }
                    (None, Some(new)) => write!(f, "added: {section} \"{key}\" = \"{new}\""),
                    (Some(old), None) => write!(f, "removed: {section} \"{key}\" = \"{old}\""),
                    (None, None) => unreachable!("an entry is on at least one side"),
                }
            }
        }
    }
}

/// The kinds of entry, in the order they are listed within a class.
const FILE: u8 = 0;
const DEFAULT: u8 = 1;
const FUNCTION: u8 = 2;
const SETTING: u8 = 3;
const CLAIMS_ENTRY: u8 = 4;
const DEFAULT_ENTRY: u8 = 5;
const WIRE_BLOCK: u8 = 6;
const WIRE_EVIDENCE: u8 = 7;

impl Report {
    /// Whether nothing changed.
    pub fn is_empty(&self) -> bool {
        self.config.is_empty() && self.files.is_empty()
    }

    /// Whether anything was voided: what `cargo warrant diff` exits 1 for.
    pub fn is_voided(&self) -> bool {
        self.count(Class::Voided) > 0
    }

    /// Whether anything is listed under `class` or a more severe one:
    /// what `cargo warrant diff --fail-on <class>` exits 1 for (#71).
    /// `reaches(Class::Voided)` is [`Report::is_voided`].
    pub fn reaches(&self, class: Class) -> bool {
        Class::ALL
            .into_iter()
            .filter(|&listed| listed <= class)
            .any(|listed| self.count(listed) > 0)
    }

    /// How many entries (changed lines, defaults, files and `dylint.toml`
    /// settings) are listed under `class`.
    pub fn count(&self, class: Class) -> usize {
        self.config
            .iter()
            .chain(self.files.iter().flat_map(|file| &file.entries))
            .filter(|entry| entry.class == class)
            .count()
    }
}

/// Lists `entries` by class, each class under its heading.
fn write_classes(f: &mut fmt::Formatter<'_>, entries: &[Entry]) -> fmt::Result {
    for class in Class::ALL {
        let mut entries = entries.iter().filter(|e| e.class == class).peekable();
        if entries.peek().is_none() {
            continue;
        }
        writeln!(f, "  {class}:")?;
        for entry in entries {
            writeln!(f, "    {}", entry.what)?;
            for change in &entry.changes {
                writeln!(f, "      {}", change.text)?;
            }
            if let Some(consumers) = &entry.consumers {
                write!(f, "{consumers}")?;
            }
        }
    }
    Ok(())
}

impl fmt::Display for Report {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for warning in &self.warnings {
            writeln!(f, "warning: {warning}")?;
        }
        for note in &self.notes {
            writeln!(f, "note: {note}")?;
        }
        if self.is_empty() {
            return writeln!(f, "no claims changed");
        }
        if !self.config.is_empty() {
            writeln!(f, "dylint.toml")?;
            write_classes(f, &self.config)?;
        }
        for file in &self.files {
            writeln!(f, "{}", file.heading)?;
            for note in &file.notes {
                writeln!(f, "  note: {note}")?;
            }
            write_classes(f, &file.entries)?;
        }
        Ok(())
    }
}

/// Compares the snapshot files of two revisions, each given as
/// `(file name, text)` with unique names (`store.lib.claims`). A file on
/// one side only was added or removed. Fails on the first file, by name,
/// base before head, that [`SnapshotFile::parse`] can't read. Both sides'
/// `dylint.toml` settings are taken to be the defaults; see
/// [`diff_with_settings`].
pub fn diff(
    base: impl IntoIterator<Item = (String, String)>,
    head: impl IntoIterator<Item = (String, String)>,
) -> Result<Report, DiffError> {
    diff_with_settings(
        base,
        head,
        &Settings::default(),
        &Settings::default(),
        &Builtin::default(),
    )
}

/// [`diff`], also comparing each side's `dylint.toml` [`Settings`]; the
/// project's entries are compared with warrant-lint's `builtin` table.
/// No golden files are given: a kept wire block is warrant weakened.
pub fn diff_with_settings(
    base: impl IntoIterator<Item = (String, String)>,
    head: impl IntoIterator<Item = (String, String)>,
    base_settings: &Settings,
    head_settings: &Settings,
    builtin: &Builtin,
) -> Result<Report, DiffError> {
    diff_with_golden(
        base,
        head,
        base_settings,
        head_settings,
        builtin,
        &GoldenBytes::default(),
    )
}

/// The golden files the wire files of two revisions name (M4c), as each
/// revision holds them: by path from the workspace root, `None` for a file
/// it does not hold. A path not given is read as `None`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct GoldenBytes {
    /// At the base.
    pub base: BTreeMap<String, Option<Vec<u8>>>,
    /// At the head.
    pub head: BTreeMap<String, Option<Vec<u8>>>,
}

impl GoldenBytes {
    /// Whether the file at `path` is the same, and there, at both sides.
    fn unchanged(&self, path: &str) -> bool {
        match (self.base.get(path), self.head.get(path)) {
            (Some(Some(base)), Some(Some(head))) => base == head,
            _ => false,
        }
    }
}

/// The golden files the wire files among `files`, a side's `(file name,
/// text)`, name (M4c), sorted: what [`diff_with_golden`] needs read at both
/// sides. A file that does not read names none (`diff` reports it).
pub fn golden_paths(files: &[(String, String)]) -> BTreeSet<String> {
    files
        .iter()
        .filter(|(name, _)| name.ends_with(&format!(".{WIRE_EXTENSION}")))
        .filter_map(|(_, text)| WireFile::parse(text).ok())
        .flat_map(|file| file.golden.into_iter().map(|golden| golden.path))
        .collect()
}

/// [`diff_with_settings`], with the golden files the wire files name at
/// each side (M4c): a kept wire block whose golden files are byte-identical
/// at both sides, and named at both, is coverage.
pub fn diff_with_golden(
    base: impl IntoIterator<Item = (String, String)>,
    head: impl IntoIterator<Item = (String, String)>,
    base_settings: &Settings,
    head_settings: &Settings,
    builtin: &Builtin,
    golden: &GoldenBytes,
) -> Result<Report, DiffError> {
    let (base, base_proofs, base_wire) = read_all(base, Side::Base)?;
    let (head, head_proofs, head_wire) = read_all(head, Side::Head)?;
    let names: BTreeSet<&String> = base.keys().chain(head.keys()).collect();
    let selected = Selected {
        base: base_settings.scoped(),
        head: head_settings.scoped(),
    };
    let mut files = Vec::new();
    let mut kept = Vec::new();
    for name in names {
        let (mut file, mut unchanged) = diff_file(name, base.get(name), head.get(name), &selected);
        let proofs = proofs_name(name);
        proof_settings(
            name,
            (base.get(name), head.get(name)),
            (base_proofs.get(&proofs), head_proofs.get(&proofs)),
            &selected,
            &mut file,
            &mut unchanged,
        );
        files.extend(file);
        if let (Some(file), true) = (head.get(name), unchanged > 0) {
            kept.push((format!("{} ({})", file.crate_name, file.kind), unchanged));
        }
    }
    // The wire files, after the crate files (M4a).
    files.extend(wire_files(&base_wire, &head_wire, golden));
    let mut config: Vec<Entry> =
        implicit_panics_entries(&base, &head, base_settings, head_settings)
            .into_iter()
            .chain(pointer_widths_entry(
                &base,
                &head,
                base_settings,
                head_settings,
            ))
            .collect();
    config.extend(claims_entries(
        &base,
        &head,
        base_settings,
        head_settings,
        builtin,
    ));
    config.extend(default_entries(
        &base,
        &head,
        &base_settings.defaults,
        &head_settings.defaults,
    ));
    sort_entries(&mut config);
    Ok(Report {
        config,
        files,
        warnings: Vec::new(),
        notes: bump_notes(&base, &head),
        kept,
    })
}

/// The entries for `[warrant_lint] implicit_panics`, or for each entry of
/// its table (#113), whose kinds of implicit panic charged changed (#57,
/// #70). A kind dropped is voided: a line without `may_panic` was checked
/// to rule those panics out, and no longer is, so the lines are counted at
/// base. A kind added, and none dropped, is strengthened, counted at head.
/// Lines marked `table` are not counted: nothing checked their claims
/// either way. A change in how the same kinds are written (`"ignore"`,
/// unset or `[]`; `"charge"` or its list; the plain form or the table's
/// `default`) is none.
///
/// With the table, each entry is compared with itself: an entry added or
/// removed with what its modules were charged by before or after, the
/// next shorter key or `default`. A line counts towards the entry whose
/// key is its module's on either side, the longer if they differ (that one
/// was added or removed). A snapshot line does not say its module, so it
/// is taken from its path: the crate, then the path, and for an impl's
/// method, its type's path, or its trait's for a type of the standard
/// library ([`line_module`]).
///
/// An entry whose crate has no claims snapshot matches no line (#119): a
/// key misspelt, or a package's name where its library has another. No kind
/// is said to be charged under it, nor to have been, on the side with no
/// snapshot, and the change says that it matches nothing; with no snapshot
/// on either side that is all there is to say, a coverage change.
fn implicit_panics_entries(
    base: &BTreeMap<String, SnapshotFile>,
    head: &BTreeMap<String, SnapshotFile>,
    base_settings: &Settings,
    head_settings: &Settings,
) -> Vec<Entry> {
    let (old, new) = (base_settings.scoped(), head_settings.scoped());
    let keys: BTreeSet<Option<&str>> = std::iter::once(None)
        .chain(old.modules.entries().map(|(key, _)| Some(key)))
        .chain(new.modules.entries().map(|(key, _)| Some(key)))
        .collect();
    // The entry a line counts towards.
    let counts_towards = |file: &SnapshotFile, line: &SnapshotLine| -> Option<String> {
        let module = line_module(&file.crate_name, &line.path);
        let (was, is) = (old.for_module(&module).0, new.for_module(&module).0);
        match (was, is) {
            (Some(was), Some(is)) if is.len() > was.len() => Some(is.to_owned()),
            (Some(was), _) => Some(was.to_owned()),
            (None, is) => is.map(str::to_owned),
        }
    };
    let mut entries = Vec::new();
    for key in keys {
        let charged = |scoped: &Scoped| match key {
            None => scoped.default.clone().unwrap_or_default(),
            Some(key) => scoped.for_module(key).1,
        };
        let (was, is) = (charged(&old), charged(&new));
        let mut dropped: Vec<PanicKind> = was.kinds().filter(|&kind| !is.charges(kind)).collect();
        let mut added: Vec<PanicKind> = is.kinds().filter(|&kind| !was.charges(kind)).collect();
        if dropped.is_empty() && added.is_empty() {
            continue;
        }
        // The entries whose crate a side has no snapshot of.
        let krate = key.map(key_crate);
        let unmatched = |scoped: &Scoped, files: &BTreeMap<String, SnapshotFile>| {
            krate.filter(|krate| {
                scoped.value(key).is_some() && !files.values().any(|file| file.crate_name == *krate)
            })
        };
        let missing = |files: &BTreeMap<String, SnapshotFile>| {
            krate.is_some_and(|krate| !files.values().any(|file| file.crate_name == krate))
        };
        if missing(base) {
            dropped.clear();
        }
        if missing(head) {
            added.clear();
        }
        let nothing: Vec<String> = [("base", &old, base), ("head", &new, head)]
            .into_iter()
            .filter_map(|(side, scoped, files)| Some((side, unmatched(scoped, files)?)))
            .map(|(side, krate)| {
                format!(
                    "matches nothing at {side}: no claims snapshot is of a crate `{krate}`, so no \
                     implicit panic is charged under this key"
                )
            })
            .collect();
        let (class, files) = match (dropped.is_empty(), added.is_empty()) {
            (true, true) if nothing.is_empty() => continue,
            (true, true) => (Class::Coverage, head),
            (false, _) => (Class::Voided, base),
            (true, false) => (Class::Strengthened, head),
        };
        let place = key.map_or_else(String::new, |key| format!(" in `{key}`"));
        let mut changes = Vec::new();
        if !dropped.is_empty() {
            let (names, described) = kind_list(&dropped);
            changes.push(Change::affecting(
                Class::Voided,
                format!(
                    "implicit panics no longer charged{place}: {names}; a line without \
                     `may_panic` no longer rules out {described}"
                ),
                Affects::Callers,
            ));
        }
        if !added.is_empty() {
            let (names, described) = kind_list(&added);
            changes.push(Change::affecting(
                Class::Strengthened,
                format!(
                    "implicit panics now charged{place}: {names}; a line without `may_panic` now \
                     rules out {described}"
                ),
                Affects::Callers,
            ));
        }
        let mut total = 0;
        let mut per_file = Vec::new();
        for file in files.values() {
            let count = file
                .lines
                .iter()
                .filter(|line| {
                    !line.marks.is_table()
                        && !line.claims.effects.contains(&Effect::MayPanic)
                        && counts_towards(file, line).as_deref() == key
                })
                .count();
            if count > 0 {
                total += count;
                per_file.push(format!("{} ({}) {count}", file.crate_name, file.kind));
            }
        }
        if !per_file.is_empty() && class != Class::Coverage {
            changes.push(Change::affecting(
                class,
                format!("lines without `may_panic`: {}", per_file.join(", ")),
                Affects::Callers,
            ));
        }
        changes.extend(
            nothing
                .into_iter()
                .map(|text| Change::new(Some(Class::Coverage), text)),
        );
        let value = |scoped: &Scoped| scoped.value(key).map(|value| value.written().to_owned());
        // The form the head writes it in, or the base's if the head gives
        // neither.
        let table = new.table || (new.default.is_none() && new.modules.is_empty() && old.table);
        let (section, name, default) = match key {
            None if table => (
                "[warrant_lint.implicit_panics]",
                "default".to_owned(),
                Unset::Value("\"ignore\"".to_owned()),
            ),
            None => (
                "[warrant_lint]",
                "implicit_panics".to_owned(),
                Unset::Value("\"ignore\"".to_owned()),
            ),
            Some(key) => {
                // What the side that has no entry charges there.
                let unset = if old.value(Some(key)).is_none() {
                    &old
                } else {
                    &new
                };
                let from = match unset.for_module(key).0 {
                    Some(shorter) => format!("\"{shorter}\""),
                    None if unset.table => "default".to_owned(),
                    None => "implicit_panics".to_owned(),
                };
                (
                    "[warrant_lint.implicit_panics]",
                    format!("\"{key}\""),
                    Unset::Means(format!("as {from}: {}", charged(unset))),
                )
            }
        };
        entries.push(Entry {
            class,
            key: (
                SETTING,
                key.map_or_else(
                    || "implicit_panics".to_owned(),
                    |key| format!("implicit_panics {key}"),
                ),
            ),
            what: What::Setting {
                section,
                key: name,
                old: value(&old),
                new: value(&new),
                default,
                count: plural(total, "function", "functions"),
            },
            changes,
            consumers: None,
        });
    }
    entries
}

/// The crate a key of `[warrant_lint.implicit_panics]` names, or starts
/// with.
pub(crate) fn key_crate(key: &str) -> &str {
    key.split("::").next().unwrap_or(key)
}

/// The module a snapshot line's function is taken to be in, for
/// `[warrant_lint.implicit_panics]` (#113), as a path whose longest prefix
/// that is a key decides: the crate's name, then the line's path without
/// generic arguments; for a method of `<T as Trait>`, `T`'s path, or
/// `Trait`'s if `T` is the standard library's (or a primitive, a
/// reference, a slice or a tuple). The snapshot says no more: an impl in
/// another module than its type is taken to be in its type's.
fn line_module(krate: &str, path: &str) -> String {
    let path = match path.strip_prefix('<') {
        None => path.to_owned(),
        Some(rest) => {
            let mut depth = 0usize;
            let mut split = None;
            for (at, c) in rest.char_indices() {
                match c {
                    '<' => depth += 1,
                    '>' if depth == 0 => {
                        split.get_or_insert((at, at));
                        break;
                    }
                    '>' => depth -= 1,
                    ' ' if depth == 0 && rest[at..].starts_with(" as ") && split.is_none() => {
                        split = Some((at, at + 4));
                    }
                    _ => {}
                }
            }
            let (ty, trait_path) = match split {
                Some((end, start)) if end != start => {
                    let close = rest.rfind(">::").unwrap_or(rest.len());
                    (&rest[..end], Some(&rest[start..close.max(start)]))
                }
                Some((end, _)) => (&rest[..end], None),
                None => (rest, None),
            };
            let primitive = [
                "bool", "char", "str", "f32", "f64", "i8", "i16", "i32", "i64", "i128", "isize",
                "u8", "u16", "u32", "u64", "u128", "usize",
            ]
            .contains(&ty);
            let foreign = ["std", "core", "alloc"].contains(&crate::key_crate(ty))
                || primitive
                || ty.starts_with(['&', '[', '(', '*']);
            match trait_path {
                Some(trait_path) if foreign => trait_path.to_owned(),
                _ => ty.to_owned(),
            }
        }
    };
    let mut plain = String::new();
    let mut depth = 0usize;
    for c in path.chars() {
        match c {
            '<' => depth += 1,
            '>' => depth = depth.saturating_sub(1),
            _ if depth == 0 => plain.push(c),
            _ => {}
        }
    }
    let plain = plain.replace("::::", "::");
    let plain = plain.trim_end_matches("::");
    format!("{krate}::{plain}")
}

/// The entry for `[warrant_lint] pointer_widths`, if the widths
/// `deterministic` covers changed (#72). A width dropped is voided: a line
/// that claims `deterministic` was checked to give the same results on a
/// machine of that width, and no longer is, so the lines are counted at
/// base. A width added, and none dropped, is strengthened, counted at head.
/// One width listed, or none, covers no width beyond the target's own and
/// checks no cast ([`Settings::covered_widths`]), so dropping the key
/// after listing one is no change, and narrowing `[32, 64]` to `[64]`
/// drops 32. Lines marked `table`, or that assert `deterministic`, are not
/// counted: nothing checked their claims either way. The order the widths
/// are written in is no change.
fn pointer_widths_entry(
    base: &BTreeMap<String, SnapshotFile>,
    head: &BTreeMap<String, SnapshotFile>,
    base_settings: &Settings,
    head_settings: &Settings,
) -> Option<Entry> {
    let listed = |settings: &Settings| -> BTreeSet<u32> {
        settings
            .pointer_widths
            .as_ref()
            .map(|widths| widths.widths().collect())
            .unwrap_or_default()
    };
    let (old, new) = (
        base_settings.covered_widths(),
        head_settings.covered_widths(),
    );
    let dropped: Vec<u32> = old.difference(&listed(head_settings)).copied().collect();
    let added: Vec<u32> = new.difference(&listed(base_settings)).copied().collect();
    let new: Vec<u32> = new.into_iter().collect();
    let phrase = crate::widths::width_phrase;
    let mut changes = Vec::new();
    if !dropped.is_empty() {
        let now = if new.is_empty() {
            "machines of the checked target's width only, and no `as` cast is checked for a \
             result that differs by width"
                .to_owned()
        } else {
            format!("{} targets only", phrase(&new))
        };
        changes.push(Change::affecting(
            Class::Voided,
            format!(
                "pointer widths no longer covered: {}; a line that claims `deterministic` now \
                 covers {now}",
                phrase(&dropped)
            ),
            Affects::Callers,
        ));
    }
    if !added.is_empty() {
        changes.push(Change::affecting(
            Class::Strengthened,
            format!(
                "pointer widths now covered: {}; a line that claims `deterministic` now rules out \
                 an `as` cast whose result differs between {} targets",
                phrase(&added),
                phrase(&new)
            ),
            Affects::Callers,
        ));
    }
    let (class, files) = match (dropped.is_empty(), added.is_empty()) {
        (true, true) => return None,
        (false, _) => (Class::Voided, base),
        (true, false) => (Class::Strengthened, head),
    };
    let mut total = 0;
    let mut per_file = Vec::new();
    for file in files.values() {
        let count = file
            .lines
            .iter()
            .filter(|line| {
                !line.marks.is_table()
                    && line.claims.is_deterministic()
                    && !line.claims.is_asserted(Property::Deterministic)
            })
            .count();
        if count > 0 {
            total += count;
            per_file.push(format!("{} ({}) {count}", file.crate_name, file.kind));
        }
    }
    if !per_file.is_empty() {
        changes.push(Change::affecting(
            class,
            format!("lines that claim `deterministic`: {}", per_file.join(", ")),
            Affects::Callers,
        ));
    }
    let value = |settings: &Settings| {
        settings
            .pointer_widths
            .as_ref()
            .map(|value| value.written().to_owned())
    };
    Some(Entry {
        class,
        key: (SETTING, "pointer_widths".to_owned()),
        what: What::Setting {
            section: "[warrant_lint]",
            key: "pointer_widths".to_owned(),
            old: value(base_settings),
            new: value(head_settings),
            default: Unset::Means("the checked target's width".to_owned()),
            count: plural(total, "function", "functions"),
        },
        changes,
        consumers: None,
    })
}

/// The kinds of implicit panic, by name ("`bounds`, `division`"), and
/// what they charge, completing "rules out ...".
fn kind_list(kinds: &[PanicKind]) -> (String, String) {
    let names = kinds
        .iter()
        .map(|kind| format!("`{kind}`"))
        .collect::<Vec<_>>()
        .join(", ");
    let described: Vec<&str> = kinds.iter().map(|kind| kind.describes()).collect();
    let described = match described.as_slice() {
        [] => String::new(),
        [one] => (*one).to_owned(),
        [rest @ .., last] => format!("{}; or {last}", rest.join("; ")),
    };
    (names, described)
}

/// The entries for the project's `[warrant_lint.claims]` entries that
/// changed (#71), but for those a `table` line comes from at either
/// revision, whose change the line shows. Nothing checks an entry, so one
/// added, or changed to claim more, is warrant weakened, and one removed, or
/// changed to claim less, is strengthened (the lint checks callers against
/// the entry at head, and any line that voids shows as a line). One that
/// claims more than the built-in entry it overrides at head, beyond what it
/// claimed over it at base, is voided: it overrides what Warrant knows.
fn claims_entries(
    base: &BTreeMap<String, SnapshotFile>,
    head: &BTreeMap<String, SnapshotFile>,
    base_settings: &Settings,
    head_settings: &Settings,
    builtin: &Builtin,
) -> Vec<Entry> {
    let (old_table, new_table) = (&base_settings.claims, &head_settings.claims);
    let mut carried = carried_by_lines(base, old_table);
    carried.extend(carried_by_lines(head, new_table));
    let claims = |table: &Table<()>| -> BTreeMap<String, Claims> {
        table
            .entries()
            .filter(|entry| !carried.contains(entry.pattern.as_str()))
            .map(|entry| (entry.pattern.as_str().to_owned(), entry.claims.clone()))
            .collect()
    };
    let (old, new) = (claims(old_table), claims(new_table));
    let implicit = head_settings.scoped().union();
    let keys: BTreeSet<&String> = old.keys().chain(new.keys()).collect();
    let mut entries = Vec::new();
    for key in keys {
        let (old, new) = (old.get(key), new.get(key));
        let Some(mut entry) = config_entry(Section::Claims, key, old, new) else {
            continue;
        };
        if let Some(new) = new
            && let Some((built_in, layer)) = builtin.overridden(key, &implicit)
        {
            let already = old.map(|old| beyond(old, &built_in.claims));
            let more: Vec<String> = beyond(new, &built_in.claims)
                .into_iter()
                .filter(|item| !already.as_ref().is_some_and(|old| old.contains(item)))
                .collect();
            if !more.is_empty() {
                let layer = layer.map_or_else(String::new, |kind| {
                    format!(" (one of its implicit panics, `{kind}` in `implicit_panics`)")
                });
                entry.class = Class::Voided;
                entry.changes.push(Change::affecting(
                    Class::Voided,
                    format!(
                        "overrides the built-in table's \"{}\" = \"{}\"{layer}",
                        built_in.pattern, built_in.claims
                    ),
                    Affects::Callers,
                ));
                entry.changes.extend(more.into_iter().map(|item| {
                    Change::affecting(
                        Class::Voided,
                        format!("beyond the built-in entry: {item}"),
                        Affects::Callers,
                    )
                }));
            }
        }
        entries.push(entry);
    }
    entries
}

/// The entries for the project's `[warrant_lint.default]` entries that
/// changed (#71), but for those whose crate (the key's first segment) has a
/// snapshot file at either revision: a default for a crate the lint checks
/// is checked against every function it covers, and shows as that crate's
/// `# default` line. What is left is a default for a crate outside the
/// workspace (or a typo), which nothing checks: added or claiming more, it
/// is warrant weakened; removed or claiming less, strengthened. The lint
/// accepts no default for std's crates, so none overrides the built-in
/// table.
fn default_entries(
    base: &BTreeMap<String, SnapshotFile>,
    head: &BTreeMap<String, SnapshotFile>,
    old: &Defaults<()>,
    new: &Defaults<()>,
) -> Vec<Entry> {
    let crates: BTreeSet<&str> = base
        .values()
        .chain(head.values())
        .map(|file| file.crate_name.as_str())
        .collect();
    let claims = |defaults: &Defaults<()>| -> BTreeMap<String, Claims> {
        defaults
            .entries()
            .filter(|entry| {
                let key = entry.pattern.as_str();
                !crates.contains(key.split("::").next().unwrap_or(key))
            })
            .map(|entry| (entry.pattern.as_str().to_owned(), entry.claims.clone()))
            .collect()
    };
    let (old, new) = (claims(old), claims(new));
    let keys: BTreeSet<&String> = old.keys().chain(new.keys()).collect();
    keys.into_iter()
        .filter_map(|key| config_entry(Section::Default, key, old.get(key), new.get(key)))
        .collect()
}

/// The entry for a `dylint.toml` entry with claims `old` at base and `new`
/// at head, `None` if they are the same. Added is warrant weakened, removed
/// strengthened; changed, it is classified as [`Role::Entry`] says.
fn config_entry(
    section: Section,
    key: &str,
    old: Option<&Claims>,
    new: Option<&Claims>,
) -> Option<Entry> {
    let (class, changes) = match (old, new) {
        (Some(old), Some(new)) if old == new => return None,
        (Some(old), Some(new)) => {
            let changes = claim_changes(old, new, Role::Entry);
            (class_of(&changes), changes)
        }
        (None, Some(_)) => (Class::Weakened, Vec::new()),
        (Some(_), None) => (Class::Strengthened, Vec::new()),
        (None, None) => return None,
    };
    let kind = match section {
        Section::Claims => CLAIMS_ENTRY,
        Section::Default => DEFAULT_ENTRY,
    };
    Some(Entry {
        class,
        key: (kind, key.to_owned()),
        what: What::Config {
            section,
            key: key.to_owned(),
            old: old.cloned(),
            new: new.cloned(),
        },
        changes,
        consumers: None,
    })
}

/// What `claims` claim beyond `bound`, one change line each: every effect
/// `bound` has and `claims` do not, and every property (closed under
/// implication) `claims` have and `bound` does not.
pub(crate) fn beyond(claims: &Claims, bound: &Claims) -> Vec<String> {
    let mut items: Vec<String> = bound
        .effects
        .difference(&claims.effects)
        .map(|effect| format!("effect removed: {effect}"))
        .collect();
    let bound = warrants(bound);
    items.extend(
        warrants(claims)
            .into_keys()
            .filter(|property| !bound.contains_key(property))
            .map(|property| format!("property added: {property}")),
    );
    items
}

/// The patterns of `table`'s entries that a line marked `table` in `files`
/// comes from: [`Table::lookup`] of the line's crate and path, without the
/// generic arguments the snapshot prints (`units::Qty::<u8>::small` in
/// `store` is `store::units::Qty::small`), the key the lint looked up.
fn carried_by_lines<'t>(
    files: &BTreeMap<String, SnapshotFile>,
    table: &'t Table<()>,
) -> BTreeSet<&'t str> {
    files
        .values()
        .flat_map(|file| {
            file.lines
                .iter()
                .filter(|line| line.marks.is_table())
                .map(move |line| {
                    format!("{}::{}", file.crate_name, without_generic_args(&line.path))
                })
        })
        .filter_map(|key| table.lookup(&key))
        .map(|entry| entry.pattern.as_str())
        .collect()
}

/// `path` without its `::<...>` segments: `units::Qty::<u8>::small` is
/// `units::Qty::small`.
pub(crate) fn without_generic_args(path: &str) -> String {
    let mut out = String::with_capacity(path.len());
    let mut rest = path;
    while let Some(start) = rest.find("::<") {
        out.push_str(&rest[..start]);
        let mut depth = 0;
        let mut end = rest.len();
        for (i, c) in rest[start + 2..].char_indices() {
            match c {
                '<' => depth += 1,
                '>' => {
                    depth -= 1;
                    if depth == 0 {
                        end = start + 2 + i + 1;
                        break;
                    }
                }
                _ => {}
            }
        }
        rest = &rest[end..];
    }
    out.push_str(rest);
    out
}

/// Reads one side's files: the claims snapshots, the proofs files
/// (`<crate>.<kind>.proofs`, M3c) and the wire files (`<crate>.<kind>.wire`,
/// M4a) given with them, by name.
pub(crate) type Files = (
    BTreeMap<String, SnapshotFile>,
    BTreeMap<String, ProofsFile>,
    BTreeMap<String, WireFile>,
);

pub(crate) fn read_all(
    files: impl IntoIterator<Item = (String, String)>,
    side: Side,
) -> Result<Files, DiffError> {
    let files: BTreeMap<String, String> = files.into_iter().collect();
    let mut snapshots = BTreeMap::new();
    let mut proofs = BTreeMap::new();
    let mut wire = BTreeMap::new();
    for (file, text) in files {
        if file.ends_with(&format!(".{WIRE_EXTENSION}")) {
            match WireFile::parse(&text) {
                Ok(read) => wire.insert(file, read),
                Err(error) => {
                    return Err(DiffError {
                        side,
                        file,
                        error: error.into(),
                    });
                }
            };
            continue;
        }
        if file.ends_with(&format!(".{PROOFS_EXTENSION}")) {
            match ProofsFile::parse(&text) {
                Ok(read) => proofs.insert(file, read),
                Err(error) => {
                    return Err(DiffError {
                        side,
                        file,
                        error: error.into(),
                    });
                }
            };
            continue;
        }
        match SnapshotFile::parse(&text) {
            Ok(snapshot) => snapshots.insert(file, snapshot),
            Err(error) => return Err(DiffError { side, file, error }),
        };
    }
    Ok((snapshots, proofs, wire))
}

/// The wire files of the two sides compared (M4a, `docs/DESIGN.md`,
/// *Milestone 4*), each under its own heading, `wire <file>`, blocks
/// matched by constant:
///
/// - another fingerprint under the same version, the head block kept:
///   warrant weakened; not kept: voided (`wire` and `check` don't let this
///   through, so a file written by hand or by an older tool);
/// - a higher version: coverage, with a note if the fingerprint did not
///   move, and a line for the head block's mark if it has one (#123); a
///   lower one: voided;
/// - the base block's mark gone under the same version: voided, as a
///   fingerprint changed and not kept is (#123);
/// - an open end added: warrant weakened; removed: strengthened; open
///   ends are compared by name and reason, so one whose `, in ...` note
///   alone changed is neither, and is listed as a line of no class (#114);
/// - a block added: coverage; removed: warrant weakened, since the code may
///   still be there with nothing guarding its encoding.
///
/// What moved ([`crate::wire::moved`]) is listed under each changed block.
///
/// Evidence lines (M4b) are matched by what they are about, after the
/// blocks:
///
/// - a line added: coverage (a claim made); removed: warrant weakened (a
///   claim withdrawn);
/// - tested -> not tested: warrant weakened; not tested -> tested:
///   strengthened; other tests, still tested: coverage.
///
/// So are golden lines (M4c), by group and file: added, coverage;
/// removed, or no longer holding values, warrant weakened; fewer values,
/// warrant weakened; values where there were none, strengthened; more
/// values or other tests, coverage. A kept block ([`kept_change`]) is
/// coverage when its golden files did not change.
fn wire_files(
    base: &BTreeMap<String, WireFile>,
    head: &BTreeMap<String, WireFile>,
    golden: &GoldenBytes,
) -> Vec<FileReport> {
    let names: BTreeSet<&String> = base.keys().chain(head.keys()).collect();
    let mut reports = Vec::new();
    for name in names {
        let (old_file, new_file) = (base.get(name), head.get(name));
        let constants: BTreeSet<&String> = old_file
            .into_iter()
            .chain(new_file)
            .flat_map(|file| file.blocks.iter().map(|block| &block.constant))
            .collect();
        let mut entries = Vec::new();
        for constant in constants {
            let old = old_file.and_then(|file| file.block(constant));
            let new = new_file.and_then(|file| file.block(constant));
            let kept = || kept_change(constant, old_file, new_file, golden);
            if let Some(entry) = wire_entry(constant, old, new, &kept) {
                entries.push(entry);
            }
        }
        let lines = |file: Option<&WireFile>| -> BTreeMap<String, Evidence> {
            file.into_iter()
                .flat_map(|file| &file.evidence)
                .map(|line| (line.subject(), line.clone()))
                .collect()
        };
        let (old_lines, new_lines) = (lines(old_file), lines(new_file));
        let subjects: BTreeSet<&String> = old_lines.keys().chain(new_lines.keys()).collect();
        for subject in subjects {
            if let Some(entry) =
                evidence_entry(subject, old_lines.get(subject), new_lines.get(subject))
            {
                entries.push(entry);
            }
        }
        let golden_lines = |file: Option<&WireFile>| -> BTreeMap<String, GoldenEvidence> {
            file.into_iter()
                .flat_map(|file| &file.golden)
                .map(|line| (line.subject(), line.clone()))
                .collect()
        };
        let (old_golden, new_golden) = (golden_lines(old_file), golden_lines(new_file));
        let subjects: BTreeSet<&String> = old_golden.keys().chain(new_golden.keys()).collect();
        for subject in subjects {
            if let Some(entry) =
                golden_entry(subject, old_golden.get(subject), new_golden.get(subject))
            {
                entries.push(entry);
            }
        }
        if entries.is_empty() {
            continue;
        }
        sort_entries(&mut entries);
        reports.push(FileReport {
            name: name.clone(),
            heading: format!("wire {name}"),
            notes: Vec::new(),
            entries,
        });
    }
    reports
}

/// One side of a wire block in a diff: its version, its further version
/// constants with their values (#106), and its fingerprint.
pub type WireSide = (String, Vec<(String, String)>, Digest);

/// A side of a block added or removed: `1 (also codec::RULES = 7), fp
/// <hex>`.
fn side_text((version, also, fp): &WireSide) -> String {
    if also.is_empty() {
        return format!("{version}, fp {fp}");
    }
    let also: Vec<String> = also
        .iter()
        .map(|(name, value)| format!("{name} = {value}"))
        .collect();
    format!("{version} (also {}), fp {fp}", also.join(", "))
}

/// What a fingerprint changed and kept under the same version is in a
/// diff (M4c): coverage when the head's golden lines for the group name
/// files with values that the base's lines named too, every golden file
/// either side names for the group is byte-identical at both, and every
/// member that changed, was added or was removed is reached by a root a
/// golden call covers, at each revision that has it (no outside line names
/// it there): golden bytes test what the encoder writes, and say nothing
/// of a decoder. Otherwise warrant weakened, saying why: first, whether
/// the head's golden lines with values are all new in this change, by line
/// or by file (#116); then whether a golden file changed or is missing on
/// a side; then what they do not cover.
fn kept_change(
    constant: &str,
    old_file: Option<&WireFile>,
    new_file: Option<&WireFile>,
    golden: &GoldenBytes,
) -> Change {
    let lines = |file: Option<&WireFile>| -> Vec<GoldenEvidence> {
        file.map(|file| file.golden_of(constant).into_iter().cloned().collect())
            .unwrap_or_default()
    };
    let (old_lines, new_lines) = (lines(old_file), lines(new_file));
    let paths: BTreeSet<&str> = old_lines
        .iter()
        .chain(&new_lines)
        .map(|line| line.path.as_str())
        .collect();
    let quoted = |paths: &[&str]| -> String {
        paths
            .iter()
            .map(|path| format!("`{path}`"))
            .collect::<Vec<_>>()
            .join(", ")
    };
    let changed: Vec<&str> = paths
        .iter()
        .copied()
        .filter(|path| !golden.unchanged(path))
        .collect();
    let kept = "kept: a person says the bytes did not change";
    // Checked first (#116): the head's lines that count values are all new
    // here, by line or by file (the base had no line for the file, or did
    // not hold the file), so their bytes say nothing of the bytes before.
    let new_here = |line: &&GoldenEvidence| {
        !old_lines.iter().any(|old| old.path == line.path)
            || !matches!(golden.base.get(&line.path), Some(Some(_)))
    };
    let backing: Vec<&GoldenEvidence> = new_lines
        .iter()
        .filter(|line| line.values.backs())
        .collect();
    if !backing.is_empty() && backing.iter().all(new_here) {
        return Change::new(
            Some(Class::Weakened),
            format!(
                "{kept}; its golden bytes were first recorded in this change, so they say \
                 nothing of the bytes before it"
            ),
        );
    }
    if !changed.is_empty() {
        return Change::new(
            Some(Class::Weakened),
            format!("{kept}, and golden bytes changed: {}", quoted(&changed)),
        );
    }
    let covered: Vec<&str> = new_lines
        .iter()
        .filter(|line| line.values.backs() && old_lines.iter().any(|old| old.path == line.path))
        .map(|line| line.path.as_str())
        .collect();
    if !covered.is_empty() {
        let blocks = old_file
            .and_then(|file| file.block(constant))
            .zip(new_file.and_then(|file| file.block(constant)));
        let outside = |file: Option<&WireFile>| -> BTreeSet<String> {
            file.map(|file| {
                file.outside_of(constant)
                    .into_iter()
                    .map(str::to_owned)
                    .collect()
            })
            .unwrap_or_default()
        };
        let (old_outside, new_outside) = (outside(old_file), outside(new_file));
        let mut beyond: Vec<String> = Vec::new();
        if let Some((old, new)) = blocks {
            let (changed, added, removed) = crate::wire::changed_members(old, new);
            for member in changed {
                if old_outside.contains(&member) || new_outside.contains(&member) {
                    beyond.push(member);
                }
            }
            beyond.extend(added.into_iter().filter(|m| new_outside.contains(m)));
            beyond.extend(removed.into_iter().filter(|m| old_outside.contains(m)));
        }
        if !beyond.is_empty() {
            return Change::new(
                Some(Class::Weakened),
                format!(
                    "{kept}, and golden bytes do not cover: {}",
                    beyond.join(", ")
                ),
            );
        }
        return Change::new(
            Some(Class::Coverage),
            format!("kept; golden bytes unchanged: {}", quoted(&covered)),
        );
    }
    Change::new(Some(Class::Weakened), kept.to_owned())
}

/// The entry for one constant's block, `None` if it did not change.
/// `kept` says what a fingerprint changed and kept under the same version
/// is ([`kept_change`]).
fn wire_entry(
    constant: &str,
    old: Option<&Block>,
    new: Option<&Block>,
    kept: &dyn Fn() -> Change,
) -> Option<Entry> {
    let pair = |block: &Block| (block.version.clone(), block.also.clone(), block.fingerprint);
    let mut changes = Vec::new();
    match (old, new) {
        (None, None) => return None,
        (None, Some(new)) => changes.push(Change::new(
            Some(Class::Coverage),
            format!(
                "a version group added: {} roots, {} members",
                new.roots.len(),
                new.members.len()
            ),
        )),
        (Some(_), None) => changes.push(Change::new(
            Some(Class::Weakened),
            "a version group removed: the code may still be there, with nothing guarding its encoding"
                .to_owned(),
        )),
        (Some(old), Some(new)) => {
            if old == new {
                return None;
            }
            let same_fp = old.fingerprint == new.fingerprint;
            let versioning = crate::wire::Versioning::of(old, new);
            // What each version constant did (#106): its own, then the
            // further ones.
            let phrase = |name: &String, was: &String, is: &String| {
                if name == constant {
                    format!("version {was} -> {is}")
                } else {
                    format!("also {name} {was} -> {is}")
                }
            };
            for (name, was, is) in &versioning.lowered {
                changes.push(Change::new(
                    Some(Class::Voided),
                    format!(
                        "{}: lowered, so a number old peers or old files may hold is reused",
                        phrase(name, was, is)
                    ),
                ));
            }
            for (name, was, is) in &versioning.raised {
                let text = if same_fp {
                    format!(
                        "{} with no change the fingerprint sees: the change may be in what it can't see (open ends, std), or the bump is not needed",
                        phrase(name, was, is)
                    )
                } else {
                    phrase(name, was, is)
                };
                changes.push(Change::new(Some(Class::Coverage), text));
            }
            for (name, value) in &versioning.added {
                // Named with another constant raised, or with no change the
                // fingerprint sees, it is part of the bump. Alone with a
                // changed fingerprint, it is what lets the change through.
                let change = if !versioning.raised.is_empty() || same_fp {
                    Change::new(
                        Some(Class::Coverage),
                        format!("also {name} = {value} added: it versions the group now"),
                    )
                } else {
                    Change::new(
                        Some(Class::Weakened),
                        format!(
                            "also {name} = {value} added, with no version raised: the fingerprint changed, and it passes as a bump only because the group names a further version constant now"
                        ),
                    )
                };
                changes.push(change);
            }
            for (name, value) in &versioning.removed {
                changes.push(Change::new(
                    Some(Class::Coverage),
                    format!("also {name} = {value} removed: it no longer versions the group"),
                ));
            }
            if versioning.lowered.is_empty() && !versioning.bumped() && !same_fp {
                if new.kept_from.is_some() {
                    let kept = kept();
                    changes.push(Change::new(
                        kept.class,
                        format!(
                            "fingerprint changed under version {}, {}",
                            new.version, kept.text
                        ),
                    ))
                } else {
                    changes.push(Change::new(
                        Some(Class::Voided),
                        format!("fingerprint changed without a version bump (still {})", new.version),
                    ))
                }
            }
            // A mark beside a raised version (#123): a keep since the bump.
            if let (false, Some(from)) = (versioning.raised.is_empty(), new.kept_from) {
                changes.push(Change::new(
                    None,
                    format!(
                        "marked kept from fp {from}: the fingerprint changed again after the version was raised, and a person says the bytes did not"
                    ),
                ));
            }
            // The mark of a version neither raised nor changed (#123): gone,
            // the record says the version was first recorded with this
            // fingerprint, which the base says it was not.
            if versioning.raised.is_empty() && same_fp && old.kept_from != new.kept_from {
                changes.push(match (old.kept_from, new.kept_from) {
                    (Some(from), None) => Change::new(
                        Some(Class::Voided),
                        format!(
                            "its mark `kept from fp {from}` removed without a version bump (still {})",
                            new.version
                        ),
                    ),
                    (_, Some(from)) => Change::new(
                        Some(Class::Weakened),
                        format!("marked kept from fp {from}, which the base does not say"),
                    ),
                    (None, None) => unreachable!("the marks differ"),
                });
            }
            for line in crate::wire::moved(old, new) {
                let class = if line.starts_with("open end added: ") {
                    Some(Class::Weakened)
                } else if line.starts_with("open end removed: ") {
                    Some(Class::Strengthened)
                } else {
                    None
                };
                changes.push(Change::new(class, line));
            }
            if changes.iter().all(|change| change.class.is_none()) {
                // Only lines no class covers (a root's name):
                // listed as coverage.
                changes.insert(
                    0,
                    Change::new(Some(Class::Coverage), "the block changed".to_owned()),
                );
            }
        }
    }
    let class = changes
        .iter()
        .filter_map(|change| change.class)
        .min()
        .unwrap_or(Class::Coverage);
    Some(Entry {
        class,
        key: (WIRE_BLOCK, constant.to_owned()),
        what: What::Wire {
            constant: constant.to_owned(),
            old: old.map(pair),
            new: new.map(pair),
        },
        changes,
        consumers: None,
    })
}

/// The entry for one evidence line (M4b), `None` if it did not change.
fn evidence_entry(subject: &str, old: Option<&Evidence>, new: Option<&Evidence>) -> Option<Entry> {
    let (class, change) = match (old, new) {
        (None, None) => return None,
        (None, Some(new)) => (
            Class::Coverage,
            format!("a codec claim made, {}", new.state()),
        ),
        (Some(_), None) => (
            Class::Weakened,
            "a codec claim withdrawn: the code may still be there, with nothing saying what it keeps"
                .to_owned(),
        ),
        (Some(old), Some(new)) => match (old.tested(), new.tested()) {
            _ if old.tests == new.tests => return None,
            (true, false) => (
                Class::Weakened,
                "no test runs Warrant's check over both functions any more".to_owned(),
            ),
            (false, true) => (
                Class::Strengthened,
                "a test now runs Warrant's check over both functions".to_owned(),
            ),
            _ => (Class::Coverage, "other tests run the check".to_owned()),
        },
    };
    Some(Entry {
        class,
        key: (WIRE_EVIDENCE, subject.to_owned()),
        what: What::Evidence {
            subject: subject.to_owned(),
            old: old.map(Evidence::state),
            new: new.map(Evidence::state),
        },
        changes: vec![Change::new(Some(class), change)],
        consumers: None,
    })
}

/// The entry for one golden line (M4c), `None` if it did not change.
fn golden_entry(
    subject: &str,
    old: Option<&GoldenEvidence>,
    new: Option<&GoldenEvidence>,
) -> Option<Entry> {
    use crate::wire::GoldenValues::Count;
    let (class, change) = match (old, new) {
        (None, None) => return None,
        (None, Some(new)) => (
            Class::Coverage,
            format!("golden bytes recorded for the group, {}", new.state()),
        ),
        (Some(_), None) => (
            Class::Weakened,
            "no test checks these golden bytes against the group any more".to_owned(),
        ),
        (Some(old), Some(new)) if old == new => return None,
        (Some(old), Some(new)) => match (old.values.backs(), new.values.backs()) {
            (true, false) => (
                Class::Weakened,
                format!(
                    "the golden file holds no values a test checks now ({})",
                    new.values
                ),
            ),
            (false, true) => (
                Class::Strengthened,
                "the golden file holds values a test checks now".to_owned(),
            ),
            _ => match (old.values, new.values) {
                (Count(was), Count(is)) if is < was => (
                    Class::Weakened,
                    format!("fewer golden values: {was} -> {is}"),
                ),
                (Count(was), Count(is)) if is > was => (
                    Class::Coverage,
                    format!("more golden values: {was} -> {is}"),
                ),
                _ => (Class::Coverage, "other tests check them".to_owned()),
            },
        },
    };
    Some(Entry {
        class,
        key: (WIRE_EVIDENCE, subject.to_owned()),
        what: What::Evidence {
            subject: subject.to_owned(),
            old: old.map(GoldenEvidence::state),
            new: new.map(GoldenEvidence::state),
        },
        changes: vec![Change::new(Some(class), change)],
        consumers: None,
    })
}

/// The proofs file beside the claims snapshot `name`.
pub(crate) fn proofs_name(name: &str) -> String {
    let stem = name.strip_suffix(".claims").unwrap_or(name);
    format!("{stem}.{PROOFS_EXTENSION}")
}

/// A crate's proofs say less when its proofs file's header is weaker at
/// head than at base (M3c): a setting dropped or loosened, another pointer
/// width ([`crate::proofs::ProofsHeader::weaker_than`]). Every head line whose `by(...)`
/// mark rests on those proofs is voided then, as the proof no longer says
/// what callers relied on; a line that did not change otherwise gets an
/// entry for it. Another verifier commit is a note: the proofs are
/// rerun against it (`cargo warrant prove --check`), not weakened by it.
fn proof_settings(
    name: &str,
    (base, head): (Option<&SnapshotFile>, Option<&SnapshotFile>),
    (base_proofs, head_proofs): (Option<&ProofsFile>, Option<&ProofsFile>),
    selected: &Selected,
    report: &mut Option<FileReport>,
    unchanged: &mut usize,
) {
    let (Some(base), Some(head), Some(base_proofs), Some(head_proofs)) =
        (base, head, base_proofs, head_proofs)
    else {
        return;
    };
    let reasons = head_proofs.header.weaker_than(&base_proofs.header);
    let (old_header, new_header) = (&base_proofs.header, &head_proofs.header);
    let commit_note = (old_header.commit != new_header.commit).then(|| {
        format!(
            "the proofs are by {} {} at head, {} at base; `cargo warrant prove --check` \
             reruns them",
            new_header.verifier, new_header.commit, old_header.commit
        )
    });
    if reasons.is_empty() {
        if let (Some(report), Some(note)) = (report.as_mut(), commit_note) {
            report.notes.push(note);
        }
        return;
    }
    let text = format!(
        "{}'s settings weakened: {}",
        new_header.verifier,
        reasons.join("; ")
    );
    let report = report.get_or_insert_with(|| FileReport {
        name: name.to_owned(),
        heading: format!("{} ({})", head.crate_name, head.kind),
        notes: Vec::new(),
        entries: Vec::new(),
    });
    report.notes.extend(commit_note);
    let mut paths: BTreeMap<&str, usize> = BTreeMap::new();
    for line in &head.lines {
        *paths.entry(&line.path).or_default() += 1;
    }
    for line in head
        .lines
        .iter()
        .filter(|line| line.marks.proof().is_some())
    {
        // Lines that share a path are listed as such.
        if paths[line.path.as_str()] > 1 {
            continue;
        }
        let key = (FUNCTION, line.path.clone());
        let at = match report.entries.iter().position(|entry| entry.key == key) {
            Some(at) => at,
            None => {
                let old = base.lines.iter().find(|old| old.path == line.path);
                if old == Some(line) {
                    *unchanged = unchanged.saturating_sub(1);
                }
                let charged =
                    |side, kinds| selected.charged(side, &head.crate_name, &line.path, kinds);
                report
                    .entries
                    .push(line_entry(&line.path, old, Some(line), &charged));
                report.entries.len() - 1
            }
        };
        let entry = &mut report.entries[at];
        entry.changes.push(Change::affecting(
            Class::Voided,
            text.clone(),
            Affects::Callers,
        ));
        entry.class = class_of(&entry.changes);
    }
    sort_entries(&mut report.entries);
}

/// What one crate file's changes are, or `None` if it has none, and how
/// many of its lines are the same on both sides (lines that share a path
/// aside).
fn diff_file(
    name: &str,
    base: Option<&SnapshotFile>,
    head: Option<&SnapshotFile>,
    selected: &Selected,
) -> (Option<FileReport>, usize) {
    let krate = head.or(base).map_or("", |file| file.crate_name.as_str());
    let lines = |file: Option<&SnapshotFile>| file.map(|f| f.lines.clone()).unwrap_or_default();
    let mut base_lines = lines(base);
    let mut head_lines = lines(head);
    // A v5 line has no `trait` mark: it takes the mark from the other
    // side's line for the same path, so the bump itself reports nothing.
    let mut notes = Vec::new();
    if let (Some(b), Some(h)) = (base, head) {
        match (b.version < 6, h.version < 6) {
            (true, false) => inherit_trait_marks(&mut base_lines, &head_lines),
            (false, true) => inherit_trait_marks(&mut head_lines, &base_lines),
            (true, true) => notes.push(
                "both sides are v5, which does not mark trait method declarations, \
                 so a change to one is read as an ordinary function's"
                    .to_owned(),
            ),
            (false, false) => {}
        }
        // Before v7 a function whose claims come from a claims-table entry
        // had no line, so across the bump its line is added (or, backwards,
        // removed), as coverage: the claim was there, unrecorded.
        for (old, new, side, listed) in [(b, h, "base", "added"), (h, b, "head", "removed")] {
            let tabled = new
                .lines
                .iter()
                .filter(|line| line.marks.is_table())
                .count();
            if old.version < 7 && new.version >= 7 && tabled > 0 {
                notes.push(format!(
                    "the {side} is v{}, which has no lines for functions whose claims come \
                     from a claims-table entry, so the `table` lines are listed as {listed}",
                    old.version
                ));
            }
        }
        // Before v8 a finding left at warn level had no mark: a line takes
        // its `warn` marks from the other side's, so the bump itself reports
        // nothing ([`bump_notes`] says so once, for the whole report).
        if inherits_warn_marks(b, h) {
            inherit_warn_marks(&mut base_lines, &head_lines);
        }
        if inherits_warn_marks(h, b) {
            inherit_warn_marks(&mut head_lines, &base_lines);
        }
        // Before v10 a `by(...)` mark had no kinds (#120): it takes the
        // other side's, those charged on its own, so the bump itself reports
        // nothing ([`bump_notes`] says so).
        inherit_kinds(b, &mut base_lines, h, |path, kinds| {
            selected.charged(Side::Base, krate, path, kinds)
        });
        inherit_kinds(h, &mut head_lines, b, |path, kinds| {
            selected.charged(Side::Head, krate, path, kinds)
        });
    }
    let defaults = |file: Option<&SnapshotFile>| -> BTreeMap<String, Claims> {
        file.map(|f| f.defaults.iter().cloned().collect())
            .unwrap_or_default()
    };
    let base_defaults = defaults(base);
    let head_defaults = defaults(head);

    let mut entries = Vec::new();
    match (base, head) {
        (None, Some(_)) => entries.push(file_entry(name, true)),
        (Some(_), None) => entries.push(file_entry(name, false)),
        _ => {}
    }

    let modules: BTreeSet<&String> = base_defaults.keys().chain(head_defaults.keys()).collect();
    for module in modules {
        let entry = match (base_defaults.get(module), head_defaults.get(module)) {
            (Some(old), Some(new)) if old == new => continue,
            (Some(old), Some(new)) => {
                let (count, traits) = covered_by(&head_lines, module);
                let changes = claim_changes(old, new, Role::Default { traits });
                Entry {
                    class: class_of(&changes),
                    key: (DEFAULT, module.clone()),
                    what: What::Default {
                        module: module.clone(),
                        old: Some(old.clone()),
                        new: Some(new.clone()),
                        count: count_text(count, traits),
                        covered: Vec::new(),
                    },
                    changes,
                    consumers: None,
                }
            }
            (None, Some(new)) => Entry {
                class: Class::Coverage,
                key: (DEFAULT, module.clone()),
                what: What::Default {
                    module: module.clone(),
                    old: None,
                    new: Some(new.clone()),
                    count: count_text_at(&head_lines, module),
                    covered: Vec::new(),
                },
                changes: Vec::new(),
                consumers: None,
            },
            (Some(old), None) => Entry {
                // The functions it covered usually still exist, and are no
                // longer checked.
                class: Class::Voided,
                key: (DEFAULT, module.clone()),
                what: What::Default {
                    module: module.clone(),
                    old: Some(old.clone()),
                    new: None,
                    count: count_text_at(&base_lines, module),
                    covered: Vec::new(),
                },
                changes: Vec::new(),
                consumers: None,
            },
            (None, None) => unreachable!("the module comes from one of the two maps"),
        };
        entries.push(entry);
    }

    let mut paths: BTreeMap<&str, (Vec<&SnapshotLine>, Vec<&SnapshotLine>)> = BTreeMap::new();
    for line in &base_lines {
        paths.entry(&line.path).or_default().0.push(line);
    }
    for line in &head_lines {
        paths.entry(&line.path).or_default().1.push(line);
    }
    // The lines left out as exactly their default's change, by module.
    let mut folded: BTreeMap<&str, Vec<String>> = BTreeMap::new();
    let mut kept = 0;
    for (path, (old, new)) in paths {
        if old.len() > 1 || new.len() > 1 {
            entries.extend(duplicates_entry(path, old, new));
            continue;
        }
        let (old, new) = (old.first().copied(), new.first().copied());
        if old == new {
            kept += 1;
            continue;
        }
        if let Some(module) = only_the_defaults_change(old, new, &base_defaults, &head_defaults) {
            folded.entry(module).or_default().push(path.to_owned());
            continue;
        }
        let charged = |side, kinds| selected.charged(side, krate, path, kinds);
        entries.push(line_entry(path, old, new, &charged));
    }
    for entry in &mut entries {
        if let What::Default {
            module, covered, ..
        } = &mut entry.what
        {
            *covered = folded.remove(module.as_str()).unwrap_or_default();
        }
    }

    if entries.is_empty() {
        return (None, kept);
    }
    sort_entries(&mut entries);
    let file = head.or(base).expect("a file on at least one side");
    let report = FileReport {
        name: name.to_owned(),
        heading: format!("{} ({})", file.crate_name, file.kind),
        notes,
        entries,
    };
    (Some(report), kept)
}

/// Sorts entries by class, then key: the order the report lists them in.
pub(crate) fn sort_entries(entries: &mut [Entry]) {
    entries.sort_by(|a, b| (a.class, &a.key).cmp(&(b.class, &b.key)));
}

/// Marks each of `lines` that has a line marked `trait` in `from` with the
/// same path.
fn inherit_trait_marks(lines: &mut [SnapshotLine], from: &[SnapshotLine]) {
    let traits: BTreeSet<&str> = from
        .iter()
        .filter(|line| line.marks.is_trait())
        .map(|line| line.path.as_str())
        .collect();
    for line in lines {
        if traits.contains(line.path.as_str()) {
            line.marks.set_trait();
        }
    }
}

/// Whether `old`'s lines take their `warn` marks from `new`'s: `old` is
/// older than v8, which has no such mark, and `new` has one.
fn inherits_warn_marks(old: &SnapshotFile, new: &SnapshotFile) -> bool {
    old.version < 8
        && new.version >= 8
        && new
            .lines
            .iter()
            .any(|line| line.marks.warned().next().is_some())
}

/// Gives each of `lines`, `old`'s, whose `by(...)` mark has no kinds, `old`
/// being older than v10 (#120), those of `new`'s line with the same path
/// that `charged` says were charged on `old`'s side. Another kind in the
/// newer mark can't have been in the older one, so it still counts as one
/// the proof came to discharge.
fn inherit_kinds(
    old: &SnapshotFile,
    lines: &mut [SnapshotLine],
    new: &SnapshotFile,
    charged: impl Fn(&str, Panics) -> Panics,
) {
    if !inherits_kinds(old, new) {
        return;
    }
    let given = proof_kinds(new);
    for line in lines {
        if let Some(proof) = line.marks.proof()
            && proof.kinds.is_none()
            && let Some(&kinds) = given.get(line.path.as_str())
        {
            line.marks.set_proof(ProofMark {
                kinds: Some(charged(&line.path, kinds)),
                ..proof
            });
        }
    }
}

/// The kinds each line's `by(...)` mark gives, by path.
fn proof_kinds(file: &SnapshotFile) -> BTreeMap<&str, Panics> {
    file.lines
        .iter()
        .filter_map(|line| Some((line.path.as_str(), line.marks.proof()?.kinds?)))
        .collect()
}

/// Whether some of `old`'s lines take the kinds of their `by(...)` marks
/// from `new`'s ([`inherit_kinds`]).
fn inherits_kinds(old: &SnapshotFile, new: &SnapshotFile) -> bool {
    if old.version >= 10 || new.version < 10 {
        return false;
    }
    let given = proof_kinds(new);
    old.lines
        .iter()
        .any(|line| line.marks.proof().is_some() && given.contains_key(line.path.as_str()))
}

/// The notes for files whose lines took their `warn` marks, or the kinds of
/// their `by(...)` marks, from the other side's ([`inherits_warn_marks`],
/// [`inherit_kinds`]), at most one of each per side: said for the whole
/// report, so they show even when nothing changed.
fn bump_notes(
    base: &BTreeMap<String, SnapshotFile>,
    head: &BTreeMap<String, SnapshotFile>,
) -> Vec<String> {
    let mut notes = Vec::new();
    for (old_side, new_side, side, other) in
        [(base, head, "base", "head"), (head, base, "head", "base")]
    {
        let versions = |inherits: fn(&SnapshotFile, &SnapshotFile) -> bool| {
            let versions: BTreeSet<u32> = old_side
                .iter()
                .filter_map(|(name, old)| {
                    let new = new_side.get(name)?;
                    inherits(old, new).then_some(old.version)
                })
                .collect();
            let versions: Vec<String> = versions.iter().map(|v| format!("v{v}")).collect();
            (!versions.is_empty()).then(|| versions.join(" and "))
        };
        if let Some(versions) = versions(inherits_warn_marks) {
            notes.push(format!(
                "the {side} is {versions}, which does not mark findings left at warn level, so \
                 its lines take their `warn` marks from the {other}'s; a warning first left in \
                 this change is not reported"
            ));
        }
        if let Some(versions) = versions(inherits_kinds) {
            notes.push(format!(
                "the {side} is {versions}, whose `by(..)` marks do not say which kinds of panic \
                 the proofs discharged, so its lines take them from the {other}'s, less those \
                 not charged at {side}; a kind already charged that a proof first discharges in \
                 this change is not reported"
            ));
        }
    }
    notes
}

/// Gives each of `lines` the `warn` marks of the lines in `from` with the
/// same path.
fn inherit_warn_marks(lines: &mut [SnapshotLine], from: &[SnapshotLine]) {
    let mut warned: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for line in from {
        warned
            .entry(line.path.as_str())
            .or_default()
            .extend(line.marks.warned());
    }
    for line in lines {
        for lint in warned.get(line.path.as_str()).into_iter().flatten() {
            line.marks.add_warned(*lint);
        }
    }
}

fn file_entry(name: &str, added: bool) -> Entry {
    Entry {
        class: Class::Coverage,
        key: (FILE, String::new()),
        what: What::File {
            name: name.to_owned(),
            added,
        },
        changes: Vec::new(),
        consumers: None,
    }
}

/// How many of `lines` carry the default for `module`, and how many of
/// those are trait method declarations.
fn covered_by(lines: &[SnapshotLine], module: &str) -> (usize, usize) {
    let covered = lines
        .iter()
        .filter(|line| line.marks.default_module() == Some(module));
    let traits = covered.clone().filter(|line| line.marks.is_trait()).count();
    (covered.count(), traits)
}

fn count_text_at(lines: &[SnapshotLine], module: &str) -> String {
    let (count, traits) = covered_by(lines, module);
    count_text(count, traits)
}

/// `11 functions`, `3 functions; 1 is a trait method`.
fn count_text(count: usize, traits: usize) -> String {
    let functions = plural(count, "function", "functions");
    match traits {
        0 => functions,
        1 => format!("{functions}; 1 is a trait method"),
        n => format!("{functions}; {n} are trait methods"),
    }
}

fn plural(count: usize, one: &str, many: &str) -> String {
    format!("{count} {}", if count == 1 { one } else { many })
}

/// The default whose module a function's line carries, if the line
/// changed only as that default did: on each side the line is there exactly
/// when the default is, carries it, and has its claims, and the line's
/// other marks are the same (none, if it is on one side only). The default's
/// own entry counts it.
fn only_the_defaults_change<'a>(
    old: Option<&'a SnapshotLine>,
    new: Option<&'a SnapshotLine>,
    base_defaults: &BTreeMap<String, Claims>,
    head_defaults: &BTreeMap<String, Claims>,
) -> Option<&'a str> {
    let module = new.or(old).and_then(|line| line.marks.default_module())?;
    let (old_default, new_default) = (base_defaults.get(module), head_defaults.get(module));
    if old_default == new_default {
        return None;
    }
    let fits = |line: Option<&SnapshotLine>, default: Option<&Claims>| match (line, default) {
        (None, None) => true,
        (Some(line), Some(claims)) => {
            line.marks.default_module() == Some(module) && line.claims == *claims
        }
        _ => false,
    };
    if !fits(old, old_default) || !fits(new, new_default) {
        return None;
    }
    let only = match (old, new) {
        (Some(old), Some(new)) => old.marks == new.marks,
        (Some(line), None) | (None, Some(line)) => {
            line.marks.apart_from().is_empty() && !line.marks.has_silenced()
        }
        (None, None) => false,
    };
    only.then_some(module)
}

/// Lines that share a path can't be told apart. Identical ones cancel; if
/// any are left, they are voided, listed for a person to compare.
fn duplicates_entry(path: &str, old: Vec<&SnapshotLine>, new: Vec<&SnapshotLine>) -> Option<Entry> {
    let mut old = old;
    let mut added = Vec::new();
    for line in new {
        match old.iter().position(|other| *other == line) {
            Some(index) => {
                old.remove(index);
            }
            None => added.push(line),
        }
    }
    if old.is_empty() && added.is_empty() {
        return None;
    }
    let mut removed: Vec<String> = old.iter().map(|line| format!("- {line}")).collect();
    removed.sort();
    let mut added: Vec<String> = added.iter().map(|line| format!("+ {line}")).collect();
    added.sort();
    Some(Entry {
        class: Class::Voided,
        key: (FUNCTION, path.to_owned()),
        what: What::Duplicates {
            path: path.to_owned(),
        },
        changes: removed
            .into_iter()
            .chain(added)
            .map(|text| Change::affecting(Class::Voided, text, Affects::Callers))
            .collect(),
        consumers: None,
    })
}

/// The entry for a function's line that changed, was added or was removed;
/// `charged` as for [`proof_changes`].
fn line_entry(
    path: &str,
    old: Option<&SnapshotLine>,
    new: Option<&SnapshotLine>,
    charged: &dyn Fn(Side, Panics) -> Panics,
) -> Entry {
    let key = (FUNCTION, path.to_owned());
    let what = What::Function {
        path: path.to_owned(),
        old: old.cloned().map(Box::new),
        new: new.cloned().map(Box::new),
    };
    let (old, new) = match (old, new) {
        (Some(old), Some(new)) => (old, new),
        (None, Some(_)) | (Some(_), None) => {
            return Entry {
                class: Class::Coverage,
                key,
                what,
                changes: Vec::new(),
                consumers: None,
            };
        }
        (None, None) => unreachable!("a path has a line on at least one side"),
    };
    let role = if old.marks.is_trait() || new.marks.is_trait() {
        Role::TraitMethod
    } else {
        Role::Function
    };
    let mut changes = claim_changes(&old.claims, &new.claims, role);
    changes.extend(mark_changes(&old.marks, &new.marks, charged));
    Entry {
        class: class_of(&changes),
        key,
        what,
        changes,
        consumers: None,
    }
}

fn marks_text(marks: &Marks) -> String {
    if marks.is_empty() {
        "(none)".to_owned()
    } else {
        marks.to_string()
    }
}

/// The most severe class among the changes; [`Class::Coverage`] if none
/// has one.
fn class_of(changes: &[Change]) -> Class {
    changes
        .iter()
        .filter_map(|change| change.class)
        .min()
        .unwrap_or(Class::Coverage)
}

/// Whose claims a line's are, which decides what narrowing them means.
#[derive(Clone, Copy)]
enum Role {
    /// A function: callers rely on its claims as an upper bound.
    Function,
    /// A trait method's declaration: callers through the trait rely on it
    /// as an upper bound, and every impl must keep to it.
    TraitMethod,
    /// A default, covering `traits` trait method declarations among its
    /// functions.
    Default { traits: usize },
    /// An entry of the project's `dylint.toml` that no line shows (#71):
    /// nothing checks it, so narrowing it (claiming more) weakens the
    /// warrant of what is checked against it, and widening it strengthens
    /// it, since the lint checks callers against it at head.
    Entry,
}

/// How a property is warranted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Warrant {
    Checked,
    Asserted,
}

impl Warrant {
    const fn name(self) -> &'static str {
        match self {
            Warrant::Checked => "checked",
            Warrant::Asserted => "asserted",
        }
    }
}

/// The properties callers see, closed under implication, each with its
/// warrant. `pure` is always checked. `deterministic` is asserted when it
/// is. `idempotent` is implied by `pure` and by `deterministic`, whose
/// effects bound (always checked) is safe to repeat, so it is asserted
/// only when written `assert(idempotent)` (which the grammar allows with
/// neither).
fn warrants(claims: &Claims) -> BTreeMap<Property, Warrant> {
    let warrant = |property| {
        if claims.is_asserted(property) {
            Warrant::Asserted
        } else {
            Warrant::Checked
        }
    };
    let mut warrants = BTreeMap::new();
    if claims.is_pure() {
        warrants.insert(Property::Pure, Warrant::Checked);
    }
    if claims.is_deterministic() {
        warrants.insert(Property::Deterministic, warrant(Property::Deterministic));
    }
    if claims.is_idempotent() || claims.is_pure() || claims.is_deterministic() {
        warrants.insert(Property::Idempotent, warrant(Property::Idempotent));
    }
    warrants
}

/// The changes from claims `old` to `new`: each effect added or removed,
/// each property (after the closure) removed or added, each property whose
/// warrant changed.
fn claim_changes(old: &Claims, new: &Claims, role: Role) -> Vec<Change> {
    // Widening breaks callers; narrowing breaks implementors of a trait
    // method, and is safe otherwise.
    let widened = |text: String| match role {
        Role::TraitMethod => Change::affecting(
            Class::Voided,
            format!("{text} (callers through the trait)"),
            Affects::Callers,
        ),
        Role::Function | Role::Default { .. } => {
            Change::affecting(Class::Voided, text, Affects::Callers)
        }
        Role::Entry => Change::new(Some(Class::Strengthened), text),
    };
    let narrowed = |text: String| match role {
        Role::TraitMethod => Change::affecting(
            Class::Voided,
            format!("{text} (implementors of the trait)"),
            Affects::Implementors,
        ),
        Role::Default { traits } if traits > 0 => Change::affecting(
            Class::Voided,
            format!(
                "{text} (implementors of {})",
                plural(traits, "trait method", "trait methods")
            ),
            Affects::Implementors,
        ),
        Role::Function | Role::Default { .. } => Change::new(Some(Class::Strengthened), text),
        Role::Entry => Change::new(Some(Class::Weakened), text),
    };
    let mut changes = Vec::new();
    for effect in new.effects.difference(&old.effects) {
        changes.push(widened(format!("effect added: {effect}")));
    }
    for effect in old.effects.difference(&new.effects) {
        changes.push(narrowed(format!("effect removed: {effect}")));
    }
    let (old_claims, new_claims) = (old, new);
    let (old, new) = (warrants(old), warrants(new));
    for property in old.keys().filter(|p| !new.contains_key(p)) {
        changes.push(widened(format!("property removed: {property}")));
    }
    for property in new.keys().filter(|p| !old.contains_key(p)) {
        changes.push(narrowed(format!("property added: {property}")));
    }
    for (property, &before) in &old {
        let Some(&after) = new.get(property) else {
            continue;
        };
        if before != after {
            let class = match after {
                Warrant::Asserted => Class::Weakened,
                Warrant::Checked => Class::Strengthened,
            };
            changes.push(Change::new(
                Some(class),
                format!("{property}: {} -> {}", before.name(), after.name()),
            ));
        }
    }
    if changes.is_empty() && old_claims != new_claims {
        // `pure` becoming `idempotent, pure`: the closure is the same.
        changes.push(Change::new(
            None,
            "written differently; callers see the same".to_owned(),
        ));
    }
    changes
}

/// The changes to a line's marks: lints silenced or no longer silenced
/// (`allow`, `expect` and `warn` compared as one set), parameters the claims hold
/// apart from, where the claims come from (the function's own `#[warrant]`,
/// a default, a claims-table entry), the proof that discharged its panics
/// ([`proof_changes`], `charged` as there), and the `trait` mark.
fn mark_changes(old: &Marks, new: &Marks, charged: &dyn Fn(Side, Panics) -> Panics) -> Vec<Change> {
    let mut changes = Vec::new();
    let lints = |marks: &Marks| -> BTreeMap<String, String> {
        let mut lints: BTreeMap<String, Vec<&str>> = BTreeMap::new();
        for lint in marks.allowed() {
            lints.entry(lint.to_owned()).or_default().push("allow");
        }
        for lint in marks.expected() {
            lints.entry(lint.to_owned()).or_default().push("expect");
        }
        for lint in marks.warned() {
            lints.entry(lint.to_owned()).or_default().push("warn");
        }
        lints
            .into_iter()
            .map(|(lint, words)| (lint, words.join(", ")))
            .collect()
    };
    let (old_lints, new_lints) = (lints(old), lints(new));
    let names: BTreeSet<&String> = old_lints.keys().chain(new_lints.keys()).collect();
    for lint in names {
        match (old_lints.get(lint), new_lints.get(lint)) {
            (None, Some(how)) => changes.push(Change::affecting(
                Class::Voided,
                format!("lint silenced: {lint} ({how})"),
                Affects::Callers,
            )),
            (Some(_), None) => changes.push(Change::new(
                Some(Class::Strengthened),
                format!("lint no longer silenced: {lint}"),
            )),
            (Some(before), Some(after)) if before != after => changes.push(Change::new(
                None,
                format!("lint moved: {lint}: {before} -> {after}"),
            )),
            _ => {}
        }
    }

    let (old_apart, new_apart) = (old.apart_from(), new.apart_from());
    for name in new_apart.iter().filter(|n| !old_apart.contains(n)) {
        changes.push(Change::affecting(
            Class::Voided,
            format!("apart from added: `{name}`"),
            Affects::Callers,
        ));
    }
    for name in old_apart.iter().filter(|n| !new_apart.contains(n)) {
        changes.push(Change::new(
            Some(Class::Strengthened),
            format!("apart from removed: `{name}`"),
        ));
    }
    let as_set = |names: &[String]| names.iter().cloned().collect::<BTreeSet<String>>();
    if old_apart != new_apart && as_set(old_apart) == as_set(new_apart) {
        let list = |names: &[String]| {
            let names: Vec<String> = names.iter().map(|n| format!("`{n}`")).collect();
            names.join(", ")
        };
        changes.push(Change::new(
            None,
            format!(
                "apart from reordered: {} -> {}",
                list(old_apart),
                list(new_apart)
            ),
        ));
    }

    let source = |marks: &Marks| match (marks.default_module(), marks.is_table()) {
        (Some(module), _) => Source::Default(module.to_owned()),
        (None, true) => Source::Table,
        (None, false) => Source::Own,
    };
    // A `#[warrant]` and a default are both checked against the body; a
    // claims-table entry is not, so a move to one weakens every item's
    // warrant, and a move from one strengthens it (M3a, #61).
    let (weakened, strengthened) = (
        "every item checked -> asserted",
        "every item asserted -> checked",
    );
    let change = match (source(old), source(new)) {
        (Source::Default(module), Source::Own) => Some((
            Class::Coverage,
            format!("became an exception to default `{module}`"),
        )),
        (Source::Own, Source::Default(module)) => Some((
            Class::Coverage,
            format!("no longer an exception: covered by default `{module}`"),
        )),
        (Source::Default(before), Source::Default(after)) if before != after => Some((
            Class::Coverage,
            format!("covered by default `{before}` -> `{after}`"),
        )),
        (Source::Own, Source::Table) => Some((
            Class::Weakened,
            format!("claims now from a claims-table entry: {weakened}"),
        )),
        (Source::Table, Source::Own) => Some((
            Class::Strengthened,
            format!("claims no longer from a claims-table entry: {strengthened}"),
        )),
        (Source::Default(module), Source::Table) => Some((
            Class::Weakened,
            format!(
                "covered by default `{module}` -> claims from a claims-table entry: {weakened}"
            ),
        )),
        (Source::Table, Source::Default(module)) => Some((
            Class::Strengthened,
            format!(
                "claims from a claims-table entry -> covered by default `{module}`: \
                 {strengthened}"
            ),
        )),
        _ => None,
    };
    if let Some((class, text)) = change {
        changes.push(Change::new(Some(class), text));
    }
    changes.extend(proof_changes(old.proof(), new.proof(), charged));
    match (old.is_trait(), new.is_trait()) {
        (false, true) => changes.push(Change::new(
            Some(Class::Coverage),
            "now a trait method declaration".to_owned(),
        )),
        (true, false) => changes.push(Change::new(
            Some(Class::Coverage),
            "no longer a trait method declaration".to_owned(),
        )),
        _ => {}
    }
    changes
}

/// The changes to the proof behind a line's `by(...)` mark (M3c). A proof by
/// a verifier discharging the lint's `may_panic` charges: the claim rests on
/// the verifier and its trusted base, not the lint's check, so one appearing
/// weakens the warrant, and one gone strengthens it. A proof that holds only
/// under its `requires` moves the panic to the callers, which must keep to
/// it: voided for them, if the line ruled the panic out before.
///
/// The marks give the kinds of panic discharged (#120), and `charged` which
/// of some were charged for the line on a side ([`Selected::charged`]). A
/// kind not charged at base was not ruled out by the line there, so a proof
/// for such kinds alone replaces no check, and under its `requires` takes
/// nothing from callers: coverage. That is what turning a kind on for a module and proving its
/// functions in one change does. Kinds a mark does not give (an older
/// format's on both sides) are taken to have been charged.
fn proof_changes(
    old: Option<ProofMark>,
    new: Option<ProofMark>,
    charged: &dyn Fn(Side, Panics) -> Panics,
) -> Vec<Change> {
    let mut changes = Vec::new();
    let (before, after) = match (old, new) {
        (None, None) => return changes,
        (None, Some(proof)) if proof.requires => {
            let verifier = proof.verifier;
            let callers = callers_charged(proof.kinds);
            let known = proof
                .kinds
                .filter(|&kinds| charged(Side::Base, kinds).is_empty());
            changes.push(match known {
                Some(kinds) => Change::affecting(
                    Class::Coverage,
                    format!(
                        "panics discharged by {verifier}, under its `requires`, of kinds not \
                         charged here at base, so never ruled out: {}; {callers}",
                        code_list(kinds)
                    ),
                    Affects::Callers,
                ),
                None => Change::affecting(
                    Class::Voided,
                    format!("panics discharged by {verifier}, under its `requires`: {callers}"),
                    Affects::Callers,
                ),
            });
            return changes;
        }
        (None, Some(proof)) => {
            let verifier = proof.verifier;
            let known = proof
                .kinds
                .filter(|&kinds| charged(Side::Base, kinds).is_empty());
            changes.push(match known {
                Some(kinds) => Change::new(
                    Some(Class::Coverage),
                    format!(
                        "panics discharged by {verifier}, of kinds not charged here at base, so \
                         never ruled out: {}",
                        code_list(kinds)
                    ),
                ),
                None => Change::new(
                    Some(Class::Weakened),
                    format!(
                        "panics discharged by {verifier}: may_panic: checked -> proven by \
                         {verifier}"
                    ),
                ),
            });
            return changes;
        }
        (Some(proof), None) if proof.requires => {
            changes.push(Change::new(
                Some(Class::Strengthened),
                format!(
                    "panics no longer discharged by {}, under its `requires`: may_panic: \
                     conditional -> checked, and callers are no longer charged for calling it",
                    proof.verifier
                ),
            ));
            return changes;
        }
        (Some(proof), None) => {
            changes.push(Change::new(
                Some(Class::Strengthened),
                format!(
                    "panics no longer discharged by {0}: may_panic: proven by {0} -> checked",
                    proof.verifier
                ),
            ));
            return changes;
        }
        (Some(before), Some(after)) => (before, after),
    };
    let verifier = after.verifier;
    match (before.requires, after.requires) {
        (false, true) => {
            changes.push(Change::affecting(
                Class::Voided,
                format!(
                    "the proof by {verifier} now holds only under its `requires`: {}",
                    callers_charged(after.kinds)
                ),
                Affects::Callers,
            ));
            return changes;
        }
        (true, false) => changes.push(Change::new(
            Some(Class::Strengthened),
            format!("the proof by {verifier} no longer needs its `requires`"),
        )),
        _ => {}
    }
    // The kinds the proof came to discharge, or no longer does.
    let (Some(was), Some(is)) = (before.kinds, after.kinds) else {
        return changes;
    };
    let added = is.without(was);
    let ruled_out = charged(Side::Base, added);
    let new = added.without(ruled_out);
    if !added.is_empty() && !after.requires {
        if !ruled_out.is_empty() {
            changes.push(Change::new(
                Some(Class::Weakened),
                format!(
                    "more panics discharged by {verifier}: {}: checked -> proven by {verifier}",
                    code_list(ruled_out)
                ),
            ));
        }
        if !new.is_empty() {
            changes.push(Change::new(
                Some(Class::Coverage),
                format!(
                    "more panics discharged by {verifier}, of kinds not charged here at base, so \
                     never ruled out: {}",
                    code_list(new)
                ),
            ));
        }
    } else if !added.is_empty() {
        if !ruled_out.is_empty() {
            changes.push(Change::affecting(
                Class::Voided,
                format!(
                    "more panics discharged by {verifier}, under its `requires`: {}; {}",
                    code_list(ruled_out),
                    callers_charged(Some(ruled_out))
                ),
                Affects::Callers,
            ));
        }
        if !new.is_empty() {
            changes.push(Change::affecting(
                Class::Coverage,
                format!(
                    "more panics discharged by {verifier}, under its `requires`, of kinds not \
                     charged here at base, so never ruled out: {}; {}",
                    code_list(new),
                    callers_charged(Some(new))
                ),
                Affects::Callers,
            ));
        }
    }
    let gone = was.without(is);
    let checked = charged(Side::Head, gone);
    let dropped = gone.without(checked);
    if !checked.is_empty() {
        changes.push(Change::new(
            Some(Class::Strengthened),
            format!(
                "panics no longer discharged by {verifier}: {}: proven by {verifier} -> checked",
                code_list(checked)
            ),
        ));
    }
    if !dropped.is_empty() {
        changes.push(Change::new(
            None,
            format!(
                "panics no longer discharged by {verifier}, of kinds no longer charged here: {}",
                code_list(dropped)
            ),
        ));
    }
    changes
}

/// Who answers for the panics of a function proven only under its
/// `requires`: callers with no proof of their own, all of them for a panic
/// that is always charged, and otherwise those whose module's
/// `implicit_panics` selects one of the kinds (#120).
fn callers_charged(kinds: Option<Panics>) -> String {
    let charged = "callers without a proof of their own are charged `may_panic` for calling it";
    match kinds {
        Some(kinds) if !kinds.always() => format!(
            "{charged} where `implicit_panics` selects {} for their module",
            join_or(kinds)
        ),
        _ => charged.to_owned(),
    }
}

/// The names of `kinds`, in code quotes: "`bounds` or `overflow`".
fn join_or(kinds: Panics) -> String {
    let names: Vec<String> = kinds.names().map(|name| format!("`{name}`")).collect();
    match names.split_last() {
        Some((last, rest)) if !rest.is_empty() => format!("{} or {last}", rest.join(", ")),
        _ => names.concat(),
    }
}

/// The names of `kinds`, in code quotes, `, `-separated.
fn code_list(kinds: Panics) -> String {
    let names: Vec<String> = kinds.names().map(|name| format!("`{name}`")).collect();
    names.join(", ")
}

/// What `implicit_panics` selects on both sides, to tell which kinds of
/// panic were charged for a line (#120).
struct Selected {
    base: Scoped,
    head: Scoped,
}

impl Selected {
    /// Those of `kinds` charged for the function `path` of crate `krate` on
    /// `side`: the ones always charged, and those its module's value there
    /// selects. The module is read from the path ([`line_module`]).
    ///
    /// A kind its module selects on neither side was charged through a
    /// helper in another module, which the mark doesn't name (or the module
    /// was misread), so it counts if any entry of the side's setting
    /// selects it.
    fn charged(&self, side: Side, krate: &str, path: &str, kinds: Panics) -> Panics {
        let module = line_module(krate, path);
        let (this, other) = match side {
            Side::Base => (&self.base, &self.head),
            Side::Head => (&self.head, &self.base),
        };
        let selects = |scoped: &Scoped| Panics::charged_under(&scoped.for_module(&module).1);
        let elsewhere = Panics::charged_under(&this.union()).without(selects(other));
        kinds.and(selects(this) | elsewhere)
    }
}

/// Where a line's claims come from.
enum Source {
    /// The function's own `#[warrant]`.
    Own,
    /// The default for a module.
    Default(String),
    /// A claims-table entry.
    Table,
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A snapshot file of format `version` for `crate.kind`, with `body`
    /// after the header.
    fn file_v(version: u32, name: &str, body: &str) -> String {
        let (crate_name, kind) = name.split_once('.').unwrap();
        format!(
            "# warrant claims v{version}: crate `{crate_name}` ({kind}). Written by \
             warrant-lint; do not edit.\n{body}"
        )
    }

    /// A current-format file named after `crate.kind`, with `body`.
    fn file(name: &str, body: &str) -> (String, String) {
        (
            format!("{name}.claims"),
            file_v(crate::SNAPSHOT_VERSION, name, body),
        )
    }

    fn report(base: &[(String, String)], head: &[(String, String)]) -> Report {
        diff(base.to_vec(), head.to_vec()).unwrap()
    }

    /// The report for one crate, `store (lib)`, between two bodies.
    fn store(base: &str, head: &str) -> String {
        report(&[file("store.lib", base)], &[file("store.lib", head)]).to_string()
    }

    #[test]
    fn nothing_changed() {
        let body = "a = pure\nb = effects(fs)\n";
        let report = report(&[file("store.lib", body)], &[file("store.lib", body)]);
        assert!(report.is_empty());
        assert!(!report.is_voided());
        assert_eq!(report.to_string(), "no claims changed\n");
        let empty = diff(Vec::new(), Vec::new()).unwrap();
        assert_eq!(empty.to_string(), "no claims changed\n");
    }

    /// The four classes, in their order, each line sorted by path within
    /// its class, with one indented line per change.
    #[test]
    fn each_class_in_order() {
        let base = "\
cart::Cart::add = pure
db::export_prices = idempotent, effects(fs)
db::set_price = idempotent, effects(db_write)
orders::place_order = effects(db_read, db_write)
pricing::quote = effects(db_read)
";
        let head = "\
cart::Cart::add = pure
cart::Cart::clear = pure
db::export_prices = assert(idempotent), effects(fs)
db::set_price = assert(idempotent), effects(db_write)
orders::place_order = effects(db_write)
pricing::quote = effects(db_read, network)
";
        let report = report(&[file("store.lib", base)], &[file("store.lib", head)]);
        assert_eq!(
            report.to_string(),
            "\
store (lib)
  voided:
    pricing::quote = effects(db_read) -> effects(db_read, network)
      effect added: network
  warrant weakened:
    db::export_prices = idempotent, effects(fs) -> assert(idempotent), effects(fs)
      idempotent: checked -> asserted
    db::set_price = idempotent, effects(db_write) -> assert(idempotent), effects(db_write)
      idempotent: checked -> asserted
  strengthened:
    orders::place_order = effects(db_read, db_write) -> effects(db_write)
      effect removed: db_read
  coverage:
    added: cart::Cart::clear = pure
"
        );
        assert!(report.is_voided());
        assert_eq!(report.count(Class::Voided), 1);
        assert_eq!(report.count(Class::Weakened), 2);
        assert_eq!(report.count(Class::Strengthened), 1);
        assert_eq!(report.count(Class::Coverage), 1);
    }

    /// A wire file for `codec (lib)` with `blocks` after its header.
    fn wire(blocks: &str) -> (String, String) {
        (
            "codec.lib.wire".to_owned(),
            format!(
                "# warrant wire v1: crate `codec` (lib). Written by cargo-warrant; do not \
                 edit.\n{blocks}"
            ),
        )
    }

    /// Golden bytes (M4c): a kept change is coverage when the group's
    /// golden files, named at both sides, are byte-identical; weakened
    /// when one changed, when the golden line is new in the same diff, and
    /// when there is none. Golden lines added, removed and changed are
    /// classed on their own.
    #[test]
    fn golden_bytes_for_kept_blocks() {
        let (a, b) = ("aaaaaaaaaaaaaaaa", "bbbbbbbbbbbbbbbb");
        let block = |constant: &str, fp: &str, kept: bool| {
            format!(
                "version codec::{constant} = 7, fp {fp}\n  roots: codec::encode\n  \
                 fn codec::encode 1111111111111111\n{}\n",
                if kept {
                    "  # kept from fp aaaaaaaaaaaaaaaa\n"
                } else {
                    ""
                }
            )
        };
        let line = |constant: &str, path: &str, values: &str| {
            format!("golden codec::{constant} `{path}`: {values}, by `frames::g`\n")
        };
        let blocks = |fp: &str, kept: bool| {
            ["CHANGED", "COVERED", "FRESH", "NEW", "NONE", "UNCOMMITTED"]
                .map(|constant| block(constant, fp, kept))
                .concat()
        };
        // A group whose decoder no golden call covers: a change to it is
        // not covered.
        let decoder = |fp: &str, digest: &str, kept: bool| {
            format!(
                "version codec::DECODER = 7, fp {fp}\n  roots: codec::decode, codec::encode\n  \
                 fn codec::decode {digest}\n  fn codec::encode 1111111111111111\n{}\n",
                if kept {
                    "  # kept from fp aaaaaaaaaaaaaaaa\n"
                } else {
                    ""
                }
            )
        };
        let outside = "outside golden codec::DECODER: fn codec::decode\n";
        // `NEW`'s line and file are both new, and `UNCOMMITTED`'s file
        // is (#116): first recorded, not "golden bytes changed".
        let base = wire(&format!(
            "{}{}{}{}{}{}{}{}{}{}{}",
            blocks(a, false),
            decoder(a, "2222222222222222", false),
            line("DECODER", "d.hex", "1 value"),
            outside,
            line("CHANGED", "c.hex", "2 values"),
            line("COVERED", "a.hex", "3 values"),
            line("COVERED", "b.hex", "1 value"),
            line("GONE", "g.hex", "1 value"),
            line("LESS", "l.hex", "3 values"),
            line("MORE", "m.hex", "3 values"),
            line("UNCOMMITTED", "u.hex", "no file"),
        ));
        let head = wire(&format!(
            "{}{}{}{}{}{}{}{}{}{}{}{}",
            blocks(b, true),
            decoder(b, "3333333333333333", true),
            line("DECODER", "d.hex", "1 value"),
            outside,
            line("CHANGED", "c.hex", "2 values"),
            line("COVERED", "a.hex", "3 values"),
            line("COVERED", "b.hex", "1 value"),
            line("FRESH", "f.hex", "1 value"),
            line("LESS", "l.hex", "2 values"),
            line("MORE", "m.hex", "no file"),
            line("NEW", "n.hex", "1 value"),
            line("UNCOMMITTED", "u.hex", "1 value"),
        ));
        let bytes = |text: &str| Some(Some(text.as_bytes().to_vec()));
        let mut golden = GoldenBytes::default();
        for (path, base, head) in [
            ("a.hex", "a", "a"),
            ("b.hex", "b", "b"),
            ("c.hex", "c", "c changed"),
            ("d.hex", "d", "d"),
            ("f.hex", "f", "f"),
        ] {
            golden.base.insert(path.to_owned(), bytes(base).unwrap());
            golden.head.insert(path.to_owned(), bytes(head).unwrap());
        }
        for path in ["n.hex", "u.hex"] {
            golden.base.insert(path.to_owned(), None);
            golden.head.insert(path.to_owned(), bytes(path).unwrap());
        }
        assert_eq!(
            golden_paths(std::slice::from_ref(&head)),
            [
                "a.hex", "b.hex", "c.hex", "d.hex", "f.hex", "l.hex", "m.hex", "n.hex", "u.hex"
            ]
            .map(str::to_owned)
            .into_iter()
            .collect()
        );
        let golden_report = diff_with_golden(
            [base.clone()],
            [head.clone()],
            &Settings::default(),
            &Settings::default(),
            &Builtin::default(),
            &golden,
        )
        .unwrap();
        assert_eq!(
            golden_report.to_string(),
            "\
wire codec.lib.wire
  warrant weakened:
    version codec::CHANGED = 7, fp aaaaaaaaaaaaaaaa -> bbbbbbbbbbbbbbbb
      fingerprint changed under version 7, kept: a person says the bytes did not change, and golden bytes changed: `c.hex`
    version codec::DECODER = 7, fp aaaaaaaaaaaaaaaa -> bbbbbbbbbbbbbbbb
      fingerprint changed under version 7, kept: a person says the bytes did not change, and golden bytes do not cover: fn codec::decode
      changed: fn codec::decode
    version codec::FRESH = 7, fp aaaaaaaaaaaaaaaa -> bbbbbbbbbbbbbbbb
      fingerprint changed under version 7, kept: a person says the bytes did not change; its golden bytes were first recorded in this change, so they say nothing of the bytes before it
    version codec::NEW = 7, fp aaaaaaaaaaaaaaaa -> bbbbbbbbbbbbbbbb
      fingerprint changed under version 7, kept: a person says the bytes did not change; its golden bytes were first recorded in this change, so they say nothing of the bytes before it
    version codec::NONE = 7, fp aaaaaaaaaaaaaaaa -> bbbbbbbbbbbbbbbb
      fingerprint changed under version 7, kept: a person says the bytes did not change
    version codec::UNCOMMITTED = 7, fp aaaaaaaaaaaaaaaa -> bbbbbbbbbbbbbbbb
      fingerprint changed under version 7, kept: a person says the bytes did not change; its golden bytes were first recorded in this change, so they say nothing of the bytes before it
    removed: golden codec::GONE `g.hex`: 1 value, by `frames::g`
      no test checks these golden bytes against the group any more
    golden codec::LESS `l.hex`: 3 values, by `frames::g` -> 2 values, by `frames::g`
      fewer golden values: 3 -> 2
    golden codec::MORE `m.hex`: 3 values, by `frames::g` -> no file, by `frames::g`
      the golden file holds no values a test checks now (no file)
  strengthened:
    golden codec::UNCOMMITTED `u.hex`: no file, by `frames::g` -> 1 value, by `frames::g`
      the golden file holds values a test checks now
  coverage:
    version codec::COVERED = 7, fp aaaaaaaaaaaaaaaa -> bbbbbbbbbbbbbbbb
      fingerprint changed under version 7, kept; golden bytes unchanged: `a.hex`, `b.hex`
    added: golden codec::FRESH `f.hex`: 1 value, by `frames::g`
      golden bytes recorded for the group, 1 value, by `frames::g`
    added: golden codec::NEW `n.hex`: 1 value, by `frames::g`
      golden bytes recorded for the group, 1 value, by `frames::g`
"
        );
        // Without the golden files' bytes, no kept change is covered.
        let report = report(&[base], &[head]);
        assert_eq!(report.count(Class::Weakened), 10);
    }

    /// Each class of a wire block's change (M4a), under the file's heading
    /// after the crate files.
    #[test]
    fn wire_blocks() {
        let block = |constant: &str, version: u32, fp: &str, extra: &str| {
            format!(
                "version codec::{constant} = {version}, fp {fp}\n  roots: codec::encode\n  \
                 fn codec::encode 1111111111111111\n{extra}"
            )
        };
        let (a, b) = ("aaaaaaaaaaaaaaaa", "bbbbbbbbbbbbbbbb");
        let base = wire(&format!(
            "{}\n{}\n{}\n{}\n{}\n{}",
            block("BUMPED", 7, a, ""),
            block("KEPT", 7, a, ""),
            block("LOWERED", 7, a, ""),
            block("NEEDLESS", 7, a, ""),
            block("REMOVED", 1, a, ""),
            block(
                "VOIDED",
                7,
                a,
                "  open codec::Sink::write: dynamic dispatch\n"
            ),
        ));
        let head = wire(&format!(
            "{}\n{}\n{}\n{}\n{}\n{}",
            block("ADDED", 1, a, ""),
            block(
                "BUMPED",
                8,
                b,
                "  fn codec::put 2222222222222222\n  open codec::Sink::write: dynamic dispatch\n"
            ),
            block("KEPT", 7, b, "  # kept from fp aaaaaaaaaaaaaaaa\n"),
            block("LOWERED", 6, a, ""),
            block("NEEDLESS", 8, a, ""),
            block("VOIDED", 7, b, "  end core::<u32>::to_le_bytes\n"),
        ));
        let report = report(std::slice::from_ref(&base), &[head]);
        assert_eq!(
            report.to_string(),
            "\
wire codec.lib.wire
  voided:
    version codec::LOWERED = 7 -> 6, fp aaaaaaaaaaaaaaaa
      version 7 -> 6: lowered, so a number old peers or old files may hold is reused
    version codec::VOIDED = 7, fp aaaaaaaaaaaaaaaa -> bbbbbbbbbbbbbbbb
      fingerprint changed without a version bump (still 7)
      end added: core::<u32>::to_le_bytes
      open end removed: codec::Sink::write: dynamic dispatch
  warrant weakened:
    version codec::BUMPED = 7 -> 8, fp aaaaaaaaaaaaaaaa -> bbbbbbbbbbbbbbbb
      version 7 -> 8
      added: fn codec::put
      open end added: codec::Sink::write: dynamic dispatch
    version codec::KEPT = 7, fp aaaaaaaaaaaaaaaa -> bbbbbbbbbbbbbbbb
      fingerprint changed under version 7, kept: a person says the bytes did not change
    removed: version codec::REMOVED = 1, fp aaaaaaaaaaaaaaaa
      a version group removed: the code may still be there, with nothing guarding its encoding
  coverage:
    added: version codec::ADDED = 1, fp aaaaaaaaaaaaaaaa
      a version group added: 1 roots, 1 members
    version codec::NEEDLESS = 7 -> 8, fp aaaaaaaaaaaaaaaa
      version 7 -> 8 with no change the fingerprint sees: the change may be in what it can't see (open ends, std), or the bump is not needed
"
        );
        assert!(report.is_voided());
        assert_eq!(report.count(Class::Weakened), 3);
        // The same file on both sides: nothing changed. A file that does
        // not read stops the diff.
        assert!(diff(vec![base.clone()], vec![base]).unwrap().is_empty());
        let error = diff(Vec::new(), vec![wire("version x\n")]).unwrap_err();
        assert!(
            error
                .to_string()
                .starts_with("codec.lib.wire: line 2: a block starts with")
        );
        // Markdown names each block.
        let markdown = report_of_markdown();
        assert!(
            markdown.contains(
                "version `codec::V`: `7, fp aaaaaaaaaaaaaaaa` → `8, fp aaaaaaaaaaaaaaaa`"
            ),
            "{markdown}"
        );
    }

    /// A block's `kept from` mark beside a version raised, which changes no
    /// class, and one gone, or new, with nothing raised (#123).
    #[test]
    fn wire_marks() {
        let block = |constant: &str, version: &str, fp: &str, mark: &str| {
            format!(
                "version codec::{constant} = {version}, fp {fp}\n  roots: codec::encode\n  \
                 fn codec::encode 1111111111111111\n{mark}"
            )
        };
        let (a, b) = ("aaaaaaaaaaaaaaaa", "bbbbbbbbbbbbbbbb");
        let from_a = "  # kept from fp aaaaaaaaaaaaaaaa\n";
        let from_c = "  # kept from fp cccccccccccccccc\n";
        let base = wire(
            &[
                block("ERASED", "2", b, from_a),
                block("MARKED", "2", a, ""),
                block("NAMED", "2 (also codec::R = 7)", b, from_a),
                block("RAISED", "1", a, from_a),
                block("REWRITTEN", "2", b, from_a),
            ]
            .join("\n"),
        );
        let head = wire(
            &[
                block("ERASED", "2", b, ""),
                block("MARKED", "2", a, from_c),
                block("NAMED", "2 (also codec::R = 8)", b, ""),
                block("RAISED", "2", b, from_c),
                block("REWRITTEN", "2", a, ""),
            ]
            .join("\n"),
        );
        assert_eq!(
            report(&[base], &[head]).to_string(),
            "\
wire codec.lib.wire
  voided:
    version codec::ERASED = 2, fp bbbbbbbbbbbbbbbb
      its mark `kept from fp aaaaaaaaaaaaaaaa` removed without a version bump (still 2)
    version codec::REWRITTEN = 2, fp bbbbbbbbbbbbbbbb -> aaaaaaaaaaaaaaaa
      fingerprint changed without a version bump (still 2)
  warrant weakened:
    version codec::MARKED = 2, fp aaaaaaaaaaaaaaaa
      marked kept from fp cccccccccccccccc, which the base does not say
  coverage:
    version codec::NAMED = 2 (also codec::R = 7 -> 8), fp bbbbbbbbbbbbbbbb
      also codec::R 7 -> 8 with no change the fingerprint sees: the change may be in what it can't see (open ends, std), or the bump is not needed
    version codec::RAISED = 1 -> 2, fp aaaaaaaaaaaaaaaa -> bbbbbbbbbbbbbbbb
      version 1 -> 2
      marked kept from fp cccccccccccccccc: the fingerprint changed again after the version was raised, and a person says the bytes did not
"
        );
    }

    /// Open ends are compared by name and reason (#114): a file written
    /// before the `, in ...` note (#108) and rewritten after it, with no
    /// change to the code, is not weakened; a note that names another
    /// member is a line of its own, of no class; an open end really added
    /// or removed is classed as before.
    #[test]
    fn open_end_notes() {
        let why = "dynamic dispatch, or a generic parameter whose type is not known";
        let block = |constant: &str, fp: &str, open: &[String]| {
            let open: String = open.iter().map(|line| format!("  open {line}\n")).collect();
            format!(
                "version codec::{constant} = 1, fp {fp}\n  roots: codec::encode\n  \
                 fn codec::encode 1111111111111111\n{open}"
            )
        };
        let read = format!("alloc::io::read::Read::read_exact: {why}");
        let write = format!("core::io::write::Write::write_all: {why}");
        let value = "fn(u8) -> u8: a call through a function value".to_owned();
        let (a, b) = ("aaaaaaaaaaaaaaaa", "bbbbbbbbbbbbbbbb");
        let base = wire(&format!(
            "{}\n{}\n{}",
            block("FORMAT", a, std::slice::from_ref(&read)),
            block(
                "MOVED",
                a,
                &[format!("{read}, in codec::read_u32"), value.clone()]
            ),
            block("OPENED", a, std::slice::from_ref(&read)),
        ));
        let head = wire(&format!(
            "{}\n{}\n{}",
            block("FORMAT", a, &[format!("{read}, in codec::read_u32")]),
            block(
                "MOVED",
                a,
                &[
                    format!("{read}, in codec::read_word"),
                    format!("{value}, in codec::encode")
                ]
            ),
            block(
                "OPENED",
                b,
                &[read.clone(), format!("{write}, in codec::encode")]
            ),
        ));
        let notes = report(std::slice::from_ref(&base), &[head]);
        assert_eq!(
            notes.to_string(),
            format!(
                "\
wire codec.lib.wire
  voided:
    version codec::OPENED = 1, fp aaaaaaaaaaaaaaaa -> bbbbbbbbbbbbbbbb
      fingerprint changed without a version bump (still 1)
      open end added: {write}, in codec::encode
  coverage:
    version codec::FORMAT = 1, fp aaaaaaaaaaaaaaaa
      the block changed
      open end {read}, now in codec::read_u32
    version codec::MOVED = 1, fp aaaaaaaaaaaaaaaa
      the block changed
      open end {read}, now in codec::read_word (was in codec::read_u32)
      open end {value}, now in codec::encode
"
            )
        );
        assert_eq!(notes.count(Class::Weakened), 0);
        // The other way, a note dropped.
        let dropped = report(
            &[wire(&block(
                "FORMAT",
                a,
                &[format!("{read}, in codec::read_u32")],
            ))],
            &[wire(&block("FORMAT", a, std::slice::from_ref(&read)))],
        );
        assert!(
            dropped.to_string().ends_with(&format!(
                "      open end {read}, now in no member it names (was in codec::read_u32)\n"
            )),
            "{dropped}"
        );
    }

    /// Each class of a change to a group's further version constants
    /// (#106).
    #[test]
    fn further_version_constants() {
        let block = |constant: &str, also: &str, fp: &str| {
            format!(
                "version codec::{constant} = 1{also}, fp {fp}\n  roots: codec::encode\n  \
                 fn codec::encode 1111111111111111\n"
            )
        };
        let (a, b) = ("aaaaaaaaaaaaaaaa", "bbbbbbbbbbbbbbbb");
        let base = wire(
            &[
                block("ADDED", "", a),
                block("NAMED", "", a),
                block("LOWERED", " (also codec::R = 7)", a),
                block("RAISED", " (also codec::R = 7)", a),
                block("REMOVED", " (also codec::R = 7)", a),
                block("STILL", " (also codec::R = 7)", a),
            ]
            .join("\n"),
        );
        let head = wire(
            &[
                block("ADDED", " (also codec::R = 7)", b),
                block("NAMED", " (also codec::R = 7)", a),
                block("LOWERED", " (also codec::R = 6)", a),
                block("RAISED", " (also codec::R = 8)", b),
                block("REMOVED", "", a),
                block("STILL", " (also codec::R = 7)", b),
            ]
            .join("\n"),
        );
        let report = report(std::slice::from_ref(&base), &[head]);
        assert_eq!(
            report.to_string(),
            "\
wire codec.lib.wire
  voided:
    version codec::LOWERED = 1 (also codec::R = 7 -> 6), fp aaaaaaaaaaaaaaaa
      also codec::R 7 -> 6: lowered, so a number old peers or old files may hold is reused
    version codec::STILL = 1 (also codec::R = 7), fp aaaaaaaaaaaaaaaa -> bbbbbbbbbbbbbbbb
      fingerprint changed without a version bump (still 1)
  warrant weakened:
    version codec::ADDED = 1 (also codec::R = 7 (added)), fp aaaaaaaaaaaaaaaa -> bbbbbbbbbbbbbbbb
      also codec::R = 7 added, with no version raised: the fingerprint changed, and it passes as a bump only because the group names a further version constant now
  coverage:
    version codec::NAMED = 1 (also codec::R = 7 (added)), fp aaaaaaaaaaaaaaaa
      also codec::R = 7 added: it versions the group now
    version codec::RAISED = 1 (also codec::R = 7 -> 8), fp aaaaaaaaaaaaaaaa -> bbbbbbbbbbbbbbbb
      also codec::R 7 -> 8
    version codec::REMOVED = 1 (also codec::R = 7 (removed)), fp aaaaaaaaaaaaaaaa
      also codec::R = 7 removed: it no longer versions the group
"
        );
        // Markdown names the further constants too.
        let markdown = diff(
            vec![wire(&block("V", " (also codec::R = 7)", a))],
            vec![wire(&block("V", " (also codec::R = 8)", a))],
        )
        .unwrap()
        .markdown(Class::Voided);
        assert!(
            markdown.contains(
                "version `codec::V`: `1 (also codec::R = 7), fp aaaaaaaaaaaaaaaa` → `1 (also \
                 codec::R = 8), fp aaaaaaaaaaaaaaaa`"
            ),
            "{markdown}"
        );
    }

    /// Each class of an evidence line's change (M4b).
    #[test]
    fn evidence_lines() {
        let base = wire(
            "roundtrip codec::a -> codec::b: tested by `codec::tests::t`\n\
             roundtrip codec::c -> codec::d: not tested\n\
             roundtrip codec::e -> codec::f: tested by `codec::tests::t`\n\
             canonical codec::g -> codec::h: not tested\n\
             roundtrip codec::i -> codec::j: not tested\n",
        );
        let head = wire(
            "roundtrip codec::a -> codec::b: not tested\n\
             roundtrip codec::c -> codec::d: tested by `frames::f`\n\
             roundtrip codec::e -> codec::f: tested by `frames::f`\n\
             canonical codec::g -> codec::h: not tested\n\
             canonical codec::k -> codec::l: tested by `frames::f`\n",
        );
        let report = report(std::slice::from_ref(&base), &[head]);
        assert_eq!(
            report.to_string(),
            "\
wire codec.lib.wire
  warrant weakened:
    roundtrip codec::a -> codec::b: tested by `codec::tests::t` -> not tested
      no test runs Warrant's check over both functions any more
    removed: roundtrip codec::i -> codec::j: not tested
      a codec claim withdrawn: the code may still be there, with nothing saying what it keeps
  strengthened:
    roundtrip codec::c -> codec::d: not tested -> tested by `frames::f`
      a test now runs Warrant's check over both functions
  coverage:
    added: canonical codec::k -> codec::l: tested by `frames::f`
      a codec claim made, tested by `frames::f`
    roundtrip codec::e -> codec::f: tested by `codec::tests::t` -> tested by `frames::f`
      other tests run the check
"
        );
        assert!(!report.is_voided());
    }

    fn report_of_markdown() -> String {
        let (a, b) = (
            "version codec::V = 7, fp aaaaaaaaaaaaaaaa\n  roots: codec::e\n",
            "version codec::V = 8, fp aaaaaaaaaaaaaaaa\n  roots: codec::e\n",
        );
        diff(vec![wire(a)], vec![wire(b)])
            .unwrap()
            .markdown(Class::Voided)
    }

    /// A proofs file for `fx (lib)`, with `settings` and `entries`.
    fn proofs(commit: char, settings: &str, entries: &str) -> (String, String) {
        (
            "fx.lib.proofs".to_owned(),
            format!(
                "# warrant proofs v2: crate `fx` (lib). Written by cargo warrant prove; do not \
                 edit.\n# verifier: flux {}\n# settings:{settings}\n# pointer widths: 64\n\
                 {entries}",
                commit.to_string().repeat(40)
            ),
        )
    }

    /// A `by(flux)` mark appearing weakens a line's warrant; one with
    /// `requires` voids it for callers; one gone strengthens it (M3c).
    #[test]
    fn proof_marks() {
        let base = "\
lerp = deterministic, pure
mul = deterministic, pure  # by(flux[may_panic])
offset = deterministic, pure  # by(flux[may_panic], requires)
scale = deterministic, pure  # by(flux[may_panic])
square = deterministic, pure  # by(flux[may_panic], requires)
wrap = deterministic, pure
";
        let head = "\
lerp = deterministic, pure  # by(flux[may_panic])
mul = deterministic, pure
offset = deterministic, pure
scale = deterministic, pure  # by(flux[may_panic], requires)
square = deterministic, pure  # by(flux[may_panic])
wrap = deterministic, pure  # by(flux[may_panic], requires)
";
        let report = report(&[file("fx.lib", base)], &[file("fx.lib", head)]);
        assert_eq!(
            report.to_string(),
            "\
fx (lib)
  voided:
    scale = deterministic, pure  # by(flux[may_panic]) -> by(flux[may_panic], requires)
      the proof by flux now holds only under its `requires`: callers without a proof of their own are charged `may_panic` for calling it
    wrap = deterministic, pure  # (none) -> by(flux[may_panic], requires)
      panics discharged by flux, under its `requires`: callers without a proof of their own are charged `may_panic` for calling it
  warrant weakened:
    lerp = deterministic, pure  # (none) -> by(flux[may_panic])
      panics discharged by flux: may_panic: checked -> proven by flux
  strengthened:
    mul = deterministic, pure  # by(flux[may_panic]) -> (none)
      panics no longer discharged by flux: may_panic: proven by flux -> checked
    offset = deterministic, pure  # by(flux[may_panic], requires) -> (none)
      panics no longer discharged by flux, under its `requires`: may_panic: conditional -> checked, and callers are no longer charged for calling it
    square = deterministic, pure  # by(flux[may_panic], requires) -> by(flux[may_panic])
      the proof by flux no longer needs its `requires`
"
        );
    }

    /// A proofs file whose settings weaken voids every line its proofs
    /// mark; another verifier commit is a note (M3c).
    #[test]
    fn proof_settings_weakened() {
        let body = "\
lerp = deterministic, pure  # by(flux[may_panic])
plain = pure
square = deterministic, pure  # by(flux[may_panic], requires)
";
        let entries = "lerp = verified  # fp 0000000000000001\n\
                       square = verified, requires  # fp 0000000000000002\n";
        let base = [
            file("fx.lib", body),
            proofs('a', " check-overflow=strict", entries),
        ];
        // Stronger, and another commit: nothing changed but the commit,
        // which no line shows.
        let head = [
            file("fx.lib", body),
            proofs('b', " check-overflow=strict", entries),
        ];
        assert!(report(&base, &head).is_empty());
        let head = [
            file(
                "fx.lib",
                "lerp = deterministic, pure  # by(flux[may_panic])\nplain = pure\n",
            ),
            proofs('b', " check-overflow=lazy", entries),
        ];
        let report = report(&base, &head);
        assert_eq!(
            report.to_string(),
            "\
fx (lib)
  note: the proofs are by flux bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb at head, aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa at base; `cargo warrant prove --check` reruns them
  voided:
    lerp = deterministic, pure  # by(flux[may_panic])
      flux's settings weakened: setting check-overflow=strict -> check-overflow=lazy
  coverage:
    removed: square = deterministic, pure  # by(flux[may_panic], requires)
"
        );
        assert!(report.is_voided());
        // An unreadable proofs file stops the diff, like a snapshot.
        let bad = [
            file("fx.lib", body),
            ("fx.lib.proofs".to_owned(), "x".to_owned()),
        ];
        let error = diff(base.to_vec(), bad.to_vec()).unwrap_err();
        assert_eq!(error.side, Side::Head);
        assert!(
            error
                .to_string()
                .starts_with("fx.lib.proofs: line 1: not a proofs file's header"),
            "{error}"
        );
    }

    fn implicit(value: Option<ImplicitPanics>) -> Settings {
        Settings {
            implicit_panics: value,
            ..Settings::default()
        }
    }

    /// [`diff_with_settings`] with no built-in table.
    fn with_settings(
        base: &[(String, String)],
        head: &[(String, String)],
        base_settings: Settings,
        head_settings: Settings,
    ) -> Report {
        diff_with_settings(
            base.to_vec(),
            head.to_vec(),
            &base_settings,
            &head_settings,
            &Builtin::default(),
        )
        .unwrap()
    }

    fn charge() -> Option<ImplicitPanics> {
        Some(ImplicitPanics::charge())
    }

    fn ignore() -> Option<ImplicitPanics> {
        Some(ImplicitPanics::ignore())
    }

    /// Turning `implicit_panics` off voids every line without `may_panic`
    /// (`table` lines aside), reported once, before the files, with the
    /// lines at base counted by file; turning it on strengthens them,
    /// counted at head. No line changed, so no file is listed.
    #[test]
    fn implicit_panics_setting() {
        let store = "\
a = pure
b = effects(fs)
c = deterministic, effects(may_panic)
d = idempotent, effects(db_write)
legacy::e = pure  # table
";
        let files = [
            file("app.bin", "main = effects(console)\n"),
            file("store.lib", store),
        ];
        let run = |base, head| with_settings(&files, &files, implicit(base), implicit(head));
        let off = run(charge(), None);
        assert_eq!(
            off.to_string(),
            "\
dylint.toml
  voided:
    [warrant_lint] implicit_panics = \"charge\" -> unset (\"ignore\")  (4 functions)
      implicit panics no longer charged: `calls`, `bounds`, `division`; a line without \
`may_panic` no longer rules out the panics of std functions that overflow, divide by zero or \
index out of range; indexing an array or slice out of bounds; or integer division or remainder \
by zero and `MIN / -1`
      lines without `may_panic`: app (bin) 1, store (lib) 3
"
        );
        assert!(off.is_voided());
        assert_eq!(off.count(Class::Voided), 1);
        assert_eq!(
            run(charge(), ignore()).to_string().lines().nth(2),
            Some("    [warrant_lint] implicit_panics = \"charge\" -> \"ignore\"  (4 functions)")
        );

        let on = run(ignore(), charge());
        assert_eq!(
            on.to_string(),
            "\
dylint.toml
  strengthened:
    [warrant_lint] implicit_panics = \"ignore\" -> \"charge\"  (4 functions)
      implicit panics now charged: `calls`, `bounds`, `division`; a line without `may_panic` \
now rules out the panics of std functions that overflow, divide by zero or index out of range; \
indexing an array or slice out of bounds; or integer division or remainder by zero and \
`MIN / -1`
      lines without `may_panic`: app (bin) 1, store (lib) 3
"
        );
        assert!(!on.is_voided());
        assert_eq!(on.count(Class::Strengthened), 1);

        // What is charged is unchanged: nothing to report, however it is
        // written.
        let empty = Some(ImplicitPanics::list(&[]));
        let charge_list = Some(ImplicitPanics::list(&[
            PanicKind::Division,
            PanicKind::Bounds,
            PanicKind::Calls,
        ]));
        for (base, head) in [
            (None, ignore()),
            (ignore(), None),
            (charge(), charge()),
            (None, None),
            (empty.clone(), None),
            (ignore(), empty),
            (charge(), charge_list.clone()),
            (charge_list, charge()),
        ] {
            let report = run(base.clone(), head.clone());
            assert!(report.is_empty(), "{base:?} -> {head:?}");
            assert_eq!(report.to_string(), "no claims changed\n");
        }
        assert_eq!(
            diff(files.to_vec(), files.to_vec()).unwrap(),
            run(None, None)
        );
    }

    fn widths(list: &[u32]) -> Settings {
        Settings {
            pointer_widths: Some(PointerWidths::list(list)),
            ..Settings::default()
        }
    }

    /// `pointer_widths` (#72): a width dropped voids every line that
    /// checks `deterministic` (`table` lines and `assert(deterministic)`
    /// aside), counted at base; a width added strengthens them, counted at
    /// head. One width listed, or none, covers no other width, so going
    /// between them is no change, and neither is the order of the list.
    #[test]
    fn pointer_widths_setting() {
        let store = "\
a = pure, deterministic
b = deterministic, effects(may_panic)
c = pure, assert(deterministic)
d = pure
legacy::e = deterministic  # table
";
        let files = [
            file("app.bin", "main = deterministic\n"),
            file("store.lib", store),
        ];
        let run = |base, head| with_settings(&files, &files, base, head);
        let unset = Settings::default;

        let off = run(widths(&[32, 64]), unset());
        assert_eq!(
            off.to_string(),
            "\
dylint.toml
  voided:
    [warrant_lint] pointer_widths = [32, 64] -> unset (the checked target's width)  (3 \
functions)
      pointer widths no longer covered: 32- and 64-bit; a line that claims `deterministic` now \
covers machines of the checked target's width only, and no `as` cast is checked for a result \
that differs by width
      lines that claim `deterministic`: app (bin) 1, store (lib) 2
"
        );
        assert!(off.is_voided());
        let narrowed = run(widths(&[16, 32, 64]), widths(&[64, 16]));
        assert_eq!(
            narrowed.to_string().lines().nth(2),
            Some("    [warrant_lint] pointer_widths = [16, 32, 64] -> [64, 16]  (3 functions)")
        );
        assert_eq!(
            narrowed.to_string().lines().nth(3),
            Some(
                "      pointer widths no longer covered: 32-bit; a line that claims \
                 `deterministic` now covers 16- and 64-bit targets only"
            )
        );
        assert!(run(widths(&[32, 64]), widths(&[64])).is_voided());

        let on = run(widths(&[64]), widths(&[32, 64]));
        assert_eq!(
            on.to_string(),
            "\
dylint.toml
  strengthened:
    [warrant_lint] pointer_widths = [64] -> [32, 64]  (3 functions)
      pointer widths now covered: 32-bit; a line that claims `deterministic` now rules out an \
`as` cast whose result differs between 32- and 64-bit targets
      lines that claim `deterministic`: app (bin) 1, store (lib) 2
"
        );
        assert!(!on.is_voided());
        assert_eq!(on.count(Class::Strengthened), 1);
        assert_eq!(
            run(unset(), widths(&[32, 64])).to_string().lines().nth(2),
            Some(
                "    [warrant_lint] pointer_widths = unset (the checked target's width) -> [32, \
                 64]  (3 functions)"
            )
        );

        // One dropped and one added: voided, saying both.
        let swapped = run(widths(&[32, 64]), widths(&[16, 64]));
        assert!(swapped.is_voided());
        assert_eq!(swapped.to_string().lines().count(), 6, "{swapped}");
        assert!(
            swapped
                .to_string()
                .contains("pointer widths now covered: 16-bit; a line"),
            "{swapped}"
        );

        // What `deterministic` covers is unchanged.
        for (base, head) in [
            (unset(), widths(&[64])),
            (widths(&[32]), unset()),
            (widths(&[32]), widths(&[64])),
            (widths(&[32, 64]), widths(&[64, 32])),
            (unset(), unset()),
        ] {
            let report = run(base.clone(), head.clone());
            assert!(report.is_empty(), "{base:?} -> {head:?}");
        }
    }

    /// The markdown names what an unset `pointer_widths` means in words,
    /// and an unset `implicit_panics` by its value.
    #[test]
    fn unset_settings_in_markdown() {
        let files = [file("app.bin", "main = deterministic\n")];
        let report = with_settings(&files, &files, widths(&[32, 64]), Settings::default());
        let markdown = report.markdown(Class::Voided);
        assert!(
            markdown.contains("unset (the checked target’s width)")
                || markdown.contains("unset (the checked target's width)"),
            "{markdown}"
        );
    }

    /// The kinds of panic a proof discharged (#120), against what
    /// `implicit_panics` charged for the line's module at base.
    #[test]
    fn proof_kinds_by_module() {
        use PanicKind::{Bounds, Overflow};
        let table = |ops: &[PanicKind]| {
            let mut settings = implicit(charge());
            settings.implicit_table = true;
            settings
                .implicit_modules
                .insert("fx::ops", ImplicitPanics::list(ops))
                .unwrap();
            settings
        };
        // One line's entry, by its marks at base and at head.
        let run = |was: &str, is: &str, base: &Settings, head: &Settings| {
            let line = |marks: &str| {
                let marks = if marks.is_empty() {
                    String::new()
                } else {
                    format!("  # {marks}")
                };
                [file("fx.lib", &format!("ops::mul = pure{marks}\n"))]
            };
            let report = with_settings(&line(was), &line(is), base.clone(), head.clone());
            let text = report.to_string();
            text.split_once("fx (lib)\n")
                .map_or(String::new(), |(_, entry)| entry.to_owned())
        };
        let (narrow, wide) = (table(&[Bounds]), table(&[Bounds, Overflow]));

        // The kind turned on and the function proven in one change: the
        // line never ruled an overflow out.
        assert_eq!(
            run("", "by(flux[overflow], requires)", &narrow, &wide),
            "  coverage:
    ops::mul = pure  # (none) -> by(flux[overflow], requires)
      panics discharged by flux, under its `requires`, of kinds not charged here at base, so \
never ruled out: `overflow`; callers without a proof of their own are charged `may_panic` for \
calling it where `implicit_panics` selects `overflow` for their module
"
        );
        // Charged at base already, alone or beside a new kind: voided.
        let voided = "      panics discharged by flux, under its `requires`: callers without a \
                      proof of their own are charged `may_panic` for calling it where \
                      `implicit_panics` selects ";
        assert_eq!(
            run("", "by(flux[overflow], requires)", &wide, &wide),
            format!(
                "  voided:\n    ops::mul = pure  # (none) -> by(flux[overflow], requires)\n\
                 {voided}`overflow` for their module\n"
            )
        );
        assert_eq!(
            run("", "by(flux[bounds, overflow], requires)", &narrow, &wide),
            format!(
                "  voided:\n    ops::mul = pure  # (none) -> by(flux[bounds, overflow], \
                 requires)\n{voided}`bounds` or `overflow` for their module\n"
            )
        );
        // An explicit panic is always charged, so it was ruled out whatever
        // the setting, and every caller answers for it.
        assert_eq!(
            run(
                "",
                "by(flux[may_panic, overflow], requires)",
                &narrow,
                &wide
            ),
            "  voided:
    ops::mul = pure  # (none) -> by(flux[may_panic, overflow], requires)
      panics discharged by flux, under its `requires`: callers without a proof of their own are \
charged `may_panic` for calling it
"
        );
        // A kind the module selects on neither side came through a helper in
        // another module: charged if any module's was at base.
        let calls = "by(flux[calls], requires)";
        assert!(run("", calls, &narrow, &wide).starts_with("  voided:"));
        let only = |kinds: &[PanicKind]| {
            let mut settings = table(kinds);
            settings.implicit_panics = ignore();
            settings
        };
        let (none, bounds) = (only(&[]), only(&[Bounds]));
        assert!(run("", calls, &none, &bounds).starts_with("  coverage:"));

        // A kind the proof came to discharge, by the same rule.
        let bounded = "by(flux[bounds], requires)";
        let both = "by(flux[bounds, overflow], requires)";
        assert_eq!(
            run(bounded, both, &narrow, &wide),
            "  coverage:
    ops::mul = pure  # by(flux[bounds], requires) -> by(flux[bounds, overflow], requires)
      more panics discharged by flux, under its `requires`, of kinds not charged here at base, \
so never ruled out: `overflow`; callers without a proof of their own are charged `may_panic` for \
calling it where `implicit_panics` selects `overflow` for their module
"
        );
        assert_eq!(
            run(bounded, both, &wide, &wide),
            "  voided:
    ops::mul = pure  # by(flux[bounds], requires) -> by(flux[bounds, overflow], requires)
      more panics discharged by flux, under its `requires`: `overflow`; callers without a proof \
of their own are charged `may_panic` for calling it where `implicit_panics` selects `overflow` \
for their module
"
        );
        assert_eq!(
            run(both, bounded, &wide, &wide),
            "  strengthened:
    ops::mul = pure  # by(flux[bounds, overflow], requires) -> by(flux[bounds], requires)
      panics no longer discharged by flux: `overflow`: proven by flux -> checked
"
        );
        // Turned off: the setting's own entry says what is lost.
        let off = run(both, bounded, &wide, &narrow);
        assert!(
            off.contains(
                "panics no longer discharged by flux, of kinds no longer charged here: `overflow`"
            ) && !off.contains("strengthened"),
            "{off}"
        );
        // Without a `requires`, the claim comes to rest on the verifier for
        // what the lint checked at base, and gains what was not charged.
        let weakened = "      panics discharged by flux: may_panic: checked -> proven by flux\n";
        assert_eq!(
            run("", "by(flux[overflow])", &wide, &wide),
            format!(
                "  warrant weakened:\n    ops::mul = pure  # (none) -> by(flux[overflow])\n\
                 {weakened}"
            )
        );
        assert_eq!(
            run("", "by(flux[may_panic, overflow])", &narrow, &wide),
            format!(
                "  warrant weakened:\n    ops::mul = pure  # (none) -> by(flux[may_panic, \
                 overflow])\n{weakened}"
            )
        );
        assert_eq!(
            run("", "by(flux[overflow])", &narrow, &wide),
            "  coverage:
    ops::mul = pure  # (none) -> by(flux[overflow])
      panics discharged by flux, of kinds not charged here at base, so never ruled out: `overflow`
"
        );
        let (one, two) = ("by(flux[bounds])", "by(flux[bounds, overflow])");
        assert_eq!(
            run(one, two, &wide, &wide),
            "  warrant weakened:
    ops::mul = pure  # by(flux[bounds]) -> by(flux[bounds, overflow])
      more panics discharged by flux: `overflow`: checked -> proven by flux
"
        );
        assert_eq!(
            run(one, two, &narrow, &wide),
            "  coverage:
    ops::mul = pure  # by(flux[bounds]) -> by(flux[bounds, overflow])
      more panics discharged by flux, of kinds not charged here at base, so never ruled out: \
`overflow`
"
        );
    }

    /// v9's `by(...)` marks have no kinds (#120): the bump to v10 alone
    /// changes nothing, a kind newly charged is still seen, and a mark
    /// whose kinds nobody gives is taken as covering charged ones.
    #[test]
    fn proof_kinds_across_the_bump() {
        let old =
            |(name, text): (String, String)| (name, text.replacen("claims v10", "claims v9", 1));
        let settings = |kinds: &[PanicKind]| implicit(Some(ImplicitPanics::list(kinds)));
        let (bounds, both) = (
            settings(&[PanicKind::Bounds]),
            settings(&[PanicKind::Bounds, PanicKind::Overflow]),
        );
        let v9 = "a = pure  # by(flux)\nb = pure  # by(flux, requires)\nc = pure\n";
        let v10 = "a = pure  # by(flux[may_panic])\nb = pure  # by(flux[bounds], requires)\n\
                   c = pure\n";
        let base = [old(file("fx.lib", v9))];
        let head = [file("fx.lib", v10)];
        let note = |side: &str, other: &str| {
            format!(
                "note: the {side} is v9, whose `by(..)` marks do not say which kinds of panic the \
                 proofs discharged, so its lines take them from the {other}'s, less those not \
                 charged at {side}; a kind already charged that a proof first discharges in this \
                 change is not reported\n"
            )
        };
        for (base, head, note) in [
            (&base, &head, note("base", "head")),
            (&head, &base, note("head", "base")),
        ] {
            let report = with_settings(base, head, bounds.clone(), bounds.clone());
            assert!(report.is_empty() && !report.is_voided());
            assert_eq!(report.to_string(), format!("{note}no claims changed\n"));
        }
        // With a kind turned on in the same change: only that is new.
        let more = v10.replace("[bounds]", "[bounds, overflow]");
        let report = with_settings(
            &base,
            &[file("fx.lib", &more)],
            bounds.clone(),
            both.clone(),
        );
        assert!(!report.is_voided());
        let text = report.to_string();
        assert!(
            text.contains(
                "  coverage:\n    b = pure  # by(flux[bounds], requires) -> by(flux[bounds, \
                 overflow], requires)\n"
            ),
            "{text}"
        );
        // Both sides old: a new `requires` mark is voided, as it was.
        let report = with_settings(
            &[old(file("fx.lib", "b = pure\n"))],
            &[old(file("fx.lib", "b = pure  # by(flux, requires)\n"))],
            bounds,
            both,
        );
        assert!(report.is_voided());
        assert!(
            report.to_string().contains(
                "panics discharged by flux, under its `requires`: callers without a proof of \
                 their own are charged `may_panic` for calling it\n"
            ),
            "{report}"
        );
    }

    /// `implicit_panics` per module (#113): each entry of the table is
    /// compared with itself, an entry added or removed with what its
    /// modules had before or after, and counts the lines its key is the
    /// longest for. The form alone is no change.
    #[test]
    fn implicit_panics_by_module() {
        let app = "\
main = effects(console)
other = effects(may_panic)
ops::add = pure
ops::wide::mul = pure
<ops::Wide as std::ops::Add>::add = pure
<std::vec::Vec<u8> as ops::Sum>::sum = pure
";
        let files = [file("app.bin", app), file("store.lib", "a = pure\n")];
        use PanicKind::{Bounds, Calls, Division, Overflow};
        let all = || ImplicitPanics::list(&[Calls, Bounds, Division, Overflow]);
        let table = |default: Option<ImplicitPanics>, modules: &[(&str, ImplicitPanics)]| {
            let mut settings = implicit(default);
            settings.implicit_table = true;
            for (key, value) in modules {
                settings
                    .implicit_modules
                    .insert(key, value.clone())
                    .unwrap();
            }
            settings
        };
        let run = |base, head| with_settings(&files, &files, base, head).to_string();

        // An entry added, over the plain form: strengthened for its lines.
        assert_eq!(
            run(implicit(charge()), table(charge(), &[("app::ops", all())])),
            "\
dylint.toml
  strengthened:
    [warrant_lint.implicit_panics] \"app::ops\" = unset (as implicit_panics: \"charge\") -> \
[\"calls\", \"bounds\", \"division\", \"overflow\"]  (4 functions)
      implicit panics now charged in `app::ops`: `overflow`; a line without `may_panic` now rules \
out integer overflow in `+`, `-`, `*` and negation, and shifts too far
      lines without `may_panic`: app (bin) 4
"
        );
        // The plain form and the table's `default` alone: no change.
        assert_eq!(
            run(implicit(charge()), table(charge(), &[])),
            "no claims changed\n"
        );
        // An entry narrowed: voided for its lines, counted at base.
        let narrowed = with_settings(
            &files,
            &files,
            table(charge(), &[("app::ops", all())]),
            table(charge(), &[("app::ops", ImplicitPanics::list(&[Bounds]))]),
        );
        assert!(narrowed.is_voided());
        assert_eq!(
            narrowed.to_string(),
            "\
dylint.toml
  voided:
    [warrant_lint.implicit_panics] \"app::ops\" = [\"calls\", \"bounds\", \"division\", \
\"overflow\"] -> [\"bounds\"]  (4 functions)
      implicit panics no longer charged in `app::ops`: `calls`, `division`, `overflow`; a line \
without `may_panic` no longer rules out the panics of std functions that overflow, divide by zero \
or index out of range; integer division or remainder by zero and `MIN / -1`; or integer \
overflow in `+`, `-`, `*` and negation, and shifts too far
      lines without `may_panic`: app (bin) 4
"
        );
        // An entry removed: what `default` charges there instead.
        assert_eq!(
            run(
                table(charge(), &[("app::ops", all())]),
                table(charge(), &[])
            ),
            "\
dylint.toml
  voided:
    [warrant_lint.implicit_panics] \"app::ops\" = [\"calls\", \"bounds\", \"division\", \
\"overflow\"] -> unset (as default: \"charge\")  (4 functions)
      implicit panics no longer charged in `app::ops`: `overflow`; a line without `may_panic` no \
longer rules out integer overflow in `+`, `-`, `*` and negation, and shifts too far
      lines without `may_panic`: app (bin) 4
"
        );
        // A longer key added: only its own lines.
        assert_eq!(
            run(
                table(charge(), &[("app::ops", all())]),
                table(
                    charge(),
                    &[
                        ("app::ops", all()),
                        ("app::ops::wide", ImplicitPanics::ignore())
                    ]
                )
            ),
            "\
dylint.toml
  voided:
    [warrant_lint.implicit_panics] \"app::ops::wide\" = unset (as \"app::ops\": [\"calls\", \
\"bounds\", \"division\", \"overflow\"]) -> \"ignore\"  (1 function)
      implicit panics no longer charged in `app::ops::wide`: `calls`, `bounds`, `division`, \
`overflow`; a line without `may_panic` no longer rules out the panics of std functions that \
overflow, divide by zero or index out of range; indexing an array or slice out of bounds; \
integer division or remainder by zero and `MIN / -1`; or integer overflow in `+`, `-`, `*` and \
negation, and shifts too far
      lines without `may_panic`: app (bin) 1
"
        );
        // An entry for a crate with no snapshot (#119): nothing is charged
        // under it, and nothing was.
        assert_eq!(
            run(
                table(charge(), &[("ap::ops", all())]),
                table(charge(), &[("ap", ImplicitPanics::ignore())])
            ),
            "\
dylint.toml
  coverage:
    [warrant_lint.implicit_panics] \"ap\" = unset (as default: \"charge\") -> \"ignore\"  \
(0 functions)
      matches nothing at head: no claims snapshot is of a crate `ap`, so no implicit panic is \
charged under this key
    [warrant_lint.implicit_panics] \"ap::ops\" = [\"calls\", \"bounds\", \"division\", \
\"overflow\"] -> unset (as \"ap\": \"ignore\")  (0 functions)
      matches nothing at base: no claims snapshot is of a crate `ap`, so no implicit panic is \
charged under this key
"
        );
        // One whose crate has a snapshot at head only: no line was charged
        // at base, so narrowing it voids none.
        let report = with_settings(
            &files[1..],
            &files,
            table(charge(), &[("app::ops", all())]),
            table(charge(), &[("app::ops", ImplicitPanics::list(&[Bounds]))]),
        );
        assert!(!report.is_voided());
        assert_eq!(
            report.to_string().split("app (bin)").next().unwrap(),
            "\
dylint.toml
  coverage:
    [warrant_lint.implicit_panics] \"app::ops\" = [\"calls\", \"bounds\", \"division\", \
\"overflow\"] -> [\"bounds\"]  (4 functions)
      matches nothing at base: no claims snapshot is of a crate `app`, so no implicit panic is \
charged under this key
"
        );
        // `default` changed: the lines no entry covers.
        assert_eq!(
            run(
                table(charge(), &[("app::ops", all())]),
                table(ignore(), &[("app::ops", all())])
            ),
            "\
dylint.toml
  voided:
    [warrant_lint.implicit_panics] default = \"charge\" -> \"ignore\"  (2 functions)
      implicit panics no longer charged: `calls`, `bounds`, `division`; a line without \
`may_panic` no longer rules out the panics of std functions that overflow, divide by zero or \
index out of range; indexing an array or slice out of bounds; or integer division or remainder \
by zero and `MIN / -1`
      lines without `may_panic`: app (bin) 1, store (lib) 1
"
        );
    }

    #[test]
    fn line_modules() {
        for (path, module) in [
            ("main", "app::main"),
            ("ops::wide::mul", "app::ops::wide::mul"),
            ("units::Qty::<u8>::small", "app::units::Qty::small"),
            ("<ops::Wide as std::ops::Add>::add", "app::ops::Wide"),
            (
                "<ops::Wide<u8> as std::convert::From<u8>>::from",
                "app::ops::Wide",
            ),
            ("<std::vec::Vec<u8> as ops::Sum>::sum", "app::ops::Sum"),
            ("<u32 as ops::Sum>::sum", "app::ops::Sum"),
            ("<Score as std::fmt::Display>::fmt", "app::Score"),
            ("<ops::Wide>::new", "app::ops::Wide"),
        ] {
            assert_eq!(line_module("app", path), module, "{path}");
        }
    }

    /// With a list of kinds (#70), dropping one voids exactly the lines
    /// without `may_panic`, naming the kinds dropped; adding one is
    /// strengthened; both at once is voided, and says both.
    #[test]
    fn implicit_panics_kinds() {
        let files = [file("store.lib", "a = pure\nb = effects(may_panic)\n")];
        let run = |base: &[PanicKind], head: &[PanicKind]| {
            with_settings(
                &files,
                &files,
                implicit(Some(ImplicitPanics::list(base))),
                implicit(Some(ImplicitPanics::list(head))),
            )
        };
        use PanicKind::{Bounds, Calls, Division, Overflow};
        let dropped = run(&[Calls, Bounds, Division, Overflow], &[Calls, Bounds]);
        assert_eq!(
            dropped.to_string(),
            "\
dylint.toml
  voided:
    [warrant_lint] implicit_panics = [\"calls\", \"bounds\", \"division\", \"overflow\"] -> \
[\"calls\", \"bounds\"]  (1 function)
      implicit panics no longer charged: `division`, `overflow`; a line without `may_panic` no \
longer rules out integer division or remainder by zero and `MIN / -1`; or integer overflow in \
`+`, `-`, `*` and negation, and shifts too far
      lines without `may_panic`: store (lib) 1
"
        );
        assert!(dropped.is_voided());

        let added = with_settings(
            &files,
            &files,
            implicit(charge()),
            implicit(Some(ImplicitPanics::list(&[
                Calls, Bounds, Division, Overflow,
            ]))),
        );
        assert_eq!(
            added.to_string(),
            "\
dylint.toml
  strengthened:
    [warrant_lint] implicit_panics = \"charge\" -> [\"calls\", \"bounds\", \"division\", \
\"overflow\"]  (1 function)
      implicit panics now charged: `overflow`; a line without `may_panic` now rules out integer \
overflow in `+`, `-`, `*` and negation, and shifts too far
      lines without `may_panic`: store (lib) 1
"
        );
        assert!(!added.is_voided());

        let swapped = run(&[Bounds], &[Division]);
        assert_eq!(
            swapped.to_string(),
            "\
dylint.toml
  voided:
    [warrant_lint] implicit_panics = [\"bounds\"] -> [\"division\"]  (1 function)
      implicit panics no longer charged: `bounds`; a line without `may_panic` no longer rules \
out indexing an array or slice out of bounds
      implicit panics now charged: `division`; a line without `may_panic` now rules out integer \
division or remainder by zero and `MIN / -1`
      lines without `may_panic`: store (lib) 1
"
        );
        assert_eq!(swapped.count(Class::Voided), 1);
    }

    /// The lines counted are each side's own: those at base when turned
    /// off, at head when turned on; the section comes before the files'
    /// changes, and none counted leaves no list.
    #[test]
    fn implicit_panics_with_other_changes() {
        let base = [file("store.lib", "a = pure\nb = effects(may_panic)\n")];
        let head = [file("store.lib", "a = effects(may_panic)\n")];
        let report = with_settings(&base, &head, implicit(charge()), implicit(None));
        assert_eq!(
            report.to_string(),
            "\
dylint.toml
  voided:
    [warrant_lint] implicit_panics = \"charge\" -> unset (\"ignore\")  (1 function)
      implicit panics no longer charged: `calls`, `bounds`, `division`; a line without \
`may_panic` no longer rules out the panics of std functions that overflow, divide by zero or \
index out of range; indexing an array or slice out of bounds; or integer division or remainder \
by zero and `MIN / -1`
      lines without `may_panic`: store (lib) 1
store (lib)
  voided:
    a = pure -> effects(may_panic)
      effect added: may_panic
      property removed: idempotent
      property removed: pure
  coverage:
    removed: b = effects(may_panic)
"
        );
        assert_eq!(report.count(Class::Voided), 2);
        let report = with_settings(&base, &head, implicit(None), implicit(charge()));
        assert!(
            report.to_string().starts_with(
                "\
dylint.toml
  strengthened:
    [warrant_lint] implicit_panics = unset (\"ignore\") -> \"charge\"  (0 functions)
      implicit panics now charged: `calls`, `bounds`, `division`; a line without `may_panic` \
now rules out the panics of std functions that overflow, divide by zero or index out of range; \
indexing an array or slice out of bounds; or integer division or remainder by zero and \
`MIN / -1`
store (lib)
"
            ),
            "{report}"
        );
    }

    /// The settings of a `dylint.toml` with these `[warrant_lint.claims]`
    /// and `[warrant_lint.default]` entries.
    fn entries(claims: &[(&str, &str)], defaults: &[(&str, &str)]) -> Settings {
        let mut settings = Settings::default();
        for (key, value) in claims {
            settings.claims.insert(key, value, ()).unwrap();
        }
        for (key, value) in defaults {
            settings.defaults.insert(key, value, ()).unwrap();
        }
        settings
    }

    fn table(entries: &[(&str, &str)]) -> Table<()> {
        let mut table = Table::new();
        for (key, value) in entries {
            table.insert(key, value, ()).unwrap();
        }
        table
    }

    /// A small built-in table: exact and prefix entries, and one implicit
    /// panic.
    fn builtin() -> Builtin {
        Builtin {
            table: table(&[
                ("core::panicking::*", "deterministic, effects(may_panic)"),
                ("i32::*", "pure, deterministic"),
                ("std::collections::HashMap::get", "pure, deterministic"),
                ("std::collections::HashMap::values", "pure"),
                ("std::fs::*", "effects(fs)"),
            ]),
            implicit_panics: table(&[
                ("i32::div", "deterministic, effects(may_panic)"),
                ("i32::pow", "deterministic, effects(may_panic)"),
            ]),
        }
    }

    /// No snapshot changes, only `dylint.toml`'s entries.
    fn entries_report(base: Settings, head: Settings) -> Report {
        let files = [file("store.lib", "a = pure\n")];
        diff_with_settings(files.to_vec(), files.to_vec(), &base, &head, &builtin()).unwrap()
    }

    /// #71's classes for `[warrant_lint.claims]`: added or claiming more is
    /// weakened, removed or claiming less strengthened, claiming more than
    /// the built-in entry for the key voided; respelled is no change, and
    /// rewritten to the same closure is listed under coverage.
    #[test]
    fn claims_entries_each_class() {
        let base = entries(
            &[
                ("sqlx::query", "effects(db_read, db_write)"),
                ("sqlx::execute", "effects(db_write)"),
                ("serde_json::to_string", "pure, deterministic"),
                ("serde_json::from_str", "pure"),
                ("rand::random", "effects(random)"),
                ("toml::from_str", "pure, deterministic"),
            ],
            &[],
        );
        let head = entries(
            &[
                // Claims more: weakened.
                ("sqlx::query", "effects(db_read)"),
                // Claims less: strengthened.
                ("serde_json::to_string", "pure"),
                // The same closure, written differently: coverage.
                ("serde_json::from_str", "pure, idempotent"),
                // The same claims, respelled: no change.
                ("toml::from_str", "deterministic, pure"),
                ("rand::random", "effects(random)"),
                // Added: weakened.
                ("reqwest::get", "effects(network)"),
                // Added, claiming more than the built-in entry: voided.
                ("std::collections::HashMap::values", "pure, deterministic"),
                // Added over the built-in entry, claiming nothing beyond it.
                ("std::collections::HashMap::get", "pure"),
            ],
            &[],
        );
        let report = entries_report(base.clone(), head.clone());
        assert_eq!(
            report.to_string(),
            "\
dylint.toml
  voided:
    added: [warrant_lint.claims] \"std::collections::HashMap::values\" = \"deterministic, pure\"
      overrides the built-in table's \"std::collections::HashMap::values\" = \"pure\"
      beyond the built-in entry: property added: deterministic
  warrant weakened:
    added: [warrant_lint.claims] \"reqwest::get\" = \"effects(network)\"
    [warrant_lint.claims] \"sqlx::query\" = \"effects(db_read, db_write)\" -> \"effects(db_read)\"
      effect removed: db_write
    added: [warrant_lint.claims] \"std::collections::HashMap::get\" = \"pure\"
  strengthened:
    [warrant_lint.claims] \"serde_json::to_string\" = \"deterministic, pure\" -> \"pure\"
      property removed: deterministic
    removed: [warrant_lint.claims] \"sqlx::execute\" = \"effects(db_write)\"
  coverage:
    [warrant_lint.claims] \"serde_json::from_str\" = \"pure\" -> \"idempotent, pure\"
      written differently; callers see the same
"
        );
        assert!(report.is_voided());
        assert!(report.reaches(Class::Voided));
        assert!(report.reaches(Class::Weakened));
        assert_eq!(report.count(Class::Voided), 1);
        assert_eq!(report.count(Class::Weakened), 3);
        assert_eq!(report.count(Class::Strengthened), 2);
        assert_eq!(report.count(Class::Coverage), 1);

        // Backwards: the entry claiming more than the built-in one is
        // removed, which is strengthened like any removal.
        let report = entries_report(head, base);
        assert_eq!(
            report.to_string(),
            "\
dylint.toml
  warrant weakened:
    [warrant_lint.claims] \"serde_json::to_string\" = \"pure\" -> \"deterministic, pure\"
      property added: deterministic
    added: [warrant_lint.claims] \"sqlx::execute\" = \"effects(db_write)\"
  strengthened:
    removed: [warrant_lint.claims] \"reqwest::get\" = \"effects(network)\"
    [warrant_lint.claims] \"sqlx::query\" = \"effects(db_read)\" -> \"effects(db_read, db_write)\"
      effect added: db_write
    removed: [warrant_lint.claims] \"std::collections::HashMap::get\" = \"pure\"
    removed: [warrant_lint.claims] \"std::collections::HashMap::values\" = \"deterministic, pure\"
  coverage:
    [warrant_lint.claims] \"serde_json::from_str\" = \"idempotent, pure\" -> \"pure\"
      written differently; callers see the same
"
        );
        assert!(!report.is_voided());
        assert!(report.reaches(Class::Weakened));
        assert!(!report.reaches(Class::Voided));
    }

    /// Which built-in entry a project's entry overrides: an exact key
    /// overrides the most specific built-in prefix that covers it, a prefix
    /// key one with the same pattern or a shorter one, and an exact
    /// built-in entry is not overridden by a prefix above it (it still
    /// wins in the lint). Only what the entry claims beyond the built-in
    /// one is listed.
    #[test]
    fn claims_entries_override_built_in_prefixes() {
        let head = entries(
            &[
                // An exact key under a built-in prefix, claiming more.
                ("core::panicking::panic_fmt", "pure"),
                // An exact key under a built-in prefix, claiming more: one
                // property beyond it.
                ("std::fs::read", "idempotent, effects(fs)"),
                // A longer prefix under a built-in prefix, claiming more.
                ("std::fs::Metadata::*", "pure"),
                // The same prefix as a built-in entry, claiming the same.
                ("i32::*", "deterministic, pure"),
                // A prefix above exact built-in entries, which still win:
                // only the paths with no built-in entry get it.
                ("std::collections::HashMap::*", "pure, deterministic"),
                // A prefix with no built-in entry under or over it.
                ("std::thread::*", "pure"),
            ],
            &[],
        );
        let report = entries_report(Settings::default(), head);
        assert_eq!(
            report.to_string(),
            "\
dylint.toml
  voided:
    added: [warrant_lint.claims] \"core::panicking::panic_fmt\" = \"pure\"
      overrides the built-in table's \"core::panicking::*\" = \"deterministic, effects(may_panic)\"
      beyond the built-in entry: effect removed: may_panic
      beyond the built-in entry: property added: pure
    added: [warrant_lint.claims] \"std::fs::Metadata::*\" = \"pure\"
      overrides the built-in table's \"std::fs::*\" = \"effects(fs)\"
      beyond the built-in entry: effect removed: fs
      beyond the built-in entry: property added: idempotent
      beyond the built-in entry: property added: pure
    added: [warrant_lint.claims] \"std::fs::read\" = \"idempotent, effects(fs)\"
      overrides the built-in table's \"std::fs::*\" = \"effects(fs)\"
      beyond the built-in entry: property added: idempotent
  warrant weakened:
    added: [warrant_lint.claims] \"i32::*\" = \"deterministic, pure\"
    added: [warrant_lint.claims] \"std::collections::HashMap::*\" = \"deterministic, pure\"
    added: [warrant_lint.claims] \"std::thread::*\" = \"pure\"
"
        );
        assert_eq!(report.count(Class::Voided), 3);
    }

    /// Keys for one impl (#78) override the built-in entry with the same
    /// key, or, with none, the one for the method on the type, which the
    /// lint would use instead.
    #[test]
    fn claims_entries_for_one_impl() {
        let stdio_file = "<std::process::Stdio as std::convert::From<std::fs::File>>::from";
        let builtin = Builtin {
            table: table(&[
                ("std::fs::*", "effects(fs)"),
                ("std::process::Stdio::*", "pure"),
                (stdio_file, "effects(fs)"),
            ]),
            implicit_panics: Table::new(),
        };
        let head = entries(
            &[
                (stdio_file, "pure"),
                (
                    "<std::fs::File as std::convert::From<std::os::fd::OwnedFd>>::from",
                    "pure",
                ),
                (
                    "<std::process::Stdio as std::convert::From<std::io::PipeWriter>>::from",
                    "effects(process)",
                ),
            ],
            &[],
        );
        let files = [file("store.lib", "a = pure\n")];
        let report = diff_with_settings(
            files.to_vec(),
            files.to_vec(),
            &Settings::default(),
            &head,
            &builtin,
        )
        .unwrap();
        assert_eq!(
            report.to_string(),
            "\
dylint.toml
  voided:
    added: [warrant_lint.claims] \"<std::fs::File as std::convert::From<std::os::fd::OwnedFd>>::from\" = \"pure\"
      overrides the built-in table's \"std::fs::*\" = \"effects(fs)\"
      beyond the built-in entry: effect removed: fs
      beyond the built-in entry: property added: idempotent
      beyond the built-in entry: property added: pure
    added: [warrant_lint.claims] \"<std::process::Stdio as std::convert::From<std::fs::File>>::from\" = \"pure\"
      overrides the built-in table's \"<std::process::Stdio as std::convert::From<std::fs::File>>::from\" = \"effects(fs)\"
      beyond the built-in entry: effect removed: fs
      beyond the built-in entry: property added: idempotent
      beyond the built-in entry: property added: pure
  warrant weakened:
    added: [warrant_lint.claims] \"<std::process::Stdio as std::convert::From<std::io::PipeWriter>>::from\" = \"effects(process)\"
"
        );
    }

    /// A changed entry is voided only for what it claims beyond the
    /// built-in entry that it did not claim beyond it at base: narrowing
    /// an override that was voided already, or widening one, is not.
    #[test]
    fn claims_entries_voided_once() {
        let report = entries_report(
            entries(
                &[
                    ("std::collections::HashMap::values", "pure, deterministic"),
                    ("std::fs::read", "effects(fs, network)"),
                    ("std::fs::write", "effects(fs, network)"),
                ],
                &[],
            ),
            entries(
                &[
                    // Claims less, still more than the built-in entry.
                    ("std::collections::HashMap::values", "deterministic"),
                    // Claims more, and now beyond the built-in entry.
                    ("std::fs::read", "idempotent, effects(fs)"),
                    // Claims more, but nothing beyond the built-in entry.
                    ("std::fs::write", "effects(fs)"),
                ],
                &[],
            ),
        );
        assert_eq!(
            report.to_string(),
            "\
dylint.toml
  voided:
    [warrant_lint.claims] \"std::fs::read\" = \"effects(fs, network)\" -> \"idempotent, effects(fs)\"
      effect removed: network
      property added: idempotent
      overrides the built-in table's \"std::fs::*\" = \"effects(fs)\"
      beyond the built-in entry: property added: idempotent
  warrant weakened:
    [warrant_lint.claims] \"std::fs::write\" = \"effects(fs, network)\" -> \"effects(fs)\"
      effect removed: network
  strengthened:
    [warrant_lint.claims] \"std::collections::HashMap::values\" = \"deterministic, pure\" -> \"deterministic\"
      property removed: pure
"
        );
    }

    /// With `implicit_panics = "charge"` at head, its entries are layered
    /// over the built-in table, so an entry that takes one's `may_panic`
    /// away is voided, and the line says which layer it overrides; without
    /// the setting the same entry overrides only `std.toml`'s.
    #[test]
    fn claims_entries_over_implicit_panics() {
        let pow = entries(&[("i32::pow", "pure, deterministic")], &[]);
        let charged = |mut settings: Settings| {
            settings.implicit_panics = charge();
            settings
        };
        let report = entries_report(charged(Settings::default()), charged(pow.clone()));
        assert_eq!(
            report.to_string(),
            "\
dylint.toml
  voided:
    added: [warrant_lint.claims] \"i32::pow\" = \"deterministic, pure\"
      overrides the built-in table's \"i32::pow\" = \"deterministic, effects(may_panic)\" (one \
of its implicit panics, `calls` in `implicit_panics`)
      beyond the built-in entry: effect removed: may_panic
      beyond the built-in entry: property added: pure
"
        );
        let report = entries_report(Settings::default(), pow);
        assert_eq!(
            report.to_string(),
            "\
dylint.toml
  warrant weakened:
    added: [warrant_lint.claims] \"i32::pow\" = \"deterministic, pure\"
"
        );
    }

    /// Without `calls`, a kind layers only its operators' implicit panics
    /// (#70): `division` layers `i32::div`, not `i32::pow`, and `overflow`
    /// neither.
    #[test]
    fn claims_entries_over_operator_kinds() {
        let with = |kinds: &[PanicKind], keys: &[&str]| {
            let claims: Vec<(&str, &str)> = keys
                .iter()
                .map(|key| (*key, "pure, deterministic"))
                .collect();
            let mut head = entries(&claims, &[]);
            head.implicit_panics = Some(ImplicitPanics::list(kinds));
            let base = Settings {
                implicit_panics: Some(ImplicitPanics::list(kinds)),
                ..Settings::default()
            };
            entries_report(base, head).to_string()
        };
        assert_eq!(
            with(&[PanicKind::Division], &["i32::div", "i32::pow"]),
            "\
dylint.toml
  voided:
    added: [warrant_lint.claims] \"i32::div\" = \"deterministic, pure\"
      overrides the built-in table's \"i32::div\" = \"deterministic, effects(may_panic)\" (one \
of its implicit panics, `division` in `implicit_panics`)
      beyond the built-in entry: effect removed: may_panic
      beyond the built-in entry: property added: pure
  warrant weakened:
    added: [warrant_lint.claims] \"i32::pow\" = \"deterministic, pure\"
"
        );
        assert_eq!(
            with(&[PanicKind::Overflow], &["i32::div"]),
            "\
dylint.toml
  warrant weakened:
    added: [warrant_lint.claims] \"i32::div\" = \"deterministic, pure\"
"
        );
    }

    /// An entry a `table` line comes from, at either revision, is shown by
    /// the line, not under `dylint.toml`: looked up by the line's crate and
    /// path without generic arguments, as the lint looked it up.
    #[test]
    fn claims_entries_with_lines() {
        let base_files = [file(
            "store.lib",
            "legacy::sku = effects(db_read)  # table\nunits::Qty::<u8>::small = pure  # table\n",
        )];
        let head_files = [file(
            "store.lib",
            "legacy::sku = effects(db_read, network)  # table\n",
        )];
        let base = entries(
            &[
                ("store::legacy::*", "effects(db_read)"),
                ("store::units::Qty::small", "pure"),
                ("store::Cents::fmt", "pure"),
            ],
            &[],
        );
        let head = entries(
            &[
                ("store::legacy::*", "effects(db_read, network)"),
                ("store::Cents::fmt", "pure, deterministic"),
            ],
            &[],
        );
        let report = diff_with_settings(
            base_files.to_vec(),
            head_files.to_vec(),
            &base,
            &head,
            &builtin(),
        )
        .unwrap();
        assert_eq!(
            report.to_string(),
            "\
dylint.toml
  warrant weakened:
    [warrant_lint.claims] \"store::Cents::fmt\" = \"pure\" -> \"deterministic, pure\"
      property added: deterministic
store (lib)
  voided:
    legacy::sku = effects(db_read) -> effects(db_read, network)  # table
      effect added: network
  coverage:
    removed: units::Qty::<u8>::small = pure  # table
"
        );
        assert_eq!(
            without_generic_args("units::Qty::<Vec<u8>>::small::<T>"),
            "units::Qty::small"
        );
        assert_eq!(without_generic_args("a::b"), "a::b");
    }

    /// `[warrant_lint.default]` entries for crates with no snapshot file at
    /// either revision (a dependency's, or a typo) are listed: added or
    /// claiming more is weakened, removed or claiming less strengthened. A
    /// default for a crate with a file shows as that file's `# default`
    /// line.
    #[test]
    fn default_entries() {
        let base_files = [file("sim.lib", "# default `sim` = deterministic, pure\n")];
        let head_files = [file("sim.lib", "# default `sim` = pure\n")];
        let base = entries(
            &[],
            &[
                ("sim", "pure, deterministic"),
                ("geo", "pure"),
                ("units", "pure, deterministic"),
            ],
        );
        let head = entries(
            &[("sqlx::query", "effects(db_read)")],
            &[
                ("sim", "pure"),
                ("geo", "pure, deterministic"),
                ("smi", "pure, deterministic"),
            ],
        );
        let report = diff_with_settings(
            base_files.to_vec(),
            head_files.to_vec(),
            &base,
            &head,
            &builtin(),
        )
        .unwrap();
        assert_eq!(
            report.to_string(),
            "\
dylint.toml
  warrant weakened:
    added: [warrant_lint.claims] \"sqlx::query\" = \"effects(db_read)\"
    [warrant_lint.default] \"geo\" = \"pure\" -> \"deterministic, pure\"
      property added: deterministic
    added: [warrant_lint.default] \"smi\" = \"deterministic, pure\"
  strengthened:
    removed: [warrant_lint.default] \"units\" = \"deterministic, pure\"
sim (lib)
  voided:
    default `sim` = deterministic, pure -> pure  (0 functions)
      property removed: deterministic
"
        );
        assert!(report.is_voided());
    }

    /// The `dylint.toml` section lists the setting, then the claims, then
    /// the defaults, within each class.
    #[test]
    fn config_entries_in_order() {
        let base = entries(&[], &[]);
        let mut head = entries(&[("a::f", "pure")], &[("a", "pure")]);
        head.implicit_panics = charge();
        let report = entries_report(base, head);
        assert_eq!(
            report.to_string(),
            "\
dylint.toml
  warrant weakened:
    added: [warrant_lint.claims] \"a::f\" = \"pure\"
    added: [warrant_lint.default] \"a\" = \"pure\"
  strengthened:
    [warrant_lint] implicit_panics = unset (\"ignore\") -> \"charge\"  (1 function)
      implicit panics now charged: `calls`, `bounds`, `division`; a line without `may_panic` \
now rules out the panics of std functions that overflow, divide by zero or index out of range; \
indexing an array or slice out of bounds; or integer division or remainder by zero and \
`MIN / -1`
      lines without `may_panic`: store (lib) 1
"
        );
        let mut base = entries(&[("a::f", "pure")], &[]);
        base.implicit_panics = charge();
        let report = entries_report(base, entries(&[("a::f", "effects(fs)")], &[]));
        assert_eq!(
            report.to_string(),
            "\
dylint.toml
  voided:
    [warrant_lint] implicit_panics = \"charge\" -> unset (\"ignore\")  (1 function)
      implicit panics no longer charged: `calls`, `bounds`, `division`; a line without \
`may_panic` no longer rules out the panics of std functions that overflow, divide by zero or \
index out of range; indexing an array or slice out of bounds; or integer division or remainder \
by zero and `MIN / -1`
      lines without `may_panic`: store (lib) 1
  strengthened:
    [warrant_lint.claims] \"a::f\" = \"pure\" -> \"effects(fs)\"
      effect added: fs
      property removed: idempotent
      property removed: pure
"
        );
    }

    /// `reaches` is what `--fail-on` gates on: a class or a more severe one.
    #[test]
    fn reaches_a_class() {
        let weakened = report(
            &[file("store.lib", "f = idempotent, effects(db_write)\n")],
            &[file(
                "store.lib",
                "f = assert(idempotent), effects(db_write)\n",
            )],
        );
        assert!(!weakened.reaches(Class::Voided));
        assert!(weakened.reaches(Class::Weakened));
        assert!(weakened.reaches(Class::Coverage));
        let none = report(&[], &[]);
        assert!(Class::ALL.iter().all(|&class| !none.reaches(class)));
    }

    /// A weakened warrant alone voids nothing: callers see the same claim.
    #[test]
    fn weakened_is_not_voided() {
        let report = report(
            &[file("store.lib", "f = idempotent, effects(db_write)\n")],
            &[file(
                "store.lib",
                "f = assert(idempotent), effects(db_write)\n",
            )],
        );
        assert!(!report.is_voided());
        assert_eq!(report.count(Class::Weakened), 1);
    }

    /// Properties are compared closed under implication: `pure` and
    /// `deterministic` imply `idempotent`, checked.
    #[test]
    fn properties_are_closed_under_implication() {
        assert_eq!(
            store("f = idempotent, effects(fs)\n", "f = pure\n"),
            "\
store (lib)
  strengthened:
    f = idempotent, effects(fs) -> pure
      effect removed: fs
      property added: pure
"
        );
        assert_eq!(
            store("f = pure\n", "f = idempotent, effects(fs)\n"),
            "\
store (lib)
  voided:
    f = pure -> idempotent, effects(fs)
      effect added: fs
      property removed: pure
"
        );
        // Asserted, then implied by a checked `pure`: checked.
        assert_eq!(
            store("f = assert(idempotent), effects(fs)\n", "f = pure\n"),
            "\
store (lib)
  strengthened:
    f = assert(idempotent), effects(fs) -> pure
      effect removed: fs
      property added: pure
      idempotent: asserted -> checked
"
        );
        // `deterministic`, even asserted, implies `idempotent` checked: its
        // effects bound is.
        assert_eq!(
            store(
                "f = deterministic, effects(may_panic)\n",
                "f = assert(deterministic), effects(may_panic)\n"
            ),
            "\
store (lib)
  warrant weakened:
    f = deterministic, effects(may_panic) -> assert(deterministic), effects(may_panic)
      deterministic: checked -> asserted
"
        );
        assert_eq!(
            store("f = deterministic, pure\n", "f = pure\n"),
            "\
store (lib)
  voided:
    f = deterministic, pure -> pure
      property removed: deterministic
"
        );
        // `pure` does not imply `deterministic`.
        assert_eq!(
            store("f = deterministic, effects(may_panic)\n", "f = pure\n"),
            "\
store (lib)
  voided:
    f = deterministic, effects(may_panic) -> pure
      effect removed: may_panic
      property removed: deterministic
      property added: pure
"
        );
        // The same closure, written differently.
        assert_eq!(
            store("f = pure\n", "f = idempotent, pure\n"),
            "\
store (lib)
  coverage:
    f = pure -> idempotent, pure
      written differently; callers see the same
"
        );
    }

    /// `allow` and `expect` are compared as one set of silenced lints; the
    /// parameters a claim holds apart from as a set.
    #[test]
    fn silenced_lints_and_parameters() {
        assert_eq!(
            store(
                "a = pure\nb = pure  # allow(warrant_effects)\nc = pure  # allow(warrant_effects)\n",
                "a = pure  # expect(warrant_effects, warrant_unverified)\nb = pure\n\
                 c = pure  # expect(warrant_effects)\n"
            ),
            "\
store (lib)
  voided:
    a = pure  # (none) -> expect(warrant_effects, warrant_unverified)
      lint silenced: warrant_effects (expect)
      lint silenced: warrant_unverified (expect)
  strengthened:
    b = pure  # allow(warrant_effects) -> (none)
      lint no longer silenced: warrant_effects
  coverage:
    c = pure  # allow(warrant_effects) -> expect(warrant_effects)
      lint moved: warrant_effects: allow -> expect
"
        );
        assert_eq!(
            store(
                "read = pure  # apart from `r`\napply = pure  # apart from `f`, `g`\n\
                 each = pure  # apart from `f`\n",
                "read = pure\napply = pure  # apart from `g`, `f`\n\
                 each = pure  # apart from `items`\n"
            ),
            "\
store (lib)
  voided:
    each = pure  # apart from `f` -> apart from `items`
      apart from added: `items`
      apart from removed: `f`
  strengthened:
    read = pure  # apart from `r` -> (none)
      apart from removed: `r`
  coverage:
    apply = pure  # apart from `f`, `g` -> apart from `g`, `f`
      apart from reordered: `f`, `g` -> `g`, `f`
"
        );
    }

    /// A line that changes in several ways is listed once, under the most
    /// severe class, with every change: a covered function that gets its
    /// own, wider `#[warrant]`.
    #[test]
    fn a_covered_line_turned_exception() {
        let base = "\
# default `sim` = deterministic, pure
step = deterministic, pure  # default `sim`
trace = deterministic, pure  # default `sim`
";
        let head = "\
# default `sim` = deterministic, pure
step = deterministic, pure
trace = effects(console)
";
        assert_eq!(
            report(&[file("sim.lib", base)], &[file("sim.lib", head)]).to_string(),
            "\
sim (lib)
  voided:
    trace = deterministic, pure -> effects(console)  # default `sim` -> (none)
      effect added: console
      property removed: deterministic
      property removed: idempotent
      property removed: pure
      became an exception to default `sim`
  coverage:
    step = deterministic, pure  # default `sim` -> (none)
      became an exception to default `sim`
"
        );
        assert_eq!(
            report(&[file("sim.lib", head)], &[file("sim.lib", base)]).to_string(),
            "\
sim (lib)
  strengthened:
    trace = effects(console) -> deterministic, pure  # (none) -> default `sim`
      effect removed: console
      property added: deterministic
      property added: idempotent
      property added: pure
      no longer an exception: covered by default `sim`
  coverage:
    step = deterministic, pure  # (none) -> default `sim`
      no longer an exception: covered by default `sim`
"
        );
    }

    /// A changed default is reported once, with the number of lines at head
    /// that carry it; covered lines whose only change is the default's are
    /// not listed again, and one that also changed otherwise is.
    #[test]
    fn a_changed_default_is_counted_once() {
        let base = "\
# default `sim` = deterministic, pure
# default `sim::render` = pure
advance = deterministic, pure  # default `sim`
read_byte = deterministic, pure  # default `sim`, apart from `r`
render::sway = pure  # default `sim::render`
step = deterministic, pure  # default `sim`
tick = deterministic, pure  # default `sim`
trace = effects(console)
";
        let head = "\
# default `sim` = pure
# default `sim::render` = pure
advance = pure  # default `sim`
read_byte = pure  # default `sim`, apart from `r`
render::sway = pure  # default `sim::render`
step = pure  # default `sim`
tick = pure  # default `sim`, allow(warrant_effects)
trace = effects(console)
";
        let report = report(&[file("sim.lib", base)], &[file("sim.lib", head)]);
        assert_eq!(
            report.to_string(),
            "\
sim (lib)
  voided:
    default `sim` = deterministic, pure -> pure  (4 functions)
      property removed: deterministic
    tick = deterministic, pure -> pure  # default `sim` -> default `sim`, allow(warrant_effects)
      property removed: deterministic
      lint silenced: warrant_effects (allow)
"
        );
        assert_eq!(report.count(Class::Voided), 2);
    }

    /// A default added is coverage, a default removed voided (what it
    /// covered is no longer checked), each with the lines it covers at head
    /// (at base, removed) counted and not listed. A default that covers
    /// nothing counts 0.
    #[test]
    fn defaults_added_and_removed() {
        let base = "\
# default `sim::rendr` = pure
step = effects(console)
";
        let head = "\
# default `sim` = deterministic, pure
advance = deterministic, pure  # default `sim`
step = deterministic, pure  # default `sim`
tick = deterministic, pure  # default `sim`, allow(warrant_effects)
";
        assert_eq!(
            report(&[file("sim.lib", base)], &[file("sim.lib", head)]).to_string(),
            "\
sim (lib)
  voided:
    removed: default `sim::rendr` = pure  (0 functions)
  strengthened:
    step = effects(console) -> deterministic, pure  # (none) -> default `sim`
      effect removed: console
      property added: deterministic
      property added: idempotent
      property added: pure
      no longer an exception: covered by default `sim`
  coverage:
    added: default `sim` = deterministic, pure  (3 functions)
    added: tick = deterministic, pure  # default `sim`, allow(warrant_effects)
"
        );
        assert_eq!(
            report(&[file("sim.lib", head)], &[file("sim.lib", base)]).to_string(),
            "\
sim (lib)
  voided:
    removed: default `sim` = deterministic, pure  (3 functions)
    step = deterministic, pure -> effects(console)  # default `sim` -> (none)
      effect added: console
      property removed: deterministic
      property removed: idempotent
      property removed: pure
      became an exception to default `sim`
  coverage:
    added: default `sim::rendr` = pure  (0 functions)
    removed: tick = deterministic, pure  # default `sim`, allow(warrant_effects)
"
        );
    }

    /// A trait method's declaration binds callers through the trait and
    /// every impl: widening it voids the callers, narrowing it the
    /// implementors. An impl's line is an ordinary function's.
    #[test]
    fn trait_methods_are_voided_both_ways() {
        let base = "\
<mailer::Pager as orders::Notifier>::notify = effects(console, network)
orders::Notifier::notify = effects(network)  # trait
units::Unit::unit = deterministic, pure  # trait
units::Unit::weight = effects(db_read)  # trait
";
        let head = "\
<mailer::Pager as orders::Notifier>::notify = effects(network)
orders::Notifier::notify = effects(console, network)  # trait
units::Unit::unit = assert(deterministic), effects(may_panic)  # trait
units::Unit::weight = pure  # trait
";
        assert_eq!(
            store(base, head),
            "\
store (lib)
  voided:
    orders::Notifier::notify = effects(network) -> effects(console, network)  # trait
      effect added: console (callers through the trait)
    units::Unit::unit = deterministic, pure -> assert(deterministic), effects(may_panic)  # trait
      effect added: may_panic (callers through the trait)
      property removed: pure (callers through the trait)
      deterministic: checked -> asserted
    units::Unit::weight = effects(db_read) -> pure  # trait
      effect removed: db_read (implementors of the trait)
      property added: idempotent (implementors of the trait)
      property added: pure (implementors of the trait)
  strengthened:
    <mailer::Pager as orders::Notifier>::notify = effects(console, network) -> effects(network)
      effect removed: console
"
        );
    }

    /// A default that covers trait method declarations: narrowing it voids
    /// their implementors; one that covers none is only strengthened.
    #[test]
    fn a_default_covering_a_trait_method() {
        let base = "\
# default `sim` = pure
# default `sim::fixed` = pure
Rule::apply = pure  # trait, default `sim`
fixed::step = pure  # default `sim::fixed`
step = pure  # default `sim`
";
        let head = "\
# default `sim` = deterministic, pure
# default `sim::fixed` = deterministic, pure
Rule::apply = deterministic, pure  # trait, default `sim`
fixed::step = deterministic, pure  # default `sim::fixed`
step = deterministic, pure  # default `sim`
";
        assert_eq!(
            report(&[file("sim.lib", base)], &[file("sim.lib", head)]).to_string(),
            "\
sim (lib)
  voided:
    default `sim` = pure -> deterministic, pure  (2 functions; 1 is a trait method)
      property added: deterministic (implementors of 1 trait method)
  strengthened:
    default `sim::fixed` = pure -> deterministic, pure  (1 function)
      property added: deterministic
"
        );
        assert_eq!(
            report(&[file("sim.lib", head)], &[file("sim.lib", base)]).to_string(),
            "\
sim (lib)
  voided:
    default `sim` = deterministic, pure -> pure  (2 functions; 1 is a trait method)
      property removed: deterministic
    default `sim::fixed` = deterministic, pure -> pure  (1 function)
      property removed: deterministic
"
        );
    }

    /// Lines that share a path can't be told apart: identical ones cancel,
    /// and the rest are voided, to compare by hand.
    #[test]
    fn duplicate_paths() {
        let base = "outer::inner = effects(fs)\nouter::inner = pure\nother = pure\n";
        assert_eq!(store(base, base), "no claims changed\n");
        assert_eq!(
            store(
                base,
                "outer::inner = effects(fs, network)\nouter::inner = pure\nother = pure\n"
            ),
            "\
store (lib)
  voided:
    outer::inner: more than one line, can't be told apart; compare by hand
      - outer::inner = effects(fs)
      + outer::inner = effects(fs, network)
"
        );
        // One of two removed: still voided, as nothing says which.
        assert_eq!(
            store(base, "outer::inner = pure\nother = pure\n"),
            "\
store (lib)
  voided:
    outer::inner: more than one line, can't be told apart; compare by hand
      - outer::inner = effects(fs)
"
        );
    }

    /// A crate file added or removed is coverage, and its lines are
    /// listed as added or removed, but a default removed with it is voided.
    #[test]
    fn files_added_and_removed() {
        let sim = file(
            "sim.lib",
            "# default `sim` = pure\nstep = pure  # default `sim`\ntrace = effects(console)\n",
        );
        let store = file("store.lib", "f = pure\n");
        let report = diff(vec![sim.clone()], vec![store.clone()]).unwrap();
        assert_eq!(
            report.to_string(),
            "\
sim (lib)
  voided:
    removed: default `sim` = pure  (1 function)
  coverage:
    file removed: sim.lib.claims
    removed: trace = effects(console)
store (lib)
  coverage:
    file added: store.lib.claims
    added: f = pure
"
        );
        assert!(report.is_voided());
        let report = diff(vec![store.clone()], vec![sim.clone(), store]).unwrap();
        assert_eq!(
            report.to_string(),
            "\
sim (lib)
  coverage:
    file added: sim.lib.claims
    added: default `sim` = pure  (1 function)
    added: trace = effects(console)
"
        );
        assert!(!report.is_voided());
    }

    /// Files are listed by name, whatever order they are given in.
    #[test]
    fn files_are_sorted_by_name() {
        let base = [
            file("store.lib", "f = pure\n"),
            file("app.bin", "g = pure\n"),
        ];
        let head = [
            file("app.bin", "g = effects(fs)\n"),
            file("store.lib", "f = effects(fs)\n"),
        ];
        let forward = report(&base, &head).to_string();
        let mut reversed_base = base.to_vec();
        reversed_base.reverse();
        assert_eq!(report(&reversed_base, &head).to_string(), forward);
        assert!(forward.starts_with("app (bin)\n"), "{forward}");
        assert!(forward.contains("\nstore (lib)\n"), "{forward}");
    }

    /// A v5 file has no `trait` mark: its lines take it from the other
    /// side's line for the same path, so the bump reports nothing, and a
    /// change across it is read with the trait's variance.
    #[test]
    fn a_v5_base_against_a_v6_head() {
        let v5 = |body: &str| vec![("store.lib.claims".to_owned(), file_v(5, "store.lib", body))];
        let v6 = |body: &str| vec![file("store.lib", body)];
        let old = "a = pure\norders::Notifier::notify = effects(network)\n";
        let new = "a = pure\norders::Notifier::notify = effects(network)  # trait\n";
        assert!(report(&v5(old), &v6(new)).is_empty());
        assert!(report(&v6(new), &v5(old)).is_empty());
        let narrowed = "a = pure\norders::Notifier::notify = pure  # trait\n";
        let expected = "\
store (lib)
  voided:
    orders::Notifier::notify = effects(network) -> pure  # trait
      effect removed: network (implementors of the trait)
      property added: idempotent (implementors of the trait)
      property added: pure (implementors of the trait)
";
        assert_eq!(report(&v5(old), &v6(narrowed)).to_string(), expected);
        // Both v5: nothing tells a trait method apart, and the report says
        // so.
        assert_eq!(
            report(&v5(old), &v5("a = pure\norders::Notifier::notify = pure\n")).to_string(),
            "\
store (lib)
  note: both sides are v5, which does not mark trait method declarations, so a change to one \
is read as an ordinary function's
  strengthened:
    orders::Notifier::notify = effects(network) -> pure
      effect removed: network
      property added: idempotent
      property added: pure
"
        );
    }

    /// A line whose claims come from a claims-table entry (#52) is diffed
    /// like any other: the entry widened voids it, narrowed strengthens it.
    /// Its claims moving to the table from a `#[warrant]` or a default is
    /// warrant weakened, the reverse strengthened (M3a, #61); between a
    /// `#[warrant]` and a default, both checked, it is coverage.
    #[test]
    fn a_line_from_the_claims_table() {
        let base = "\
legacy::sku = effects(db_read)  # table
orders::Notifier::notify = effects(network)  # trait, table
";
        let head = "\
legacy::sku = effects(db_read, network)  # table
orders::Notifier::notify = pure  # trait, table
";
        let report = report(&[file("store.lib", base)], &[file("store.lib", head)]);
        assert_eq!(
            report.to_string(),
            "\
store (lib)
  voided:
    legacy::sku = effects(db_read) -> effects(db_read, network)  # table
      effect added: network
    orders::Notifier::notify = effects(network) -> pure  # trait, table
      effect removed: network (implementors of the trait)
      property added: idempotent (implementors of the trait)
      property added: pure (implementors of the trait)
"
        );
        assert_eq!(
            store(head, base),
            "\
store (lib)
  voided:
    orders::Notifier::notify = pure -> effects(network)  # trait, table
      effect added: network (callers through the trait)
      property removed: idempotent (callers through the trait)
      property removed: pure (callers through the trait)
  strengthened:
    legacy::sku = effects(db_read, network) -> effects(db_read)  # table
      effect removed: network
"
        );
        // Where the claims come from: a `#[warrant]`, a default, the table.
        let base = "\
# default `store::old` = pure
a = pure
b = pure  # table
old::c = pure  # default `store::old`
old::d = pure  # table
";
        let head = "\
# default `store::old` = pure
a = pure  # table
b = pure
old::c = pure  # table
old::d = pure  # default `store::old`
";
        assert_eq!(
            store(base, head),
            "\
store (lib)
  warrant weakened:
    a = pure  # (none) -> table
      claims now from a claims-table entry: every item checked -> asserted
    old::c = pure  # default `store::old` -> table
      covered by default `store::old` -> claims from a claims-table entry: every item checked -> asserted
  strengthened:
    b = pure  # table -> (none)
      claims no longer from a claims-table entry: every item asserted -> checked
    old::d = pure  # table -> default `store::old`
      claims from a claims-table entry -> covered by default `store::old`: every item asserted -> checked
"
        );
        let moved = self::report(&[file("store.lib", base)], &[file("store.lib", head)]);
        assert!(!moved.is_voided());
        assert!(moved.reaches(Class::Weakened));
        assert_eq!(moved.count(Class::Weakened), 2);
        assert_eq!(moved.count(Class::Strengthened), 2);
        // A move to the table with a claim widened is voided, and says both.
        assert_eq!(
            store("a = pure\n", "a = effects(fs)  # table\n"),
            "\
store (lib)
  voided:
    a = pure -> effects(fs)  # (none) -> table
      effect added: fs
      property removed: idempotent
      property removed: pure
      claims now from a claims-table entry: every item checked -> asserted
"
        );
        // Between a `#[warrant]` and a default, both checked: coverage.
        assert_eq!(
            store(
                "# default `store` = pure\na = pure\n",
                "# default `store` = pure\na = pure  # default `store`\n"
            ),
            "\
store (lib)
  coverage:
    a = pure  # (none) -> default `store`
      no longer an exception: covered by default `store`
"
        );
    }

    /// A v6 file has no `table` lines: against a v7 one, the lines are
    /// added (or, backwards, removed) as coverage, which a note explains;
    /// a change to an entry across the bump can't be seen.
    #[test]
    fn a_v6_base_against_a_v7_head() {
        let v6 = |body: &str| vec![("app.bin.claims".to_owned(), file_v(6, "app.bin", body))];
        let v7 = |body: &str| vec![("app.bin.claims".to_owned(), file_v(7, "app.bin", body))];
        let old = "receipt::heading_text = pure\n";
        let new = "receipt::Heading::label = pure  # table\nreceipt::heading_text = pure\n";
        let forward = report(&v6(old), &v7(new));
        assert!(!forward.is_voided());
        assert_eq!(
            forward.to_string(),
            "\
app (bin)
  note: the base is v6, which has no lines for functions whose claims come from a claims-table \
entry, so the `table` lines are listed as added
  coverage:
    added: receipt::Heading::label = pure  # table
"
        );
        let backward = report(&v7(new), &v6(old));
        assert!(!backward.is_voided());
        assert_eq!(
            backward.to_string(),
            "\
app (bin)
  note: the head is v6, which has no lines for functions whose claims come from a claims-table \
entry, so the `table` lines are listed as removed
  coverage:
    removed: receipt::Heading::label = pure  # table
"
        );
        // No `table` line, no note; the header alone changes nothing.
        assert!(report(&v6(old), &v7(old)).is_empty());
        let v5 = vec![("app.bin.claims".to_owned(), file_v(5, "app.bin", old))];
        assert!(
            report(&v5, &v7(new))
                .to_string()
                .contains("the base is v5,")
        );
    }

    /// `fixtures/shop`'s snapshot, regenerated for v8, against itself as v5
    /// (the three trait method declarations unmarked, no `table` lines, no
    /// `warn` marks): only the `table` lines changed, added, and the `warn`
    /// marks are taken from the head, with a note.
    #[test]
    fn the_shop_across_the_bump() {
        let files = [
            (
                "app.bin.claims",
                include_str!("../../fixtures/shop/warrant/app.bin.claims"),
            ),
            (
                "sim.lib.claims",
                include_str!("../../fixtures/shop/warrant/sim.lib.claims"),
            ),
            (
                "store.lib.claims",
                include_str!("../../fixtures/shop/warrant/store.lib.claims"),
            ),
        ];
        let head: Vec<(String, String)> = files
            .iter()
            .map(|(name, text)| (name.to_string(), text.to_string()))
            .collect();
        let base: Vec<(String, String)> = head
            .iter()
            .map(|(name, text)| {
                let text: String = text
                    .replacen("# warrant claims v10:", "# warrant claims v5:", 1)
                    .lines()
                    .filter(|line| !line.ends_with("  # table"))
                    // `warn(...)` is the last mark: cut it off.
                    .map(|line| {
                        let line = line
                            .split_once("  # warn(")
                            .or_else(|| line.split_once(", warn("))
                            .map_or(line, |(kept, _)| kept);
                        format!("{line}\n")
                    })
                    .collect();
                let text = text
                    .replace("  # trait, ", "  # ")
                    .replace("  # trait\n", "\n");
                (name.clone(), text)
            })
            .collect();
        assert_ne!(base, head);
        assert!(base.iter().all(|(_, text)| !text.contains("trait\n")));
        assert!(base.iter().all(|(_, text)| !text.contains("warn(")));
        assert!(head.iter().any(|(_, text)| text.contains("warn(")));
        let report = report(&base, &head);
        assert!(!report.is_voided());
        assert_eq!(
            report.notes,
            [
                "the base is v5, which does not mark findings left at warn level, so its lines \
                 take their `warn` marks from the head's; a warning first left in this change \
                 is not reported"
            ]
        );
        let added: Vec<String> = report
            .files
            .iter()
            .flat_map(|file| &file.entries)
            .map(|entry| entry.what.to_string())
            .collect();
        assert_eq!(
            added,
            [
                "added: receipt::Heading::label = pure  # table",
                "added: legacy::sku = effects(db_read)  # table",
            ]
        );
    }

    /// A `warn` mark (#61) is a silencing mark like `allow` and `expect`:
    /// a lint added to it voids the line, one gone from all three
    /// strengthens it, and one moved between them changes no class.
    #[test]
    fn warn_marks_silence_like_allow_and_expect() {
        let base = "\
q = effects(db_read)
r = pure  # warn(warrant_unknown_callee)
s = pure  # allow(warrant_effects)
t = pure  # warn(warrant_effects)
u = effects(fs)  # warn(warrant_unknown_callee)
";
        let head = "\
q = effects(db_read)  # warn(warrant_unknown_callee)
r = pure
s = pure  # warn(warrant_effects)
t = pure  # allow(warrant_effects), warn(warrant_effects)
u = effects(fs)  # warn(warrant_effects, warrant_unknown_callee)
";
        let changed = report(&[file("app.bin", base)], &[file("app.bin", head)]);
        assert!(changed.is_voided());
        assert!(changed.notes.is_empty());
        assert_eq!(
            changed.to_string(),
            "\
app (bin)
  voided:
    q = effects(db_read)  # (none) -> warn(warrant_unknown_callee)
      lint silenced: warrant_unknown_callee (warn)
    u = effects(fs)  # warn(warrant_unknown_callee) -> warn(warrant_effects, warrant_unknown_callee)
      lint silenced: warrant_effects (warn)
  strengthened:
    r = pure  # warn(warrant_unknown_callee) -> (none)
      lint no longer silenced: warrant_unknown_callee
  coverage:
    s = pure  # allow(warrant_effects) -> warn(warrant_effects)
      lint moved: warrant_effects: allow -> warn
    t = pure  # warn(warrant_effects) -> allow(warrant_effects), warn(warrant_effects)
      lint moved: warrant_effects: warn -> allow, warn
"
        );
        // A line a default covers, added with the default, is folded into
        // it only when nothing on it was silenced, `warn` included.
        let covered = |body: &str| file("sim.lib", &format!("# default `sim` = pure\n{body}"));
        let added = report(
            &[file("sim.lib", "")],
            &[covered(
                "a = pure  # default `sim`\nb = pure  # default `sim`, warn(warrant_effects)\n",
            )],
        );
        assert_eq!(
            added.to_string(),
            "\
sim (lib)
  coverage:
    added: default `sim` = pure  (2 functions)
    added: b = pure  # default `sim`, warn(warrant_effects)
"
        );
    }

    /// A v7 file has no `warn` mark: its lines take theirs from the other
    /// side's, so the bump reports nothing, with a note for the whole report
    /// (#61). A warning first left in the same change is not seen; against
    /// a v8 base, the same change is voided.
    #[test]
    fn a_v7_base_against_a_v8_head() {
        let v7 = |body: &str| vec![("app.bin.claims".to_owned(), file_v(7, "app.bin", body))];
        let v8 = |body: &str| vec![file("app.bin", body)];
        let old = "quote_with_tax = effects(db_read)\nsku_for = effects(db_read)\n";
        let new = "quote_with_tax = effects(db_read)  # warn(warrant_unknown_callee)\n\
                   sku_for = effects(db_read)\n";
        let forward = report(&v7(old), &v8(new));
        assert!(!forward.is_voided());
        assert_eq!(
            forward.to_string(),
            "\
note: the base is v7, which does not mark findings left at warn level, so its lines take their \
`warn` marks from the head's; a warning first left in this change is not reported
no claims changed
"
        );
        let backward = report(&v8(new), &v7(old));
        assert!(!backward.is_voided() && backward.is_empty());
        assert_eq!(
            backward.notes,
            [
                "the head is v7, which does not mark findings left at warn level, so its lines \
                 take their `warn` marks from the base's; a warning first left in this change \
                 is not reported"
            ]
        );
        // Other changes are still reported, and compared with the marks
        // taken: here only the claims changed.
        let widened = "quote_with_tax = effects(db_read, network)  # warn(warrant_unknown_callee)\n\
                       sku_for = effects(db_read)\n";
        assert_eq!(
            report(&v7(old), &v8(widened)).to_string(),
            "\
note: the base is v7, which does not mark findings left at warn level, so its lines take their \
`warn` marks from the head's; a warning first left in this change is not reported
app (bin)
  voided:
    quote_with_tax = effects(db_read) -> effects(db_read, network)  # warn(warrant_unknown_callee)
      effect added: network
"
        );
        // No `warn` mark on the newer side: nothing to take, no note.
        let report_plain = report(&v7(old), &v8(old));
        assert!(report_plain.is_empty() && report_plain.notes.is_empty());
        // Both v8: the mark appearing voids the line.
        let both = report(&v8(old), &v8(new));
        assert!(both.is_voided() && both.notes.is_empty());
        assert_eq!(
            both.to_string(),
            "\
app (bin)
  voided:
    quote_with_tax = effects(db_read)  # (none) -> warn(warrant_unknown_callee)
      lint silenced: warrant_unknown_callee (warn)
"
        );
        // A v7 file can't have the mark.
        let error = diff(v7(new), v8(new)).unwrap_err();
        assert_eq!(error.side, Side::Base);
        assert_eq!(
            error.to_string(),
            "app.bin.claims: line 2: the `warn` mark is v8's, and the header says v7"
        );
    }

    /// A file that can't be read stops the diff, naming its side and file;
    /// base files are read first.
    #[test]
    fn an_unreadable_file_is_an_error() {
        let v4 = (
            "store.lib.claims".to_owned(),
            file_v(4, "store.lib", "f = pure\n"),
        );
        let bad = file("app.bin", "f = pure  # fails\n");
        let error = diff(vec![v4.clone()], vec![bad.clone()]).unwrap_err();
        assert_eq!(error.side, Side::Base);
        assert_eq!(
            error.to_string(),
            "store.lib.claims: line 1: the snapshot is format v4, too old to read (v5 to v10 are \
             read); rerun `cargo dylint` with a newer warrant-lint and commit the files"
        );
        let error = diff(vec![file("store.lib", "")], vec![bad]).unwrap_err();
        assert_eq!(error.side, Side::Head);
        assert_eq!(error.file, "app.bin.claims");
        assert_eq!(error.error.line, 2);
    }
}
