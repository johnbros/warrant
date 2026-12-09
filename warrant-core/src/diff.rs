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
//! `dylint.toml` voids the lines it gives claims to.
//!
//! A `dylint.toml` setting that changes what lines were checked against
//! without changing a line, `[warrant_lint] implicit_panics` (#57), is
//! compared too when each side's [`Settings`] are given
//! ([`diff_with_settings`]). It is reported once, in a section headed
//! `dylint.toml` before the crate files, with the number of lines whose
//! claims it bears on:
//!
//! ```text
//! dylint.toml
//!   voided:
//!     [warrant_lint] implicit_panics = "charge" -> unset ("ignore")  (4 functions)
//!       implicit panics no longer charged: a line without `may_panic` no longer rules out std's overflow, division by zero and indexing out of range
//!       lines without `may_panic`: app (bin) 1, store (lib) 3
//! ```

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use crate::{Claims, Effect, Marks, Property, ReadError, SnapshotFile, SnapshotLine};

/// Whether std's implicit panics are charged: `[warrant_lint]
/// implicit_panics` in `dylint.toml` (#57).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ImplicitPanics {
    /// `"ignore"`, the default: the built-in table as it is.
    Ignore,
    /// `"charge"`: `implicit_panics.toml` layered over the built-in table.
    Charge,
}

impl ImplicitPanics {
    /// The setting's value as `dylint.toml` spells it, if it is one.
    pub fn parse(value: &str) -> Option<ImplicitPanics> {
        match value {
            "ignore" => Some(ImplicitPanics::Ignore),
            "charge" => Some(ImplicitPanics::Charge),
            _ => None,
        }
    }

    /// How `dylint.toml` spells it.
    pub const fn as_str(self) -> &'static str {
        match self {
            ImplicitPanics::Ignore => "ignore",
            ImplicitPanics::Charge => "charge",
        }
    }
}

/// The settings in one revision's `dylint.toml` that change what its lines
/// were checked against without changing a line. The default is a
/// `dylint.toml` that sets none of them, or no `dylint.toml`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Settings {
    /// `[warrant_lint] implicit_panics`, `None` if unset.
    pub implicit_panics: Option<ImplicitPanics>,
}

impl Settings {
    /// Whether std's implicit panics were charged: set to `"charge"`.
    pub fn charges_implicit_panics(self) -> bool {
        self.implicit_panics == Some(ImplicitPanics::Charge)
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
    /// The claim reads the same to callers, but a property went from
    /// checked to asserted, so nothing proves it any more.
    Weakened,
    /// Safe for callers: the reverse of each voiding change, and a property
    /// going from asserted to checked.
    Strengthened,
    /// What is covered changed: a line or a crate file added or removed, a
    /// default added, a covered function turned exception or the reverse.
    /// Also where a line goes whose changes change no claim (a lint moved
    /// between `allow` and `expect`).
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
    /// The `dylint.toml` settings that changed, listed before the files
    /// under the heading `dylint.toml`; sorted by class, then key.
    pub(crate) config: Vec<Entry>,
    pub(crate) files: Vec<FileReport>,
    /// Said before everything else, each as `warning: ...`.
    pub(crate) warnings: Vec<String>,
    /// Said after the warnings, each as `note: ...`.
    pub(crate) notes: Vec<String>,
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
    /// A function's line added, removed or changed.
    Function {
        path: String,
        old: Option<SnapshotLine>,
        new: Option<SnapshotLine>,
    },
    /// Lines that share a path and can't be told apart.
    Duplicates { path: String },
    /// A `dylint.toml` setting, `[warrant_lint] key`, changed: its value on
    /// each side (`None` if unset, which means `default`). `count` says
    /// how many lines it bears on.
    Setting {
        key: &'static str,
        old: Option<&'static str>,
        new: Option<&'static str>,
        default: &'static str,
        count: String,
    },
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
                key,
                old,
                new,
                default,
                count,
            } => {
                let value = |value: &Option<&str>| match value {
                    Some(value) => format!("\"{value}\""),
                    None => format!("unset (\"{default}\")"),
                };
                write!(
                    f,
                    "[warrant_lint] {key} = {} -> {}  ({count})",
                    value(old),
                    value(new)
                )
            }
        }
    }
}

/// The kinds of entry, in the order they are listed within a class.
const FILE: u8 = 0;
const DEFAULT: u8 = 1;
const FUNCTION: u8 = 2;
const SETTING: u8 = 3;

impl Report {
    /// Whether nothing changed.
    pub fn is_empty(&self) -> bool {
        self.config.is_empty() && self.files.is_empty()
    }

    /// Whether anything was voided: what `cargo warrant diff` exits 1 for.
    pub fn is_voided(&self) -> bool {
        self.count(Class::Voided) > 0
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
    diff_with_settings(base, head, Settings::default(), Settings::default())
}

/// [`diff`], also comparing each side's `dylint.toml` [`Settings`].
pub fn diff_with_settings(
    base: impl IntoIterator<Item = (String, String)>,
    head: impl IntoIterator<Item = (String, String)>,
    base_settings: Settings,
    head_settings: Settings,
) -> Result<Report, DiffError> {
    let base = read_all(base, Side::Base)?;
    let head = read_all(head, Side::Head)?;
    let names: BTreeSet<&String> = base.keys().chain(head.keys()).collect();
    let files = names
        .into_iter()
        .filter_map(|name| diff_file(name, base.get(name), head.get(name)))
        .collect();
    let mut config: Vec<Entry> = implicit_panics_entry(&base, &head, base_settings, head_settings)
        .into_iter()
        .collect();
    sort_entries(&mut config);
    Ok(Report {
        config,
        files,
        warnings: Vec::new(),
        notes: Vec::new(),
    })
}

/// The entry for `[warrant_lint] implicit_panics`, if whether std's
/// implicit panics are charged changed. Turned off, it is voided: a line
/// without `may_panic` was checked to rule them out, and no longer is, so
/// its lines are counted at base. Turned on, it is strengthened, counted at
/// head. Lines marked `table` are not counted: nothing checked their
/// claims either way. A change between `"ignore"` and unset is none.
fn implicit_panics_entry(
    base: &BTreeMap<String, SnapshotFile>,
    head: &BTreeMap<String, SnapshotFile>,
    base_settings: Settings,
    head_settings: Settings,
) -> Option<Entry> {
    let (class, files, text) = match (
        base_settings.charges_implicit_panics(),
        head_settings.charges_implicit_panics(),
    ) {
        (true, false) => (
            Class::Voided,
            base,
            "implicit panics no longer charged: a line without `may_panic` no longer rules out \
             std's overflow, division by zero and indexing out of range",
        ),
        (false, true) => (
            Class::Strengthened,
            head,
            "implicit panics now charged: a line without `may_panic` now rules out std's \
             overflow, division by zero and indexing out of range",
        ),
        _ => return None,
    };
    let mut total = 0;
    let mut per_file = Vec::new();
    for file in files.values() {
        let count = file
            .lines
            .iter()
            .filter(|line| {
                !line.marks.is_table() && !line.claims.effects.contains(&Effect::MayPanic)
            })
            .count();
        if count > 0 {
            total += count;
            per_file.push(format!("{} ({}) {count}", file.crate_name, file.kind));
        }
    }
    let mut changes = vec![Change::affecting(class, text.to_owned(), Affects::Callers)];
    if !per_file.is_empty() {
        changes.push(Change::affecting(
            class,
            format!("lines without `may_panic`: {}", per_file.join(", ")),
            Affects::Callers,
        ));
    }
    let value = |settings: Settings| settings.implicit_panics.map(ImplicitPanics::as_str);
    Some(Entry {
        class,
        key: (SETTING, "implicit_panics".to_owned()),
        what: What::Setting {
            key: "implicit_panics",
            old: value(base_settings),
            new: value(head_settings),
            default: ImplicitPanics::Ignore.as_str(),
            count: plural(total, "function", "functions"),
        },
        changes,
        consumers: None,
    })
}

fn read_all(
    files: impl IntoIterator<Item = (String, String)>,
    side: Side,
) -> Result<BTreeMap<String, SnapshotFile>, DiffError> {
    let files: BTreeMap<String, String> = files.into_iter().collect();
    files
        .into_iter()
        .map(|(file, text)| match SnapshotFile::parse(&text) {
            Ok(snapshot) => Ok((file, snapshot)),
            Err(error) => Err(DiffError { side, file, error }),
        })
        .collect()
}

/// What one crate file's changes are, or `None` if it has none.
fn diff_file(
    name: &str,
    base: Option<&SnapshotFile>,
    head: Option<&SnapshotFile>,
) -> Option<FileReport> {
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
    for (path, (old, new)) in paths {
        if old.len() > 1 || new.len() > 1 {
            entries.extend(duplicates_entry(path, old, new));
            continue;
        }
        let (old, new) = (old.first().copied(), new.first().copied());
        if old == new {
            continue;
        }
        if let Some(module) = only_the_defaults_change(old, new, &base_defaults, &head_defaults) {
            folded.entry(module).or_default().push(path.to_owned());
            continue;
        }
        entries.push(line_entry(path, old, new));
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
        return None;
    }
    sort_entries(&mut entries);
    let file = head.or(base).expect("a file on at least one side");
    Some(FileReport {
        name: name.to_owned(),
        heading: format!("{} ({})", file.crate_name, file.kind),
        notes,
        entries,
    })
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
            line.marks.apart_from().is_empty()
                && line.marks.allowed().next().is_none()
                && line.marks.expected().next().is_none()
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

/// The entry for a function's line that changed, was added or was removed.
fn line_entry(path: &str, old: Option<&SnapshotLine>, new: Option<&SnapshotLine>) -> Entry {
    let key = (FUNCTION, path.to_owned());
    let what = What::Function {
        path: path.to_owned(),
        old: old.cloned(),
        new: new.cloned(),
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
    changes.extend(mark_changes(&old.marks, &new.marks));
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
/// (`allow` and `expect` compared as one set), parameters the claims hold
/// apart from, where the claims come from (the function's own `#[warrant]`,
/// a default, a claims-table entry), and the `trait` mark.
fn mark_changes(old: &Marks, new: &Marks) -> Vec<Change> {
    let mut changes = Vec::new();
    let lints = |marks: &Marks| -> BTreeMap<String, String> {
        let mut lints: BTreeMap<String, Vec<&str>> = BTreeMap::new();
        for lint in marks.allowed() {
            lints.entry(lint.to_owned()).or_default().push("allow");
        }
        for lint in marks.expected() {
            lints.entry(lint.to_owned()).or_default().push("expect");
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
    let text = match (source(old), source(new)) {
        (Source::Default(module), Source::Own) => {
            Some(format!("became an exception to default `{module}`"))
        }
        (Source::Own, Source::Default(module)) => Some(format!(
            "no longer an exception: covered by default `{module}`"
        )),
        (Source::Default(before), Source::Default(after)) if before != after => {
            Some(format!("covered by default `{before}` -> `{after}`"))
        }
        (Source::Own, Source::Table) => Some("claims now from a claims-table entry".to_owned()),
        (Source::Table, Source::Own) => {
            Some("claims no longer from a claims-table entry".to_owned())
        }
        (Source::Default(module), Source::Table) => Some(format!(
            "covered by default `{module}` -> claims from a claims-table entry"
        )),
        (Source::Table, Source::Default(module)) => Some(format!(
            "claims from a claims-table entry -> covered by default `{module}`"
        )),
        _ => None,
    };
    if let Some(text) = text {
        changes.push(Change::new(Some(Class::Coverage), text));
    }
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
        (format!("{name}.claims"), file_v(7, name, body))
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

    fn implicit(value: Option<ImplicitPanics>) -> Settings {
        Settings {
            implicit_panics: value,
        }
    }

    const CHARGE: Option<ImplicitPanics> = Some(ImplicitPanics::Charge);
    const IGNORE: Option<ImplicitPanics> = Some(ImplicitPanics::Ignore);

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
        let run = |base, head| {
            diff_with_settings(
                files.to_vec(),
                files.to_vec(),
                implicit(base),
                implicit(head),
            )
            .unwrap()
        };
        let off = run(CHARGE, None);
        assert_eq!(
            off.to_string(),
            "\
dylint.toml
  voided:
    [warrant_lint] implicit_panics = \"charge\" -> unset (\"ignore\")  (4 functions)
      implicit panics no longer charged: a line without `may_panic` no longer rules out std's \
overflow, division by zero and indexing out of range
      lines without `may_panic`: app (bin) 1, store (lib) 3
"
        );
        assert!(off.is_voided());
        assert_eq!(off.count(Class::Voided), 1);
        assert_eq!(
            run(CHARGE, IGNORE).to_string().lines().nth(2),
            Some("    [warrant_lint] implicit_panics = \"charge\" -> \"ignore\"  (4 functions)")
        );

        let on = run(IGNORE, CHARGE);
        assert_eq!(
            on.to_string(),
            "\
dylint.toml
  strengthened:
    [warrant_lint] implicit_panics = \"ignore\" -> \"charge\"  (4 functions)
      implicit panics now charged: a line without `may_panic` now rules out std's overflow, \
division by zero and indexing out of range
      lines without `may_panic`: app (bin) 1, store (lib) 3
"
        );
        assert!(!on.is_voided());
        assert_eq!(on.count(Class::Strengthened), 1);

        // What is charged is unchanged: nothing to report.
        for (base, head) in [
            (None, IGNORE),
            (IGNORE, None),
            (CHARGE, CHARGE),
            (None, None),
        ] {
            let report = run(base, head);
            assert!(report.is_empty(), "{base:?} -> {head:?}");
            assert_eq!(report.to_string(), "no claims changed\n");
        }
        assert_eq!(
            diff(files.to_vec(), files.to_vec()).unwrap(),
            run(None, None)
        );
    }

    /// The lines counted are each side's own: those at base when turned
    /// off, at head when turned on; the section comes before the files'
    /// changes, and none counted leaves no list.
    #[test]
    fn implicit_panics_with_other_changes() {
        let base = [file("store.lib", "a = pure\nb = effects(may_panic)\n")];
        let head = [file("store.lib", "a = effects(may_panic)\n")];
        let report = diff_with_settings(
            base.to_vec(),
            head.to_vec(),
            implicit(CHARGE),
            implicit(None),
        )
        .unwrap();
        assert_eq!(
            report.to_string(),
            "\
dylint.toml
  voided:
    [warrant_lint] implicit_panics = \"charge\" -> unset (\"ignore\")  (1 function)
      implicit panics no longer charged: a line without `may_panic` no longer rules out std's \
overflow, division by zero and indexing out of range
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
        let report = diff_with_settings(
            base.to_vec(),
            head.to_vec(),
            implicit(None),
            implicit(CHARGE),
        )
        .unwrap();
        assert!(
            report.to_string().starts_with(
                "\
dylint.toml
  strengthened:
    [warrant_lint] implicit_panics = unset (\"ignore\") -> \"charge\"  (0 functions)
      implicit panics now charged: a line without `may_panic` now rules out std's \
overflow, division by zero and indexing out of range
store (lib)
"
            ),
            "{report}"
        );
        assert_eq!(ImplicitPanics::parse("charge"), CHARGE);
        assert_eq!(ImplicitPanics::parse("ignore"), IGNORE);
        assert_eq!(ImplicitPanics::parse("true"), None);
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
    /// Its source changing is coverage.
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
  coverage:
    a = pure  # (none) -> table
      claims now from a claims-table entry
    b = pure  # table -> (none)
      claims no longer from a claims-table entry
    old::c = pure  # default `store::old` -> table
      covered by default `store::old` -> claims from a claims-table entry
    old::d = pure  # table -> default `store::old`
      claims from a claims-table entry -> covered by default `store::old`
"
        );
    }

    /// A v6 file has no `table` lines: against a v7 one, the lines are
    /// added (or, backwards, removed) as coverage, which a note explains;
    /// a change to an entry across the bump can't be seen.
    #[test]
    fn a_v6_base_against_a_v7_head() {
        let v6 = |body: &str| vec![("app.bin.claims".to_owned(), file_v(6, "app.bin", body))];
        let v7 = |body: &str| vec![file("app.bin", body)];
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

    /// `fixtures/shop`'s snapshot, regenerated for v7, against itself as v5
    /// (the three trait method declarations unmarked, no `table` lines):
    /// only the `table` lines changed, added.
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
                    .replacen("# warrant claims v7:", "# warrant claims v5:", 1)
                    .lines()
                    .filter(|line| !line.ends_with("  # table"))
                    .map(|line| format!("{line}\n"))
                    .collect();
                let text = text
                    .replace("  # trait, ", "  # ")
                    .replace("  # trait\n", "\n");
                (name.clone(), text)
            })
            .collect();
        assert_ne!(base, head);
        assert!(base.iter().all(|(_, text)| !text.contains("trait\n")));
        let report = report(&base, &head);
        assert!(!report.is_voided());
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
            "store.lib.claims: line 1: the snapshot is format v4, too old to read (v5 to v7 are \
             read); rerun `cargo dylint` with a newer warrant-lint and commit the files"
        );
        let error = diff(vec![file("store.lib", "")], vec![bad]).unwrap_err();
        assert_eq!(error.side, Side::Head);
        assert_eq!(error.file, "app.bin.claims");
        assert_eq!(error.error.line, 2);
    }
}
