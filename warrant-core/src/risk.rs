//! The risk map (Milestone 3, #61, provisional): what backs each claim the
//! committed snapshots make, and which claims rest on less than a proof.
//!
//! [`risk`] takes one revision's snapshot files, `(file name, text)`, and
//! its `dylint.toml` ([`Settings`]), and returns a [`Report`] whose
//! `Display` is the output of `cargo warrant risk`:
//!
//! ```text
//! trusted, not listed: warrant-lint, and its built-in claims table for the standard library
//! assumed: the snapshot files are what warrant-lint computes, from a run that passed (`cargo warrant check`)
//! implicit panics: none charged (`implicit_panics` unset): `pure`, or an effects bound without `may_panic`, rules out explicit panics only
//! pointer widths: `deterministic` covers machines of the checked target's width (`pointer_widths` unset): an `as` cast whose result depends on the width is not checked
//! wire: none
//!
//! 3 claim items on 2 lines in 1 file: 1 proven, 2 not
//!   silenced: 0
//!   silenced by configuration: 0 entries
//!   asserted, `assert(...)`: 1
//!   asserted, `table`: 1
//!   asserted by configuration: 0 entries
//!   asserted by flux: 0 functions
//!   conditional: 0
//! by file:
//!   store (lib): 3 claim items on 2 lines: 1 proven, 2 not
//!
//! asserted, `assert(...)`: nothing checks the body for the property
//!   store (lib)
//!     db::set_price = assert(idempotent), effects(db_write)
//!       idempotent: assert(idempotent)
//!
//! asserted, `table`: the claims are a dylint.toml entry's, and nothing checks the body against them
//!   store (lib)
//!     legacy::sku = effects(db_read)  # table
//!       effects(db_read): "store::legacy::*" = "effects(db_read)"
//! ```
//!
//! A warrant belongs to each claim item, not to a line ([`Item`]): the
//! effects bound, and each property besides `pure` that the line does not
//! get by implication. Each item has one [`Level`], the weakest that
//! applies: *silenced* (a lint in the line's `allow`, `expect` or `warn`
//! marks reaches it, [`reaches`]), *asserted* (the line is marked `table`,
//! or the property is written `assert(...)`), *conditional* (the line is
//! marked `apart from`), else *proven*. The project's `dylint.toml`
//! entries that no line carries are listed as entries: *asserted by
//! configuration*, or, for a `[warrant_lint.claims]` entry that claims more
//! than warrant-lint's built-in table has for its key, *silenced by
//! configuration*, since it overrules what Warrant decided, as `diff`
//! voids it (#71).
//!
//! The wire files (M4a) are read for the header's `wire:` line and the
//! sections after the reasons': their blocks that are not proven, and
//! their evidence lines (M4b), one per `roundtrip(...)` or
//! `canonical(...)` claim, each *tested* (a test runs Warrant's check over
//! both functions; listed after the conditional sections) or *asserted*
//! (none does). A kept block is *tested* rather than *asserted* when its
//! file has a golden line for it that counts values and no outside line
//! (M4c): a test compares the encodings of chosen values with committed
//! bytes, and they reach every member of the group, since the map can't
//! tell which members the keep changed. Between them, the
//! levels go proven, conditional, tested, asserted, silenced.
//!
//! Nothing is built: the items and their warrants follow from the lines'
//! claims and marks alone. The text depends only on the files and the
//! settings: files by name, lines as each file orders them, entries by key.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use crate::diff::markdown::{code, text};
use crate::diff::{Builtin, Settings, beyond, without_generic_args};
use crate::proofs::{PROOFS_EXTENSION, ProofsFile, ProofsHeader, Verdict, Verifier};
use crate::wire::{Block, Evidence, GoldenEvidence, Level as WireLevel, WIRE_EXTENSION, WireFile};

/// A wire block's golden lines and outside lines (M4c), in the risk map.
type GoldenOf = (Vec<GoldenEvidence>, Vec<String>);

/// How many of a kept group's members golden bytes do not reach the map
/// names (M4c).
const SHOWN_OUTSIDE: usize = 5;

/// The header's line on what `value` charges, for `subject` ("implicit
/// panics", or in a module, #113), written in `dylint.toml` as `written`.
fn panics_line(subject: String, value: &ImplicitPanics, written: &str) -> String {
    if value.is_ignore() {
        return format!(
            "{subject}: none charged ({written}): `pure`, or an effects bound without \
             `may_panic`, rules out explicit panics only"
        );
    }
    let names = |kinds: Vec<PanicKind>| {
        let names: Vec<String> = kinds.iter().map(|kind| format!("`{kind}`")).collect();
        names.join(", ")
    };
    let left: Vec<PanicKind> = PanicKind::ALL
        .into_iter()
        .filter(|&kind| !value.charges(kind))
        .collect();
    let left = if left.is_empty() {
        String::new()
    } else {
        format!("; not charged: {}", names(left))
    };
    format!(
        "{subject} charged as `may_panic`: {} ({written}): `pure`, or an effects bound without \
         `may_panic`, rules those out too{left}",
        names(value.kinds().collect())
    )
}
use crate::{
    Claims, ImplicitPanics, PanicKind, PointerWidths, Property, ReadError, SnapshotFile,
    SnapshotLine,
};

/// One claim callers rely on: a line has one to three.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Item {
    /// A property besides `pure`, `deterministic` or `idempotent`, that the
    /// line does not get by implication (`pure` and `deterministic` each
    /// imply `idempotent`, which then has no item of its own).
    Property(Property),
    /// The effects bound: no effect beyond the line's. Spelled `pure`,
    /// `effects(...)` or `no effects`.
    Bound,
}

impl Item {
    /// The items of a line with `claims`, in canonical order: properties,
    /// then the bound.
    pub fn of(claims: &Claims) -> Vec<Item> {
        let mut items = Vec::new();
        if claims.is_deterministic() {
            items.push(Item::Property(Property::Deterministic));
        }
        if claims.is_idempotent() && !claims.is_pure() && !claims.is_deterministic() {
            items.push(Item::Property(Property::Idempotent));
        }
        items.push(Item::Bound);
        items
    }

    /// How the report names the item on a line with `claims`.
    fn name(self, claims: &Claims) -> String {
        match self {
            Item::Property(property) => property.name().to_owned(),
            Item::Bound if claims.is_pure() => "pure".to_owned(),
            Item::Bound if claims.effects.is_empty() => "no effects".to_owned(),
            Item::Bound => {
                let names: Vec<&str> = claims.effects.iter().map(|e| e.name()).collect();
                format!("effects({})", names.join(", "))
            }
        }
    }
}

/// Whether a finding of `lint`, silenced or left at warn level on a line
/// with `claims`, undermines `item`: what the lint reports about
/// (*One cause, one diagnostic*). `warrant_effects` reaches the bound and
/// `deterministic` (an effect a `deterministic` function can't have is
/// reported only as `warrant_effects`); `warrant_unverified` the bound and
/// every property the line checks ([`Claims::checked_properties`]);
/// `warrant_unknown_callee` the bound; `warrant_idempotent` and
/// `warrant_deterministic` their property. A lint not in this table
/// reaches every item: unknown is not pure.
pub fn reaches(lint: &str, item: Item, claims: &Claims) -> bool {
    use Property::{Deterministic, Idempotent};
    match lint {
        "warrant_effects" => matches!(item, Item::Bound | Item::Property(Deterministic)),
        "warrant_unverified" => match item {
            Item::Bound => true,
            Item::Property(property) => claims.checked_properties().contains(&property),
        },
        "warrant_unknown_callee" => item == Item::Bound,
        "warrant_idempotent" => item == Item::Property(Idempotent),
        "warrant_deterministic" => item == Item::Property(Deterministic),
        _ => true,
    }
}

/// What backs one item, from the weakest to the strongest.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Level {
    /// The lint found something against the item and the build passed:
    /// the marks that say so, as `allow(...), expect(...), warn(...)` with
    /// only the lints that reach the item.
    Silenced(String),
    /// Asserted: the property is written `assert(...)`.
    Assert(Property),
    /// Asserted: the line's claims are a `dylint.toml` entry's (`table`):
    /// the entry, `"pattern" = "claims"`, or `None` when no entry matches
    /// the line any more.
    Table(Option<String>),
    /// Proven apart from these parameters (`apart from`).
    Conditional(Vec<String>),
    /// Proven by the verifier only for the arguments its `requires` allows
    /// (`by(flux, requires)`, M3c): callers keep to it.
    Requires(Verifier),
    /// Proven.
    Proven,
    /// Proven, with the panics the lint charged in the body discharged by a
    /// verifier's proof (`by(flux)`, M3c).
    ProvenBy(Verifier),
}

/// The reasons the report lists, one section each, weakest first.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Reason {
    /// Items the lint found something against, and the build passed.
    Silenced,
    /// `[warrant_lint.claims]` entries that claim more than warrant-lint's
    /// built-in table for their key.
    Overridden,
    /// Properties written `assert(...)`.
    Assert,
    /// Items of lines marked `table`.
    Table,
    /// `dylint.toml` entries that no line carries.
    Configuration,
    /// Functions a verifier takes on trust (`trusted` in a proofs file,
    /// M3c), whose proofs others rest on.
    Trusted,
    /// Items of lines marked `apart from` or `by(flux, requires)`.
    Conditional,
}

impl Reason {
    /// Every reason, in the order the report lists them.
    pub const ALL: [Reason; 7] = [
        Reason::Silenced,
        Reason::Overridden,
        Reason::Assert,
        Reason::Table,
        Reason::Configuration,
        Reason::Trusted,
        Reason::Conditional,
    ];

    /// The name the report counts it by.
    pub const fn name(self) -> &'static str {
        match self {
            Reason::Silenced => "silenced",
            Reason::Overridden => "silenced by configuration",
            Reason::Assert => "asserted, `assert(...)`",
            Reason::Table => "asserted, `table`",
            Reason::Configuration => "asserted by configuration",
            Reason::Trusted => "asserted by flux",
            Reason::Conditional => "conditional",
        }
    }

    /// What the reason means, after its name in its section's heading.
    pub const fn means(self) -> &'static str {
        match self {
            Reason::Silenced => "the lint found something against the item, and the build passed",
            Reason::Overridden => {
                "dylint.toml entries that claim more than warrant-lint's built-in table for \
                 their key, so the lint passes what it would report"
            }
            Reason::Assert => "nothing checks the body for the property",
            Reason::Table => {
                "the claims are a dylint.toml entry's, and nothing checks the body against them"
            }
            Reason::Configuration => "dylint.toml entries no line carries, which nothing checks",
            Reason::Trusted => {
                "functions the verifier takes on trust (`trusted` in a proofs file), which the \
                 proofs of their callers rest on"
            }
            Reason::Conditional => {
                "proven apart from what callers pass, or, under `by(flux, requires)`, for the \
                 arguments the proof's `requires` allows; callers with claims are checked at \
                 the call, callers without are not"
            }
        }
    }

    /// Whether it counts entries (of `dylint.toml`, or of proofs files)
    /// rather than items.
    pub const fn counts_entries(self) -> bool {
        matches!(
            self,
            Reason::Overridden | Reason::Configuration | Reason::Trusted
        )
    }

    /// What an entry it counts is called, one and many.
    const fn entry_words(self) -> (&'static str, &'static str) {
        match self {
            Reason::Trusted => ("function", "functions"),
            _ => ("entry", "entries"),
        }
    }
}

impl Level {
    /// The reason it is listed under, `None` if proven.
    pub fn reason(&self) -> Option<Reason> {
        match self {
            Level::Silenced(_) => Some(Reason::Silenced),
            Level::Assert(_) => Some(Reason::Assert),
            Level::Table(_) => Some(Reason::Table),
            Level::Conditional(_) | Level::Requires(_) => Some(Reason::Conditional),
            Level::Proven | Level::ProvenBy(_) => None,
        }
    }

    /// Its cause, as the report says it after the item's name.
    fn cause(&self) -> String {
        match self {
            Level::Silenced(marks) => marks.clone(),
            Level::Assert(property) => format!("assert({property})"),
            Level::Table(Some(entry)) => entry.clone(),
            Level::Table(None) => "no entry found".to_owned(),
            Level::Conditional(names) => {
                let names: Vec<String> = names.iter().map(|n| format!("`{n}`")).collect();
                format!("apart from {}", names.join(", "))
            }
            Level::Requires(verifier) => format!("by({verifier}, requires)"),
            Level::Proven => "proven".to_owned(),
            Level::ProvenBy(verifier) => format!("by({verifier})"),
        }
    }
}

/// The level of `item` on `line`, the weakest that applies; `entry` is the
/// claims-table entry a `table` line comes from, if one is found.
fn level(line: &SnapshotLine, item: Item, entry: Option<&str>) -> Level {
    let marks = &line.marks;
    let lints: Vec<(&str, &str)> = marks
        .allowed()
        .map(|lint| ("allow", lint))
        .chain(marks.expected().map(|lint| ("expect", lint)))
        .chain(marks.warned().map(|lint| ("warn", lint)))
        .collect();
    let items = Item::of(&line.claims);
    // A lint that reaches no item of its line can't be placed: it is taken
    // to reach every item, so that its mark is not lost.
    let reached = |lint: &str| {
        reaches(lint, item, &line.claims)
            || !items
                .iter()
                .any(|&other| reaches(lint, other, &line.claims))
    };
    let mut silenced: Vec<String> = Vec::new();
    for list in ["allow", "expect", "warn"] {
        let names: Vec<&str> = lints
            .iter()
            .filter(|(kind, lint)| *kind == list && reached(lint))
            .map(|(_, lint)| *lint)
            .collect();
        if !names.is_empty() {
            silenced.push(format!("{list}({})", names.join(", ")));
        }
    }
    if !silenced.is_empty() {
        return Level::Silenced(silenced.join(", "));
    }
    if marks.is_table() {
        return Level::Table(entry.map(str::to_owned));
    }
    if let Item::Property(property) = item
        && line.claims.is_asserted(property)
    {
        return Level::Assert(property);
    }
    if !marks.apart_from().is_empty() {
        return Level::Conditional(marks.apart_from().to_vec());
    }
    // A proof discharges `may_panic` charges: the effects bound's.
    match marks.proof() {
        Some(proof) if item == Item::Bound && proof.requires => Level::Requires(proof.verifier),
        Some(proof) if item == Item::Bound => Level::ProvenBy(proof.verifier),
        _ => Level::Proven,
    }
}

/// A snapshot file that could not be read, so no report was made.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RiskError {
    /// The file's name, as given to [`risk`].
    pub file: String,
    /// What is wrong with it.
    pub error: ReadError,
}

impl fmt::Display for RiskError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.file, self.error)
    }
}

impl std::error::Error for RiskError {}

/// The result of [`risk`]. Its `Display` is the report's text, which ends
/// with a newline; [`Report::markdown`] is the same as Markdown.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Report {
    /// `[warrant_lint] implicit_panics`, or its table (#113).
    implicit: crate::implicit::Scoped,
    /// The crates with a claims snapshot, by name: a key of that table for
    /// any other charges nothing (#119).
    crates: BTreeSet<String>,
    /// `[warrant_lint] pointer_widths` (#72), `None` if unset.
    pointer_widths: Option<PointerWidths>,
    /// Each crate file, by file name.
    files: Vec<FileRisk>,
    /// The `dylint.toml` entries listed, by reason.
    entries: Vec<ConfigEntry>,
    /// Said after the counts, each as `note: ...`.
    notes: Vec<String>,
    /// The proofs files' headers, each with the crates whose proofs it
    /// covers, for the header's trusted base (M3c): only crates whose
    /// claims snapshot has a line with a `by(..)` mark (#112).
    verifiers: Vec<(ProofsHeader, Vec<String>)>,
    /// The crates with a proofs file that discharges nothing, since no
    /// line of their claims snapshot has a `by(..)` mark, each with how
    /// many entries the file has (#112).
    idle_proofs: Vec<(String, usize)>,
    /// The functions proofs files mark `trusted`: `(crate heading, path)`.
    trusted: Vec<(String, String)>,
    /// The wire files' blocks (M4a), each with its file's crate heading,
    /// its level ([`WireFile::level`]) and its file's golden and outside
    /// lines for it (M4c), by file, then constant.
    wire: Vec<(String, Block, WireLevel, GoldenOf)>,
    /// How many wire files there are.
    wire_files: usize,
    /// The wire files' evidence lines (M4b), one per codec claim, each with
    /// its file's crate heading, by file, then line.
    codec: Vec<(String, Evidence)>,
}

/// One crate file's items.
#[derive(Clone, Debug, PartialEq, Eq)]
struct FileRisk {
    /// `crate (kind)`.
    heading: String,
    /// Each function's line, as the file orders them, with each item's
    /// level.
    lines: Vec<(SnapshotLine, Vec<(Item, Level)>)>,
}

impl FileRisk {
    fn items(&self) -> impl Iterator<Item = &Level> {
        self.lines
            .iter()
            .flat_map(|(_, items)| items.iter().map(|(_, level)| level))
    }

    fn count(&self, reason: Option<Reason>) -> usize {
        self.items()
            .filter(|level| level.reason() == reason)
            .count()
    }
}

/// A `dylint.toml` entry the report lists.
#[derive(Clone, Debug, PartialEq, Eq)]
struct ConfigEntry {
    /// [`Reason::Overridden`] or [`Reason::Configuration`].
    reason: Reason,
    /// The crate it names: its key's first segment.
    krate: String,
    /// Claims entries before defaults, then by key.
    order: (u8, String),
    /// `[section] "key" = "claims"`, and what follows it on its line.
    line: String,
    /// Indented lines under it.
    details: Vec<String>,
}

/// The risk map of one revision: its snapshot files, each `(file name,
/// text)` with unique names (`store.lib.claims`), and its `dylint.toml`
/// `settings`, whose claims entries are compared with warrant-lint's
/// `builtin` table. Fails on the first file, by name, that
/// [`SnapshotFile::parse`] can't read.
pub fn risk(
    files: impl IntoIterator<Item = (String, String)>,
    settings: &Settings,
    builtin: &Builtin,
) -> Result<Report, RiskError> {
    let files: BTreeMap<String, String> = files.into_iter().collect();
    let mut read = Vec::new();
    let mut proofs = Vec::new();
    let mut wire = Vec::new();
    let mut wire_files = 0;
    let mut codec = Vec::new();
    for (file, text) in files {
        if file.ends_with(&format!(".{WIRE_EXTENSION}")) {
            match WireFile::parse(&text) {
                Ok(read) => {
                    wire_files += 1;
                    let heading = format!("{} ({})", read.crate_name, read.kind);
                    codec.extend(
                        read.evidence
                            .iter()
                            .map(|line| (heading.clone(), line.clone())),
                    );
                    wire.extend(read.blocks.iter().map(|block| {
                        let golden = read
                            .golden_of(&block.constant)
                            .into_iter()
                            .cloned()
                            .collect();
                        let outside = read
                            .outside_of(&block.constant)
                            .into_iter()
                            .map(str::to_owned)
                            .collect();
                        (
                            heading.clone(),
                            block.clone(),
                            read.level(block),
                            (golden, outside),
                        )
                    }));
                }
                Err(error) => {
                    return Err(RiskError {
                        file,
                        error: error.into(),
                    });
                }
            }
            continue;
        }
        if file.ends_with(&format!(".{PROOFS_EXTENSION}")) {
            match ProofsFile::parse(&text) {
                Ok(read) => proofs.push(read),
                Err(error) => {
                    return Err(RiskError {
                        file,
                        error: error.into(),
                    });
                }
            }
            continue;
        }
        match SnapshotFile::parse(&text) {
            Ok(snapshot) => read.push(snapshot),
            Err(error) => return Err(RiskError { file, error }),
        }
    }
    // The crates whose claims snapshot has a line a proof discharged
    // charges on: the trusted base names a verifier only for those (#112).
    let marked: BTreeSet<String> = read
        .iter()
        .filter(|file| file.lines.iter().any(|line| line.marks.proof().is_some()))
        .map(|file| format!("{} ({})", file.crate_name, file.kind))
        .collect();
    let mut verifiers: Vec<(ProofsHeader, Vec<String>)> = Vec::new();
    let mut idle_proofs = Vec::new();
    let mut trusted = Vec::new();
    for file in &proofs {
        let heading = format!("{} ({})", file.crate_name, file.kind);
        trusted.extend(
            file.entries
                .iter()
                .filter(|entry| entry.verdict == Verdict::Trusted)
                .map(|entry| (heading.clone(), entry.path.clone())),
        );
        if !marked.contains(&heading) {
            idle_proofs.push((heading, file.entries.len()));
            continue;
        }
        match verifiers
            .iter_mut()
            .find(|(header, _)| *header == file.header)
        {
            Some((_, crates)) => crates.push(heading.clone()),
            None => verifiers.push((file.header.clone(), vec![heading])),
        }
    }
    verifiers.sort();
    idle_proofs.sort();

    let mut notes = Vec::new();
    let mut carried: BTreeSet<&str> = BTreeSet::new();
    let mut report_files = Vec::new();
    for file in &read {
        let heading = format!("{} ({})", file.crate_name, file.kind);
        if file.version < 7 {
            notes.push(format!(
                "{heading} is v{}, which has no lines for functions whose claims come from a \
                 claims-table entry, so the entries they come from are listed under \
                 configuration",
                file.version
            ));
        }
        if file.version < 8 {
            notes.push(format!(
                "{heading} is v{}, which does not mark findings left at warn level, so such a \
                 finding is not seen and its item counts as proven",
                file.version
            ));
        }
        let mut lines = Vec::new();
        for line in &file.lines {
            let entry = line
                .marks
                .is_table()
                .then(|| {
                    let key = format!("{}::{}", file.crate_name, without_generic_args(&line.path));
                    settings.claims.lookup(&key)
                })
                .flatten();
            if let Some(entry) = entry {
                carried.insert(entry.pattern.as_str());
            }
            let entry = entry.map(|entry| format!("\"{}\" = \"{}\"", entry.pattern, entry.claims));
            let items = Item::of(&line.claims)
                .into_iter()
                .map(|item| (item, level(line, item, entry.as_deref())))
                .collect();
            lines.push((line.clone(), items));
        }
        report_files.push(FileRisk { heading, lines });
    }

    let crates: BTreeSet<&str> = read.iter().map(|file| file.crate_name.as_str()).collect();
    // The crate a key names first; an impl key's is its type's (#78).
    let first_segment = |key: &str| crate::key_crate(key).to_owned();
    let implicit = settings.scoped().union();
    let mut entries = Vec::new();
    for entry in settings.claims.entries() {
        let key = entry.pattern.as_str();
        if carried.contains(key) {
            continue;
        }
        let krate = first_segment(key);
        let mut line = format!("[warrant_lint.claims] \"{key}\" = \"{}\"", entry.claims);
        let mut reason = Reason::Configuration;
        let mut details = Vec::new();
        if let Some((built_in, layer)) = builtin.overridden(key, &implicit) {
            let layer = layer.map_or_else(String::new, |kind| {
                format!(" (one of its implicit panics, `{kind}` in `implicit_panics`)")
            });
            let replaced = format!(
                "the built-in table's \"{}\" = \"{}\"{layer}",
                built_in.pattern, built_in.claims
            );
            let more = beyond(&entry.claims, &built_in.claims);
            if more.is_empty() {
                line.push_str(&format!(": replaces {replaced}"));
            } else {
                reason = Reason::Overridden;
                details.push(format!("overrides {replaced}"));
                details.extend(
                    more.into_iter()
                        .map(|item| format!("beyond the built-in entry: {item}")),
                );
            }
        } else if crates.contains(krate.as_str()) {
            line.push_str(&format!(": no `table` line in `{krate}` comes from it"));
        }
        entries.push(ConfigEntry {
            reason,
            krate,
            order: (0, key.to_owned()),
            line,
            details,
        });
    }
    for entry in settings.defaults.entries() {
        let key = entry.pattern.as_str();
        let krate = first_segment(key);
        if crates.contains(krate.as_str()) {
            continue;
        }
        entries.push(ConfigEntry {
            reason: Reason::Configuration,
            order: (1, key.to_owned()),
            line: format!(
                "[warrant_lint.default] \"{key}\" = \"{}\": no snapshot file for `{krate}`",
                entry.claims
            ),
            krate,
            details: Vec::new(),
        });
    }
    entries.sort_by(|a, b| (a.reason, &a.krate, &a.order).cmp(&(b.reason, &b.krate, &b.order)));

    Ok(Report {
        implicit: settings.scoped(),
        crates: read.iter().map(|file| file.crate_name.clone()).collect(),
        pointer_widths: settings.pointer_widths.clone(),
        files: report_files,
        entries,
        notes,
        verifiers,
        idle_proofs,
        trusted,
        wire,
        wire_files,
        codec,
    })
}

impl Report {
    /// How many claim items the files have.
    pub fn items(&self) -> usize {
        self.files.iter().map(|file| file.items().count()).sum()
    }

    /// How many function lines the files have.
    pub fn lines(&self) -> usize {
        self.files.iter().map(|file| file.lines.len()).sum()
    }

    /// How many items are proven.
    pub fn proven(&self) -> usize {
        self.files.iter().map(|file| file.count(None)).sum()
    }

    /// How many items are proven with a verifier's proof discharging the
    /// panics the lint charged (`by(flux)`).
    pub fn proven_by(&self) -> usize {
        self.files
            .iter()
            .flat_map(FileRisk::items)
            .filter(|level| matches!(level, Level::ProvenBy(_)))
            .count()
    }

    /// How many items, or for [`Reason::counts_entries`] entries, are listed
    /// under `reason`.
    pub fn count(&self, reason: Reason) -> usize {
        if reason == Reason::Trusted {
            self.trusted.len()
        } else if reason.counts_entries() {
            self.entries.iter().filter(|e| e.reason == reason).count()
        } else {
            self.files.iter().map(|file| file.count(Some(reason))).sum()
        }
    }

    /// The header's lines: the trusted base, what is assumed, the
    /// implicit panics charged, and the pointer widths `deterministic`
    /// covers (#72); then, for each proofs file header, the verifier the
    /// `by(...)` marks trust (M3c), and the proofs files no mark comes from
    /// (#112).
    fn header(&self) -> Vec<String> {
        let layered = if self.implicit.is_ignore() {
            ""
        } else {
            ", with the implicit panics `implicit_panics` selects"
        };
        // The default, then each entry of the table (#113).
        let mut panics = vec![panics_line(
            if self.implicit.modules.is_empty() {
                "implicit panics".to_owned()
            } else {
                "implicit panics where no entry below decides".to_owned()
            },
            &self.implicit.default.clone().unwrap_or_default(),
            &self.implicit.quote(None),
        )];
        panics.extend(self.implicit.modules.entries().map(|(key, value)| {
            // A key whose crate has no snapshot charges nothing (#119).
            let krate = crate::diff::key_crate(key);
            if !self.crates.contains(krate) {
                return format!(
                    "implicit panics in `{key}`: the key matches nothing, as no claims snapshot \
                     is of a crate `{krate}` ({})",
                    self.implicit.quote(Some(key))
                );
            }
            panics_line(
                format!("implicit panics in `{key}`"),
                value,
                &self.implicit.quote(Some(key)),
            )
        }));
        [
            format!(
                "trusted, not listed: warrant-lint, and its built-in claims table for the \
                 standard library{layered}"
            ),
            "assumed: the snapshot files are what warrant-lint computes, from a run that \
             passed (`cargo warrant check`)"
                .to_owned(),
        ]
        .into_iter()
        .chain(panics)
        .chain([self.widths_line(), self.wire_line()])
        .chain(self.verifiers.iter().map(|(header, crates)| {
            let settings = if header.settings.is_empty() {
                "no settings".to_owned()
            } else {
                format!("settings `{}`", header.settings_text())
            };
            format!(
                "trusted for `by({})` marks: {} at {}, with {settings}, for {} targets: {}",
                header.verifier,
                header.verifier,
                header.commit,
                crate::widths::width_phrase(&header.pointer_widths),
                crates.join(", ")
            )
        }))
        .chain(self.idle_proofs_line())
        .collect()
    }

    /// The header's line on the proofs files that discharge nothing (#112):
    /// no line of their crate's claims snapshot has a `by(..)` mark, so no
    /// claim rests on the verifier, and it is not in the trusted base. Say,
    /// before `cargo warrant check` writes the marks a new proofs file
    /// makes, or where every charge the file could discharge was already
    /// ruled out.
    fn idle_proofs_line(&self) -> Option<String> {
        if self.idle_proofs.is_empty() {
            return None;
        }
        let files: Vec<String> = self
            .idle_proofs
            .iter()
            .map(|(heading, entries)| {
                format!("{heading}, {}", plural(*entries, "entry", "entries"))
            })
            .collect();
        Some(format!(
            "proofs files discharging no charge (no line of the crate's claims snapshot has a \
             `by(..)` mark): {}",
            files.join("; ")
        ))
    }

    /// The header's line on the wire files (M4a): how many versions they
    /// record, at each level, how many codec claims and how many of them
    /// are tested (M4b), and the trusted base their fingerprints rest on;
    /// `wire: none` without wire files.
    fn wire_line(&self) -> String {
        if self.wire_files == 0 {
            return "wire: none".to_owned();
        }
        let codec = if self.codec.is_empty() {
            String::new()
        } else {
            let tested = self.codec.iter().filter(|(_, line)| line.tested()).count();
            let mut levels = vec![format!("{tested} tested")];
            if tested < self.codec.len() {
                levels.push(format!(
                    "{} asserted (not tested)",
                    self.codec.len() - tested
                ));
            }
            format!(
                "; {}: {}",
                plural(self.codec.len(), "codec claim", "codec claims"),
                levels.join(", ")
            )
        };
        if self.wire.is_empty() {
            return format!(
                "wire: no versions in {}{codec}",
                plural(self.wire_files, "file", "files")
            );
        }
        let count = |level: WireLevel| {
            self.wire
                .iter()
                .filter(|(_, _, at, _)| *at == level)
                .count()
        };
        let mut levels = vec![format!("{} proven", count(WireLevel::Proven))];
        for (level, word) in [
            (WireLevel::Conditional, "conditional"),
            (WireLevel::Tested, "tested (kept, golden bytes)"),
            (WireLevel::Asserted, "asserted (kept)"),
        ] {
            let n = count(level);
            if n > 0 {
                levels.push(format!("{n} {word}"));
            }
        }
        format!(
            "wire: {} in {}: {}{codec}; std is trusted by the pinned toolchain, and each \
             dependency by its version",
            plural(self.wire.len(), "version", "versions"),
            plural(self.wire_files, "file", "files"),
            levels.join(", ")
        )
    }

    /// The codec claims (M4b) tested or not, grouped by crate heading, each
    /// as its line and, when tested, the tests under it.
    fn listed_codec(&self, tested: bool) -> Vec<(&str, Vec<WireLine>)> {
        let mut groups: Vec<(&str, Vec<WireLine>)> = Vec::new();
        for (heading, line) in self.codec.iter().filter(|(_, l)| l.tested() == tested) {
            let details = line
                .tests
                .iter()
                .map(|test| format!("by `{test}`"))
                .collect();
            match groups.last_mut() {
                Some((last, list)) if *last == heading => list.push((line.subject(), details)),
                _ => groups.push((heading, vec![(line.subject(), details)])),
            }
        }
        groups
    }

    /// The sections after the reasons': the wire blocks that are not
    /// proven (M4a), and the codec claims (M4b), each as its title, its
    /// meaning and its lines grouped by crate heading; empty ones left
    /// out.
    #[allow(clippy::type_complexity)]
    fn wire_sections(&self) -> Vec<(&'static str, &'static str, Vec<(&str, Vec<WireLine>)>)> {
        let [asserted, conditional] = WIRE_SECTIONS;
        [
            (asserted.1, asserted.2, self.listed_wire(asserted.0)),
            (CODEC_ASSERTED.0, CODEC_ASSERTED.1, self.listed_codec(false)),
            (
                conditional.1,
                conditional.2,
                self.listed_wire(conditional.0),
            ),
            (CODEC_TESTED.0, CODEC_TESTED.1, self.listed_tested()),
        ]
        .into_iter()
        .filter(|(.., listed)| !listed.is_empty())
        .collect()
    }

    /// The `tested` section's lines: the kept wire blocks golden bytes
    /// back (M4c), then the tested codec claims (M4b), grouped by crate
    /// heading in file order.
    fn listed_tested(&self) -> Vec<(&str, Vec<WireLine>)> {
        let mut groups: Vec<(&str, Vec<WireLine>)> = Vec::new();
        for (heading, lines) in self
            .listed_wire(WireLevel::Tested)
            .into_iter()
            .chain(self.listed_codec(true))
        {
            match groups.iter_mut().find(|(known, _)| *known == heading) {
                Some((_, list)) => list.extend(lines),
                None => groups.push((heading, lines)),
            }
        }
        groups
    }

    /// The wire blocks at `level`, grouped by crate heading, each as its
    /// line and the lines under it: for a kept block, the fingerprint it
    /// was kept from, and its golden lines (M4c), with, when asserted,
    /// what of the group they do not reach; for one with open ends, each
    /// open end.
    fn listed_wire(&self, level: WireLevel) -> Vec<(&str, Vec<WireLine>)> {
        let mut groups: Vec<(&str, Vec<WireLine>)> = Vec::new();
        for (heading, block, _, (golden, outside)) in
            self.wire.iter().filter(|(_, _, at, _)| *at == level)
        {
            let line = format!("{} = {}", block.constant, block.version_text());
            let kept =
                || {
                    std::iter::once(format!(
                        "kept from fp {}",
                        block.kept_from.expect("a kept block")
                    ))
                    .chain(golden.iter().map(|golden| {
                        format!("golden bytes `{}`: {}", golden.path, golden.state())
                    }))
                };
            let details = match level {
                WireLevel::Asserted => kept()
                    .chain((!golden.is_empty() && !outside.is_empty()).then(|| {
                        let shown: Vec<&str> = outside
                            .iter()
                            .take(SHOWN_OUTSIDE)
                            .map(String::as_str)
                            .collect();
                        let more = outside.len().saturating_sub(SHOWN_OUTSIDE);
                        format!(
                            "golden bytes do not reach: {}{}",
                            shown.join(", "),
                            if more > 0 {
                                format!(", and {more} more")
                            } else {
                                String::new()
                            }
                        )
                    }))
                    .collect(),
                WireLevel::Tested => kept().collect(),
                _ => block
                    .open
                    .iter()
                    .map(|open| format!("open end {open}"))
                    .collect(),
            };
            match groups.last_mut() {
                Some((last, list)) if *last == heading => list.push((line, details)),
                _ => groups.push((heading, vec![(line, details)])),
            }
        }
        groups
    }

    /// The header's line on `pointer_widths` (#72): the machines
    /// `deterministic` covers, and whether casts that differ between them
    /// are ruled out.
    fn widths_line(&self) -> String {
        match &self.pointer_widths {
            None => "pointer widths: `deterministic` covers machines of the checked target's \
                     width (`pointer_widths` unset): an `as` cast whose result depends on the \
                     width is not checked"
                .to_owned(),
            Some(widths) if !widths.checks_casts() => format!(
                "pointer widths: `deterministic` covers {} targets (`pointer_widths = {widths}`), \
                 one width: an `as` cast whose result depends on the width is not checked",
                widths.phrase()
            ),
            Some(widths) => format!(
                "pointer widths: `deterministic` covers {} targets (`pointer_widths = {widths}`): \
                 it rules out an `as` cast whose result differs between them; not checked: \
                 `usize::MAX`, `size_of` and overflow that depend on the width",
                widths.phrase()
            ),
        }
    }

    /// `N claim items on L lines in F files: P proven, Q not`, with `(B
    /// of them by flux)` after the proven count when proofs discharged
    /// panics in some.
    fn total(&self) -> String {
        let items = self.items();
        let proven = self.proven();
        let by = match self.proven_by() {
            0 => String::new(),
            count => format!(" ({count} of them by flux)"),
        };
        format!(
            "{} on {} in {}: {proven} proven{by}, {} not",
            plural(items, "claim item", "claim items"),
            plural(self.lines(), "line", "lines"),
            plural(self.files.len(), "file", "files"),
            items - proven
        )
    }

    /// One reason's count as the header says it.
    fn count_text(&self, reason: Reason) -> String {
        let count = self.count(reason);
        if reason.counts_entries() {
            let (one, many) = reason.entry_words();
            plural(count, one, many)
        } else {
            count.to_string()
        }
    }

    /// One file's counts as the header says them.
    fn file_text(file: &FileRisk) -> String {
        let items = file.items().count();
        let proven = file.count(None);
        format!(
            "{}: {} on {}: {proven} proven, {} not",
            file.heading,
            plural(items, "claim item", "claim items"),
            plural(file.lines.len(), "line", "lines"),
            items - proven
        )
    }

    /// The lines of each file with items under `reason`, each with only
    /// those items: `(heading, [(line, [(item name, cause)])])`.
    #[allow(clippy::type_complexity)]
    fn listed(&self, reason: Reason) -> Vec<(&str, Vec<(String, Vec<(String, String)>)>)> {
        self.files
            .iter()
            .filter_map(|file| {
                let lines: Vec<(String, Vec<(String, String)>)> = file
                    .lines
                    .iter()
                    .filter_map(|(line, items)| {
                        let items: Vec<(String, String)> = items
                            .iter()
                            .filter(|(_, level)| level.reason() == Some(reason))
                            .map(|(item, level)| (item.name(&line.claims), level.cause()))
                            .collect();
                        (!items.is_empty()).then(|| (line.to_string(), items))
                    })
                    .collect();
                (!lines.is_empty()).then_some((file.heading.as_str(), lines))
            })
            .collect()
    }

    /// The functions proofs files mark `trusted`, grouped by crate.
    fn listed_trusted(&self) -> Vec<(&str, Vec<&str>)> {
        let mut groups: Vec<(&str, Vec<&str>)> = Vec::new();
        for (heading, path) in &self.trusted {
            match groups.last_mut() {
                Some((last, list)) if *last == heading => list.push(path),
                _ => groups.push((heading, vec![path])),
            }
        }
        groups
    }

    /// The entries listed under `reason`, grouped by the crate they name.
    fn listed_entries(&self, reason: Reason) -> Vec<(&str, Vec<&ConfigEntry>)> {
        let mut groups: Vec<(&str, Vec<&ConfigEntry>)> = Vec::new();
        for entry in self.entries.iter().filter(|e| e.reason == reason) {
            match groups.last_mut() {
                Some((krate, list)) if *krate == entry.krate => list.push(entry),
                _ => groups.push((&entry.krate, vec![entry])),
            }
        }
        groups
    }

    /// The report as Markdown, for a job summary or a pull request: the
    /// same counts and sections, with paths, claims, marks and entries as
    /// code spans (the helpers of `diff --format markdown`, #77). Not cut
    /// short: unlike the diff, it is not meant for a comment.
    pub fn markdown(&self) -> String {
        let mut out = format!("**Warrant risk map:** {}.\n\n", text(&self.total()));
        for line in self.header() {
            out.push_str(&format!("> {}\n", text(&line)));
        }
        out.push_str("\n| reason | count |\n|---|---|\n");
        for reason in Reason::ALL {
            out.push_str(&format!(
                "| {} | {} |\n",
                text(reason.name()),
                self.count_text(reason)
            ));
        }
        out.push_str(
            "\n| file | claim items | lines | proven | not proven |\n|---|---|---|---|---|\n",
        );
        for file in &self.files {
            let items = file.items().count();
            let proven = file.count(None);
            out.push_str(&format!(
                "| {} | {items} | {} | {proven} | {} |\n",
                code(&file.heading),
                file.lines.len(),
                items - proven
            ));
        }
        if !self.notes.is_empty() {
            out.push('\n');
            for note in &self.notes {
                out.push_str(&format!("> **Note:** {}\n", text(note)));
            }
        }
        for reason in Reason::ALL {
            let count = self.count(reason);
            if count == 0 {
                continue;
            }
            out.push_str(&format!(
                "\n### {} ({count})\n\n{}.\n\n",
                text(&capitalized(reason.name())),
                text(&capitalized(reason.means()))
            ));
            if reason == Reason::Trusted {
                for (heading, paths) in self.listed_trusted() {
                    out.push_str(&format!("- {}\n", code(heading)));
                    for path in paths {
                        out.push_str(&format!("  - {}\n", code(path)));
                    }
                }
            } else if reason.counts_entries() {
                for (krate, entries) in self.listed_entries(reason) {
                    out.push_str(&format!("- {}\n", code(krate)));
                    for entry in entries {
                        let (head, tail) = split_entry(&entry.line);
                        out.push_str(&format!("  - {}{}\n", code(head), text(tail)));
                        for detail in &entry.details {
                            out.push_str(&format!("    - {}\n", text(detail)));
                        }
                    }
                }
            } else {
                for (heading, lines) in self.listed(reason) {
                    out.push_str(&format!("- {}\n", code(heading)));
                    for (line, items) in lines {
                        out.push_str(&format!("  - {}\n", code(&line)));
                        for (item, cause) in items {
                            out.push_str(&format!("    - {}: {}\n", code(&item), code(&cause)));
                        }
                    }
                }
            }
        }
        for (title, means, listed) in self.wire_sections() {
            out.push_str(&format!(
                "\n### {}\n\n{}.\n\n",
                text(&capitalized(title)),
                text(&capitalized(means))
            ));
            for (heading, blocks) in listed {
                out.push_str(&format!("- {}\n", code(heading)));
                for (line, details) in blocks {
                    out.push_str(&format!("  - {}\n", code(&line)));
                    for detail in details {
                        out.push_str(&format!("    - {}\n", text(&detail)));
                    }
                }
            }
        }
        out
    }
}

/// An entry's line split into the entry, `[section] "key" = "claims"`,
/// and what the report says after it.
fn split_entry(line: &str) -> (&str, &str) {
    match line.find("\": ") {
        Some(index) => line.split_at(index + 1),
        None => (line, ""),
    }
}

/// `text` as the start of a sentence: a file name, `dylint.toml`, keeps
/// its spelling after a "The".
fn capitalized(text: &str) -> String {
    if text.starts_with("dylint.toml") {
        return format!("The {text}");
    }
    let mut chars = text.chars();
    match chars.next() {
        Some(first) => first.to_uppercase().chain(chars).collect(),
        None => String::new(),
    }
}

fn plural(count: usize, one: &str, many: &str) -> String {
    format!("{count} {}", if count == 1 { one } else { many })
}

impl fmt::Display for Report {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for line in self.header() {
            writeln!(f, "{line}")?;
        }
        writeln!(f)?;
        writeln!(f, "{}", self.total())?;
        for reason in Reason::ALL {
            writeln!(f, "  {}: {}", reason.name(), self.count_text(reason))?;
        }
        if !self.files.is_empty() {
            writeln!(f, "by file:")?;
            for file in &self.files {
                writeln!(f, "  {}", Report::file_text(file))?;
            }
        }
        for note in &self.notes {
            writeln!(f, "note: {note}")?;
        }
        for reason in Reason::ALL {
            if self.count(reason) == 0 {
                continue;
            }
            writeln!(f)?;
            writeln!(f, "{}: {}", reason.name(), reason.means())?;
            if reason == Reason::Trusted {
                for (heading, paths) in self.listed_trusted() {
                    writeln!(f, "  {heading}")?;
                    for path in paths {
                        writeln!(f, "    {path}")?;
                    }
                }
            } else if reason.counts_entries() {
                for (krate, entries) in self.listed_entries(reason) {
                    writeln!(f, "  {krate}")?;
                    for entry in entries {
                        writeln!(f, "    {}", entry.line)?;
                        for detail in &entry.details {
                            writeln!(f, "      {detail}")?;
                        }
                    }
                }
            } else {
                for (heading, lines) in self.listed(reason) {
                    writeln!(f, "  {heading}")?;
                    for (line, items) in lines {
                        writeln!(f, "    {line}")?;
                        for (item, cause) in items {
                            writeln!(f, "      {item}: {cause}")?;
                        }
                    }
                }
            }
        }
        for (title, means, listed) in self.wire_sections() {
            writeln!(f)?;
            writeln!(f, "{title}: {means}")?;
            for (heading, blocks) in listed {
                writeln!(f, "  {heading}")?;
                for (line, details) in blocks {
                    writeln!(f, "    {line}")?;
                    for detail in details {
                        writeln!(f, "      {detail}")?;
                    }
                }
            }
        }
        Ok(())
    }
}

/// A wire block's line in the risk map, and the lines under it.
type WireLine = (String, Vec<String>);

/// The sections of the wire blocks that are not proven (M4a): level,
/// title, meaning.
const WIRE_SECTIONS: [(WireLevel, &str, &str); 2] = [
    (
        WireLevel::Asserted,
        "wire, asserted",
        "a changed fingerprint was recorded with no version raised (`cargo warrant wire \
         --keep`, or an `also` constant added), and nothing checked that the bytes did not \
         change",
    ),
    (
        WireLevel::Conditional,
        "wire, conditional",
        "the encoding changes only with its version, apart from open ends the fingerprint \
         can't see into",
    ),
];

/// The section of the codec claims no test backs (M4b): title, meaning.
const CODEC_ASSERTED: (&str, &str) = (
    "codec, asserted",
    "a `roundtrip(...)` or `canonical(...)` claim no test runs Warrant's check over",
);

/// The section of the codec claims a test backs (M4b), and of the kept
/// wire groups golden bytes back (M4c), after the conditional ones: title,
/// meaning. Whether the tests pass is `cargo test`'s answer.
const CODEC_TESTED: (&str, &str) = (
    "tested",
    "a test runs Warrant's check over both functions of a codec claim, or compares a kept wire \
     group's encodings of chosen values with committed golden bytes",
);

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Table;

    /// A snapshot file of format `version` for `crate.kind`, with `body`
    /// after the header.
    fn file_v(version: u32, name: &str, body: &str) -> (String, String) {
        let (crate_name, kind) = name.split_once('.').unwrap();
        (
            format!("{name}.claims"),
            format!(
                "# warrant claims v{version}: crate `{crate_name}` ({kind}). Written by \
                 warrant-lint; do not edit.\n{body}"
            ),
        )
    }

    fn file(name: &str, body: &str) -> (String, String) {
        file_v(crate::SNAPSHOT_VERSION, name, body)
    }

    fn table(entries: &[(&str, &str)]) -> Table<()> {
        let mut table = Table::new();
        for (key, value) in entries {
            table.insert(key, value, ()).unwrap();
        }
        table
    }

    /// The settings of a `dylint.toml` with these entries.
    fn settings(claims: &[(&str, &str)], defaults: &[(&str, &str)]) -> Settings {
        let mut settings = Settings {
            claims: table(claims),
            ..Settings::default()
        };
        for (key, value) in defaults {
            settings.defaults.insert(key, value, ()).unwrap();
        }
        settings
    }

    /// A small built-in table, as `diff`'s tests have it.
    fn builtin() -> Builtin {
        Builtin {
            table: table(&[
                ("core::panicking::*", "deterministic, effects(may_panic)"),
                ("std::collections::HashMap::get", "pure, deterministic"),
                ("std::collections::HashMap::values", "pure"),
                ("std::fs::*", "effects(fs)"),
            ]),
            implicit_panics: table(&[("i32::pow", "deterministic, effects(may_panic)")]),
        }
    }

    fn report(files: &[(String, String)], settings: &Settings) -> Report {
        risk(files.to_vec(), settings, &builtin()).unwrap()
    }

    /// The report from the first blank line on: what follows the header.
    fn body(report: &Report) -> String {
        let text = report.to_string();
        let (_, body) = text.split_once("\n\n").unwrap();
        body.to_owned()
    }

    /// What follows the counts: the notes and the sections.
    fn sections(report: &Report) -> String {
        let text = body(report);
        match text.find("\nnote: ").or_else(|| text.find("\n\n")) {
            Some(index) => text[index..].trim_start_matches('\n').to_owned(),
            None => String::new(),
        }
    }

    const HEADER: &str = "\
trusted, not listed: warrant-lint, and its built-in claims table for the standard library
assumed: the snapshot files are what warrant-lint computes, from a run that passed (`cargo warrant check`)
implicit panics: none charged (`implicit_panics` unset): `pure`, or an effects bound without `may_panic`, rules out explicit panics only
pointer widths: `deterministic` covers machines of the checked target's width (`pointer_widths` unset): an `as` cast whose result depends on the width is not checked
wire: none
";

    #[test]
    fn items_of_a_line() {
        let items = |text: &str| -> Vec<String> {
            let claims = Claims::parse(text).unwrap();
            Item::of(&claims)
                .into_iter()
                .map(|item| item.name(&claims))
                .collect()
        };
        assert_eq!(items("pure"), ["pure"]);
        assert_eq!(items("deterministic, pure"), ["deterministic", "pure"]);
        assert_eq!(items("effects(fs, db_read)"), ["effects(db_read, fs)"]);
        assert_eq!(
            items("idempotent, effects(fs)"),
            ["idempotent", "effects(fs)"]
        );
        assert_eq!(
            items("assert(idempotent), effects(fs)"),
            ["idempotent", "effects(fs)"]
        );
        assert_eq!(
            items("pure, assert(deterministic)"),
            ["deterministic", "pure"]
        );
        // `pure` and `deterministic` each imply `idempotent`, which then has
        // no item of its own.
        assert_eq!(items("idempotent, pure"), ["pure"]);
        assert_eq!(
            items("deterministic, idempotent"),
            ["deterministic", "no effects"]
        );
        assert_eq!(
            items("assert(deterministic), idempotent"),
            ["deterministic", "no effects"]
        );
        // The empty bound without `pure`.
        assert_eq!(items("deterministic"), ["deterministic", "no effects"]);
        assert_eq!(items("idempotent"), ["idempotent", "no effects"]);
    }

    /// Which items each of the five lints in a silencing mark reaches.
    #[test]
    fn what_each_lint_reaches() {
        let reached = |lint: &str, text: &str| -> Vec<String> {
            let claims = Claims::parse(text).unwrap();
            Item::of(&claims)
                .into_iter()
                .filter(|&item| reaches(lint, item, &claims))
                .map(|item| item.name(&claims))
                .collect()
        };
        let line = "deterministic, effects(may_panic)";
        assert_eq!(
            reached("warrant_effects", line),
            ["deterministic", "effects(may_panic)"]
        );
        assert_eq!(
            reached("warrant_unverified", line),
            ["deterministic", "effects(may_panic)"]
        );
        assert_eq!(
            reached("warrant_unknown_callee", line),
            ["effects(may_panic)"]
        );
        assert_eq!(reached("warrant_deterministic", line), ["deterministic"]);
        assert!(reached("warrant_idempotent", line).is_empty());
        let line = "assert(idempotent), effects(fs)";
        assert_eq!(reached("warrant_idempotent", line), ["idempotent"]);
        // `warrant_unverified` reaches the properties the line checks, not
        // the ones it asserts.
        assert_eq!(reached("warrant_unverified", line), ["effects(fs)"]);
        assert_eq!(
            reached("warrant_unverified", "idempotent, effects(fs)"),
            ["idempotent", "effects(fs)"]
        );
        assert_eq!(
            reached("warrant_unverified", "pure, assert(deterministic)"),
            ["pure"]
        );
        assert_eq!(reached("warrant_effects", line), ["effects(fs)"]);
        // A lint this table does not know reaches every item.
        assert_eq!(
            reached("warrant_something_new", line),
            ["idempotent", "effects(fs)"]
        );
    }

    /// Each level and reason, weakest first; the header's counts; a line
    /// listed in two sections when its items have different levels.
    #[test]
    fn each_level_and_reason() {
        let store = "\
a::allowed = idempotent, effects(db_write)  # allow(warrant_idempotent)
a::expected = deterministic, pure  # expect(warrant_deterministic)
a::unverified = assert(idempotent), effects(fs)  # expect(warrant_unverified)
a::warned = effects(db_read)  # warn(warrant_unknown_callee)
b::asserted = pure, assert(deterministic)
b::both = deterministic, pure  # apart from `f`, allow(warrant_deterministic)
b::no_effects = deterministic
c::tabled = effects(db_read)  # table
d::apart = deterministic, pure  # apart from `r`, `g`
d::trait_method = effects(network)  # trait
e::proven = idempotent, effects(db_read)
";
        let report = report(&[file("store.lib", store)], &Settings::default());
        assert_eq!(report.items(), 19);
        assert_eq!(report.lines(), 11);
        assert_eq!(report.proven(), 8);
        assert_eq!(report.count(Reason::Silenced), 5);
        assert_eq!(report.count(Reason::Assert), 2);
        assert_eq!(report.count(Reason::Table), 1);
        assert_eq!(report.count(Reason::Conditional), 3);
        assert_eq!(report.count(Reason::Configuration), 0);
        assert_eq!(report.count(Reason::Overridden), 0);
        assert_eq!(
            report.to_string(),
            format!(
                "{HEADER}
19 claim items on 11 lines in 1 file: 8 proven, 11 not
  silenced: 5
  silenced by configuration: 0 entries
  asserted, `assert(...)`: 2
  asserted, `table`: 1
  asserted by configuration: 0 entries
  asserted by flux: 0 functions
  conditional: 3
by file:
  store (lib): 19 claim items on 11 lines: 8 proven, 11 not

silenced: the lint found something against the item, and the build passed
  store (lib)
    a::allowed = idempotent, effects(db_write)  # allow(warrant_idempotent)
      idempotent: allow(warrant_idempotent)
    a::expected = deterministic, pure  # expect(warrant_deterministic)
      deterministic: expect(warrant_deterministic)
    a::unverified = assert(idempotent), effects(fs)  # expect(warrant_unverified)
      effects(fs): expect(warrant_unverified)
    a::warned = effects(db_read)  # warn(warrant_unknown_callee)
      effects(db_read): warn(warrant_unknown_callee)
    b::both = deterministic, pure  # apart from `f`, allow(warrant_deterministic)
      deterministic: allow(warrant_deterministic)

asserted, `assert(...)`: nothing checks the body for the property
  store (lib)
    a::unverified = assert(idempotent), effects(fs)  # expect(warrant_unverified)
      idempotent: assert(idempotent)
    b::asserted = pure, assert(deterministic)
      deterministic: assert(deterministic)

asserted, `table`: the claims are a dylint.toml entry's, and nothing checks the body against them
  store (lib)
    c::tabled = effects(db_read)  # table
      effects(db_read): no entry found

conditional: proven apart from what callers pass, or, under `by(flux, requires)`, for the arguments the proof's `requires` allows; callers with claims are checked at the call, callers without are not
  store (lib)
    b::both = deterministic, pure  # apart from `f`, allow(warrant_deterministic)
      pure: apart from `f`
    d::apart = deterministic, pure  # apart from `r`, `g`
      deterministic: apart from `r`, `g`
      pure: apart from `r`, `g`
"
            )
        );
    }

    /// Silencing marks: each list, several lints on one item, the weaker
    /// level winning over `apart from`, and a lint that reaches no item of
    /// its line, or that the table does not know, taken to reach every
    /// item.
    #[test]
    fn silencing_marks() {
        let sim = "\
# default `sim` = deterministic, pure
both = deterministic, pure  # default `sim`, apart from `r`, allow(warrant_effects)
lists = deterministic, pure  # allow(warrant_deterministic), expect(warrant_unverified), warn(warrant_effects)
nowhere = pure  # allow(warrant_idempotent)
unknown = idempotent, effects(fs)  # expect(warrant_something_new)
";
        let report = report(&[file("sim.lib", sim)], &Settings::default());
        assert_eq!(report.proven(), 0);
        assert_eq!(
            sections(&report),
            "\
silenced: the lint found something against the item, and the build passed
  sim (lib)
    both = deterministic, pure  # default `sim`, apart from `r`, allow(warrant_effects)
      deterministic: allow(warrant_effects)
      pure: allow(warrant_effects)
    lists = deterministic, pure  # allow(warrant_deterministic), expect(warrant_unverified), warn(warrant_effects)
      deterministic: allow(warrant_deterministic), expect(warrant_unverified), warn(warrant_effects)
      pure: expect(warrant_unverified), warn(warrant_effects)
    nowhere = pure  # allow(warrant_idempotent)
      pure: allow(warrant_idempotent)
    unknown = idempotent, effects(fs)  # expect(warrant_something_new)
      idempotent: expect(warrant_something_new)
      effects(fs): expect(warrant_something_new)
"
        );
    }

    /// A `table` line's entry, found as the lint looked it up: by an exact
    /// key, by a prefix, through the generic arguments the snapshot prints;
    /// and not at all. An entry no line carries is listed under
    /// configuration, once.
    #[test]
    fn table_lines_and_their_entries() {
        let store = "\
exact = pure  # table
legacy::sku = effects(db_read)  # table
units::Qty::<u8>::small = deterministic, pure  # table
gone = pure  # table
";
        let settings = settings(
            &[
                ("store::exact", "pure"),
                ("store::legacy::*", "effects(db_read)"),
                ("store::units::Qty::small", "pure, deterministic"),
                ("store::Cents::fmt", "pure"),
            ],
            &[],
        );
        let report = report(&[file("store.lib", store)], &settings);
        assert_eq!(report.count(Reason::Table), 5);
        assert_eq!(report.count(Reason::Configuration), 1);
        assert_eq!(
            sections(&report),
            "\
asserted, `table`: the claims are a dylint.toml entry's, and nothing checks the body against them
  store (lib)
    exact = pure  # table
      pure: \"store::exact\" = \"pure\"
    legacy::sku = effects(db_read)  # table
      effects(db_read): \"store::legacy::*\" = \"effects(db_read)\"
    units::Qty::<u8>::small = deterministic, pure  # table
      deterministic: \"store::units::Qty::small\" = \"deterministic, pure\"
      pure: \"store::units::Qty::small\" = \"deterministic, pure\"
    gone = pure  # table
      pure: no entry found

asserted by configuration: dylint.toml entries no line carries, which nothing checks
  store
    [warrant_lint.claims] \"store::Cents::fmt\" = \"pure\": no `table` line in `store` comes from it
"
        );
    }

    /// The entries no line carries: for a dependency, for a std path (which
    /// replaces the built-in table's entry, and is silenced when it claims
    /// more), a default for a crate with no file; a default for a crate with
    /// one shows through its lines and is not listed.
    #[test]
    fn configuration_entries() {
        let files = [
            file("app.bin", "main = effects(console)\n"),
            file(
                "sim.lib",
                "# default `sim` = deterministic, pure\nstep = deterministic, pure  # default `sim`\n",
            ),
        ];
        let settings = settings(
            &[
                ("serde_json::to_string", "pure"),
                ("sqlx::*", "effects(db_read, db_write)"),
                ("std::collections::HashMap::values", "pure, deterministic"),
                ("std::collections::HashMap::get", "pure"),
                ("std::fs::read", "pure"),
                ("std::collections::HashMap::new", "pure, deterministic"),
            ],
            &[
                ("sim", "pure, deterministic"),
                ("sim::rendr", "pure"),
                ("smi", "pure, deterministic"),
                ("tokio::time", "effects(clock)"),
            ],
        );
        let report = report(&files, &settings);
        assert_eq!(report.count(Reason::Overridden), 2);
        assert_eq!(report.count(Reason::Configuration), 6);
        assert_eq!(report.proven(), 3);
        assert_eq!(
            sections(&report),
            "\
silenced by configuration: dylint.toml entries that claim more than warrant-lint's built-in table for their key, so the lint passes what it would report
  std
    [warrant_lint.claims] \"std::collections::HashMap::values\" = \"deterministic, pure\"
      overrides the built-in table's \"std::collections::HashMap::values\" = \"pure\"
      beyond the built-in entry: property added: deterministic
    [warrant_lint.claims] \"std::fs::read\" = \"pure\"
      overrides the built-in table's \"std::fs::*\" = \"effects(fs)\"
      beyond the built-in entry: effect removed: fs
      beyond the built-in entry: property added: idempotent
      beyond the built-in entry: property added: pure

asserted by configuration: dylint.toml entries no line carries, which nothing checks
  serde_json
    [warrant_lint.claims] \"serde_json::to_string\" = \"pure\"
  smi
    [warrant_lint.default] \"smi\" = \"deterministic, pure\": no snapshot file for `smi`
  sqlx
    [warrant_lint.claims] \"sqlx::*\" = \"effects(db_read, db_write)\"
  std
    [warrant_lint.claims] \"std::collections::HashMap::get\" = \"pure\": replaces the built-in table's \"std::collections::HashMap::get\" = \"deterministic, pure\"
    [warrant_lint.claims] \"std::collections::HashMap::new\" = \"deterministic, pure\"
  tokio
    [warrant_lint.default] \"tokio::time\" = \"effects(clock)\": no snapshot file for `tokio`
"
        );
    }

    /// An entry for one impl's method (#78) is listed under its type's
    /// crate, and overrides the built-in entry for its type's method.
    #[test]
    fn configuration_entries_for_one_impl() {
        let files = [file("app.bin", "main = effects(console)\n")];
        let settings = settings(
            &[
                (
                    "<std::fs::File as std::convert::From<std::os::fd::OwnedFd>>::from",
                    "pure",
                ),
                (
                    "<serde_json::Value as std::convert::From<u8>>::from",
                    "pure",
                ),
            ],
            &[],
        );
        let report = report(&files, &settings);
        assert_eq!(report.count(Reason::Overridden), 1);
        assert_eq!(report.count(Reason::Configuration), 1);
        assert_eq!(
            sections(&report),
            "\
silenced by configuration: dylint.toml entries that claim more than warrant-lint's built-in table for their key, so the lint passes what it would report
  std
    [warrant_lint.claims] \"<std::fs::File as std::convert::From<std::os::fd::OwnedFd>>::from\" = \"pure\"
      overrides the built-in table's \"std::fs::*\" = \"effects(fs)\"
      beyond the built-in entry: effect removed: fs
      beyond the built-in entry: property added: idempotent
      beyond the built-in entry: property added: pure

asserted by configuration: dylint.toml entries no line carries, which nothing checks
  serde_json
    [warrant_lint.claims] \"<serde_json::Value as std::convert::From<u8>>::from\" = \"pure\"
"
        );
    }

    /// `pointer_widths` in the header (#72): which widths `deterministic`
    /// covers, and whether casts are checked.
    #[test]
    fn pointer_widths_in_the_header() {
        let files = [file("store.lib", "a = pure, deterministic\n")];
        let with = |value: Option<PointerWidths>| {
            let mut settings = settings(&[], &[]);
            settings.pointer_widths = value;
            report(&files, &settings).to_string()
        };
        assert_eq!(
            with(None).lines().nth(3),
            Some(
                "pointer widths: `deterministic` covers machines of the checked target's width \
                 (`pointer_widths` unset): an `as` cast whose result depends on the width is not \
                 checked"
            )
        );
        assert_eq!(
            with(Some(PointerWidths::list(&[64]))).lines().nth(3),
            Some(
                "pointer widths: `deterministic` covers 64-bit targets (`pointer_widths = \
                 [64]`), one width: an `as` cast whose result depends on the width is not checked"
            )
        );
        assert_eq!(
            with(Some(PointerWidths::list(&[64, 32]))).lines().nth(3),
            Some(
                "pointer widths: `deterministic` covers 32- and 64-bit targets (`pointer_widths = \
                 [64, 32]`): it rules out an `as` cast whose result differs between them; not \
                 checked: `usize::MAX`, `size_of` and overflow that depend on the width"
            )
        );
    }

    /// `implicit_panics` in the header: which kinds are charged, and so
    /// what `pure` rules out. An entry that takes `may_panic` from one of
    /// the implicit panics the setting layers is silenced by
    /// configuration; with the setting off, it replaces nothing.
    #[test]
    fn wire_groups() {
        let header =
            "# warrant wire v2: crate `codec` (lib). Written by cargo-warrant; do not edit.\n";
        let fp = "0123456789abcdef";
        let wire = format!(
            "{header}version codec::PROTOCOL_VERSION = 3, fp {fp}\n  roots: codec::encode_frame\n  \
             fn codec::encode_frame {fp}\n\n\
             version codec::SAVE_VERSION = 1, fp {fp}\n  roots: codec::encode_save\n  \
             fn codec::encode_save {fp}\n  open types::Sink::write: dynamic dispatch, or a \
             generic parameter whose type is not known\n\n\
             version codec::STATE_VERSION = 2 (also codec::RULES = 5), fp {fp}\n  roots: \
             codec::encode_state\n  \
             fn codec::encode_state {fp}\n  # kept from fp fedcba9876543210\n"
        );
        let files = [
            file("store.lib", "a = pure\n"),
            ("codec.lib.wire".to_owned(), wire),
        ];
        let report = report(&files, &settings(&[], &[]));
        let text = report.to_string();
        let (header, rest) = text.split_once("\n\n").unwrap();
        assert_eq!(
            header.lines().last(),
            Some(
                "wire: 3 versions in 1 file: 1 proven, 1 conditional, 1 asserted (kept); std is \
                 trusted by the pinned toolchain, and each dependency by its version"
            )
        );
        assert_eq!(report.items(), 1);
        let sections = rest.split_once("\nwire, asserted").unwrap().1;
        assert_eq!(
            sections,
            ": a changed fingerprint was recorded with no version raised (`cargo warrant wire \
             --keep`, or an `also` constant added), and nothing checked that the bytes did not \
             change\n  codec (lib)\n    \
             codec::STATE_VERSION = 2 (also codec::RULES = 5)\n      kept from fp \
             fedcba9876543210\n\n\
             wire, conditional: the encoding changes only with its version, apart from open \
             ends the fingerprint can't see into\n  codec (lib)\n    codec::SAVE_VERSION = 1\n      \
             open end types::Sink::write: dynamic dispatch, or a generic parameter whose type \
             is not known\n"
        );
        let markdown = report.markdown();
        assert!(
            markdown.contains("> wire: 3 versions in 1 file"),
            "{markdown}"
        );
        assert!(markdown.contains("### Wire, conditional\n"), "{markdown}");
        let broken = [("codec.lib.wire".to_owned(), "nonsense\n".to_owned())];
        let error = risk(broken.to_vec(), &settings(&[], &[]), &builtin()).unwrap_err();
        assert_eq!(error.file, "codec.lib.wire");
    }

    /// Golden bytes (M4c): a kept group with a golden line that counts
    /// values is tested, listed with the codec claims a test backs, with
    /// the fingerprint it was kept from and its files; one whose golden
    /// file was missing when `wire` read it stays asserted, as does one
    /// with an outside line, which says what golden bytes do not reach.
    #[test]
    fn golden_bytes() {
        let header =
            "# warrant wire v1: crate `codec` (lib). Written by cargo-warrant; do not edit.\n";
        let fp = "0123456789abcdef";
        let block = |name: &str| {
            format!(
                "version codec::{name} = 3, fp {fp}\n  roots: codec::encode\n  fn codec::encode \
                 {fp}\n  # kept from fp fedcba9876543210\n"
            )
        };
        let wire = format!(
            "{header}{}\n{}\n{}\n\
             roundtrip codec::encode -> codec::decode: tested by `frames::t`\n\
             golden codec::A `codec/golden/a.hex`: 3 values, by `codec::tests::g`, `frames::g`\n\
             golden codec::B `codec/golden/b.hex`: no file, by `frames::g`\n\
             golden codec::C `codec/golden/c.hex`: 2 values, by `frames::g`\n\
             outside golden codec::C: fn codec::decode\n",
            block("A"),
            block("B"),
            block("C"),
        );
        let files = [
            file("store.lib", "a = pure\n"),
            ("codec.lib.wire".to_owned(), wire),
        ];
        let report = report(&files, &settings(&[], &[]));
        let text = report.to_string();
        let (header, rest) = text.split_once("\n\n").unwrap();
        assert_eq!(
            header.lines().last(),
            Some(
                "wire: 3 versions in 1 file: 0 proven, 1 tested (kept, golden bytes), 2 asserted \
                 (kept); 1 codec claim: 1 tested; std is trusted by the pinned toolchain, and each \
                 dependency by its version"
            )
        );
        let sections = rest.split_once("\nwire, asserted").unwrap().1;
        assert!(
            sections.contains(
                "  codec (lib)\n    codec::B = 3\n      kept from fp fedcba9876543210\n      \
                 golden bytes `codec/golden/b.hex`: no file, by `frames::g`\n    codec::C = 3\n      \
                 kept from fp fedcba9876543210\n      golden bytes `codec/golden/c.hex`: 2 values, \
                 by `frames::g`\n      golden bytes do not reach: fn codec::decode\n"
            ),
            "{sections}"
        );
        assert!(
            sections.ends_with(
                "\ntested: a test runs Warrant's check over both functions of a codec claim, or \
                 compares a kept wire group's encodings of chosen values with committed golden \
                 bytes\n  codec (lib)\n    codec::A = 3\n      kept from fp fedcba9876543210\n      \
                 golden bytes `codec/golden/a.hex`: 3 values, by `codec::tests::g`, `frames::g`\n    \
                 roundtrip codec::encode -> codec::decode\n      by `frames::t`\n"
            ),
            "{sections}"
        );
    }

    /// Codec claims (M4b): counted in the header's wire line, and listed
    /// as asserted when no test backs them, as tested after the
    /// conditional section when one does.
    #[test]
    fn codec_claims() {
        let header =
            "# warrant wire v1: crate `codec` (lib). Written by cargo-warrant; do not edit.\n";
        let fp = "0123456789abcdef";
        let wire = format!(
            "{header}version codec::V = 3, fp {fp}\n  roots: codec::encode_frame\n  \
             fn codec::encode_frame {fp}\n  open types::Sink::write: dynamic dispatch\n\n\
             roundtrip codec::encode_frame -> codec::decode_frame: tested by `codec::tests::a`, \
             `frames::b`\n\
             canonical codec::encode_frame -> codec::decode_frame: not tested\n"
        );
        let only = "# warrant wire v1: crate `log` (lib). Written by cargo-warrant; do not edit.\n\
                    roundtrip log::encode -> log::decode: tested by `log::tests::t`\n";
        let files = [
            file("store.lib", "a = pure\n"),
            ("codec.lib.wire".to_owned(), wire),
            ("log.lib.wire".to_owned(), only.to_owned()),
        ];
        let report = report(&files, &settings(&[], &[]));
        let text = report.to_string();
        let (header, rest) = text.split_once("\n\n").unwrap();
        assert_eq!(
            header.lines().last(),
            Some(
                "wire: 1 version in 2 files: 0 proven, 1 conditional; 3 codec claims: 2 tested, 1 asserted \
                 (not tested); std is trusted by the pinned toolchain, and each dependency by \
                 its version"
            )
        );
        assert_eq!(report.items(), 1);
        let sections = rest.split_once("\ncodec, asserted").unwrap().1;
        assert_eq!(
            sections,
            ": a `roundtrip(...)` or `canonical(...)` claim no test runs Warrant's check over\n  \
             codec (lib)\n    canonical codec::encode_frame -> codec::decode_frame\n\n\
             wire, conditional: the encoding changes only with its version, apart from open \
             ends the fingerprint can't see into\n  codec (lib)\n    codec::V = 3\n      \
             open end types::Sink::write: dynamic dispatch\n\n\
             tested: a test runs Warrant's check over both functions of a codec claim, or \
             compares a kept wire group's encodings of chosen values with committed golden \
             bytes\n  codec (lib)\n    \
             roundtrip codec::encode_frame -> codec::decode_frame\n      by `codec::tests::a`\n      \
             by `frames::b`\n  log (lib)\n    roundtrip log::encode -> log::decode\n      by \
             `log::tests::t`\n"
        );
        let markdown = report.markdown();
        assert!(markdown.contains("### Tested\n"), "{markdown}");
        assert!(
            markdown
                .contains("  - `roundtrip log::encode -> log::decode`\n    - by `log::tests::t`\n"),
            "{markdown}"
        );
        let only = [("log.lib.wire".to_owned(), only.to_owned())];
        let text = super::tests::report(&only, &settings(&[], &[])).to_string();
        assert!(
            text.contains("\nwire: no versions in 1 file; 1 codec claim: 1 tested\n"),
            "{text}"
        );
    }

    /// The table form (#113): the default's line, then one for each
    /// entry, by module path.
    #[test]
    fn implicit_panics_by_module_in_the_header() {
        let files = [file("store.lib", "a = pure\n")];
        let mut settings = settings(&[], &[]);
        settings.implicit_table = true;
        settings.implicit_panics = Some(ImplicitPanics::charge());
        settings
            .implicit_modules
            .insert("store::quiet", ImplicitPanics::ignore())
            .unwrap();
        settings
            .implicit_modules
            .insert("store::ops", ImplicitPanics::list(&PanicKind::ALL))
            .unwrap();
        // No crate `stor` has a snapshot: nothing is charged under it (#119).
        settings
            .implicit_modules
            .insert("stor::ops", ImplicitPanics::charge())
            .unwrap();
        let text = report(&files, &settings).to_string();
        let header: Vec<&str> = text.split_once("\n\n").unwrap().0.lines().collect();
        assert_eq!(
            header[2..6],
            [
                "implicit panics where no entry below decides charged as `may_panic`: `calls`, \
                 `bounds`, `division` (`default = \"charge\"` in `[warrant_lint.implicit_panics]`): \
                 `pure`, or an effects bound without `may_panic`, rules those out too; not \
                 charged: `overflow`",
                "implicit panics in `stor::ops`: the key matches nothing, as no claims snapshot is \
                 of a crate `stor` (`\"stor::ops\" = \"charge\"` in \
                 `[warrant_lint.implicit_panics]`)",
                "implicit panics in `store::ops` charged as `may_panic`: `calls`, `bounds`, \
                 `division`, `overflow` (`\"store::ops\" = [\"calls\", \"bounds\", \"division\", \
                 \"overflow\"]` in `[warrant_lint.implicit_panics]`): `pure`, or an effects bound \
                 without `may_panic`, rules those out too",
                "implicit panics in `store::quiet`: none charged (`\"store::quiet\" = \"ignore\"` \
                 in `[warrant_lint.implicit_panics]`): `pure`, or an effects bound without \
                 `may_panic`, rules out explicit panics only",
            ]
        );
        assert!(header[0].ends_with("with the implicit panics `implicit_panics` selects"));
        assert!(header[6].starts_with("pointer widths:"), "{}", header[6]);
    }

    #[test]
    fn implicit_panics_in_the_header() {
        let files = [file("store.lib", "a = pure\n")];
        let with = |value: Option<ImplicitPanics>| {
            let mut settings = settings(&[("i32::pow", "pure, deterministic")], &[]);
            settings.implicit_panics = value;
            report(&files, &settings)
        };
        let header = |report: &Report| {
            let text = report.to_string();
            text.split_once("\n\n").unwrap().0.to_owned()
        };
        let unset = with(None);
        assert_eq!(header(&unset), HEADER.trim_end());
        assert_eq!(unset.count(Reason::Overridden), 0);
        assert_eq!(unset.count(Reason::Configuration), 1);
        assert_eq!(
            header(&with(Some(ImplicitPanics::ignore()))).lines().nth(2),
            Some(
                "implicit panics: none charged (`implicit_panics = \"ignore\"`): `pure`, or an \
                 effects bound without `may_panic`, rules out explicit panics only"
            )
        );
        let charge = with(Some(ImplicitPanics::charge()));
        assert_eq!(
            header(&charge),
            "\
trusted, not listed: warrant-lint, and its built-in claims table for the standard library, with the implicit panics `implicit_panics` selects
assumed: the snapshot files are what warrant-lint computes, from a run that passed (`cargo warrant check`)
implicit panics charged as `may_panic`: `calls`, `bounds`, `division` (`implicit_panics = \"charge\"`): `pure`, or an effects bound without `may_panic`, rules those out too; not charged: `overflow`
pointer widths: `deterministic` covers machines of the checked target's width (`pointer_widths` unset): an `as` cast whose result depends on the width is not checked
wire: none"
        );
        assert_eq!(
            sections(&charge),
            "\
silenced by configuration: dylint.toml entries that claim more than warrant-lint's built-in table for their key, so the lint passes what it would report
  i32
    [warrant_lint.claims] \"i32::pow\" = \"deterministic, pure\"
      overrides the built-in table's \"i32::pow\" = \"deterministic, effects(may_panic)\" (one of its implicit panics, `calls` in `implicit_panics`)
      beyond the built-in entry: effect removed: may_panic
      beyond the built-in entry: property added: pure
"
        );
        let all = with(Some(ImplicitPanics::list(&PanicKind::ALL)));
        assert_eq!(
            header(&all).lines().nth(2),
            Some(
                "implicit panics charged as `may_panic`: `calls`, `bounds`, `division`, \
                 `overflow` (`implicit_panics = [\"calls\", \"bounds\", \"division\", \
                 \"overflow\"]`): `pure`, or an effects bound without `may_panic`, rules those \
                 out too"
            )
        );
    }

    /// Files older than v8 lack the `warn` mark, and older than v7 the
    /// `table` lines: a note says what the report can't see.
    #[test]
    fn older_files() {
        let files = [
            file_v(6, "app.bin", "a = pure\n"),
            file_v(7, "store.lib", "legacy::sku = effects(db_read)  # table\n"),
            file("zoo.lib", "z = pure\n"),
        ];
        let settings = settings(
            &[
                ("app::legacy::*", "pure"),
                ("store::legacy::*", "effects(db_read)"),
            ],
            &[],
        );
        let report = report(&files, &settings);
        assert_eq!(
            sections(&report),
            "\
note: app (bin) is v6, which has no lines for functions whose claims come from a claims-table entry, so the entries they come from are listed under configuration
note: app (bin) is v6, which does not mark findings left at warn level, so such a finding is not seen and its item counts as proven
note: store (lib) is v7, which does not mark findings left at warn level, so such a finding is not seen and its item counts as proven

asserted, `table`: the claims are a dylint.toml entry's, and nothing checks the body against them
  store (lib)
    legacy::sku = effects(db_read)  # table
      effects(db_read): \"store::legacy::*\" = \"effects(db_read)\"

asserted by configuration: dylint.toml entries no line carries, which nothing checks
  app
    [warrant_lint.claims] \"app::legacy::*\" = \"pure\": no `table` line in `app` comes from it
"
        );
    }

    /// A `by(flux)` bound is proven, counted as by flux; one with
    /// `requires` is conditional; the proofs file's header is trusted, and
    /// its `trusted` entries are listed (M3c).
    #[test]
    fn proofs() {
        let body_text = "\
lerp = deterministic, pure  # by(flux[may_panic])
plain = pure
square = deterministic, pure  # by(flux[overflow], requires)
";
        let proofs = (
            "fx.lib.proofs".to_owned(),
            "# warrant proofs v2: crate `fx` (lib). Written by cargo warrant prove; do not edit.\n\
             # verifier: flux 0123456789abcdef0123456789abcdef01234567\n\
             # settings: check-overflow=strict\n\
             # pointer widths: 64\n\
             lerp = verified  # fp 0000000000000001\n\
             raw::read = trusted  # fp 0000000000000003\n\
             square = verified, requires  # fp 0000000000000002\n"
                .to_owned(),
        );
        let report = report(&[file("fx.lib", body_text), proofs], &Settings::default());
        let text = report.to_string();
        let (header, rest) = text.split_once("\n\n").unwrap();
        assert_eq!(
            header.lines().last().unwrap(),
            "trusted for `by(flux)` marks: flux at 0123456789abcdef0123456789abcdef01234567, \
             with settings `check-overflow=strict`, for 64-bit targets: fx (lib)"
        );
        assert_eq!(
            rest,
            "\
5 claim items on 3 lines in 1 file: 4 proven (1 of them by flux), 1 not
  silenced: 0
  silenced by configuration: 0 entries
  asserted, `assert(...)`: 0
  asserted, `table`: 0
  asserted by configuration: 0 entries
  asserted by flux: 1 function
  conditional: 1
by file:
  fx (lib): 5 claim items on 3 lines: 4 proven, 1 not

asserted by flux: functions the verifier takes on trust (`trusted` in a proofs file), which the proofs of their callers rest on
  fx (lib)
    raw::read

conditional: proven apart from what callers pass, or, under `by(flux, requires)`, for the arguments the proof's `requires` allows; callers with claims are checked at the call, callers without are not
  fx (lib)
    square = deterministic, pure  # by(flux[overflow], requires)
      pure: by(flux, requires)
"
        );
        assert_eq!(report.proven_by(), 1);
        assert_eq!(report.count(Reason::Trusted), 1);
        let markdown = report.markdown();
        assert!(
            markdown.contains("| asserted by flux | 1 function |"),
            "{markdown}"
        );
        assert!(
            markdown.contains("- `fx (lib)`\n  - `raw::read`\n"),
            "{markdown}"
        );
    }

    /// A proofs file no line of its crate's snapshot has a mark from puts
    /// no verifier in the trusted base; a header line says it discharges
    /// nothing (#112).
    #[test]
    fn proofs_discharging_nothing() {
        let proofs = |name: &str, crate_name: &str, entries: &str| {
            (
                format!("{name}.proofs"),
                format!(
                    "# warrant proofs v2: crate `{crate_name}` (lib). Written by cargo warrant \
                     prove; do not edit.\n\
                     # verifier: flux 0123456789abcdef0123456789abcdef01234567\n\
                     # settings: check-overflow=strict\n\
                     # pointer widths: 64\n\
                     {entries}"
                ),
            )
        };
        let one = "lerp = verified  # fp 0000000000000001\n";
        let two = "lerp = verified  # fp 0000000000000001\n\
                   raw::read = trusted  # fp 0000000000000003\n";
        let unmarked = [
            file("fx.lib", "lerp = pure\n"),
            proofs("fx.lib", "fx", two),
            file("gx.lib", "lerp = pure\n"),
            proofs("gx.lib", "gx", one),
        ];
        let text = report(&unmarked, &Settings::default()).to_string();
        let (header, _) = text.split_once("\n\n").unwrap();
        assert!(!header.contains("trusted for `by(flux)` marks"), "{header}");
        assert_eq!(
            header.lines().last().unwrap(),
            "proofs files discharging no charge (no line of the crate's claims snapshot has a \
             `by(..)` mark): fx (lib), 2 entries; gx (lib), 1 entry"
        );

        // With a mark in one crate, the verifier is trusted for that one.
        let marked = [
            file("fx.lib", "lerp = pure  # by(flux[may_panic])\n"),
            proofs("fx.lib", "fx", two),
            file("gx.lib", "lerp = pure\n"),
            proofs("gx.lib", "gx", one),
        ];
        let text = report(&marked, &Settings::default()).to_string();
        let (header, _) = text.split_once("\n\n").unwrap();
        let last: Vec<&str> = header.lines().rev().take(2).collect();
        assert_eq!(
            last,
            [
                "proofs files discharging no charge (no line of the crate's claims snapshot has \
                 a `by(..)` mark): gx (lib), 1 entry",
                "trusted for `by(flux)` marks: flux at 0123456789abcdef0123456789abcdef01234567, \
                 with settings `check-overflow=strict`, for 64-bit targets: fx (lib)",
            ]
        );
    }

    #[test]
    fn no_files() {
        let report = report(&[], &Settings::default());
        assert_eq!(
            body(&report),
            "\
0 claim items on 0 lines in 0 files: 0 proven, 0 not
  silenced: 0
  silenced by configuration: 0 entries
  asserted, `assert(...)`: 0
  asserted, `table`: 0
  asserted by configuration: 0 entries
  asserted by flux: 0 functions
  conditional: 0
"
        );
    }

    #[test]
    fn an_unreadable_file_is_an_error() {
        let files = vec![
            file("a.lib", "x = pure\n"),
            file_v(7, "b.lib", "y = pure  # warn(warrant_effects)\n"),
        ];
        let error = risk(files, &Settings::default(), &builtin()).unwrap_err();
        assert_eq!(
            error.to_string(),
            "b.lib.claims: line 2: the `warn` mark is v8's, and the header says v7"
        );
    }

    /// The same files and settings give the same text, whatever order the
    /// files come in.
    #[test]
    fn deterministic() {
        let files = [
            file(
                "store.lib",
                "b = pure  # apart from `f`\na = pure  # table\n",
            ),
            file("app.bin", "c = effects(fs)  # allow(warrant_effects)\n"),
        ];
        let settings = settings(&[("x::*", "pure"), ("store::a", "pure")], &[("y", "pure")]);
        let forward = report(&files, &settings);
        let mut reversed = files.to_vec();
        reversed.reverse();
        assert_eq!(forward, report(&reversed, &settings));
        assert_eq!(
            forward.to_string(),
            report(&reversed, &settings).to_string()
        );
        assert_eq!(forward.markdown(), report(&reversed, &settings).markdown());
    }

    /// The Markdown: the same counts and sections, with code spans and the
    /// rest escaped.
    #[test]
    fn markdown() {
        let files = [
            file(
                "store.lib",
                "<units::Qty<u32> as units::Unit>::unit = deterministic, pure  # apart from `f`\n\
                 db::set_price = assert(idempotent), effects(db_write)\n\
                 legacy::sku = effects(db_read)  # table\n\
                 quote = effects(db_read)  # warn(warrant_unknown_callee)\n",
            ),
            file("app.bin", "main = effects(console)\n"),
        ];
        let settings = settings(
            &[
                ("store::legacy::*", "effects(db_read)"),
                ("std::collections::HashMap::values", "pure, deterministic"),
            ],
            &[("smi", "pure")],
        );
        assert_eq!(
            report(&files, &settings).markdown(),
            "\
**Warrant risk map:** 7 claim items on 5 lines in 2 files: 2 proven, 5 not.

> trusted, not listed: warrant-lint, and its built-in claims table for the standard library
> assumed: the snapshot files are what warrant-lint computes, from a run that passed (`cargo warrant check`)
> implicit panics: none charged (`implicit_panics` unset): `pure`, or an effects bound without `may_panic`, rules out explicit panics only
> pointer widths: `deterministic` covers machines of the checked target's width (`pointer_widths` unset): an `as` cast whose result depends on the width is not checked
> wire: none

| reason | count |
|---|---|
| silenced | 1 |
| silenced by configuration | 1 entry |
| asserted, `assert(...)` | 1 |
| asserted, `table` | 1 |
| asserted by configuration | 1 entry |
| asserted by flux | 0 functions |
| conditional | 2 |

| file | claim items | lines | proven | not proven |
|---|---|---|---|---|
| `app (bin)` | 1 | 1 | 1 | 0 |
| `store (lib)` | 6 | 4 | 1 | 5 |

### Silenced (1)

The lint found something against the item, and the build passed.

- `store (lib)`
  - `quote = effects(db_read)  # warn(warrant_unknown_callee)`
    - `effects(db_read)`: `warn(warrant_unknown_callee)`

### Silenced by configuration (1)

The dylint.toml entries that claim more than warrant-lint's built-in table for their key, so the lint passes what it would report.

- `std`
  - `[warrant_lint.claims] \"std::collections::HashMap::values\" = \"deterministic, pure\"`
    - overrides the built-in table's \"std:\\:collections:\\:HashMap:\\:values\" = \"pure\"
    - beyond the built-in entry: property added: deterministic

### Asserted, `assert(...)` (1)

Nothing checks the body for the property.

- `store (lib)`
  - `db::set_price = assert(idempotent), effects(db_write)`
    - `idempotent`: `assert(idempotent)`

### Asserted, `table` (1)

The claims are a dylint.toml entry's, and nothing checks the body against them.

- `store (lib)`
  - `legacy::sku = effects(db_read)  # table`
    - `effects(db_read)`: `\"store::legacy::*\" = \"effects(db_read)\"`

### Asserted by configuration (1)

The dylint.toml entries no line carries, which nothing checks.

- `smi`
  - `[warrant_lint.default] \"smi\" = \"pure\"`: no snapshot file for `smi`

### Conditional (2)

Proven apart from what callers pass, or, under `by(flux, requires)`, for the arguments the proof's `requires` allows; callers with claims are checked at the call, callers without are not.

- `store (lib)`
  - `` <units::Qty<u32> as units::Unit>::unit = deterministic, pure  # apart from `f` ``
    - `deterministic`: `` apart from `f` ``
    - `pure`: `` apart from `f` ``
"
        );
    }
}
