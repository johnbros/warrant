//! The claims snapshot: one sorted line per function that declares claims,
//! written to a file that is committed with the code (#13, provisional).
//!
//! ```text
//! # warrant claims v10: crate `store` (lib). Written by warrant-lint; do not edit.
//! cart::Cart::add = pure
//! db::export_prices = assert(idempotent), effects(fs)
//! ```
//!
//! The defaults that cover the crate's modules (#23, provisional) follow the
//! first line, one per module, sorted. A function a default covers, with no
//! `#[warrant]` of its own, has a line like any other, marked with the
//! default it comes from (#26); one with its own `#[warrant]` (an exception)
//! has none:
//!
//! ```text
//! # warrant claims v10: crate `sim` (lib). Written by warrant-lint; do not edit.
//! # default `sim` = deterministic, pure
//! # default `sim::debug` = effects(console)
//! sim::Rule::apply = deterministic, pure  # trait, default `sim`
//! sim::debug::trace = effects(console)  # default `sim::debug`
//! sim::io::read_one = deterministic, pure  # default `sim`, apart from `r`
//! sim::world::apply = pure  # apart from `f`, `g`
//! sim::world::checksum = pure, assert(deterministic)
//! sim::world::step = deterministic, pure  # default `sim`, allow(warrant_effects)
//! ```
//!
//! A function with no `#[warrant]` and no default whose claims come from a
//! claims-table entry that names it (#52) has a line too, marked `table`:
//! a function a macro from another crate generated in this one (#22), or
//! one that other crates of the workspace can call, which see the entry:
//!
//! ```text
//! receipt::Heading::label = pure  # table
//! ```
//!
//! A line's other marks ([`Marks`]) say what kind of function it is, a
//! trait method's declaration (#48), and where its claims are not the whole
//! story: they hold only apart from the streams and callbacks the function
//! is handed (#36), or a finding against them was silenced with `allow` or
//! `expect` (#41) or left at warn level (#61):
//!
//! ```text
//! quote_with_tax = effects(db_read)  # warn(warrant_unknown_callee)
//! ```
//!
//! And where a verifier's proof discharged a panic the lint charged in the
//! function's body (v9, M3c), the mark says which verifier, and whether the
//! proof holds only for the arguments its signature allows (`requires`):
//!
//! ```text
//! fixed::mul = deterministic, pure  # default `fixed`, by(flux[may_panic])
//! fixed::square = deterministic, pure  # default `fixed`, by(flux[overflow], requires)
//! ```
//!
//! [`SnapshotFile`] reads a whole file back, in the current format or the
//! four before it, for the contract diff ([`crate::diff`]).
//!
//! The lint collects the entries and writes the file; this module only says
//! what the file contains, so the format is testable on stable. The text
//! depends only on the set of entries: no line numbers, file names, absolute
//! paths or timestamps, and the order entries are added in does not matter.

use std::collections::BTreeSet;
use std::fmt;

use crate::proofs::Verifier;
use crate::{Claims, Panics, SyntaxError};

/// The version in a snapshot's first line. Bump it when the line format
/// changes in a way a reader could misread. `3` added the lines for
/// defaults (#23), which a reader of `2` would take for a function's line.
/// `4` added a line for every function a default covers, marked with the
/// default (#26), which a reader of `3` would take for part of the claims.
/// `5` added the marks after the default's, and marks on lines no default
/// covers (#36, #41): a reader of `4` would take ``, allow(warrant_effects)``
/// for part of the default's module, and an unmarked line's
/// ``  # allow(warrant_effects)`` for part of its claims. `6` added the
/// `trait` mark on trait method declarations (#48), whose claims a contract
/// diff reads with the opposite variance; a reader of `5` rejects the mark
/// rather than misreading it, but the bump says which reader applies.
/// `7` added lines for functions whose claims come from a claims-table
/// entry, marked `table` (#52), which a reader of `6` rejects; an older file
/// simply lacks those lines. `8` added the `warn` mark (#61), for a finding
/// left at warn level, which a reader of `7` rejects; an older file has the
/// finding and no mark. `9` added the `by(...)` mark (M3c), for a proof by
/// a verifier that discharged a panic in the function's body, which a
/// reader of `8` rejects; an older file has the panic reported or
/// silenced instead. `10` added the kinds of panic the proof discharged to
/// that mark (#120), `by(flux[overflow])`, without which a reader can't
/// tell a kind newly charged from a guarantee given up, nor whom the panics
/// of a function proven under its `requires` fall to; a reader of `9`
/// rejects it, and a mark in an older file doesn't say them.
pub const SNAPSHOT_VERSION: u32 = 10;

/// The oldest version [`SnapshotFile::parse`] reads. A v5 file differs
/// from a v6 one only in having no `trait` mark, a v6 one from a v7 one
/// only in having no `table` lines, and a v7 one from a v8 one only in
/// having no `warn` mark, a v8 one from a v9 one only in having no
/// `by(...)` mark, and a v9 one from a v10 one only in that mark's kinds,
/// so a diff across any of these bumps works;
/// anything older is an error.
pub const SNAPSHOT_OLDEST_READ: u32 = 5;

/// What a snapshot's first line says after its version and crate.
const SNAPSHOT_HEADER_END: &str = ". Written by warrant-lint; do not edit.";

/// The separator between a function's path and its claims. Claims and marks
/// never contain `=`, so a reader splits what precedes the marks at its
/// last ` = `.
pub const SNAPSHOT_SEPARATOR: &str = " = ";

/// What separates a function's claims from its [`Marks`], when it has any:
/// ``sim::step = deterministic, pure  # default `sim` ``. Neither a path
/// nor claims contain `#` after a space, so a reader splits a line at its
/// first occurrence of this.
pub const SNAPSHOT_MARKS: &str = "  # ";

/// What a function's line says besides its claims, in this order, each
/// only when it applies, separated by `, `:
///
/// - `trait`: the function is a trait method's declaration, so its claims
///   are two promises with opposite variance: an upper bound for callers
///   through the trait, and the bound every impl must keep to (v6, #48).
/// - Where the claims come from, when not from the function's own
///   `#[warrant]`, one of:
///   - `table`: a claims-table entry that names the function, which nothing
///     checks against its body (v7, #52);
///   - ``default `module` ``: the default for `module` (#26).
/// - ``apart from `r`, `f` ``: the claims hold apart from these parameters,
///   in declaration order: streams and callbacks the function is handed,
///   which its callers answer for where they pass them (#36).
/// - `by(flux[overflow])`, `by(flux[may_panic, bounds], requires)`: a
///   proof by the verifier in the crate's proofs file, fresh, discharged a
///   `may_panic` the lint charged in the function's body (v9, M3c), of
///   these kinds ([`Panics`], v10, #120): those of `implicit_panics`, and
///   `may_panic` for one charged whatever that selects. With `requires`,
///   the proof holds only for the arguments its signature allows, so a call
///   to the function is charged `may_panic` where the caller's module
///   selects one of the kinds, unless the caller has a fresh proof of its
///   own.
/// - `allow(lint, ...)`, `expect(lint, ...)`: a finding of these lints
///   against the claims, in the function's body, was silenced by an `allow`
///   or an `expect`, so the claims may not hold (#41).
/// - `warn(lint, ...)`: a finding of these lints against the claims, in the
///   function's body, was reported at warn level (or force-warn), so the
///   build passed and the claims may not hold (v8, #61).
///
/// Each list of lints is sorted.
///
/// Module paths, parameter names and lint names never contain a backtick,
/// a comma or a parenthesis, so the marks read back unambiguously
/// ([`Marks::parse`]).
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Marks {
    trait_method: bool,
    from: Option<Source>,
    apart_from: Vec<String>,
    proof: Option<ProofMark>,
    allowed: BTreeSet<String>,
    expected: BTreeSet<String>,
    warned: BTreeSet<String>,
}

/// A proof by a verifier that discharged panics in a function's body, as
/// its line's `by(...)` mark says (v9, M3c).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ProofMark {
    /// The verifier.
    pub verifier: Verifier,
    /// Whether the proof holds only for the arguments the function's
    /// signature allows (`verified, requires` in the proofs file).
    pub requires: bool,
    /// The kinds of the panics it discharged (v10, #120): never none.
    /// `None` when read from an older file, which doesn't say them.
    pub kinds: Option<Panics>,
}

impl fmt::Display for ProofMark {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "by({}", self.verifier)?;
        if let Some(kinds) = self.kinds.filter(|kinds| !kinds.is_empty()) {
            write!(f, "[{kinds}]")?;
        }
        f.write_str(if self.requires { ", requires)" } else { ")" })
    }
}

/// Where a line's claims come from, when not from the function's own
/// `#[warrant]`: one place or the other, never both.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum Source {
    /// A claims-table entry.
    Table,
    /// The default for this module.
    Default(String),
}

impl Marks {
    /// No marks.
    pub fn new() -> Marks {
        Marks::default()
    }

    /// The function is a trait method's declaration.
    pub fn set_trait(&mut self) {
        self.trait_method = true;
    }

    /// The claims are the default for `module`. Replaces [`Marks::set_table`].
    pub fn set_default(&mut self, module: impl Into<String>) {
        self.from = Some(Source::Default(module.into()));
    }

    /// The claims come from a claims-table entry. Replaces
    /// [`Marks::set_default`].
    pub fn set_table(&mut self) {
        self.from = Some(Source::Table);
    }

    /// The claims hold apart from parameter `name`. Parameters are listed in
    /// the order they are added (the lint adds them in declaration order),
    /// each once.
    pub fn add_apart_from(&mut self, name: impl Into<String>) {
        let name = name.into();
        if !self.apart_from.contains(&name) {
            self.apart_from.push(name);
        }
    }

    /// A proof by a verifier discharged panics in the function's body.
    pub fn set_proof(&mut self, proof: ProofMark) {
        self.proof = Some(proof);
    }

    /// The proof that discharged panics in the function's body, if one did.
    pub fn proof(&self) -> Option<ProofMark> {
        self.proof
    }

    /// A finding of `lint` against the claims was silenced by `allow`.
    pub fn add_allowed(&mut self, lint: impl Into<String>) {
        self.allowed.insert(lint.into());
    }

    /// A finding of `lint` against the claims was silenced by `expect`.
    pub fn add_expected(&mut self, lint: impl Into<String>) {
        self.expected.insert(lint.into());
    }

    /// A finding of `lint` against the claims was reported at warn level.
    pub fn add_warned(&mut self, lint: impl Into<String>) {
        self.warned.insert(lint.into());
    }

    /// Whether the function is a trait method's declaration.
    pub fn is_trait(&self) -> bool {
        self.trait_method
    }

    /// The module whose default the claims are, if they are one.
    pub fn default_module(&self) -> Option<&str> {
        match &self.from {
            Some(Source::Default(module)) => Some(module),
            _ => None,
        }
    }

    /// Whether the claims come from a claims-table entry.
    pub fn is_table(&self) -> bool {
        self.from == Some(Source::Table)
    }

    /// The parameters the claims hold apart from, in order.
    pub fn apart_from(&self) -> &[String] {
        &self.apart_from
    }

    /// The lints a finding of which was silenced by `allow`, sorted.
    pub fn allowed(&self) -> impl Iterator<Item = &str> {
        self.allowed.iter().map(String::as_str)
    }

    /// The lints a finding of which was silenced by `expect`, sorted.
    pub fn expected(&self) -> impl Iterator<Item = &str> {
        self.expected.iter().map(String::as_str)
    }

    /// The lints a finding of which was reported at warn level, sorted.
    pub fn warned(&self) -> impl Iterator<Item = &str> {
        self.warned.iter().map(String::as_str)
    }

    /// Whether any finding against the claims passed the build: allowed,
    /// expected or left at warn level.
    pub fn has_silenced(&self) -> bool {
        !self.allowed.is_empty() || !self.expected.is_empty() || !self.warned.is_empty()
    }

    /// Whether there is nothing to mark.
    pub fn is_empty(&self) -> bool {
        !self.trait_method
            && self.from.is_none()
            && self.apart_from.is_empty()
            && self.proof.is_none()
            && !self.has_silenced()
    }

    /// Reads marks as [`Marks`]'s `Display` writes them (what follows
    /// [`SNAPSHOT_MARKS`] on a line). `None` for anything else: empty text,
    /// an unknown mark, marks out of order, both `table` and a default, or
    /// lists that are not sorted or repeat a name, so each set of marks has
    /// exactly one spelling.
    pub fn parse(text: &str) -> Option<Marks> {
        let mut marks = Marks::new();
        let mut rest = text;
        loop {
            if let Some(after) = rest.strip_prefix("trait") {
                marks.trait_method = true;
                rest = after;
            } else if let Some(after) = rest.strip_prefix("table") {
                if marks.from.replace(Source::Table).is_some() {
                    return None;
                }
                rest = after;
            } else if let Some(after) = rest.strip_prefix("default `") {
                let (module, after) = after.split_once('`')?;
                if marks
                    .from
                    .replace(Source::Default(module.to_owned()))
                    .is_some()
                {
                    return None;
                }
                rest = after;
            } else if let Some(mut after) = rest.strip_prefix("apart from ") {
                loop {
                    let (name, next) = after.strip_prefix('`')?.split_once('`')?;
                    marks.add_apart_from(name);
                    match next.strip_prefix(", ") {
                        Some(next) if next.starts_with('`') => after = next,
                        _ => {
                            after = next;
                            break;
                        }
                    }
                }
                rest = after;
            } else if let Some(after) = rest.strip_prefix("by(") {
                let (inside, after) = after.split_once(')')?;
                let (name, requires) = match inside.strip_suffix(", requires") {
                    Some(name) => (name, true),
                    None => (inside, false),
                };
                let (name, kinds) = match name.strip_suffix(']') {
                    Some(name) => {
                        let (name, kinds) = name.split_once('[')?;
                        (name, Some(Panics::parse(kinds)?))
                    }
                    None => (name, None),
                };
                let verifier = Verifier::from_name(name)?;
                let proof = ProofMark {
                    verifier,
                    requires,
                    kinds,
                };
                if marks.proof.replace(proof).is_some() {
                    return None;
                }
                rest = after;
            } else if let Some(after) = rest.strip_prefix("allow(") {
                let (lints, after) = after.split_once(')')?;
                marks.allowed.extend(lints.split(", ").map(str::to_owned));
                rest = after;
            } else if let Some(after) = rest.strip_prefix("expect(") {
                let (lints, after) = after.split_once(')')?;
                marks.expected.extend(lints.split(", ").map(str::to_owned));
                rest = after;
            } else {
                let (lints, after) = rest.strip_prefix("warn(")?.split_once(')')?;
                marks.warned.extend(lints.split(", ").map(str::to_owned));
                rest = after;
            }
            if rest.is_empty() {
                break;
            }
            rest = rest.strip_prefix(", ")?;
        }
        let empty_name = marks.default_module() == Some("")
            || marks.apart_from.iter().any(String::is_empty)
            || marks.allowed.contains("")
            || marks.expected.contains("")
            || marks.warned.contains("");
        // Only the canonical spelling reads back.
        (!marks.is_empty() && !empty_name && marks.to_string() == text).then_some(marks)
    }
}

impl fmt::Display for Marks {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut parts: Vec<String> = Vec::new();
        if self.trait_method {
            parts.push("trait".to_owned());
        }
        match &self.from {
            Some(Source::Table) => parts.push("table".to_owned()),
            Some(Source::Default(module)) => parts.push(format!("default `{module}`")),
            None => {}
        }
        if !self.apart_from.is_empty() {
            let names: Vec<String> = self.apart_from.iter().map(|n| format!("`{n}`")).collect();
            parts.push(format!("apart from {}", names.join(", ")));
        }
        if let Some(proof) = &self.proof {
            parts.push(proof.to_string());
        }
        for (word, lints) in [
            ("allow", &self.allowed),
            ("expect", &self.expected),
            ("warn", &self.warned),
        ] {
            if !lints.is_empty() {
                let lints: Vec<&str> = lints.iter().map(String::as_str).collect();
                parts.push(format!("{word}({})", lints.join(", ")));
            }
        }
        f.write_str(&parts.join(", "))
    }
}

/// Splits a function's line back into its path, its claims as written, and
/// its marks (empty if it has none). `None` for a line that is not one: the
/// header and the defaults' lines (which start with `#`), or one whose marks
/// do not read back.
pub fn parse_snapshot_line(line: &str) -> Option<(&str, &str, Marks)> {
    if line.starts_with('#') {
        return None;
    }
    let (body, marks) = match line.split_once(SNAPSHOT_MARKS) {
        Some((body, marks)) => (body, Marks::parse(marks)?),
        None => (line, Marks::new()),
    };
    let (path, claims) = body.rsplit_once(SNAPSHOT_SEPARATOR)?;
    Some((path, claims, marks))
}

/// One function's line of a snapshot file, read back.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SnapshotLine {
    /// The function's path, as the lint prints it.
    pub path: String,
    /// Its claims.
    pub claims: Claims,
    /// Its marks, empty if it has none.
    pub marks: Marks,
}

impl fmt::Display for SnapshotLine {
    /// The line as [`Snapshot::render`] writes it (with the claims in their
    /// canonical spelling), without the newline.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}{SNAPSHOT_SEPARATOR}{}", self.path, self.claims)?;
        if !self.marks.is_empty() {
            write!(f, "{SNAPSHOT_MARKS}{}", self.marks)?;
        }
        Ok(())
    }
}

/// A whole snapshot file, read back: its header, its defaults and its
/// functions' lines, in the order the file has them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SnapshotFile {
    /// The format version in the header, [`SNAPSHOT_OLDEST_READ`] to
    /// [`SNAPSHOT_VERSION`].
    pub version: u32,
    /// The crate the header names.
    pub crate_name: String,
    /// The kind of target the header names, `lib` or `bin`.
    pub kind: String,
    /// `(module, claims)` for each ``# default `module` = claims`` line.
    pub defaults: Vec<(String, Claims)>,
    /// Each function's line.
    pub lines: Vec<SnapshotLine>,
}

/// Why [`SnapshotFile::parse`] could not read a file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReadError {
    /// The line it is about, counted from 1.
    pub line: usize,
    /// What is wrong with it.
    pub kind: ReadErrorKind,
}

/// What [`ReadError`] found wrong.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ReadErrorKind {
    /// The file is empty.
    Empty,
    /// The first line is not a snapshot's header.
    NotAHeader,
    /// The header names a version this reader does not read.
    Version(u32),
    /// A line starting with `#` that is neither the header nor a default.
    NotADefault,
    /// Two defaults for the same module.
    DefaultGivenTwice(String),
    /// A line that does not split into a path, claims and marks.
    NotAFunction,
    /// Claims that do not parse, or contradict each other.
    Claims(SyntaxError),
    /// A `trait` mark in a v5 file, which has none.
    TraitMarkInV5,
    /// A `table` mark in a file older than v7, which has none.
    TableMarkBeforeV7(u32),
    /// A `warn` mark in a file older than v8, which has none.
    WarnMarkBeforeV8(u32),
    /// A `by(...)` mark with kinds in a file older than v10, or one with
    /// none in a newer file (#120): the header's version.
    ProofKinds(u32),
    /// A `by(...)` mark in a file older than v9, which has none.
    ProofMarkBeforeV9(u32),
    /// A proofs file, read beside the snapshot files, that does not read
    /// (`crate::proofs`).
    Proofs(crate::proofs::ProofsErrorKind),
    /// A wire file, read beside the snapshot files, that does not read
    /// (`crate::wire`, M4a).
    Wire(crate::wire::WireErrorKind),
}

impl From<crate::wire::WireError> for ReadError {
    fn from(error: crate::wire::WireError) -> ReadError {
        ReadError {
            line: error.line,
            kind: ReadErrorKind::Wire(error.kind),
        }
    }
}

impl From<crate::proofs::ProofsError> for ReadError {
    fn from(error: crate::proofs::ProofsError) -> ReadError {
        ReadError {
            line: error.line,
            kind: ReadErrorKind::Proofs(error.kind),
        }
    }
}

impl fmt::Display for ReadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "line {}: ", self.line)?;
        match &self.kind {
            ReadErrorKind::Empty => f.write_str("the file is empty"),
            ReadErrorKind::NotAHeader => write!(
                f,
                "not a claims snapshot's header, which reads ``# warrant claims \
                 v{SNAPSHOT_VERSION}: crate `name` (lib){SNAPSHOT_HEADER_END}``"
            ),
            ReadErrorKind::Version(version) if *version < SNAPSHOT_OLDEST_READ => write!(
                f,
                "the snapshot is format v{version}, too old to read (v{SNAPSHOT_OLDEST_READ} \
                 to v{SNAPSHOT_VERSION} are read); rerun `cargo dylint` with a newer \
                 warrant-lint and commit the files"
            ),
            ReadErrorKind::Version(version) => write!(
                f,
                "the snapshot is format v{version}, newer than this reader \
                 (v{SNAPSHOT_OLDEST_READ} to v{SNAPSHOT_VERSION} are read); update cargo-warrant"
            ),
            ReadErrorKind::NotADefault => f.write_str(
                "a line starting with `#` after the header must be a default, \
                 ``# default `module` = claims``",
            ),
            ReadErrorKind::DefaultGivenTwice(module) => {
                write!(f, "a second default for module `{module}`")
            }
            ReadErrorKind::NotAFunction => f.write_str(
                "not a function's line, `path = claims`, optionally followed by `  # ` and \
                 marks as warrant-lint writes them",
            ),
            ReadErrorKind::Claims(error) => write!(f, "{error}"),
            ReadErrorKind::TraitMarkInV5 => {
                f.write_str("the `trait` mark is v6's, and the header says v5")
            }
            ReadErrorKind::TableMarkBeforeV7(version) => {
                write!(
                    f,
                    "the `table` mark is v7's, and the header says v{version}"
                )
            }
            ReadErrorKind::WarnMarkBeforeV8(version) => {
                write!(f, "the `warn` mark is v8's, and the header says v{version}")
            }
            ReadErrorKind::Proofs(kind) => write!(f, "{kind}"),
            ReadErrorKind::Wire(kind) => write!(f, "{kind}"),
            ReadErrorKind::ProofMarkBeforeV9(version) => {
                write!(
                    f,
                    "the `by(...)` mark is v9's, and the header says v{version}"
                )
            }
            ReadErrorKind::ProofKinds(version) if *version < 10 => write!(
                f,
                "the kinds in the `by(...)` mark are v10's, and the header says v{version}"
            ),
            ReadErrorKind::ProofKinds(version) => write!(
                f,
                "the `by(...)` mark does not say the kinds of panic the proof discharged, as in \
                 `by(flux[overflow])`, and the header says v{version}"
            ),
        }
    }
}

impl std::error::Error for ReadError {}

impl SnapshotFile {
    /// Reads a snapshot file as [`Snapshot::render`] writes it, in format
    /// [`SNAPSHOT_OLDEST_READ`] to [`SNAPSHOT_VERSION`]. Lines need not be
    /// sorted; claims are read with [`Claims::parse`], so any spelling the
    /// attribute accepts reads back.
    pub fn parse(text: &str) -> Result<SnapshotFile, ReadError> {
        let mut lines = text
            .lines()
            .enumerate()
            .map(|(index, line)| (index + 1, line));
        let error = |line, kind| ReadError { line, kind };
        let (_, header) = lines.next().ok_or(error(1, ReadErrorKind::Empty))?;
        let (version, crate_name, kind) = parse_header(header)?;
        let mut file = SnapshotFile {
            version,
            crate_name,
            kind,
            defaults: Vec::new(),
            lines: Vec::new(),
        };
        let claims = |number, text: &str| {
            Claims::parse(text).map_err(|e| error(number, ReadErrorKind::Claims(e)))
        };
        for (number, line) in lines {
            if let Some(rest) = line.strip_prefix('#') {
                let (module, text) = rest
                    .strip_prefix(" default `")
                    .and_then(|rest| rest.split_once('`'))
                    .and_then(|(module, rest)| {
                        Some((module, rest.strip_prefix(SNAPSHOT_SEPARATOR)?))
                    })
                    .filter(|(module, _)| !module.is_empty())
                    .ok_or(error(number, ReadErrorKind::NotADefault))?;
                if file.defaults.iter().any(|(known, _)| known == module) {
                    return Err(error(
                        number,
                        ReadErrorKind::DefaultGivenTwice(module.to_owned()),
                    ));
                }
                file.defaults
                    .push((module.to_owned(), claims(number, text)?));
                continue;
            }
            let (path, text, marks) = parse_snapshot_line(line)
                .filter(|(path, ..)| !path.is_empty())
                .ok_or(error(number, ReadErrorKind::NotAFunction))?;
            if marks.is_trait() && file.version < 6 {
                return Err(error(number, ReadErrorKind::TraitMarkInV5));
            }
            if marks.is_table() && file.version < 7 {
                return Err(error(
                    number,
                    ReadErrorKind::TableMarkBeforeV7(file.version),
                ));
            }
            if marks.warned().next().is_some() && file.version < 8 {
                return Err(error(number, ReadErrorKind::WarnMarkBeforeV8(file.version)));
            }
            if marks.proof().is_some() && file.version < 9 {
                return Err(error(
                    number,
                    ReadErrorKind::ProofMarkBeforeV9(file.version),
                ));
            }
            if let Some(proof) = marks.proof()
                && proof.kinds.is_some() != (file.version >= 10)
            {
                return Err(error(number, ReadErrorKind::ProofKinds(file.version)));
            }
            file.lines.push(SnapshotLine {
                path: path.to_owned(),
                claims: claims(number, text)?,
                marks,
            });
        }
        Ok(file)
    }
}

/// Reads a header, ``# warrant claims v10: crate `store` (lib). Written by
/// warrant-lint; do not edit.``, as `(version, crate, kind)`. The version
/// is checked first, so an old or new file is reported as such even if the
/// rest of its header differs.
fn parse_header(line: &str) -> Result<(u32, String, String), ReadError> {
    let error = |kind| ReadError { line: 1, kind };
    let (version, rest) = line
        .strip_prefix("# warrant claims v")
        .and_then(|rest| rest.split_once(':'))
        .filter(|(version, _)| !version.is_empty() && version.bytes().all(|b| b.is_ascii_digit()))
        .and_then(|(version, rest)| Some((version.parse::<u32>().ok()?, rest)))
        .ok_or(error(ReadErrorKind::NotAHeader))?;
    if !(SNAPSHOT_OLDEST_READ..=SNAPSHOT_VERSION).contains(&version) {
        return Err(error(ReadErrorKind::Version(version)));
    }
    let (crate_name, kind) = rest
        .strip_prefix(" crate `")
        .and_then(|rest| rest.split_once("` ("))
        .and_then(|(name, rest)| Some((name, rest.strip_suffix(SNAPSHOT_HEADER_END)?)))
        .and_then(|(name, rest)| Some((name, rest.strip_suffix(')')?)))
        .filter(|(name, kind)| {
            !name.is_empty() && !name.contains('`') && matches!(*kind, "lib" | "bin")
        })
        .ok_or(error(ReadErrorKind::NotAHeader))?;
    Ok((version, crate_name.to_owned(), kind.to_owned()))
}

/// The claims declared in one crate, ready to be written as a snapshot.
#[derive(Clone, Debug, Default)]
pub struct Snapshot {
    /// `(path, claims, marks)` for each function, in no particular order.
    entries: Vec<(String, String, Marks)>,
    /// `(module, claims)` for each default that covers a module of the
    /// crate, in no particular order.
    defaults: Vec<(String, String)>,
}

impl Snapshot {
    /// An empty snapshot.
    pub fn new() -> Snapshot {
        Snapshot::default()
    }

    /// Records that the function printed as `path` declares `claims`, with
    /// no marks.
    pub fn add(&mut self, path: impl Into<String>, claims: &Claims) {
        self.add_marked(path, claims, Marks::new());
    }

    /// Records that the function printed as `path` has `claims`, with
    /// `marks`: the default they come from, if they do, and the rest.
    pub fn add_marked(&mut self, path: impl Into<String>, claims: &Claims, marks: Marks) {
        self.entries.push((path.into(), claims.to_string(), marks));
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
        let mut paths: Vec<&str> = self
            .entries
            .iter()
            .map(|(path, ..)| path.as_str())
            .collect();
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
    /// entry, `path = claims`, followed by [`SNAPSHOT_MARKS`] and its
    /// [`Marks`] if it has any, sorted by path (then by claims and marks, so
    /// the order is total even when two paths are the same). Ends with a
    /// newline.
    pub fn render(&self, crate_name: &str, kind: &str) -> String {
        let mut entries: Vec<&(String, String, Marks)> = self.entries.iter().collect();
        entries.sort_unstable();
        let mut defaults: Vec<&(String, String)> = self.defaults.iter().collect();
        defaults.sort_unstable();
        let mut text = format!(
            "# warrant claims v{SNAPSHOT_VERSION}: crate `{crate_name}` ({kind}){SNAPSHOT_HEADER_END}\n"
        );
        for (module, claims) in defaults {
            text.push_str(&format!(
                "# default `{module}`{SNAPSHOT_SEPARATOR}{claims}\n"
            ));
        }
        for (path, claims, marks) in entries {
            text.push_str(&format!("{path}{SNAPSHOT_SEPARATOR}{claims}"));
            if !marks.is_empty() {
                text.push_str(&format!("{SNAPSHOT_MARKS}{marks}"));
            }
            text.push('\n');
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

    /// The marks of a function the default for `module` covers.
    fn covered(module: &str) -> Marks {
        let mut marks = Marks::new();
        marks.set_default(module);
        marks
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
            "# warrant claims v10: crate `store` (lib). Written by warrant-lint; do not edit.\n\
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
            "# warrant claims v10: crate `sim` (lib). Written by warrant-lint; do not edit.\n\
             sim::hash = pure, assert(deterministic)\n\
             sim::sorted_ids = assert(deterministic), effects(may_panic)\n\
             sim::step = deterministic, pure\n"
        );
    }

    /// Defaults are listed after the first line, sorted, as comments; a
    /// function a default covers has a line marked with the default, sorted
    /// with the rest, and an exception has an unmarked one (#26).
    #[test]
    fn defaults_are_listed_in_the_header_sorted() {
        let mut snapshot = Snapshot::new();
        snapshot.add(
            "sim::world::checksum",
            &claims("pure, assert(deterministic)"),
        );
        snapshot.add_marked(
            "sim::world::step",
            &claims("pure, deterministic"),
            covered("sim"),
        );
        snapshot.add_marked(
            "sim::debug::trace",
            &claims("effects(console)"),
            covered("sim::debug"),
        );
        snapshot.add_default("sim::debug", &claims("effects(console)"));
        snapshot.add_default("sim", &claims("pure, deterministic"));
        assert!(!snapshot.is_empty());
        assert_eq!(
            snapshot.render("sim", "lib"),
            "# warrant claims v10: crate `sim` (lib). Written by warrant-lint; do not edit.\n\
             # default `sim` = deterministic, pure\n\
             # default `sim::debug` = effects(console)\n\
             sim::debug::trace = effects(console)  # default `sim::debug`\n\
             sim::world::checksum = pure, assert(deterministic)\n\
             sim::world::step = deterministic, pure  # default `sim`\n"
        );
        let mut only_default = Snapshot::new();
        only_default.add_default("sim", &claims("pure, deterministic"));
        assert!(!only_default.is_empty());
        assert_eq!(
            only_default.render("sim", "lib"),
            "# warrant claims v10: crate `sim` (lib). Written by warrant-lint; do not edit.\n\
             # default `sim` = deterministic, pure\n"
        );
    }

    #[test]
    fn order_of_adding_does_not_matter() {
        let mut reversed = Snapshot::new();
        let forward = sample();
        for (path, text, _) in forward.entries.iter().rev() {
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
            "# warrant claims v10: crate `app` (bin). Written by warrant-lint; do not edit.\n"
        );
    }

    /// Widening one claim shows up as exactly one changed line, so a review
    /// of the snapshot's diff sees it and nothing else.
    #[test]
    fn changing_one_claim_changes_exactly_one_line() {
        let before = sample().render("store", "lib");
        let mut widened = Snapshot::new();
        for (path, text, _) in &sample().entries {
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
            "# warrant claims v10: crate `c` (lib). Written by warrant-lint; do not edit.\n\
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
            "# warrant claims v10: crate `store` (lib). Written by warrant-lint; do not edit.\n\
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

    /// A line marked with a default reads back as exactly what was added,
    /// with a path that has its own ` = ` (an associated type binding).
    #[test]
    fn covered_lines_split_back_exactly() {
        let mut snapshot = Snapshot::new();
        snapshot.add_default("sim", &claims("pure, deterministic"));
        snapshot.add_marked(
            "<sim::Walk as std::iter::Iterator>::next",
            &claims("pure, deterministic"),
            covered("sim"),
        );
        snapshot.add_marked(
            "<sim::Boxed as sim::Source<Item = u8>>::read",
            &claims("effects(console)"),
            covered("sim::io"),
        );
        snapshot.add("sim::step", &claims("pure"));
        assert_reads_back(&snapshot);
    }

    /// Every function's line reads back, with [`parse_snapshot_line`], as exactly
    /// the entry that was added, and its claims as written; the header and
    /// the defaults' lines are not functions' lines.
    fn assert_reads_back(snapshot: &Snapshot) {
        let text = snapshot.render("sim", "lib");
        let mut lines: Vec<(String, String, Marks)> = text
            .lines()
            .filter(|line| !line.starts_with('#'))
            .map(|line| {
                let (path, rest, marks) =
                    parse_snapshot_line(line).unwrap_or_else(|| panic!("{line}"));
                assert_eq!(Claims::parse(rest).unwrap().to_string(), rest, "{line}");
                (path.to_owned(), rest.to_owned(), marks)
            })
            .collect();
        let mut added = snapshot.entries.clone();
        added.sort_unstable();
        lines.sort_unstable();
        assert_eq!(lines, added);
        assert!(
            text.lines()
                .filter(|line| line.starts_with('#'))
                .all(|line| parse_snapshot_line(line).is_none())
        );
    }

    /// The marks of #36 and #41, alone and after a default's, in their fixed
    /// order: `trait` (#48), `table` (#52) or a default, the parameters the
    /// claims hold apart from (in the order given, each once), then
    /// `allow(...)`, `expect(...)` and `warn(...)` (#61), each sorted and
    /// without repeats.
    #[test]
    fn marks_are_written_in_a_fixed_order() {
        let mut snapshot = Snapshot::new();
        let mut allowed = covered("wrepro");
        allowed.add_allowed("warrant_effects");
        allowed.add_allowed("warrant_effects");
        snapshot.add_marked("allowed", &claims("pure, deterministic"), allowed);
        let mut expected = Marks::new();
        expected.add_expected("warrant_unverified");
        expected.add_expected("warrant_effects");
        snapshot.add_marked("f", &claims("pure"), expected);
        let mut stream = covered("probe");
        stream.add_apart_from("r");
        snapshot.add_marked("read_one", &claims("pure, deterministic"), stream);
        let mut callbacks = Marks::new();
        callbacks.add_apart_from("f");
        callbacks.add_apart_from("g");
        callbacks.add_apart_from("f");
        snapshot.add_marked("apply", &claims("pure"), callbacks);
        let mut declaration = covered("sim");
        declaration.set_trait();
        snapshot.add_marked("Rule::apply", &claims("pure, deterministic"), declaration);
        let mut notify = Marks::new();
        notify.set_trait();
        snapshot.add_marked(
            "orders::Notifier::notify",
            &claims("effects(network)"),
            notify,
        );
        let mut all = covered("sim");
        all.set_trait();
        all.add_expected("warrant_deterministic");
        all.add_allowed("warrant_unknown_callee");
        all.add_apart_from("out");
        all.add_allowed("warrant_effects");
        all.add_apart_from("hook");
        snapshot.add_marked("sim::everything", &claims("pure"), all);
        let mut tabled = Marks::new();
        tabled.set_table();
        snapshot.add_marked("receipt::Heading::label", &claims("pure"), tabled);
        let mut tabled_trait = Marks::new();
        tabled_trait.set_trait();
        tabled_trait.set_table();
        tabled_trait.add_allowed("warrant_effects");
        snapshot.add_marked("legacy::Source::read", &claims("effects(fs)"), tabled_trait);
        let mut warned = Marks::new();
        warned.add_warned("warrant_unknown_callee");
        warned.add_warned("warrant_effects");
        warned.add_warned("warrant_unknown_callee");
        snapshot.add_marked("quote_with_tax", &claims("effects(db_read)"), warned);
        let mut silenced = covered("sim");
        silenced.add_warned("warrant_unknown_callee");
        silenced.add_expected("warrant_deterministic");
        silenced.add_allowed("warrant_effects");
        silenced.add_apart_from("r");
        snapshot.add_marked("sim::all_three", &claims("pure"), silenced);
        assert_eq!(
            snapshot.render("c", "lib"),
            "# warrant claims v10: crate `c` (lib). Written by warrant-lint; do not edit.\n\
             Rule::apply = deterministic, pure  # trait, default `sim`\n\
             allowed = deterministic, pure  # default `wrepro`, allow(warrant_effects)\n\
             apply = pure  # apart from `f`, `g`\n\
             f = pure  # expect(warrant_effects, warrant_unverified)\n\
             legacy::Source::read = effects(fs)  # trait, table, allow(warrant_effects)\n\
             orders::Notifier::notify = effects(network)  # trait\n\
             quote_with_tax = effects(db_read)  # warn(warrant_effects, warrant_unknown_callee)\n\
             read_one = deterministic, pure  # default `probe`, apart from `r`\n\
             receipt::Heading::label = pure  # table\n\
             sim::all_three = pure  # default `sim`, apart from `r`, allow(warrant_effects), \
             expect(warrant_deterministic), warn(warrant_unknown_callee)\n\
             sim::everything = pure  # trait, default `sim`, apart from `out`, `hook`, \
             allow(warrant_effects, warrant_unknown_callee), expect(warrant_deterministic)\n"
        );
        assert_reads_back(&snapshot);
    }

    /// A mark adds to the line it is on and changes nothing else, not even
    /// the order of lines.
    #[test]
    fn a_mark_changes_only_its_own_line() {
        let before = sample().render("store", "lib");
        let mut marked = Snapshot::new();
        for (path, text, _) in &sample().entries {
            let mut marks = Marks::new();
            if path == "cart::Cart::add" {
                marks.add_allowed("warrant_effects");
            }
            marked.add_marked(path.clone(), &claims(text), marks);
        }
        let after = marked.render("store", "lib");
        let changed: Vec<(&str, &str)> = before
            .lines()
            .zip(after.lines())
            .filter(|(a, b)| a != b)
            .collect();
        assert_eq!(
            changed,
            [(
                "cart::Cart::add = pure",
                "cart::Cart::add = pure  # allow(warrant_effects)"
            )]
        );
    }

    /// Marks read back only as written: anything else is not a line of the
    /// format, rather than a guess.
    #[test]
    fn only_the_canonical_spelling_of_marks_reads_back() {
        let mut marks = covered("sim");
        marks.add_apart_from("r");
        marks.add_apart_from("f");
        marks.add_allowed("warrant_effects");
        marks.add_expected("warrant_unverified");
        let text = "default `sim`, apart from `r`, `f`, allow(warrant_effects), \
                    expect(warrant_unverified)";
        assert_eq!(marks.to_string(), text);
        assert_eq!(Marks::parse(text), Some(marks.clone()));
        assert!(!marks.is_trait());
        let mut declaration = marks.clone();
        declaration.set_trait();
        let text = format!("trait, {text}");
        assert_eq!(declaration.to_string(), text);
        assert_eq!(Marks::parse(&text), Some(declaration.clone()));
        assert!(declaration.is_trait());
        let mut alone = Marks::new();
        alone.set_trait();
        assert!(!alone.is_empty());
        assert_eq!(Marks::parse("trait"), Some(alone));
        let mut tabled = Marks::new();
        tabled.set_table();
        assert!(tabled.is_table() && !tabled.is_empty());
        assert_eq!(tabled.default_module(), None);
        assert_eq!(Marks::parse("table"), Some(tabled.clone()));
        tabled.set_trait();
        tabled.add_apart_from("r");
        tabled.add_expected("warrant_effects");
        let text = "trait, table, apart from `r`, expect(warrant_effects)";
        assert_eq!(tabled.to_string(), text);
        assert_eq!(Marks::parse(text), Some(tabled.clone()));
        // One source or the other: each replaces the other.
        tabled.set_default("sim");
        assert!(!tabled.is_table());
        assert_eq!(tabled.default_module(), Some("sim"));
        tabled.set_table();
        assert!(tabled.is_table());
        assert_eq!(tabled.default_module(), None);
        assert!(!marks.is_table());
        assert_eq!(marks.default_module(), Some("sim"));
        assert_eq!(marks.apart_from(), ["r", "f"]);
        assert_eq!(marks.allowed().collect::<Vec<_>>(), ["warrant_effects"]);
        assert_eq!(marks.expected().collect::<Vec<_>>(), ["warrant_unverified"]);
        assert_eq!(marks.warned().next(), None);
        assert!(marks.has_silenced());
        let mut warned = marks.clone();
        warned.add_warned("warrant_unknown_callee");
        warned.add_warned("warrant_effects");
        let text = "default `sim`, apart from `r`, `f`, allow(warrant_effects), \
                    expect(warrant_unverified), warn(warrant_effects, warrant_unknown_callee)";
        assert_eq!(warned.to_string(), text);
        assert_eq!(Marks::parse(text), Some(warned.clone()));
        assert_eq!(
            warned.warned().collect::<Vec<_>>(),
            ["warrant_effects", "warrant_unknown_callee"]
        );
        let mut alone = Marks::new();
        assert!(!alone.has_silenced());
        alone.add_warned("warrant_unknown_callee");
        assert!(alone.has_silenced() && !alone.is_empty());
        assert_eq!(Marks::parse("warn(warrant_unknown_callee)"), Some(alone));
        let mut proven = covered("sim");
        proven.add_apart_from("r");
        assert_eq!(proven.proof(), None);
        proven.set_proof(ProofMark {
            verifier: Verifier::Flux,
            requires: true,
            kinds: Some(Panics::ALWAYS | Panics::of(crate::PanicKind::Overflow)),
        });
        proven.add_allowed("warrant_effects");
        let text = "default `sim`, apart from `r`, by(flux[may_panic, overflow], requires), \
                    allow(warrant_effects)";
        assert_eq!(proven.to_string(), text);
        assert_eq!(Marks::parse(text), Some(proven.clone()));
        let mut alone = Marks::new();
        alone.set_proof(ProofMark {
            verifier: Verifier::Flux,
            requires: false,
            kinds: Some(Panics::of(crate::PanicKind::Bounds)),
        });
        assert!(!alone.is_empty() && !alone.has_silenced());
        assert_eq!(alone.to_string(), "by(flux[bounds])");
        assert_eq!(Marks::parse("by(flux[bounds])"), Some(alone));
        // As a file older than v10 has it: no kinds.
        let old = Marks::parse("by(flux, requires)").unwrap();
        let proof = old.proof().unwrap();
        assert!(proof.requires && proof.kinds.is_none());
        assert_eq!(old.to_string(), "by(flux, requires)");
        for bad in [
            "by(flux), apart from `r`",
            "allow(warrant_effects), by(flux)",
            "by(flux), by(flux)",
            "by(flux), by(flux, requires)",
            "by(kani)",
            "by()",
            "by(flux, requires, x)",
            "by(requires)",
            "by(flux,requires)",
            "by(flux) ",
            "by(flux)by(flux)",
            "by(flux[])",
            "by(flux[shifts])",
            "by(flux[overflow, bounds])",
            "by(flux[bounds,overflow])",
            "by(flux[bounds)",
            "by(flux bounds])",
            "by([bounds])",
            "by(flux[bounds, requires])",
            "by(flux[bounds] requires)",
            "",
            "default `sim`,",
            "default `sim` ",
            "default sim",
            "default ``",
            "fails",
            "allow()",
            "allow(warrant_unverified, warrant_effects)",
            "allow(warrant_effects, warrant_effects)",
            "allow(warrant_effects), default `sim`",
            "expect(warrant_effects), allow(warrant_effects)",
            "apart from `r`, `r`",
            "apart from `r`,`f`",
            "allow(warrant_effects), apart from `r`",
            "default `sim`, default `sim`",
            "default `sim`, trait",
            "trait, trait",
            "traits",
            "trait,default `sim`",
            "trait ",
            "allow(warrant_effects), trait",
            "table, default `sim`",
            "default `sim`, table",
            "table, table",
            "table, trait",
            "tables",
            "table ",
            "allow(warrant_effects), table",
            "warn()",
            "warn",
            "warns(warrant_effects)",
            "warn(warrant_unknown_callee, warrant_effects)",
            "warn(warrant_effects, warrant_effects)",
            "warn(warrant_effects), allow(warrant_effects)",
            "warn(warrant_effects), expect(warrant_effects)",
            "warn(warrant_effects), default `sim`",
            "warn(warrant_effects), trait",
            "warn(warrant_effects), warn(warrant_unverified)",
            "warn(warrant_effects),warn(warrant_unverified)",
            "warn(warrant_effects) ",
        ] {
            assert_eq!(Marks::parse(bad), None, "{bad}");
        }
        assert_eq!(parse_snapshot_line("f = pure  # fails"), None);
        assert_eq!(
            parse_snapshot_line("<a::B as a::Src<Item = u8>>::read = pure  # apart from `r`"),
            Some((
                "<a::B as a::Src<Item = u8>>::read",
                "pure",
                Marks::parse("apart from `r`").unwrap()
            ))
        );
        assert_eq!(
            parse_snapshot_line("# default `sim` = pure"),
            None,
            "a default's line is not a function's"
        );
    }

    /// A whole file reads back as what was added: the header's crate and
    /// kind, the defaults, every line with its claims and marks.
    #[test]
    fn a_whole_file_reads_back() {
        let mut snapshot = Snapshot::new();
        snapshot.add_default("sim", &claims("pure, deterministic"));
        snapshot.add_default("sim::render", &claims("pure"));
        let mut declaration = covered("sim");
        declaration.set_trait();
        snapshot.add_marked("Rule::apply", &claims("pure, deterministic"), declaration);
        let mut stream = covered("sim");
        stream.add_apart_from("r");
        stream.add_allowed("warrant_effects");
        snapshot.add_marked("read_byte", &claims("pure, deterministic"), stream);
        snapshot.add(
            "<a::B as a::Src<Item = u8>>::read",
            &claims("assert(idempotent), effects(fs)"),
        );
        let mut tabled = Marks::new();
        tabled.set_table();
        snapshot.add_marked("Heading::label", &claims("pure"), tabled);
        let text = snapshot.render("sim", "lib");
        let file = SnapshotFile::parse(&text).unwrap();
        assert_eq!(file.version, SNAPSHOT_VERSION);
        assert_eq!(file.crate_name, "sim");
        assert_eq!(file.kind, "lib");
        assert_eq!(
            file.defaults,
            [
                ("sim".to_owned(), claims("pure, deterministic")),
                ("sim::render".to_owned(), claims("pure")),
            ]
        );
        let mut lines: Vec<(String, String, Marks)> = file
            .lines
            .iter()
            .map(|line| {
                (
                    line.path.clone(),
                    line.claims.to_string(),
                    line.marks.clone(),
                )
            })
            .collect();
        lines.sort_unstable();
        let mut added = snapshot.entries.clone();
        added.sort_unstable();
        assert_eq!(lines, added);
        // Each line prints back as it was written.
        let printed: Vec<String> = file.lines.iter().map(ToString::to_string).collect();
        let written: Vec<&str> = text.lines().filter(|l| !l.starts_with('#')).collect();
        assert_eq!(printed, written);
        // The fixture's files read, and a binary's header too.
        for text in [
            include_str!("../../fixtures/shop/warrant/app.bin.claims"),
            include_str!("../../fixtures/shop/warrant/sim.lib.claims"),
            include_str!("../../fixtures/shop/warrant/store.lib.claims"),
        ] {
            let file = SnapshotFile::parse(text).unwrap();
            assert_eq!(
                file.lines.len(),
                text.lines().count() - 1 - file.defaults.len()
            );
        }
        let app = SnapshotFile::parse(&Snapshot::new().render("app", "bin")).unwrap();
        assert_eq!((app.crate_name.as_str(), app.kind.as_str()), ("app", "bin"));
        assert!(app.defaults.is_empty() && app.lines.is_empty());
    }

    /// The four formats before this one read, as long as they have no mark
    /// they can't have: `trait` before v6, `table` before v7, `warn` before
    /// v8, `by(...)` before v9.
    #[test]
    fn older_files_read_without_newer_marks() {
        let v5 = "# warrant claims v5: crate `store` (lib). Written by warrant-lint; do not edit.\n\
                  # default `store::fixed` = pure\n\
                  orders::Notifier::notify = effects(network)\n\
                  fixed::f = pure  # default `store::fixed`\n";
        let file = SnapshotFile::parse(v5).unwrap();
        assert_eq!(file.version, 5);
        assert_eq!(file.lines.len(), 2);
        assert!(file.lines.iter().all(|line| !line.marks.is_trait()));
        let marked = v5.replace("effects(network)\n", "effects(network)  # trait\n");
        assert_eq!(
            SnapshotFile::parse(&marked),
            Err(ReadError {
                line: 3,
                kind: ReadErrorKind::TraitMarkInV5
            })
        );
        let tabled = v5.replace("effects(network)\n", "effects(network)  # table\n");
        assert_eq!(
            SnapshotFile::parse(&tabled),
            Err(ReadError {
                line: 3,
                kind: ReadErrorKind::TableMarkBeforeV7(5)
            })
        );
        let v6 = marked.replacen("v5", "v6", 1);
        let file = SnapshotFile::parse(&v6).unwrap();
        assert_eq!(file.version, 6);
        assert!(file.lines[0].marks.is_trait());
        assert!(file.lines.iter().all(|line| !line.marks.is_table()));
        let tabled = v6.replace("pure  # default `store::fixed`", "pure  # table");
        let error = SnapshotFile::parse(&tabled).unwrap_err();
        assert_eq!(
            (error.line, error.to_string()),
            (
                4,
                "line 4: the `table` mark is v7's, and the header says v6".to_owned()
            )
        );
        let v7 = tabled.replacen("v6", "v7", 1);
        let file = SnapshotFile::parse(&v7).unwrap();
        assert!(file.lines[1].marks.is_table());
        assert!(
            file.lines
                .iter()
                .all(|line| line.marks.warned().next().is_none())
        );
        // A `warn` mark is v8's: a v7 file has the finding and no mark.
        let warned = v7.replace(
            "effects(network)  # trait\n",
            "effects(network)  # trait, warn(warrant_unknown_callee)\n",
        );
        assert_eq!(
            SnapshotFile::parse(&warned),
            Err(ReadError {
                line: 3,
                kind: ReadErrorKind::WarnMarkBeforeV8(7)
            })
        );
        assert_eq!(
            SnapshotFile::parse(&warned).unwrap_err().to_string(),
            "line 3: the `warn` mark is v8's, and the header says v7"
        );
        for older in [5, 6] {
            let text = warned
                .replacen("v7", &format!("v{older}"), 1)
                .replace("  # trait, ", "  # ")
                .replace("pure  # table", "pure");
            assert_eq!(
                SnapshotFile::parse(&text).unwrap_err().kind,
                ReadErrorKind::WarnMarkBeforeV8(older),
                "{text}"
            );
        }
        let v8 = warned.replacen("v7", "v8", 1);
        let file = SnapshotFile::parse(&v8).unwrap();
        assert_eq!(file.version, 8);
        assert_eq!(
            file.lines[0].marks.warned().collect::<Vec<_>>(),
            ["warrant_unknown_callee"]
        );
        // A `by(...)` mark is v9's: a v8 file has the panic reported or
        // silenced instead.
        let proved = v8.replace(
            "pure  # table\n",
            "pure  # default `store::fixed`, by(flux)\n",
        );
        assert_eq!(
            SnapshotFile::parse(&proved).unwrap_err().to_string(),
            "line 4: the `by(...)` mark is v9's, and the header says v8"
        );
        let file = SnapshotFile::parse(&proved.replacen("v8", "v9", 1)).unwrap();
        assert_eq!(
            file.lines[1].marks.proof(),
            Some(ProofMark {
                verifier: Verifier::Flux,
                requires: false,
                kinds: None,
            })
        );
        // Its kinds are v10's, which always gives them (#120).
        assert_eq!(
            SnapshotFile::parse(&proved.replacen("v8", "v10", 1))
                .unwrap_err()
                .to_string(),
            "line 4: the `by(...)` mark does not say the kinds of panic the proof discharged, as \
             in `by(flux[overflow])`, and the header says v10"
        );
        let kinds = proved.replace("by(flux)", "by(flux[may_panic])");
        assert_eq!(
            SnapshotFile::parse(&kinds.replacen("v8", "v9", 1))
                .unwrap_err()
                .to_string(),
            "line 4: the kinds in the `by(...)` mark are v10's, and the header says v9"
        );
        let file = SnapshotFile::parse(&kinds.replacen("v8", "v10", 1)).unwrap();
        assert_eq!(
            file.lines[1].marks.proof().unwrap().kinds,
            Some(Panics::ALWAYS)
        );
    }

    /// What does not read, and the line it is reported on.
    #[test]
    fn what_does_not_read() {
        let header = Snapshot::new().render("store", "lib");
        let kind = |text: &str| {
            let error = SnapshotFile::parse(text).unwrap_err();
            (error.line, error.kind)
        };
        assert_eq!(kind(""), (1, ReadErrorKind::Empty));
        for bad in [
            "f = pure\n",
            "# warrant claims: crate `store` (lib). Written by warrant-lint; do not edit.\n",
            "# warrant claims vx: crate `store` (lib). Written by warrant-lint; do not edit.\n",
            "# warrant claims v10: crate `store` (lib).\n",
            "# warrant claims v10: crate `store` (rlib). Written by warrant-lint; do not edit.\n",
            "# warrant claims v10: crate `` (lib). Written by warrant-lint; do not edit.\n",
            "# warrant claims v10: crate store (lib). Written by warrant-lint; do not edit.\n",
        ] {
            assert_eq!(kind(bad), (1, ReadErrorKind::NotAHeader), "{bad}");
        }
        let versioned = |version: u32| header.replacen("v10", &format!("v{version}"), 1);
        assert_eq!(kind(&versioned(4)), (1, ReadErrorKind::Version(4)));
        assert_eq!(kind(&versioned(11)), (1, ReadErrorKind::Version(11)));
        assert_eq!(
            SnapshotFile::parse(&versioned(11)).unwrap_err().to_string(),
            "line 1: the snapshot is format v11, newer than this reader (v5 to v10 are read); \
             update cargo-warrant"
        );
        for bad in [
            "# default sim = pure",
            "# default `sim`= pure",
            "# default `` = pure",
            "# a comment",
        ] {
            assert_eq!(
                kind(&format!("{header}{bad}\n")),
                (2, ReadErrorKind::NotADefault),
                "{bad}"
            );
        }
        assert_eq!(
            kind(&format!(
                "{header}# default `sim` = pure\n# default `sim` = effects(fs)\n"
            )),
            (3, ReadErrorKind::DefaultGivenTwice("sim".to_owned()))
        );
        for bad in ["f", "f =pure", " = pure", "f = pure  # fails", ""] {
            assert_eq!(
                kind(&format!("{header}a = pure\n{bad}\n")),
                (3, ReadErrorKind::NotAFunction),
                "{bad:?}"
            );
        }
        assert!(matches!(
            kind(&format!("{header}f = pure, effects(fs)\n")),
            (2, ReadErrorKind::Claims(_))
        ));
        assert!(matches!(
            kind(&format!("{header}# default `sim` = effects(disk)\n")),
            (2, ReadErrorKind::Claims(_))
        ));
    }
}
