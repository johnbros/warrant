//! What `cargo warrant prove` makes of Flux's runs (M3c-3, #102,
//! provisional; `docs/DESIGN.md`, *Proven by a verifier*): for each
//! function of one unit, whether Flux verified it (and whether only under a
//! precondition), took it on trust, ignored it, or failed it, at every
//! pointer width the header covers, and from that the unit's proofs file
//! ([`crate::proofs`]).
//!
//! Flux gives no stable per-item verdict, so this reads what it does give,
//! all of it unstable, and errs towards writing no entry:
//!
//! - the functions whose bodies it checked: its `-Ftimings` file
//!   ([`FluxUnit::checked`]), which lists a function whether or not the
//!   check succeeded, and never a trusted or ignored one;
//! - its errors, from cargo's JSON messages ([`FluxError`]), each pinned to
//!   the item it is about by the note Flux adds to it (``to rerun: `cargo
//!   flux check -p fx --only-check='def:mul24'` ``), or, for one with no
//!   such note ("use of ignored function"), to the function whose body
//!   holds its span, from the lint's `site` records (#111);
//! - its call graph (`-Fdump-dep-graph`, [`FluxUnit::nodes`]): each local
//!   function's path, as rustc's `def_path_str` prints it, where its
//!   definition starts, and the local functions it calls;
//! - its signatures (`-Fdump-rty`, [`FluxUnit::signatures`]), a debug dump
//!   per item, named by the item's definition path: whether a signature
//!   refines an argument is read from it ([`signature_requires`]);
//! - and, from the lint's facts, the Flux attributes in the source on each
//!   function and the items around it ([`crate::flux::Marks`]), which Flux's
//!   outputs do not show: whether it is trusted or ignored, and whether
//!   anything weakens what its check covers;
//! - and, from the lint's facts too, what Flux passes without checking in
//!   each function (a [`Gap`]: a shift by an amount the lint can't bound, a
//!   call through a function pointer) and the functions of the workspace
//!   each may run ([`Rest`]), which Flux's call graph gives only in part
//!   (#118).
//!
//! Flux's paths are not the claims snapshot's (`Pair::<T>::first` is
//! `Pair::first` there), so a function of the lint's facts
//! ([`LintUnit`], from `fn`, `fp`, `site` and `flux` records) is joined to
//! Flux's by where its definition starts, the same `def_span` on both
//! sides, cross-checked by the last segment of the two paths; a function
//! the call graph has no node for (a trait's provided method) is joined by
//! its path with generic arguments left out, when exactly one function on
//! each side has it. One joined neither way gets no entry.
//!
//! At each width, a function Flux checked with no error is verified
//! (`verified, requires` when its signature refines an argument or has a
//! `requires` clause, when it can't be read, or when a `no_panic_if`
//! applies), unless its attributes say the check covered less than the
//! header's settings (an `opts` that weakens them, `should_fail`,
//! `proven_externally`, attributes a macro may hide), or it has a gap: then
//! it is *not recorded*, since an entry says the function can't panic,
//! whatever `implicit_panics` selects. One Flux did not check is `trusted` only when the source marks
//! it trusted and Flux has its signature; *ignored* when the source (or the
//! package's default) ignores it; otherwise not checked. The entry is the
//! verdict that holds at every width (`requires` if any width needs it);
//! one failed at any width is failed. Last, a proof that rests on a
//! function with no proof or trusted entry (it calls it or may drop a value
//! whose destructor it is, directly or through others, as the lint or
//! Flux's call graph says) is not recorded either: Flux checks each function
//! against what it calls, so the proof is only as good as theirs. That
//! holds for functions of the unit, and for those of the other units Flux
//! checks ([`Elsewhere`]). An error pinned to no function, neither by a
//! note nor by a body that holds it, or a run that did not finish, fails
//! the whole unit: no proofs file is written for it ([`ProveError`]).
//!
//! A unit whose dependency in the workspace has Flux errors is checked in a
//! further run ([`include_patterns`], #110), in which Flux builds that
//! dependency with only its functions that have an entry included: a call
//! to any other fails as not included, so a proof in the dependant never
//! rests on a function of another unit that has no entry.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use crate::facts::{DefHash, Extent, Facts, Gap, GapKind, Location, Rest, RestKind};
use crate::fingerprint::Digest;
use crate::flux::{Attribute, Marks};
use crate::proofs::{ProofEntry, ProofsFile, ProofsHeader, Verdict};
use crate::widths::width_phrase;

/// The settings `cargo warrant prove` runs Flux with, as the proofs header
/// writes them, and the flag for each. Flags given on the command line are
/// applied after the package's metadata and Flux's configuration files,
/// so they hold for the whole crate, but not under an item's
/// `#[flux::opts]` ([`crate::flux::PINNED_OPTS`]). The pointer widths are
/// the header's own line.
pub const SETTINGS: [(&str, &str); 5] = [
    ("allow-raw-deref=none", "--Fallow-raw-deref=none"),
    ("check-overflow=strict", "--Fcheck-overflow=strict"),
    ("lean=off", "--Flean=off"),
    ("no-panic", "--Fno-panic=true"),
    ("std-extern-specs", "--Fstd-extern-specs=true"),
];

/// The version of the rules by which `prove` decides, of the functions
/// Flux verified, which get an entry, as the header's `rules=<n>` setting
/// states it: raised when they come to record less, so that files written
/// by laxer ones are stale. A header without it was written under 1. 2
/// (#118) records no function with a shift by an amount the lint can't
/// bound or a call through a function pointer, and none that rests on a
/// function with no entry by any way the lint knows, in another crate too.
pub const RULES: u32 = 2;

/// [`SETTINGS`] and [`RULES`] as the header writes them, sorted.
pub fn settings() -> Vec<String> {
    let mut settings: Vec<String> = SETTINGS
        .iter()
        .map(|(name, _)| (*name).to_owned())
        .collect();
    settings.push(format!("{}={RULES}", crate::proofs::RULES_SETTING));
    settings.sort();
    settings
}

/// The pointer widths Flux can check at (`--Fpointer-width`).
pub const FLUX_WIDTHS: [u32; 2] = [32, 64];

/// A function of one unit, as the lint's facts give it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LintFunction {
    /// Its `DefPathHash`, by which [`Rest`]s name it.
    pub hash: DefHash,
    /// Its path, as the claims snapshot prints it.
    pub path: String,
    /// Its fingerprint, as the lint computed it.
    pub fingerprint: Digest,
    /// Where its definition starts.
    pub at: Option<Location>,
    /// Its definition path in the form rustc gives file names
    /// (`{impl#0}-half`).
    pub key: String,
    /// The Flux attributes on it and on the items around it (v11).
    pub flux: Vec<Attribute>,
    /// Where its body's block is (v16, #111): an error Flux pins to no item
    /// is pinned to the function whose body holds it.
    pub body: Option<Extent>,
    /// What Flux passes without checking in it (v18, #118).
    pub gaps: Vec<Gap>,
    /// The workspace's functions its body may run (v18, #118).
    pub rests: Vec<Rest>,
}

/// One unit's functions, as the lint's facts give them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LintUnit {
    /// The crate's name.
    pub crate_name: String,
    /// `lib` or `bin`.
    pub kind: String,
    /// Each function with a fingerprint, by path.
    pub functions: Vec<LintFunction>,
}

impl LintUnit {
    /// The functions of `facts` that have a fingerprint (`fp`), with their
    /// sites (`site`), Flux attributes (`flux`), and what Flux's verdict on
    /// them does not cover (`gap`, `rests`): all of them, when the lint was
    /// given a verifier.
    pub fn of(facts: &Facts) -> LintUnit {
        let paths: BTreeMap<_, _> = facts
            .functions
            .iter()
            .map(|function| (function.hash, function.path.as_str()))
            .collect();
        let sites: BTreeMap<_, _> = facts
            .sites
            .iter()
            .map(|site| (site.function, site))
            .collect();
        let mut attributes: BTreeMap<_, Vec<Attribute>> = BTreeMap::new();
        for record in &facts.flux {
            attributes
                .entry(record.function)
                .or_default()
                .push(record.attribute.clone());
        }
        let mut gaps: BTreeMap<_, Vec<Gap>> = BTreeMap::new();
        for (function, gap) in &facts.gaps {
            gaps.entry(*function).or_default().push(gap.clone());
        }
        let mut rests: BTreeMap<_, Vec<Rest>> = BTreeMap::new();
        for rest in &facts.rests {
            rests.entry(rest.from).or_default().push(rest.clone());
        }
        let mut functions: Vec<LintFunction> = facts
            .fingerprints
            .iter()
            .filter_map(|(hash, digest)| {
                let site = sites.get(hash)?;
                let mut flux = attributes.get(hash).cloned().unwrap_or_default();
                flux.sort();
                let mut gaps = gaps.remove(hash).unwrap_or_default();
                gaps.sort();
                gaps.dedup();
                let mut rests = rests.remove(hash).unwrap_or_default();
                rests.sort_by(|a, b| (&a.path, a.how).cmp(&(&b.path, b.how)));
                Some(LintFunction {
                    hash: *hash,
                    path: (*paths.get(hash)?).to_owned(),
                    fingerprint: *digest,
                    at: site.at.clone(),
                    key: site.key.clone(),
                    flux,
                    body: site.body.clone(),
                    gaps,
                    rests,
                })
            })
            .collect();
        functions.sort_by(|a, b| a.path.cmp(&b.path).then(a.key.cmp(&b.key)));
        LintUnit {
            crate_name: facts.crate_name.clone(),
            kind: facts.kind.clone(),
            functions,
        }
    }
}

/// A node of Flux's call graph: a local function.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FluxNode {
    /// Its number in the graph.
    pub uid: u64,
    /// Its path, as rustc's `def_path_str` prints it.
    pub path: String,
    /// Where its definition starts, relative to the workspace root.
    pub at: Option<Location>,
    /// The nodes it calls, by number.
    pub deps: Vec<u64>,
}

/// An error rustc or Flux reported while Flux checked a unit.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct FluxError {
    /// The item it is about, as `def_path_str` prints it, from Flux's
    /// rerun note; `None` when it has none.
    pub item: Option<String>,
    /// What it says: the message, and its primary span's label.
    pub message: String,
    /// Its primary span, relative to the workspace root.
    pub at: Option<Location>,
}

impl fmt::Display for FluxError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)?;
        if let Some(at) = &self.at {
            write!(f, " ({at})")?;
        }
        Ok(())
    }
}

/// What Flux left for one unit at one pointer width.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FluxUnit {
    /// The functions whose bodies it checked, by path (its timings file);
    /// `None` if it wrote none: it did not get to the end of the unit.
    pub checked: Option<Vec<String>>,
    /// Its call graph's nodes.
    pub nodes: Vec<FluxNode>,
    /// Each item's signature dump, by definition key.
    pub signatures: BTreeMap<String, String>,
    /// The errors reported for the unit.
    pub errors: Vec<FluxError>,
    /// Whether Flux ignores the package's items by default
    /// (`[package.metadata.flux.ignore] default = true`), so that a function
    /// with no `ignore` around it is ignored.
    pub ignore_default: bool,
}

/// Why no proofs file can be made for a unit.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ProveError {
    /// Flux wrote no timings file: it did not finish the unit. With the
    /// errors reported, if any.
    Unfinished(Vec<FluxError>),
    /// Errors Flux pinned to no item, so which functions they fail is not
    /// known.
    Unattributed(Vec<FluxError>),
    /// One of the above, in the run at this pointer width (when there are
    /// several).
    AtWidth(u32, Box<ProveError>),
}

impl ProveError {
    /// Whether Flux did not finish the unit, at some width.
    pub fn is_unfinished(&self) -> bool {
        match self {
            ProveError::Unfinished(_) => true,
            ProveError::Unattributed(_) => false,
            ProveError::AtWidth(_, error) => error.is_unfinished(),
        }
    }
}

impl fmt::Display for ProveError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (what, errors) = match self {
            ProveError::Unfinished(errors) => (
                "Flux did not finish checking it (it wrote no timings)",
                errors,
            ),
            ProveError::Unattributed(errors) => (
                "Flux reported errors it pinned to no item, so which functions they fail is not \
                 known",
                errors,
            ),
            ProveError::AtWidth(width, error) => {
                return write!(f, "for {width}-bit targets: {error}");
            }
        };
        f.write_str(what)?;
        for error in errors {
            write!(f, "\n  {error}")?;
        }
        Ok(())
    }
}

impl std::error::Error for ProveError {}

/// A function Flux failed, with what it said.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Failed {
    /// The function's snapshot path.
    pub path: String,
    /// The pointer widths it failed at.
    pub widths: Vec<u32>,
    /// Flux's errors for it, each once, in order, with the widths it was
    /// reported at.
    pub errors: Vec<(FluxError, Vec<u32>)>,
}

/// A function Flux verified whose proof is not recorded, and why.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Withheld {
    /// The function's snapshot path.
    pub path: String,
    /// Why, each completing "its proof is not recorded: ...".
    pub reasons: Vec<String>,
}

/// What Flux's runs say of one unit's functions.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Proven {
    /// The proofs file: header and an entry for each function verified or
    /// trusted at every width. With no entries, the unit has no proofs file.
    pub file: ProofsFile,
    /// The functions Flux failed at some width, by path.
    pub failed: Vec<Failed>,
    /// The functions Flux verified whose proofs are not recorded: under
    /// weaker settings than the header's, or resting on a function with no
    /// proof, by path.
    pub withheld: Vec<Withheld>,
    /// The functions an attribute in the source has Flux ignore, by path:
    /// no entry.
    pub ignored: Vec<String>,
    /// The functions Flux ignores because the package ignores its items by
    /// default (`[package.metadata.flux.ignore] default = true`) and no
    /// attribute says otherwise, by path: no entry. `prove` counts them
    /// rather than listing them, since there may be hundreds.
    pub ignored_by_default: Vec<String>,
    /// Functions Flux knows but neither checked nor trusts as the source
    /// marks it (not reached, or left out by Flux's settings), and functions
    /// joined to nothing of Flux's, by path: no entry.
    pub unchecked: Vec<String>,
    /// What else the reader noticed, each once: a signature it could not
    /// read, an error about an item that is no function, a join by path.
    pub notes: Vec<String>,
}

impl Proven {
    /// The entries with `verdict`, by path.
    pub fn with(&self, verdict: Verdict) -> Vec<&str> {
        self.file
            .entries
            .iter()
            .filter(|entry| entry.verdict == verdict)
            .map(|entry| entry.path.as_str())
            .collect()
    }

    /// The text of the unit's proofs file, `None` if it has no entries (no
    /// file).
    pub fn text(&self) -> Option<String> {
        (!self.file.entries.is_empty()).then(|| self.file.render())
    }

    /// What `cargo warrant prove` prints for the unit: a line with the
    /// counts, then each list. `wrote` is what it did with the file.
    pub fn summary(&self, wrote: &str) -> String {
        let verified = self.with(Verdict::Verified);
        let requires = self.with(Verdict::Requires);
        let trusted = self.with(Verdict::Trusted);
        let mut counts = vec![
            format!(
                "{} verified ({} under their `requires`)",
                verified.len() + requires.len(),
                requires.len()
            ),
            format!("{} trusted", trusted.len()),
            format!("{} failed", self.failed.len()),
        ];
        for (count, what) in [
            (self.withheld.len(), "not recorded"),
            (
                self.ignored.len() + self.ignored_by_default.len(),
                "ignored",
            ),
            (self.unchecked.len(), "not checked"),
        ] {
            if count > 0 {
                counts.push(format!("{count} {what}"));
            }
        }
        let mut text = format!(
            "{} ({}): {}; {wrote}\n",
            self.file.crate_name,
            self.file.kind,
            counts.join(", ")
        );
        let list = |text: &mut String, label: &str, paths: &[&str]| {
            if !paths.is_empty() {
                text.push_str(&format!("  {label}: {}\n", paths.join(", ")));
            }
        };
        list(&mut text, "verified", &verified);
        list(&mut text, "verified, requires", &requires);
        list(&mut text, "trusted", &trusted);
        let all = &self.file.header.pointer_widths;
        for failed in &self.failed {
            if failed.widths == *all {
                text.push_str(&format!("  failed: {}\n", failed.path));
            } else {
                text.push_str(&format!(
                    "  failed for {} targets: {}\n",
                    width_phrase(&failed.widths),
                    failed.path
                ));
            }
            for (error, widths) in &failed.errors {
                if *widths == failed.widths {
                    text.push_str(&format!("    {error}\n"));
                } else {
                    text.push_str(&format!("    ({}) {error}\n", width_phrase(widths)));
                }
            }
        }
        for withheld in &self.withheld {
            text.push_str(&format!("  not recorded: {}\n", withheld.path));
            for reason in &withheld.reasons {
                text.push_str(&format!("    {reason}\n"));
            }
        }
        let ignored: Vec<&str> = self.ignored.iter().map(String::as_str).collect();
        list(&mut text, "ignored by Flux", &ignored);
        match self.ignored_by_default.len() {
            0 => {}
            count => text.push_str(&format!(
                "  ignored by Flux under `[package.metadata.flux.ignore] default = true`: {} \
                 (not listed)\n",
                if count == 1 {
                    "1 function".to_owned()
                } else {
                    format!("{count} functions")
                }
            )),
        }
        let unchecked: Vec<&str> = self.unchecked.iter().map(String::as_str).collect();
        list(&mut text, "not checked by Flux", &unchecked);
        for note in &self.notes {
            text.push_str(&format!("  note: {note}\n"));
        }
        text
    }
}

/// What one run says of one function, before the runs are combined.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Outcome {
    /// An entry with this verdict.
    Entry(Verdict),
    /// Flux reported these errors for it.
    Failed(Vec<FluxError>),
    /// Flux verified it, and the proof is not recorded, for these reasons.
    Withheld(Vec<String>),
    /// The source has Flux ignore it: by the package's default when `true`,
    /// else by an attribute.
    Ignored(bool),
    /// Flux did not check it, and does not trust it as the source marks it,
    /// or it is joined to nothing of Flux's.
    Unchecked,
}

/// What one run says of the unit's functions: an outcome for each (by
/// index), the functions each calls as Flux's call graph says, and notes.
struct Judged {
    outcomes: Vec<Outcome>,
    deps: Vec<BTreeSet<Dep>>,
    notes: Vec<String>,
}

/// A function a function rests on, as Flux's call graph or the lint says,
/// and how.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Dep {
    /// One of the unit's functions, by index.
    Function(usize, RestKind),
    /// One with no entry that is none of them, by its path, and why it has
    /// none ("which ...").
    Other(String, RestKind, String),
}

/// What is known of a function of another unit, for a proof that rests on
/// it (#118).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Elsewhere {
    /// It has a fresh proof or a trusted entry in its crate's proofs file.
    Entry,
    /// Flux checks its crate, and it has none: why, completing "`f`, ...".
    NoEntry(String),
    /// Its package does not enable Flux, which then looks into the
    /// function itself where it is called, and reports what may panic; but
    /// not where a destructor runs.
    NotFlux,
}

/// The functions of the workspace's other units, by hash.
pub type Others = BTreeMap<DefHash, Elsewhere>;

/// The functions of `unit`, of a package Flux checks but this run does not
/// judge, by its committed proofs file at `path`: `file` is `None` if there
/// is none, or if nothing in it is honoured. An entry counts while the
/// function's fingerprint is the one it records.
pub fn committed(unit: &LintUnit, path: &str, file: Option<&ProofsFile>) -> Others {
    unit.functions
        .iter()
        .map(|function| {
            let entry = file.and_then(|file| file.entry(&function.path));
            let found = if entry.is_some_and(|entry| entry.fingerprint == function.fingerprint) {
                Elsewhere::Entry
            } else {
                Elsewhere::NoEntry(format!("which has no fresh entry in `{path}`"))
            };
            (function.hash, found)
        })
        .collect()
}

/// The functions of `unit`, of a package that does not enable Flux, where
/// `others` are those of the units it depends on. Flux reads such a
/// function's MIR where a proof calls it, and follows its calls, but sees
/// no destructor there either: one that may run a destructor with no entry,
/// itself or in a function it calls, is no function to rest on.
pub fn not_flux(unit: &LintUnit, others: &Others) -> Others {
    const HIDES: &str = "which may run a destructor that Flux did not check";
    let mut found: Others = unit
        .functions
        .iter()
        .map(|function| {
            let hides = function
                .gaps
                .iter()
                .any(|gap| matches!(gap.kind, GapKind::Drop { .. } | GapKind::Unread));
            let is = if hides {
                Elsewhere::NoEntry(HIDES.to_owned())
            } else {
                Elsewhere::NotFlux
            };
            (function.hash, is)
        })
        .collect();
    loop {
        let mut changed = false;
        for function in &unit.functions {
            if found[&function.hash] != Elsewhere::NotFlux {
                continue;
            }
            let hides = function.rests.iter().any(|rest| {
                match (
                    found.get(&rest.to).or_else(|| others.get(&rest.to)),
                    rest.how,
                ) {
                    (Some(Elsewhere::Entry), _) => false,
                    (Some(Elsewhere::NoEntry(_)), _) => true,
                    // One the lint has no fingerprint of has no body, which
                    // Flux reports.
                    (Some(Elsewhere::NotFlux) | None, how) => how == RestKind::Drops,
                }
            });
            if hides {
                found.insert(function.hash, Elsewhere::NoEntry(HIDES.to_owned()));
                changed = true;
            }
        }
        if !changed {
            return found;
        }
    }
}

/// Why the proof of the function of `unit` at `path` is no longer one, for
/// what `others`, the functions of the workspace's other units, have in
/// their proofs files now: each function there with no entry that it rests
/// on. One of a unit that is not among them is not judged.
pub fn rests_unproven(unit: &LintUnit, path: &str, others: &Others) -> Vec<String> {
    let function = unit.functions.iter().find(|function| function.path == path);
    let mut found: Vec<String> = function
        .into_iter()
        .flat_map(|function| &function.rests)
        .filter_map(|rest| {
            let why = match others.get(&rest.to)? {
                Elsewhere::Entry => return None,
                Elsewhere::NotFlux if rest.how == RestKind::Calls => return None,
                Elsewhere::NotFlux => UNCHECKED,
                Elsewhere::NoEntry(why) => why,
            };
            Some(resting(rest.how, &rest.path, why))
        })
        .collect();
    found.sort();
    found.dedup();
    found
}

/// ``it calls `kern::shr`, which Flux failed, and its proof rests on that
/// one's``.
fn resting(how: RestKind, path: &str, why: &str) -> String {
    let runs = match how {
        RestKind::Calls => "it calls",
        RestKind::Drops => "it may drop a value whose destructor is",
    };
    format!("{runs} `{path}`, {why}, and its proof rests on that one's")
}

impl Proven {
    /// What a proof in another unit that rests on a function of `unit`,
    /// which these are the verdicts on, finds.
    pub fn elsewhere(&self, unit: &LintUnit) -> Others {
        let find = |path: &str| -> Elsewhere {
            if self.file.entry(path).is_some() {
                return Elsewhere::Entry;
            }
            Elsewhere::NoEntry(
                if self.failed.iter().any(|failed| failed.path == path) {
                    FAILED
                } else if self.withheld.iter().any(|withheld| withheld.path == path) {
                    WITHHELD
                } else if self
                    .ignored
                    .iter()
                    .chain(&self.ignored_by_default)
                    .any(|ignored| ignored == path)
                {
                    IGNORED
                } else {
                    UNCHECKED
                }
                .to_owned(),
            )
        };
        unit.functions
            .iter()
            .map(|function| (function.hash, find(&function.path)))
            .collect()
    }
}

/// Why a function has no entry, after its name.
const FAILED: &str = "which Flux failed";
const WITHHELD: &str = "whose proof is not recorded";
const IGNORED: &str = "which Flux ignores";
/// [`FAILED`]'s for a function Flux did not check.
pub const UNCHECKED: &str = "which Flux did not check";

/// What Flux's runs say of the functions of `unit`, one run per pointer
/// width, with the proofs file's `header`, and what is known of the other
/// units' functions, `others`. A pure function of its inputs; see the
/// module's docs for the rules.
pub fn prove(
    unit: &LintUnit,
    runs: &[(u32, FluxUnit)],
    header: &ProofsHeader,
    others: &Others,
) -> Result<Proven, ProveError> {
    let mut judged = Vec::new();
    for (width, flux) in runs {
        match judge(unit, flux) {
            Ok(one) => judged.push((*width, one)),
            Err(error) if runs.len() > 1 => {
                return Err(ProveError::AtWidth(*width, Box::new(error)));
            }
            Err(error) => return Err(error),
        }
    }
    let widths: Vec<u32> = judged.iter().map(|(width, _)| *width).collect();
    let mut notes: Vec<String> = judged
        .iter()
        .flat_map(|(_, one)| one.notes.iter().cloned())
        .collect();

    // The verdict that holds at every width.
    let mut outcomes: Vec<Outcome> = Vec::with_capacity(unit.functions.len());
    let mut failed = Vec::new();
    for (index, function) in unit.functions.iter().enumerate() {
        let each: Vec<(u32, &Outcome)> = judged
            .iter()
            .map(|(width, one)| (*width, &one.outcomes[index]))
            .collect();
        let failing: Vec<(u32, &Vec<FluxError>)> = each
            .iter()
            .filter_map(|(width, outcome)| match outcome {
                Outcome::Failed(errors) => Some((*width, errors)),
                _ => None,
            })
            .collect();
        if !failing.is_empty() {
            let mut errors: Vec<(FluxError, Vec<u32>)> = Vec::new();
            for (width, these) in &failing {
                for error in *these {
                    match errors.iter_mut().find(|(known, _)| known == error) {
                        Some((_, at)) => at.push(*width),
                        None => errors.push((error.clone(), vec![*width])),
                    }
                }
            }
            failed.push(Failed {
                path: function.path.clone(),
                widths: failing.iter().map(|(width, _)| *width).collect(),
                errors,
            });
            outcomes.push(Outcome::Failed(Vec::new()));
            continue;
        }
        let combined = if let Some(reasons) = each.iter().find_map(|(_, outcome)| match outcome {
            Outcome::Withheld(reasons) => Some(reasons.clone()),
            _ => None,
        }) {
            Outcome::Withheld(reasons)
        } else if let Some(ignored) = each.iter().find_map(|(_, outcome)| match outcome {
            Outcome::Ignored(by_default) => Some(Outcome::Ignored(*by_default)),
            _ => None,
        }) {
            ignored
        } else if each
            .iter()
            .any(|(_, outcome)| **outcome == Outcome::Unchecked)
        {
            Outcome::Unchecked
        } else {
            let verdicts: BTreeSet<Verdict> = each
                .iter()
                .filter_map(|(_, outcome)| match outcome {
                    Outcome::Entry(verdict) => Some(*verdict),
                    _ => None,
                })
                .collect();
            if verdicts.len() == 1 {
                Outcome::Entry(*verdicts.first().expect("one"))
            } else if verdicts.iter().all(|verdict| verdict.is_proof()) {
                Outcome::Entry(Verdict::Requires)
            } else {
                notes.push(format!(
                    "Flux trusts `{}` at some pointer widths and verifies it at others, so it \
                     gets no entry",
                    function.path
                ));
                Outcome::Unchecked
            }
        };
        outcomes.push(combined);
    }

    // A proof rests on what the function runs: one that rests on a function
    // with no entry, directly or through others, is not recorded either.
    let mut deps: Vec<BTreeSet<Dep>> = rests(unit, others);
    for (_, one) in &judged {
        for (index, these) in one.deps.iter().enumerate() {
            deps[index].extend(these.iter().cloned());
        }
    }
    loop {
        let mut changed = false;
        for index in 0..unit.functions.len() {
            if !matches!(outcomes[index], Outcome::Entry(verdict) if verdict.is_proof()) {
                continue;
            }
            let mut reasons = Vec::new();
            for dep in &deps[index] {
                let (path, how, why) = match dep {
                    Dep::Function(callee, _) if *callee == index => continue,
                    Dep::Function(callee, how) => {
                        let why = match &outcomes[*callee] {
                            Outcome::Entry(_) => continue,
                            Outcome::Failed(_) => FAILED,
                            Outcome::Withheld(_) => WITHHELD,
                            Outcome::Ignored(_) => IGNORED,
                            Outcome::Unchecked => UNCHECKED,
                        };
                        (&unit.functions[*callee].path, how, why)
                    }
                    Dep::Other(path, how, why) => (path, how, why.as_str()),
                };
                reasons.push(resting(*how, path, why));
            }
            if !reasons.is_empty() {
                outcomes[index] = Outcome::Withheld(reasons);
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }

    let mut entries = Vec::new();
    let mut withheld = Vec::new();
    let mut ignored = Vec::new();
    let mut ignored_by_default = Vec::new();
    let mut unchecked = Vec::new();
    for (function, outcome) in unit.functions.iter().zip(outcomes) {
        match outcome {
            Outcome::Entry(verdict) => entries.push(ProofEntry {
                path: function.path.clone(),
                verdict,
                fingerprint: function.fingerprint,
            }),
            Outcome::Failed(_) => {}
            Outcome::Withheld(reasons) => withheld.push(Withheld {
                path: function.path.clone(),
                reasons,
            }),
            Outcome::Ignored(false) => ignored.push(function.path.clone()),
            Outcome::Ignored(true) => ignored_by_default.push(function.path.clone()),
            Outcome::Unchecked => unchecked.push(function.path.clone()),
        }
    }
    entries.sort();
    entries.dedup_by(|a, b| a.path == b.path);
    ignored.sort();
    ignored.dedup();
    ignored_by_default.sort();
    ignored_by_default.dedup();
    unchecked.sort();
    unchecked.dedup();
    notes.sort();
    notes.dedup();
    let mut header = header.clone();
    if header.pointer_widths.is_empty() {
        header.pointer_widths = widths;
    }
    Ok(Proven {
        file: ProofsFile {
            crate_name: unit.crate_name.clone(),
            kind: unit.kind.clone(),
            header,
            entries,
        },
        failed,
        withheld,
        ignored,
        ignored_by_default,
        unchecked,
        notes,
    })
}

/// The functions each function of `unit` rests on, as the lint says.
fn rests(unit: &LintUnit, others: &Others) -> Vec<BTreeSet<Dep>> {
    let by_hash: BTreeMap<DefHash, usize> = unit
        .functions
        .iter()
        .enumerate()
        .map(|(index, function)| (function.hash, index))
        .collect();
    let on = |rest: &Rest| -> Option<Dep> {
        if let Some(&index) = by_hash.get(&rest.to) {
            return Some(Dep::Function(index, rest.how));
        }
        let why = match others.get(&rest.to) {
            Some(Elsewhere::Entry) => return None,
            Some(Elsewhere::NotFlux) if rest.how == RestKind::Calls => return None,
            Some(Elsewhere::NotFlux) => UNCHECKED.to_owned(),
            Some(Elsewhere::NoEntry(why)) => why.clone(),
            None => UNKNOWN.to_owned(),
        };
        Some(Dep::Other(rest.path.clone(), rest.how, why))
    };
    unit.functions
        .iter()
        .map(|function| function.rests.iter().filter_map(on).collect())
        .collect()
}

/// Why a proof can't rest on a function the lint has no fingerprint of (a
/// foreign one, `extern "C"`), after its name.
const UNKNOWN: &str = "which is no function of this unit warrant-lint knows";

/// What one run, `flux`, says of each function of `unit`.
fn judge(unit: &LintUnit, flux: &FluxUnit) -> Result<Judged, ProveError> {
    let mut errors = flux.errors.clone();
    errors.sort();
    errors.dedup();
    let Some(checked) = &flux.checked else {
        return Err(ProveError::Unfinished(errors));
    };
    // An error with no rerun note is pinned to the function whose body
    // holds its place (#111), or fails the unit.
    let mut pinned: Vec<Vec<FluxError>> = vec![Vec::new(); unit.functions.len()];
    let mut unattributed = Vec::new();
    for error in errors.iter().filter(|error| error.item.is_none()) {
        match error.at.as_ref().and_then(|at| holder(unit, at)) {
            Some(index) => pinned[index].push(error.clone()),
            None => unattributed.push(error.clone()),
        }
    }
    if !unattributed.is_empty() {
        return Err(ProveError::Unattributed(unattributed));
    }
    let checked: BTreeSet<&str> = checked.iter().map(String::as_str).collect();
    let known: BTreeSet<&str> = flux.nodes.iter().map(|node| node.path.as_str()).collect();
    let mut notes = Vec::new();

    let flux_places = unique_places(
        flux.nodes
            .iter()
            .filter_map(|node| Some((node.at.as_ref()?, node.path.as_str())))
            .collect(),
    );
    let lint_places = unique_places(
        unit.functions
            .iter()
            .filter_map(|function| Some((function.at.as_ref()?, function.path.as_str())))
            .collect(),
    );
    // Flux's paths by their form without generic arguments, for the
    // functions joined by path.
    let mut flux_by_name: BTreeMap<String, BTreeSet<&str>> = BTreeMap::new();
    for path in checked.iter().chain(&known) {
        flux_by_name
            .entry(without_generics(path))
            .or_default()
            .insert(path);
    }
    let mut lint_by_name: BTreeMap<String, usize> = BTreeMap::new();
    for function in &unit.functions {
        *lint_by_name
            .entry(without_generics(&function.path))
            .or_default() += 1;
    }

    let mut outcomes = Vec::with_capacity(unit.functions.len());
    let mut joined: BTreeMap<&str, usize> = BTreeMap::new();
    for (index, function) in unit.functions.iter().enumerate() {
        let by_place = function
            .at
            .as_ref()
            .filter(|at| lint_places.get(at) == Some(&function.path.as_str()))
            .and_then(|at| flux_places.get(at).copied());
        let flux_path = match by_place {
            Some(path) if last_segment(path) == last_segment(&function.path) => Some(path),
            Some(path) => {
                notes.push(format!(
                    "`{}` and Flux's `{path}` start at the same place, and their names \
                     differ, so it gets no entry",
                    function.path
                ));
                None
            }
            None => {
                let name = without_generics(&function.path);
                match flux_by_name.get(&name) {
                    Some(paths) if paths.len() == 1 && lint_by_name.get(&name) == Some(&1) => {
                        paths.first().copied()
                    }
                    _ => None,
                }
            }
        };
        let Some(flux_path) = flux_path else {
            outcomes.push(if pinned[index].is_empty() {
                Outcome::Unchecked
            } else {
                Outcome::Failed(pinned[index].clone())
            });
            continue;
        };
        joined.insert(flux_path, index);
        let marks = Marks::of(&function.flux);
        let mut mine: Vec<FluxError> = errors
            .iter()
            .filter(|error| error.item.as_deref() == Some(flux_path))
            .cloned()
            .collect();
        mine.extend(pinned[index].iter().cloned());
        let outcome = if !mine.is_empty() {
            Outcome::Failed(mine)
        } else if checked.contains(flux_path) {
            let mut reasons = marks.withheld();
            reasons.extend(function.gaps.iter().map(Gap::reason));
            let ignored = marks.ignored(flux.ignore_default);
            if marks.trusted() || ignored {
                reasons.push(format!(
                    "the source has Flux {} it, and Flux checked it all the same, so warrant \
                     can't tell what Flux did",
                    if ignored { "ignore" } else { "trust" }
                ));
            }
            if !reasons.is_empty() {
                Outcome::Withheld(reasons)
            } else {
                let signature = match flux
                    .signatures
                    .get(&function.key)
                    .map(|rty| signature_requires(rty))
                {
                    Some(Some(false)) => Verdict::Verified,
                    Some(Some(true)) => Verdict::Requires,
                    Some(None) => {
                        notes.push(format!(
                            "Flux's signature of `{}` could not be read, so its proof is taken \
                             to hold only under a `requires`",
                            function.path
                        ));
                        Verdict::Requires
                    }
                    None => {
                        notes.push(format!(
                            "Flux dumped no signature of `{}`, so its proof is taken to hold \
                             only under a `requires`",
                            function.path
                        ));
                        Verdict::Requires
                    }
                };
                match (&marks.no_panic_if, signature) {
                    (Some(place), Verdict::Verified) => {
                        notes.push(format!(
                            "`{}` is proven not to panic only where the `#[flux::no_panic_if]` \
                             {place} holds, so its proof holds only under a `requires`",
                            function.path
                        ));
                        Outcome::Entry(Verdict::Requires)
                    }
                    (_, verdict) => Outcome::Entry(verdict),
                }
            }
        } else if !known.contains(flux_path) {
            Outcome::Unchecked
        } else if marks.ignored(flux.ignore_default) {
            Outcome::Ignored(marks.ignored.is_none())
        } else if marks.trusted()
            && marks.unread.is_empty()
            && flux.signatures.contains_key(&function.key)
        {
            Outcome::Entry(Verdict::Trusted)
        } else {
            Outcome::Unchecked
        };
        outcomes.push(outcome);
    }

    // What each function calls, by Flux's call graph.
    let by_uid: BTreeMap<u64, &FluxNode> = flux.nodes.iter().map(|node| (node.uid, node)).collect();
    let mut deps = vec![BTreeSet::new(); unit.functions.len()];
    for node in &flux.nodes {
        let Some(&index) = joined.get(node.path.as_str()) else {
            continue;
        };
        for uid in &node.deps {
            let other = |path: String| Dep::Other(path, RestKind::Calls, UNKNOWN.to_owned());
            let Some(callee) = by_uid.get(uid) else {
                deps[index].insert(other(format!("(node {uid})")));
                continue;
            };
            match joined.get(callee.path.as_str()) {
                Some(&callee) => {
                    deps[index].insert(Dep::Function(callee, RestKind::Calls));
                }
                // A closure is checked with the function it is in, and what
                // it calls is among the lint's rests of it.
                None if callee.path.contains("{closure#") => {}
                None => {
                    deps[index].insert(other(callee.path.clone()));
                }
            }
        }
    }

    let strays: BTreeSet<&str> = errors
        .iter()
        .filter_map(|error| error.item.as_deref())
        .filter(|item| !joined.contains_key(item))
        .collect();
    for item in strays {
        notes.push(format!(
            "Flux reported errors for `{item}`, which is no function of this unit warrant-lint \
             knows; they fail none of its entries"
        ));
    }
    Ok(Judged {
        outcomes,
        deps,
        notes,
    })
}

/// The `-Finclude` patterns that keep, of `unit`'s functions, those
/// `proven` has an entry for, and those Flux verified whose proofs it does
/// not record (#110): `span:<file>:<line>:<column>` where
/// each starts, which Flux matches against each item's extent with its
/// body. With none, a pattern that matches no file, so that nothing is
/// kept. Flux takes the items a run of it does not include on trust in
/// their own crate, and reports a use of one in another crate as an error,
/// so a crate checked with these compiles, and a crate that depends on it
/// can call only those functions; a proof there that rests on one without
/// an entry is not recorded ([`Elsewhere`], #118).
pub fn include_patterns(unit: &LintUnit, proven: &Proven) -> Vec<String> {
    let kept: BTreeSet<&str> = proven
        .file
        .entries
        .iter()
        .map(|entry| entry.path.as_str())
        .chain(
            proven
                .withheld
                .iter()
                .map(|withheld| withheld.path.as_str()),
        )
        .collect();
    let mut patterns: Vec<String> = unit
        .functions
        .iter()
        .filter(|function| kept.contains(function.path.as_str()))
        .filter_map(|function| function.at.as_ref())
        .map(|at| format!("span:{at}"))
        .collect();
    patterns.sort();
    patterns.dedup();
    if patterns.is_empty() {
        patterns.push(INCLUDE_NOTHING.to_owned());
    }
    patterns
}

/// A `-Finclude` pattern that matches nothing: a glob naming no file.
pub const INCLUDE_NOTHING: &str = "glob:warrant-prove/includes-nothing";

/// The function of `unit` whose body holds `at`: the innermost, when one
/// function's body holds another's (a function defined in a function), and
/// none when no body holds it or two functions have the same body (a
/// macro's).
fn holder(unit: &LintUnit, at: &Location) -> Option<usize> {
    let holding: Vec<(usize, &Extent)> = unit
        .functions
        .iter()
        .enumerate()
        .filter_map(|(index, function)| Some((index, function.body.as_ref()?)))
        .filter(|(_, body)| body.contains(at))
        .collect();
    let innermost: Vec<usize> = holding
        .iter()
        .filter(|(_, body)| holding.iter().all(|(_, other)| other.holds(body)))
        .map(|(index, _)| *index)
        .collect();
    match innermost[..] {
        [index] => Some(index),
        _ => None,
    }
}

/// The places held by exactly one function, with its path.
fn unique_places<'a>(places: Vec<(&'a Location, &'a str)>) -> BTreeMap<&'a Location, &'a str> {
    let mut by_place: BTreeMap<&Location, Vec<&str>> = BTreeMap::new();
    for (at, path) in places {
        by_place.entry(at).or_default().push(path);
    }
    by_place
        .into_iter()
        .filter_map(|(at, paths)| (paths.len() == 1).then(|| (at, paths[0])))
        .collect()
}

/// `path` with its generic argument lists left out: `Pair::<T>::first` and
/// `Pair::first` are both `Pair::first`, `<Vec<T> as Unit>::unit` is `<Vec
/// as Unit>::unit`. A qualified path's `<X as Y>` is kept.
pub fn without_generics(path: &str) -> String {
    let mut out = String::with_capacity(path.len());
    let mut chars = path.chars().peekable();
    while let Some(c) = chars.next() {
        if c != '<' {
            out.push(c);
            continue;
        }
        let turbofish = out.ends_with("::");
        let after_name = out
            .chars()
            .last()
            .is_some_and(|last| last.is_alphanumeric() || last == '_' || last == '>');
        if !turbofish && !after_name {
            out.push(c);
            continue;
        }
        if turbofish {
            out.truncate(out.len() - 2);
        }
        // Skip the balanced argument list; `->` is not a closing bracket.
        let mut depth = 1;
        let mut previous = c;
        for c in chars.by_ref() {
            match c {
                '<' => depth += 1,
                '>' if previous != '-' => depth -= 1,
                _ => {}
            }
            previous = c;
            if depth == 0 {
                break;
            }
        }
    }
    out
}

/// The last segment of `path`, after its generic arguments are left out:
/// `add` for `<Fx as std::ops::Add>::add`.
pub fn last_segment(path: &str) -> String {
    let path = without_generics(path);
    let mut depth = 0i32;
    let mut start = 0;
    let bytes = path.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'<' => depth += 1,
            b'>' if i == 0 || bytes[i - 1] != b'-' => depth -= 1,
            b':' if depth == 0 && bytes.get(i + 1) == Some(&b':') => {
                start = i + 2;
                i += 1;
            }
            _ => {}
        }
        i += 1;
    }
    path[start..].to_owned()
}

/// Whether a function's Flux signature, as `-Fdump-rty` writes it, holds
/// only under a precondition: an argument whose type is refined (`{ i64[@a]
/// | 0 <= a }`) or indexed by anything but a fresh name (`i64[5]`,
/// `[i64][n]`), or a `requires` clause. `None` if no signature can be read
/// from the dump.
///
/// ```text
/// fn({ i64[@a] | 0 <= a && a <= 16777216 }, { i64[@b] | 0 <= b && b <= 16777216 }) -> i64,
/// ```
pub fn signature_requires(dump: &str) -> Option<bool> {
    let line = dump
        .lines()
        .map(str::trim)
        .rfind(|line| line.starts_with("fn(") || line.starts_with("for<"))?;
    let line = line.strip_suffix(',').unwrap_or(line);
    let line = without_def_ids(line)?;
    let mut rest = line.as_str();
    if let Some(binder) = rest.strip_prefix("for<") {
        let end = closing(binder, '<', '>')?;
        rest = binder[end + 1..].trim_start();
    }
    let inputs = rest.strip_prefix("fn(")?;
    let end = closing(inputs, '(', ')')?;
    let (inputs, output) = (&inputs[..end], &inputs[end + 1..]);
    if output.contains(" requires ") || inputs.contains('|') {
        return Some(true);
    }
    // Every index (a `[...]` right after a type) must be fresh names only.
    let bytes = inputs.as_bytes();
    for (i, &b) in bytes.iter().enumerate() {
        if b != b'[' || i == 0 {
            continue;
        }
        let before = bytes[i - 1];
        if !(before.is_ascii_alphanumeric() || matches!(before, b'_' | b'>' | b']' | b')')) {
            continue;
        }
        let end = closing(&inputs[i + 1..], '[', ']')?;
        let fresh = inputs[i + 1..i + 1 + end].split(',').all(|index| {
            index.trim().strip_prefix('@').is_some_and(|name| {
                !name.is_empty() && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
            })
        });
        if !fresh {
            return Some(true);
        }
    }
    Some(false)
}

/// The index in `text` of the bracket that closes one already open, `open`
/// and `close` being the pair (`->` closes nothing).
fn closing(text: &str, open: char, close: char) -> Option<usize> {
    let mut depth = 1;
    let mut previous = ' ';
    for (i, c) in text.char_indices() {
        if c == open {
            depth += 1;
        } else if c == close && !(close == '>' && previous == '-') {
            depth -= 1;
            if depth == 0 {
                return Some(i);
            }
        }
        previous = c;
    }
    None
}

/// `text` without the `DefId(...)` its lifetimes are printed with, which
/// hold brackets of their own (`fx[f226]::get::'_`).
fn without_def_ids(text: &str) -> Option<String> {
    let mut out = String::new();
    let mut rest = text;
    while let Some(start) = rest.find("DefId(") {
        out.push_str(&rest[..start]);
        let after = &rest[start + "DefId(".len()..];
        let end = closing(after, '(', ')')?;
        rest = &after[end + 1..];
    }
    out.push_str(rest);
    Some(out)
}

/// How a committed proofs file differs from what `prove` would write:
/// one line per difference, `-` for what the committed file has and `+`
/// for what it would have, empty when they are the same. `None` stands for
/// no file.
pub fn differences(committed: Option<&str>, proven: Option<&str>) -> Vec<String> {
    fn parse(text: Option<&str>) -> Option<(&str, Result<ProofsFile, crate::proofs::ProofsError>)> {
        text.map(|text| (text, ProofsFile::parse(text)))
    }
    match (parse(committed), parse(proven)) {
        (None, None) => Vec::new(),
        (None, Some(_)) => vec!["+ (the file is missing)".to_owned()],
        (Some(_), None) => vec!["- (the file would have no entries, so be removed)".to_owned()],
        (Some((_, Err(error))), _) => {
            vec![format!("- (the committed file can't be read: {error})")]
        }
        (_, Some((_, Err(error)))) => vec![format!("+ (unreadable: {error})")],
        (Some((_, Ok(old))), Some((_, Ok(new)))) => {
            let mut lines = Vec::new();
            let header = |file: &ProofsFile| {
                vec![
                    format!("verifier: {} {}", file.header.verifier, file.header.commit),
                    format!("settings: {}", file.header.settings_text()),
                    format!("pointer widths: {}", file.header.widths_text()),
                ]
            };
            for (old, new) in header(&old).into_iter().zip(header(&new)) {
                if old != new {
                    lines.push(format!("- {old}"));
                    lines.push(format!("+ {new}"));
                }
            }
            let old: BTreeMap<&str, &ProofEntry> =
                old.entries.iter().map(|e| (e.path.as_str(), e)).collect();
            let new: BTreeMap<&str, &ProofEntry> =
                new.entries.iter().map(|e| (e.path.as_str(), e)).collect();
            let paths: BTreeSet<&str> = old.keys().chain(new.keys()).copied().collect();
            for path in paths {
                match (old.get(path), new.get(path)) {
                    (Some(a), Some(b)) if a == b => {}
                    (a, b) => {
                        if let Some(a) = a {
                            lines.push(format!("- {a}"));
                        }
                        if let Some(b) = b {
                            lines.push(format!("+ {b}"));
                        }
                    }
                }
            }
            lines
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::facts::{DefHash, FluxRecord, Function, Site};
    use crate::proofs::Verifier;

    fn header() -> ProofsHeader {
        ProofsHeader {
            verifier: Verifier::Flux,
            commit: "94a22733fc198adc88b5f84855c2846dea4874d6".to_owned(),
            settings: settings(),
            pointer_widths: Vec::new(),
        }
    }

    fn at(text: &str) -> Option<Location> {
        Some(Location::parse(text).unwrap())
    }

    fn function(path: &str, fp: u64, place: &str, key: &str) -> LintFunction {
        LintFunction {
            hash: hash(path),
            path: path.to_owned(),
            fingerprint: Digest(fp),
            at: if place.is_empty() { None } else { at(place) },
            key: key.to_owned(),
            flux: Vec::new(),
            body: None,
            gaps: Vec::new(),
            rests: Vec::new(),
        }
    }

    /// A hash made up from a path.
    fn hash(path: &str) -> DefHash {
        DefHash::parse(&format!("{0}{0}", Digest::of(path))).unwrap()
    }

    /// `function` with things in it Flux passes without checking.
    fn gapped(mut function: LintFunction, gaps: &[(&str, GapKind)]) -> LintFunction {
        function.gaps = gaps
            .iter()
            .map(|(place, kind)| Gap {
                at: at(place),
                kind: kind.clone(),
            })
            .collect();
        function
    }

    /// `function`, which rests on each of `on`: how, and a path.
    fn resting_on(mut function: LintFunction, on: &[(RestKind, &str)]) -> LintFunction {
        function.rests = on
            .iter()
            .map(|(how, path)| Rest {
                from: function.hash,
                to: hash(path),
                how: *how,
                path: (*path).to_owned(),
            })
            .collect();
        function
    }

    fn shift(bits: u64, code: &str) -> GapKind {
        GapKind::Shift {
            bits,
            mask: (bits - 1).to_string(),
            code: code.to_owned(),
        }
    }

    /// `function` with Flux attributes, `(depth, scope, text)`.
    fn marked(mut function: LintFunction, attributes: &[(u32, &str, &str)]) -> LintFunction {
        function.flux = attributes
            .iter()
            .map(|(depth, scope, text)| Attribute {
                depth: *depth,
                scope: (*scope).to_owned(),
                text: (*text).to_owned(),
            })
            .collect();
        function
    }

    fn node(path: &str, place: &str) -> FluxNode {
        FluxNode {
            uid: 0,
            path: path.to_owned(),
            at: at(place),
            deps: Vec::new(),
        }
    }

    /// Nodes numbered in order, with what each calls, by number.
    fn graph(nodes: &[(&str, &str, &[u64])]) -> Vec<FluxNode> {
        nodes
            .iter()
            .enumerate()
            .map(|(uid, (path, place, deps))| FluxNode {
                uid: uid as u64,
                deps: deps.to_vec(),
                ..node(path, place)
            })
            .collect()
    }

    const PLAIN: &str = "(\n    Generics,\n    fn(i64, i64) -> i64,\n)\n";
    const REFINED: &str =
        "(\n    Generics,\n    fn({ i64[@a] | 0 <= a && a <= 16777216 }, i64) -> i64,\n)\n";

    fn error(item: Option<&str>, message: &str) -> FluxError {
        FluxError {
            item: item.map(str::to_owned),
            message: message.to_owned(),
            at: at("src/lib.rs:9:5"),
        }
    }

    #[test]
    fn signatures() {
        for (dump, requires) in [
            (PLAIN, Some(false)),
            (REFINED, Some(true)),
            // An output refinement is no precondition.
            (
                "fn(i64) -> {v. i64[v] | 0 <= v && v <= 16777216 },",
                Some(false),
            ),
            // Fresh names bind; anything else constrains.
            ("fn(i64[@a], { u64[@b] | a <= b }) -> usize,", Some(true)),
            ("fn(&[u64][@n], usize) -> u64,", Some(false)),
            ("fn(&[u64][n], usize) -> u64,", Some(true)),
            ("fn(i64[5]) -> i64,", Some(true)),
            ("fn(Pair<T>[@a, @b]) -> T,", Some(false)),
            ("fn(i64) -> i64 requires 0 < 1,", Some(true)),
            ("for<a: int> fn(i64[a]) -> i64,", Some(true)),
            ("fn(Fx) -> Fx,", Some(false)),
            // A lifetime's `DefId` holds brackets that are no index.
            (
                "fn(&DebruijnIndex(0)BoundRegion { var: 0, kind: Named(DefId(0:36 ~ \
                 fx[f226]::table::get::'_)) } [i64], usize) -> i64,",
                Some(false),
            ),
            ("Generics {}\n", None),
            ("fn(i64 -> i64,", None),
        ] {
            assert_eq!(signature_requires(dump), requires, "{dump}");
        }
    }

    #[test]
    fn paths_without_generics() {
        for (path, plain, last) in [
            ("Pair::<T>::first", "Pair::first", "first"),
            (
                "<Fx as std::ops::Add>::add",
                "<Fx as std::ops::Add>::add",
                "add",
            ),
            (
                "<std::vec::Vec<T> as Unit>::unit",
                "<std::vec::Vec as Unit>::unit",
                "unit",
            ),
            ("<F as Fn<(u8,)>>::call", "<F as Fn>::call", "call"),
            ("m::f", "m::f", "f"),
            ("<fn(u8) -> u8 as T>::m", "<fn(u8) -> u8 as T>::m", "m"),
            ("Q::<{ N + 1 }>::new", "Q::new", "new"),
        ] {
            assert_eq!(without_generics(path), plain, "{path}");
            assert_eq!(last_segment(path), last, "{path}");
        }
    }

    fn unit(functions: Vec<LintFunction>) -> LintUnit {
        LintUnit {
            crate_name: "fx".to_owned(),
            kind: "lib".to_owned(),
            functions,
        }
    }

    #[test]
    fn verdicts() {
        let unit = unit(vec![
            function("mul24", 1, "src/lib.rs:11:1", "mul24"),
            function("clamp24", 2, "src/lib.rs:18:1", "clamp24"),
            function("bad", 3, "src/lib.rs:30:1", "bad"),
            marked(
                function("isqrt", 4, "src/lib.rs:40:1", "isqrt"),
                &[(0, "fn", "trusted")],
            ),
            function("ignored", 5, "src/lib.rs:50:1", "ignored"),
            function("Pair::first", 6, "src/lib.rs:60:5", "{impl#0}-first"),
            // A provided method: no node, joined by its path.
            function("Unit::unit", 7, "src/lib.rs:70:5", "Unit-unit"),
            function("nowhere", 8, "", "nowhere"),
        ]);
        let flux = FluxUnit {
            checked: Some(
                ["mul24", "clamp24", "bad", "Pair::<T>::first", "Unit::unit"]
                    .map(str::to_owned)
                    .to_vec(),
            ),
            nodes: vec![
                node("mul24", "src/lib.rs:11:1"),
                node("clamp24", "src/lib.rs:18:1"),
                node("bad", "src/lib.rs:30:1"),
                node("isqrt", "src/lib.rs:40:1"),
                node("ignored", "src/lib.rs:50:1"),
                node("Pair::<T>::first", "src/lib.rs:60:5"),
            ],
            signatures: [
                ("mul24", REFINED),
                ("clamp24", PLAIN),
                ("bad", PLAIN),
                ("isqrt", REFINED),
                ("{impl#0}-first", "garbage"),
            ]
            .into_iter()
            .map(|(key, dump)| (key.to_owned(), dump.to_owned()))
            .collect(),
            errors: vec![
                error(
                    Some("bad"),
                    "refinement type error: a precondition cannot be proved",
                ),
                error(
                    Some("bad"),
                    "refinement type error: a precondition cannot be proved",
                ),
                error(Some("CONST"), "assertion might fail"),
            ],
            ignore_default: false,
        };
        let proven = prove(&unit, &[(64, flux)], &header(), &Others::new()).unwrap();
        assert_eq!(
            proven.text().unwrap(),
            "# warrant proofs v2: crate `fx` (lib). Written by cargo warrant prove; do not edit.\n\
             # verifier: flux 94a22733fc198adc88b5f84855c2846dea4874d6\n\
             # settings: allow-raw-deref=none, check-overflow=strict, lean=off, no-panic, \
             rules=2, std-extern-specs\n\
             # pointer widths: 64\n\
             Pair::first = verified, requires  # fp 0000000000000006\n\
             Unit::unit = verified, requires  # fp 0000000000000007\n\
             clamp24 = verified  # fp 0000000000000002\n\
             isqrt = trusted  # fp 0000000000000004\n\
             mul24 = verified, requires  # fp 0000000000000001\n"
        );
        assert_eq!(proven.unchecked, ["ignored", "nowhere"]);
        assert_eq!(
            proven.summary("wrote `warrant/fx.lib.proofs`"),
            "fx (lib): 4 verified (3 under their `requires`), 1 trusted, 1 failed, 2 not checked; \
             wrote `warrant/fx.lib.proofs`\n  \
             verified: clamp24\n  \
             verified, requires: Pair::first, Unit::unit, mul24\n  \
             trusted: isqrt\n  \
             failed: bad\n    \
             refinement type error: a precondition cannot be proved (src/lib.rs:9:5)\n  \
             not checked by Flux: ignored, nowhere\n  \
             note: Flux dumped no signature of `Unit::unit`, so its proof is taken to hold only \
             under a `requires`\n  \
             note: Flux reported errors for `CONST`, which is no function of this unit \
             warrant-lint knows; they fail none of its entries\n  \
             note: Flux's signature of `Pair::first` could not be read, so its proof is taken to \
             hold only under a `requires`\n"
        );
    }

    #[test]
    fn joins() {
        // Two functions at one place (a macro's), and names that differ at
        // the same place: neither joins by place. The first two join by
        // path, the third does not.
        let unit = unit(vec![
            function("a", 1, "src/lib.rs:1:1", "a"),
            function("b", 2, "src/lib.rs:1:1", "b"),
            function("c", 3, "src/lib.rs:5:1", "c"),
        ]);
        let flux = FluxUnit {
            checked: Some(["a", "b", "d"].map(str::to_owned).to_vec()),
            nodes: vec![node("a", "src/lib.rs:1:1"), node("d", "src/lib.rs:5:1")],
            signatures: ["a", "b", "c"]
                .into_iter()
                .map(|key| (key.to_owned(), PLAIN.to_owned()))
                .collect(),
            errors: Vec::new(),
            ignore_default: false,
        };
        let proven = prove(&unit, &[(64, flux)], &header(), &Others::new()).unwrap();
        assert_eq!(proven.with(Verdict::Verified), ["a", "b"]);
        assert_eq!(proven.unchecked, ["c"]);
        assert_eq!(
            proven.notes,
            [
                "`c` and Flux's `d` start at the same place, and their names differ, so it gets no \
              entry"
            ]
        );
        // A path two functions share without generics joins neither.
        let unit2 = LintUnit {
            functions: vec![
                function("P::f", 1, "", "{impl#0}-f"),
                function("P::f", 2, "", "{impl#1}-f"),
            ],
            ..unit
        };
        let flux = FluxUnit {
            checked: Some(["P::<u8>::f", "P::<u16>::f"].map(str::to_owned).to_vec()),
            ..FluxUnit::default()
        };
        let proven = prove(&unit2, &[(64, flux)], &header(), &Others::new()).unwrap();
        assert!(proven.file.entries.is_empty());
        assert_eq!(proven.text(), None);
    }

    #[test]
    fn errors_that_fail_the_unit() {
        let unit = unit(vec![function("f", 1, "src/lib.rs:1:1", "f")]);
        let unfinished = FluxUnit {
            checked: None,
            errors: vec![error(None, "cannot find value `x` in this scope")],
            ..FluxUnit::default()
        };
        let error_text = prove(
            &unit,
            &[(64, unfinished.clone())],
            &header(),
            &Others::new(),
        )
        .unwrap_err()
        .to_string();
        assert_eq!(
            error_text,
            "Flux did not finish checking it (it wrote no timings)\n  \
             cannot find value `x` in this scope (src/lib.rs:9:5)"
        );
        let unattributed = FluxUnit {
            checked: Some(vec!["f".to_owned()]),
            errors: vec![error(None, "invalid refinement annotation")],
            ..FluxUnit::default()
        };
        assert_eq!(
            prove(
                &unit,
                &[(64, unattributed.clone())],
                &header(),
                &Others::new()
            ),
            Err(ProveError::Unattributed(vec![error(
                None,
                "invalid refinement annotation"
            )]))
        );
        // With several widths, the error says at which.
        let fine = FluxUnit {
            checked: Some(vec!["f".to_owned()]),
            ..FluxUnit::default()
        };
        let error = prove(
            &unit,
            &[(32, unfinished), (64, fine)],
            &header(),
            &Others::new(),
        )
        .unwrap_err();
        assert!(error.is_unfinished());
        assert_eq!(
            error.to_string(),
            "for 32-bit targets: Flux did not finish checking it (it wrote no timings)\n  \
             cannot find value `x` in this scope (src/lib.rs:9:5)"
        );
    }

    /// An error with no rerun note is pinned to the function whose body
    /// holds its place (#111): "use of ignored function", which Flux
    /// reports in the caller's body.
    #[test]
    fn errors_pinned_by_the_body_that_holds_them() {
        let with_body = |mut function: LintFunction, body: &str| {
            function.body = Extent::parse(body);
            function
        };
        let unit = unit(vec![
            with_body(
                function("calls_slow", 1, "src/lib.rs:8:1", "calls_slow"),
                "src/lib.rs:8:34-10:2",
            ),
            with_body(
                function("outer", 2, "src/lib.rs:12:1", "outer"),
                "src/lib.rs:12:14-20:2",
            ),
            with_body(
                function("outer::inner", 3, "src/lib.rs:13:5", "outer-inner"),
                "src/lib.rs:13:18-15:6",
            ),
            with_body(
                function("half", 4, "src/lib.rs:2:1", "half"),
                "src/lib.rs:2:28-4:2",
            ),
        ]);
        let ignored = |at: &str| FluxError {
            item: None,
            message: "use of ignored function `slow`: help: try ignoring or trusting this code"
                .to_owned(),
            at: Location::parse(at),
        };
        let flux = |errors: Vec<FluxError>| FluxUnit {
            checked: Some(
                ["calls_slow", "outer", "outer::inner", "half"]
                    .map(str::to_owned)
                    .to_vec(),
            ),
            nodes: vec![
                node("calls_slow", "src/lib.rs:8:1"),
                node("outer", "src/lib.rs:12:1"),
                node("outer::inner", "src/lib.rs:13:5"),
                node("half", "src/lib.rs:2:1"),
            ],
            signatures: ["calls_slow", "outer", "outer-inner", "half"]
                .into_iter()
                .map(|key| (key.to_owned(), PLAIN.to_owned()))
                .collect(),
            errors,
            ignore_default: false,
        };
        // In `calls_slow`'s body, and in `inner`'s, which is in `outer`'s:
        // the innermost body is the one.
        let proven = prove(
            &unit,
            &[(
                64,
                flux(vec![ignored("src/lib.rs:9:5"), ignored("src/lib.rs:14:9")]),
            )],
            &header(),
            &Others::new(),
        )
        .unwrap();
        assert_eq!(proven.with(Verdict::Verified), ["half", "outer"]);
        let failed: Vec<(&str, Vec<String>)> = proven
            .failed
            .iter()
            .map(|failed| {
                (
                    failed.path.as_str(),
                    failed
                        .errors
                        .iter()
                        .map(|(error, _)| error.to_string())
                        .collect(),
                )
            })
            .collect();
        assert_eq!(
            failed,
            [
                (
                    "calls_slow",
                    vec![
                        "use of ignored function `slow`: help: try ignoring or trusting this \
                         code (src/lib.rs:9:5)"
                            .to_owned()
                    ]
                ),
                (
                    "outer::inner",
                    vec![
                        "use of ignored function `slow`: help: try ignoring or trusting this \
                         code (src/lib.rs:14:9)"
                            .to_owned()
                    ]
                ),
            ]
        );
        // In no body (a signature, another file, none at all): the unit
        // fails.
        for at in ["src/lib.rs:8:5", "src/main.rs:9:5", ""] {
            let error = prove(
                &unit,
                &[(64, flux(vec![ignored(at)]))],
                &header(),
                &Others::new(),
            )
            .unwrap_err();
            assert_eq!(error, ProveError::Unattributed(vec![ignored(at)]), "{at}");
        }
        // Two functions with one body (a macro's): neither is the one.
        let twins = LintUnit {
            functions: vec![
                with_body(
                    function("a", 1, "src/lib.rs:8:1", "a"),
                    "src/lib.rs:8:34-10:2",
                ),
                with_body(
                    function("b", 2, "src/lib.rs:8:1", "b"),
                    "src/lib.rs:8:34-10:2",
                ),
            ],
            ..unit.clone()
        };
        assert!(
            prove(
                &twins,
                &[(64, flux(vec![ignored("src/lib.rs:9:5")]))],
                &header(),
                &Others::new()
            )
            .is_err()
        );
    }

    #[test]
    fn attributes_that_weaken_or_skip_the_check() {
        let unit = unit(vec![
            marked(
                function("weak", 1, "src/lib.rs:1:1", "weak"),
                &[(0, "fn", "opts(check_overflow = \"none\")")],
            ),
            marked(
                function("loose::mul", 2, "src/lib.rs:5:5", "loose-mul"),
                &[(1, "mod loose", "opts(check_overflow = \"none\")")],
            ),
            // The nearest `opts` wins, key by key.
            marked(
                function("loose::halve", 3, "src/lib.rs:9:5", "loose-halve"),
                &[
                    (
                        0,
                        "fn",
                        "opts(check_overflow = \"strict\", solver = \"z3\")",
                    ),
                    (1, "mod loose", "opts(check_overflow = \"none\")"),
                ],
            ),
            marked(
                function("skipped", 4, "src/lib.rs:13:1", "skipped"),
                &[(0, "fn", "ignore")],
            ),
            marked(
                function("sf", 5, "src/lib.rs:17:1", "sf"),
                &[(0, "fn", "should_fail")],
            ),
            marked(
                function("positive", 6, "src/lib.rs:21:1", "positive"),
                &[(0, "fn", "no_panic_if(x > 0)")],
            ),
            // `trusted(no)` under a trusted module: checked.
            marked(
                function("t::checked", 7, "src/lib.rs:25:5", "t-checked"),
                &[(0, "fn", "trusted(no)"), (1, "mod t", "trusted")],
            ),
            marked(
                function("t::taken", 8, "src/lib.rs:29:5", "t-taken"),
                &[(1, "mod t", "trusted"), (1, "mod t", "ignore(no)")],
            ),
            marked(
                function("generated", 9, "src/lib.rs:33:1", "generated"),
                &[(0, "fn", "(unread: the macro `make`)")],
            ),
            // Trusted, and Flux dumped no signature of it.
            marked(
                function("t::bare", 10, "src/lib.rs:37:5", "t-bare"),
                &[(1, "mod t", "trusted")],
            ),
        ]);
        let paths = [
            ("weak", "src/lib.rs:1:1"),
            ("loose::mul", "src/lib.rs:5:5"),
            ("loose::halve", "src/lib.rs:9:5"),
            ("skipped", "src/lib.rs:13:1"),
            ("sf", "src/lib.rs:17:1"),
            ("positive", "src/lib.rs:21:1"),
            ("t::checked", "src/lib.rs:25:5"),
            ("t::taken", "src/lib.rs:29:5"),
            ("generated", "src/lib.rs:33:1"),
            ("t::bare", "src/lib.rs:37:5"),
        ];
        let checked = [
            "weak",
            "loose::mul",
            "loose::halve",
            "sf",
            "positive",
            "t::checked",
            "generated",
        ];
        let flux = FluxUnit {
            checked: Some(checked.map(str::to_owned).to_vec()),
            nodes: paths.iter().map(|(path, at)| node(path, at)).collect(),
            signatures: paths
                .iter()
                .filter(|(path, _)| *path != "t::bare")
                .map(|(path, _)| (path.replace("::", "-"), PLAIN.to_owned()))
                .collect(),
            errors: Vec::new(),
            ignore_default: false,
        };
        let proven = prove(&unit, &[(64, flux.clone())], &header(), &Others::new()).unwrap();
        assert_eq!(
            proven.summary("wrote it"),
            "fx (lib): 3 verified (1 under their `requires`), 1 trusted, 0 failed, 4 not \
             recorded, 1 ignored, 1 not checked; wrote it\n  \
             verified: loose::halve, t::checked\n  \
             verified, requires: positive\n  \
             trusted: t::taken\n  \
             not recorded: weak\n    \
             `check_overflow = \"none\"` in `#[flux::opts]` on the function overrides the \
             `check_overflow = \"strict\"` the proofs file's settings state\n  \
             not recorded: loose::mul\n    \
             `check_overflow = \"none\"` in `#[flux::opts]` on module `loose` overrides the \
             `check_overflow = \"strict\"` the proofs file's settings state\n  \
             not recorded: sf\n    \
             it is marked `#[flux::should_fail]`, so Flux reports it only if it verifies\n  \
             not recorded: generated\n    \
             it comes from the macro `make`, which may give it Flux attributes warrant can't \
             read\n  \
             ignored by Flux: skipped\n  \
             not checked by Flux: t::bare\n  \
             note: `positive` is proven not to panic only where the `#[flux::no_panic_if]` on \
             the function holds, so its proof holds only under a `requires`\n"
        );
        // Under `ignore.default = true`, a function with no `ignore` around
        // it is ignored, trusted or not.
        let ignoring = FluxUnit {
            checked: Some(Vec::new()),
            ignore_default: true,
            ..flux
        };
        let proven = prove(&unit, &[(64, ignoring)], &header(), &Others::new()).unwrap();
        assert_eq!(proven.ignored, ["skipped"]);
        assert_eq!(
            proven.ignored_by_default,
            [
                "generated",
                "loose::halve",
                "loose::mul",
                "positive",
                "sf",
                "t::bare",
                "t::checked",
                "weak"
            ]
        );
        assert_eq!(proven.with(Verdict::Trusted), ["t::taken"]);
        assert!(proven.unchecked.is_empty());
        // The summary counts those the package's default ignores, and lists
        // those an attribute does.
        assert_eq!(
            proven.summary("no proofs, so no file"),
            "fx (lib): 0 verified (0 under their `requires`), 1 trusted, 0 failed, 9 ignored; \
             no proofs, so no file\n  \
             trusted: t::taken\n  \
             ignored by Flux: skipped\n  \
             ignored by Flux under `[package.metadata.flux.ignore] default = true`: 8 functions \
             (not listed)\n"
        );
    }

    #[test]
    fn proofs_rest_on_their_callees() {
        // `top` calls `mid`, which calls `weak` (not recorded); `other`
        // calls `bad` (failed); `fine` calls `isqrt` (trusted) and a
        // closure; `far` calls a function the lint has no entry for.
        let unit = unit(vec![
            function("top", 1, "src/lib.rs:1:1", "top"),
            function("mid", 2, "src/lib.rs:2:1", "mid"),
            marked(
                function("weak", 3, "src/lib.rs:3:1", "weak"),
                &[(0, "fn", "opts(check_overflow = \"lazy\")")],
            ),
            function("other", 4, "src/lib.rs:4:1", "other"),
            function("bad", 5, "src/lib.rs:5:1", "bad"),
            function("fine", 6, "src/lib.rs:6:1", "fine"),
            marked(
                function("isqrt", 7, "src/lib.rs:7:1", "isqrt"),
                &[(0, "fn", "trusted")],
            ),
            function("far", 8, "src/lib.rs:9:1", "far"),
        ]);
        let flux = FluxUnit {
            checked: Some(
                ["top", "mid", "weak", "other", "bad", "fine", "far"]
                    .map(str::to_owned)
                    .to_vec(),
            ),
            nodes: graph(&[
                ("top", "src/lib.rs:1:1", &[1]),
                ("mid", "src/lib.rs:2:1", &[2, 1]),
                ("weak", "src/lib.rs:3:1", &[]),
                ("other", "src/lib.rs:4:1", &[4]),
                ("bad", "src/lib.rs:5:1", &[]),
                ("fine", "src/lib.rs:6:1", &[6, 7]),
                ("isqrt", "src/lib.rs:7:1", &[]),
                ("fine::{closure#0}", "src/lib.rs:6:20", &[]),
                ("far", "src/lib.rs:9:1", &[9]),
                ("hidden", "src/lib.rs:10:1", &[]),
            ]),
            signatures: ["top", "mid", "weak", "other", "bad", "fine", "isqrt", "far"]
                .into_iter()
                .map(|key| (key.to_owned(), PLAIN.to_owned()))
                .collect(),
            errors: vec![error(Some("bad"), "assertion might fail")],
            ignore_default: false,
        };
        let proven = prove(&unit, &[(64, flux)], &header(), &Others::new()).unwrap();
        assert_eq!(proven.with(Verdict::Verified), ["fine"]);
        assert_eq!(proven.with(Verdict::Trusted), ["isqrt"]);
        let withheld: Vec<(&str, &[String])> = proven
            .withheld
            .iter()
            .map(|withheld| (withheld.path.as_str(), withheld.reasons.as_slice()))
            .collect();
        assert_eq!(
            withheld,
            [
                (
                    "top",
                    &["it calls `mid`, whose proof is not recorded, and its proof rests on that \
                       one's"
                        .to_owned()][..]
                ),
                (
                    "mid",
                    &["it calls `weak`, whose proof is not recorded, and its proof rests on that \
                       one's"
                        .to_owned()][..]
                ),
                (
                    "weak",
                    &["`check_overflow = \"lazy\"` in `#[flux::opts]` on the function overrides \
                       the `check_overflow = \"strict\"` the proofs file's settings state"
                        .to_owned()][..]
                ),
                (
                    "other",
                    &["it calls `bad`, which Flux failed, and its proof rests on that one's"
                        .to_owned()][..]
                ),
                (
                    "far",
                    &["it calls `hidden`, which is no function of this unit warrant-lint knows, \
                       and its proof rests on that one's"
                        .to_owned()][..]
                ),
            ]
        );
    }

    /// What Flux passes without checking (#118): a function with a shift by
    /// any amount, a call through a function pointer or a foreign
    /// destructor gets no entry, nor one that rests on it by the lint's
    /// records, which Flux's call graph lacks. A `trusted` one keeps its.
    #[test]
    fn what_flux_does_not_check() {
        use RestKind::{Calls, Drops};
        let functions = vec![
            gapped(
                function("shr", 1, "src/lib.rs:1:1", "shr"),
                &[("src/lib.rs:2:5", shift(64, "x >> n"))],
            ),
            gapped(
                function("apply", 2, "src/lib.rs:4:1", "apply"),
                &[(
                    "src/lib.rs:5:5",
                    GapKind::Pointer {
                        code: "f(x)".to_owned(),
                    },
                )],
            ),
            gapped(
                function("holds", 3, "src/lib.rs:7:1", "holds"),
                &[(
                    "src/lib.rs:7:10",
                    GapKind::Drop {
                        name: "guard::Guard".to_owned(),
                    },
                )],
            ),
            // In a closure, say: no edge in Flux's graph.
            resting_on(
                function("calls", 4, "src/lib.rs:10:1", "calls"),
                &[(Calls, "shr"), (Calls, "calls")],
            ),
            resting_on(
                function("above", 5, "src/lib.rs:13:1", "above"),
                &[(Calls, "calls")],
            ),
            resting_on(
                function("drops", 6, "src/lib.rs:16:1", "drops"),
                &[(Drops, "holds")],
            ),
            gapped(
                marked(
                    function("taken", 7, "src/lib.rs:19:1", "taken"),
                    &[(0, "fn", "trusted")],
                ),
                &[("src/lib.rs:20:5", shift(64, "x >> n"))],
            ),
            resting_on(
                function("fine", 8, "src/lib.rs:22:1", "fine"),
                &[(Calls, "taken"), (Calls, "kern::bounded")],
            ),
            resting_on(
                function("far", 9, "src/lib.rs:25:1", "far"),
                &[(Calls, "kern::shr"), (Drops, "<plain::P as Drop>::drop")],
            ),
            resting_on(
                function("plain", 10, "src/lib.rs:28:1", "plain"),
                &[(Calls, "plain::add")],
            ),
            resting_on(
                function("foreign", 11, "src/lib.rs:31:1", "foreign"),
                &[(Calls, "c_abs")],
            ),
        ];
        let checked: Vec<String> = functions
            .iter()
            .map(|function| function.path.clone())
            .filter(|path| path != "taken")
            .collect();
        let flux = FluxUnit {
            checked: Some(checked),
            nodes: functions
                .iter()
                .map(|function| FluxNode {
                    uid: 0,
                    path: function.path.clone(),
                    at: function.at.clone(),
                    deps: Vec::new(),
                })
                .collect(),
            signatures: functions
                .iter()
                .map(|function| (function.key.clone(), PLAIN.to_owned()))
                .collect(),
            errors: Vec::new(),
            ignore_default: false,
        };
        let others: Others = [
            ("kern::bounded", Elsewhere::Entry),
            ("kern::shr", Elsewhere::NoEntry(WITHHELD.to_owned())),
            ("<plain::P as Drop>::drop", Elsewhere::NotFlux),
            ("plain::add", Elsewhere::NotFlux),
        ]
        .into_iter()
        .map(|(path, is)| (hash(path), is))
        .collect();
        let unit = unit(functions);
        let proven = prove(&unit, &[(64, flux)], &header(), &others).unwrap();
        assert_eq!(
            proven.summary("wrote it"),
            "fx (lib): 2 verified (0 under their `requires`), 1 trusted, 0 failed, 8 not \
             recorded; wrote it\n  \
             verified: fine, plain\n  \
             trusted: taken\n  \
             not recorded: shr\n    \
             the shift `x >> n` (src/lib.rs:2:5) panics if its amount is not in 0..=63, which \
             Flux does not check and warrant-lint can't rule out; bound the amount in the shift \
             itself, as `n & 63` does\n  \
             not recorded: apply\n    \
             `f(x)` (src/lib.rs:5:5) calls through a function pointer, and Flux does not check \
             that the function it calls can't panic\n  \
             not recorded: holds\n    \
             it may drop a `guard::Guard` (src/lib.rs:7:10), whose destructor is none the \
             workspace defines, and Flux does not check that it can't panic\n  \
             not recorded: calls\n    \
             it calls `shr`, whose proof is not recorded, and its proof rests on that one's\n  \
             not recorded: above\n    \
             it calls `calls`, whose proof is not recorded, and its proof rests on that one's\n  \
             not recorded: drops\n    \
             it may drop a value whose destructor is `holds`, whose proof is not recorded, and \
             its proof rests on that one's\n  \
             not recorded: far\n    \
             it may drop a value whose destructor is `<plain::P as Drop>::drop`, which Flux \
             did not check, and its proof rests on that one's\n    \
             it calls `kern::shr`, whose proof is not recorded, and its proof rests on that \
             one's\n  \
             not recorded: foreign\n    \
             it calls `c_abs`, which is no function of this unit warrant-lint knows, and its \
             proof rests on that one's\n"
        );
        // What a unit that depends on this one finds.
        let found = proven.elsewhere(&unit);
        assert_eq!(found[&hash("fine")], Elsewhere::Entry);
        assert_eq!(found[&hash("taken")], Elsewhere::Entry);
        assert_eq!(
            found[&hash("shr")],
            Elsewhere::NoEntry("whose proof is not recorded".to_owned())
        );
    }

    /// The functions of units no run judges (#118): by their committed
    /// proofs file, or, in a crate Flux does not check, by whether a
    /// destructor hides in what they run.
    #[test]
    fn functions_of_other_units() {
        use RestKind::{Calls, Drops};
        let kern = unit(vec![
            function("a", 1, "", "a"),
            function("moved", 2, "", "moved"),
            function("none", 3, "", "none"),
        ]);
        let file = ProofsFile::parse(
            "# warrant proofs v2: crate `fx` (lib). Written by cargo warrant prove; do not edit.\n\
             # verifier: flux 94a22733fc198adc88b5f84855c2846dea4874d6\n\
             # settings: no-panic\n\
             # pointer widths: 64\n\
             a = verified  # fp 0000000000000001\n\
             moved = verified  # fp 0000000000000009\n",
        )
        .unwrap();
        let no_entry =
            Elsewhere::NoEntry("which has no fresh entry in `warrant/fx.lib.proofs`".to_owned());
        let found = committed(&kern, "warrant/fx.lib.proofs", Some(&file));
        assert_eq!(found[&hash("a")], Elsewhere::Entry);
        assert_eq!(found[&hash("moved")], no_entry);
        assert_eq!(found[&hash("none")], no_entry);
        let none = committed(&kern, "warrant/fx.lib.proofs", None);
        assert!(none.values().all(|is| *is == no_entry));

        let others: Others = [
            (hash("kern::proven"), Elsewhere::Entry),
            (hash("kern::shr"), no_entry.clone()),
        ]
        .into();
        let plain = unit(vec![
            resting_on(
                function("sees", 1, "", "sees"),
                &[(Calls, "drop"), (Calls, "kern::proven")],
            ),
            function("drop", 2, "", "drop"),
            resting_on(function("hides", 3, "", "hides"), &[(Drops, "drop")]),
            resting_on(function("above", 4, "", "above"), &[(Calls, "hides")]),
            resting_on(
                function("proven_drop", 5, "", "proven_drop"),
                &[(Drops, "kern::proven")],
            ),
            resting_on(
                function("calls_shr", 6, "", "calls_shr"),
                &[(Calls, "kern::shr")],
            ),
            gapped(
                function("holds", 7, "", "holds"),
                &[(
                    "src/lib.rs:1:1",
                    GapKind::Drop {
                        name: "dyn T".to_owned(),
                    },
                )],
            ),
        ]);
        let found = not_flux(&plain, &others);
        let hidden: Vec<&str> = plain
            .functions
            .iter()
            .filter(|function| found[&function.hash] != Elsewhere::NotFlux)
            .map(|function| function.path.as_str())
            .collect();
        assert_eq!(hidden, ["hides", "above", "calls_shr", "holds"]);

        // For `check`: a committed entry whose callee elsewhere lost its.
        let app = unit(vec![resting_on(
            function("f", 1, "", "f"),
            &[
                (Calls, "kern::proven"),
                (Calls, "kern::shr"),
                (Calls, "gone::x"),
            ],
        )]);
        assert_eq!(
            rests_unproven(&app, "f", &others),
            [
                "it calls `kern::shr`, which has no fresh entry in `warrant/fx.lib.proofs`, and its \
              proof rests on that one's"
            ]
        );
    }

    #[test]
    fn verdicts_that_hold_at_every_width() {
        let unit = unit(vec![
            function("both", 1, "src/lib.rs:1:1", "both"),
            function("wide", 2, "src/lib.rs:2:1", "wide"),
            function("narrow", 3, "src/lib.rs:3:1", "narrow"),
            function("bad", 4, "src/lib.rs:4:1", "bad"),
        ]);
        let run = |signatures: &[(&str, &str)], errors: Vec<FluxError>| FluxUnit {
            checked: Some(
                ["both", "wide", "narrow", "bad"]
                    .map(str::to_owned)
                    .to_vec(),
            ),
            nodes: graph(&[
                ("both", "src/lib.rs:1:1", &[]),
                ("wide", "src/lib.rs:2:1", &[]),
                ("narrow", "src/lib.rs:3:1", &[]),
                ("bad", "src/lib.rs:4:1", &[]),
            ]),
            signatures: signatures
                .iter()
                .map(|(key, dump)| ((*key).to_owned(), (*dump).to_owned()))
                .collect(),
            errors,
            ignore_default: false,
        };
        let at32 = run(
            &[
                ("both", PLAIN),
                ("wide", PLAIN),
                ("narrow", REFINED),
                ("bad", PLAIN),
            ],
            vec![
                error(Some("wide"), "arithmetic operation may overflow"),
                error(Some("bad"), "assertion might fail"),
            ],
        );
        let at64 = run(
            &[
                ("both", PLAIN),
                ("wide", PLAIN),
                ("narrow", PLAIN),
                ("bad", PLAIN),
            ],
            vec![
                error(Some("bad"), "assertion might fail"),
                error(Some("bad"), "a precondition cannot be proved"),
            ],
        );
        let proven = prove(&unit, &[(32, at32), (64, at64)], &header(), &Others::new()).unwrap();
        assert_eq!(proven.file.header.pointer_widths, [32, 64]);
        assert_eq!(
            proven.summary("wrote it"),
            "fx (lib): 2 verified (1 under their `requires`), 0 trusted, 2 failed; wrote it\n  \
             verified: both\n  \
             verified, requires: narrow\n  \
             failed for 32-bit targets: wide\n    \
             arithmetic operation may overflow (src/lib.rs:9:5)\n  \
             failed: bad\n    \
             assertion might fail (src/lib.rs:9:5)\n    \
             (64-bit) a precondition cannot be proved (src/lib.rs:9:5)\n"
        );
        assert!(
            proven
                .text()
                .unwrap()
                .contains("# pointer widths: 32, 64\n")
        );
    }

    #[test]
    fn lint_units_join_fn_fp_and_site_records() {
        let h = DefHash;
        let facts = Facts {
            crate_name: "fx".to_owned(),
            kind: "lib".to_owned(),
            functions: vec![
                Function {
                    hash: h(1),
                    path: "mul24".to_owned(),
                    line: None,
                },
                Function {
                    hash: h(2),
                    path: "no_site".to_owned(),
                    line: None,
                },
            ],
            fingerprints: vec![(h(1), Digest(9)), (h(2), Digest(8))],
            sites: vec![Site {
                function: h(1),
                at: at("src/lib.rs:11:1"),
                key: "mul24".to_owned(),
                body: Extent::parse("src/lib.rs:11:39-13:2"),
            }],
            flux: vec![
                FluxRecord {
                    function: h(1),
                    attribute: Attribute {
                        depth: 1,
                        scope: "crate".to_owned(),
                        text: "opts(check_overflow = \"none\")".to_owned(),
                    },
                },
                FluxRecord {
                    function: h(1),
                    attribute: Attribute {
                        depth: 0,
                        scope: "fn".to_owned(),
                        text: "trusted".to_owned(),
                    },
                },
            ],
            gaps: vec![(
                h(1),
                Gap {
                    at: None,
                    kind: shift(64, "a >> n"),
                },
            )],
            rests: vec![Rest {
                from: h(1),
                to: h(2),
                how: RestKind::Calls,
                path: "no_site".to_owned(),
            }],
            ..Facts::default()
        };
        let mut mul24 = marked(
            function("mul24", 9, "src/lib.rs:11:1", "mul24"),
            &[
                (0, "fn", "trusted"),
                (1, "crate", "opts(check_overflow = \"none\")"),
            ],
        );
        mul24.body = Extent::parse("src/lib.rs:11:39-13:2");
        mul24.hash = h(1);
        mul24.gaps = vec![facts.gaps[0].1.clone()];
        mul24.rests = facts.rests.clone();
        assert_eq!(LintUnit::of(&facts).functions, [mul24]);
    }

    #[test]
    fn differences_between_files() {
        let file = |entries: &str| {
            format!(
                "# warrant proofs v2: crate `fx` (lib). Written by cargo warrant prove; do not \
                 edit.\n# verifier: flux 94a22733fc198adc88b5f84855c2846dea4874d6\n# settings: \
                 no-panic\n# pointer widths: 64\n{entries}"
            )
        };
        let old = file("a = verified  # fp 0000000000000001\nb = trusted  # fp 0000000000000002\n");
        let new = file(
            "a = verified, requires  # fp 0000000000000001\nc = verified  # fp \
             0000000000000003\n",
        );
        assert_eq!(differences(Some(&old), Some(&old)), Vec::<String>::new());
        assert_eq!(
            differences(Some(&old), Some(&new)),
            [
                "- a = verified  # fp 0000000000000001",
                "+ a = verified, requires  # fp 0000000000000001",
                "- b = trusted  # fp 0000000000000002",
                "+ c = verified  # fp 0000000000000003",
            ]
        );
        assert_eq!(differences(None, Some(&new)), ["+ (the file is missing)"]);
        assert_eq!(
            differences(Some(&old), None),
            ["- (the file would have no entries, so be removed)"]
        );
        let moved = old.replace("94a22733fc", "0000000000");
        assert_eq!(
            differences(Some(&old), Some(&moved)),
            [
                "- verifier: flux 94a22733fc198adc88b5f84855c2846dea4874d6",
                "+ verifier: flux 0000000000198adc88b5f84855c2846dea4874d6",
            ]
        );
    }
}
