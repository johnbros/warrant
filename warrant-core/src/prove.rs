//! What `cargo warrant prove` makes of a Flux run (M3c-3, provisional;
//! `docs/DESIGN.md`, *Proven by a verifier*): for each function of one
//! unit, whether Flux verified it (and whether only under its signature's
//! precondition), took it on trust, or failed it, and from that the unit's
//! proofs file ([`crate::proofs`]).
//!
//! Flux gives no stable per-item verdict, so this reads what it does give,
//! all of it unstable, and errs towards writing no entry:
//!
//! - the functions whose bodies it checked: its `-Ftimings` file
//!   ([`FluxUnit::checked`]), which lists a function whether or not the
//!   check succeeded, and never a trusted or ignored one;
//! - its errors, from cargo's JSON messages ([`FluxError`]), each pinned to
//!   the item it is about by the note Flux adds to it (``to rerun: `cargo
//!   flux check -p fx --only-check='def:mul24'` ``);
//! - its call graph (`-Fdump-dep-graph`, [`FluxUnit::nodes`]): each local
//!   function's path, as rustc's `def_path_str` prints it, and where its
//!   definition starts;
//! - its signatures (`-Fdump-rty`, [`FluxUnit::signatures`]), a debug dump
//!   per item, named by the item's definition path: whether a signature
//!   refines an argument is read from it ([`signature_requires`]).
//!
//! Flux's paths are not the claims snapshot's (`Pair::<T>::first` is
//! `Pair::first` there), so a function of the lint's facts
//! ([`LintUnit`], from `fn`, `fp` and `site` records) is joined to Flux's
//! by where its definition starts, the same `def_span` on both sides,
//! cross-checked by the last segment of the two paths; a function the call
//! graph has no node for (a trait's provided method) is joined by its path
//! with generic arguments left out, when exactly one function on each side
//! has it. One joined neither way gets no entry.
//!
//! A function gets an entry when Flux checked it and reported no error for
//! it (`verified`, or `verified, requires` when its signature refines an
//! argument or has a `requires` clause, or when its signature can't be
//! read), or when Flux knows it and did not check it but has a signature
//! for it (`trusted`). An error Flux pinned to no item fails the whole
//! unit: no proofs file is written for it ([`ProveError`]).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use crate::facts::{Facts, Location};
use crate::fingerprint::Digest;
use crate::proofs::{ProofEntry, ProofsFile, ProofsHeader, Verdict};

/// A function of one unit, as the lint's facts give it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LintFunction {
    /// Its path, as the claims snapshot prints it.
    pub path: String,
    /// Its fingerprint, as the lint computed it.
    pub fingerprint: Digest,
    /// Where its definition starts.
    pub at: Option<Location>,
    /// Its definition path in the form rustc gives file names
    /// (`{impl#0}-half`).
    pub key: String,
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
    /// sites (`site`): all of them, when the lint was given a verifier.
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
        let mut functions: Vec<LintFunction> = facts
            .fingerprints
            .iter()
            .filter_map(|(hash, digest)| {
                let site = sites.get(hash)?;
                Some(LintFunction {
                    path: (*paths.get(hash)?).to_owned(),
                    fingerprint: *digest,
                    at: site.at.clone(),
                    key: site.key.clone(),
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
    /// Its path, as rustc's `def_path_str` prints it.
    pub path: String,
    /// Where its definition starts, relative to the workspace root.
    pub at: Option<Location>,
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

/// What Flux left for one unit.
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
    /// Flux's errors for it, each once, in order.
    pub errors: Vec<FluxError>,
}

/// What Flux's run says of one unit's functions.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Proven {
    /// The proofs file: header and an entry for each function verified or
    /// trusted. With no entries, the unit has no proofs file.
    pub file: ProofsFile,
    /// The functions Flux failed, by path.
    pub failed: Vec<Failed>,
    /// Functions Flux knows but neither checked nor has a signature for
    /// (ignored, or not reached), and functions joined to nothing of
    /// Flux's, by path: no entry.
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
        let mut text = format!(
            "{} ({}): {} verified ({} under their `requires`), {} trusted, {} failed{}; {wrote}\n",
            self.file.crate_name,
            self.file.kind,
            verified.len() + requires.len(),
            requires.len(),
            trusted.len(),
            self.failed.len(),
            if self.unchecked.is_empty() {
                String::new()
            } else {
                format!(", {} not checked", self.unchecked.len())
            },
        );
        let list = |text: &mut String, label: &str, paths: &[&str]| {
            if !paths.is_empty() {
                text.push_str(&format!("  {label}: {}\n", paths.join(", ")));
            }
        };
        list(&mut text, "verified", &verified);
        list(&mut text, "verified, requires", &requires);
        list(&mut text, "trusted", &trusted);
        for failed in &self.failed {
            text.push_str(&format!("  failed: {}\n", failed.path));
            for error in &failed.errors {
                text.push_str(&format!("    {error}\n"));
            }
        }
        let unchecked: Vec<&str> = self.unchecked.iter().map(String::as_str).collect();
        list(&mut text, "not checked by Flux", &unchecked);
        for note in &self.notes {
            text.push_str(&format!("  note: {note}\n"));
        }
        text
    }
}

/// What Flux's run `flux` says of the functions of `unit`, with the proofs
/// file's `header`. A pure function of its inputs; see the module's docs
/// for the rules.
pub fn prove(
    unit: &LintUnit,
    flux: &FluxUnit,
    header: &ProofsHeader,
) -> Result<Proven, ProveError> {
    let mut errors = flux.errors.clone();
    errors.sort();
    errors.dedup();
    let Some(checked) = &flux.checked else {
        return Err(ProveError::Unfinished(errors));
    };
    let unattributed: Vec<FluxError> = errors
        .iter()
        .filter(|error| error.item.is_none())
        .cloned()
        .collect();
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

    let mut entries = Vec::new();
    let mut failed = Vec::new();
    let mut unchecked = Vec::new();
    let mut joined: BTreeSet<&str> = BTreeSet::new();
    for function in &unit.functions {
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
            unchecked.push(function.path.clone());
            continue;
        };
        joined.insert(flux_path);
        let mine: Vec<FluxError> = errors
            .iter()
            .filter(|error| error.item.as_deref() == Some(flux_path))
            .cloned()
            .collect();
        let verdict = if !mine.is_empty() {
            failed.push(Failed {
                path: function.path.clone(),
                errors: mine,
            });
            continue;
        } else if checked.contains(flux_path) {
            match flux
                .signatures
                .get(&function.key)
                .map(|rty| signature_requires(rty))
            {
                Some(Some(false)) => Verdict::Verified,
                Some(Some(true)) => Verdict::Requires,
                Some(None) => {
                    notes.push(format!(
                        "Flux's signature of `{}` could not be read, so its proof is taken to \
                         hold only under a `requires`",
                        function.path
                    ));
                    Verdict::Requires
                }
                None => {
                    notes.push(format!(
                        "Flux dumped no signature of `{}`, so its proof is taken to hold only \
                         under a `requires`",
                        function.path
                    ));
                    Verdict::Requires
                }
            }
        } else if known.contains(flux_path) && flux.signatures.contains_key(&function.key) {
            Verdict::Trusted
        } else {
            unchecked.push(function.path.clone());
            continue;
        };
        entries.push(ProofEntry {
            path: function.path.clone(),
            verdict,
            fingerprint: function.fingerprint,
        });
    }
    let strays: BTreeSet<&str> = errors
        .iter()
        .filter_map(|error| error.item.as_deref())
        .filter(|item| !joined.contains(item))
        .collect();
    for item in strays {
        notes.push(format!(
            "Flux reported errors for `{item}`, which is no function of this unit warrant-lint \
             knows; they fail none of its entries"
        ));
    }
    entries.sort();
    entries.dedup_by(|a, b| a.path == b.path);
    unchecked.sort();
    unchecked.dedup();
    notes.sort();
    notes.dedup();
    Ok(Proven {
        file: ProofsFile {
            crate_name: unit.crate_name.clone(),
            kind: unit.kind.clone(),
            header: header.clone(),
            entries,
        },
        failed,
        unchecked,
        notes,
    })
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
                    format!("pointer width: {}", file.header.pointer_width),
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
    use crate::facts::{DefHash, Function, Site};
    use crate::proofs::Verifier;

    fn header() -> ProofsHeader {
        ProofsHeader {
            verifier: Verifier::Flux,
            commit: "94a22733fc198adc88b5f84855c2846dea4874d6".to_owned(),
            settings: vec![
                "check-overflow=strict".to_owned(),
                "no-panic".to_owned(),
                "std-extern-specs".to_owned(),
            ],
            pointer_width: 64,
        }
    }

    fn at(text: &str) -> Option<Location> {
        Some(Location::parse(text).unwrap())
    }

    fn function(path: &str, fp: u64, place: &str, key: &str) -> LintFunction {
        LintFunction {
            path: path.to_owned(),
            fingerprint: Digest(fp),
            at: if place.is_empty() { None } else { at(place) },
            key: key.to_owned(),
        }
    }

    fn node(path: &str, place: &str) -> FluxNode {
        FluxNode {
            path: path.to_owned(),
            at: at(place),
        }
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
            function("isqrt", 4, "src/lib.rs:40:1", "isqrt"),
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
        };
        let proven = prove(&unit, &flux, &header()).unwrap();
        assert_eq!(
            proven.text().unwrap(),
            "# warrant proofs v1: crate `fx` (lib). Written by cargo warrant prove; do not edit.\n\
             # verifier: flux 94a22733fc198adc88b5f84855c2846dea4874d6\n\
             # settings: check-overflow=strict, no-panic, std-extern-specs\n\
             # pointer width: 64\n\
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
        };
        let proven = prove(&unit, &flux, &header()).unwrap();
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
        let proven = prove(&unit2, &flux, &header()).unwrap();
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
        let error_text = prove(&unit, &unfinished, &header())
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
            prove(&unit, &unattributed, &header()),
            Err(ProveError::Unattributed(vec![error(
                None,
                "invalid refinement annotation"
            )]))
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
            }],
            ..Facts::default()
        };
        assert_eq!(
            LintUnit::of(&facts).functions,
            [function("mul24", 9, "src/lib.rs:11:1", "mul24")]
        );
    }

    #[test]
    fn differences_between_files() {
        let file = |entries: &str| {
            format!(
                "# warrant proofs v1: crate `fx` (lib). Written by cargo warrant prove; do not \
                 edit.\n# verifier: flux 94a22733fc198adc88b5f84855c2846dea4874d6\n# settings: \
                 no-panic\n# pointer width: 64\n{entries}"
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
