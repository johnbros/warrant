//! What `cargo warrant check` reports (Milestone 2, M2c, #50,
//! provisional), from every unit's [`Facts`]: the cross-crate join that
//! closes #34's soundness hole ([`vouched_beyond`]), and the freshness of the
//! committed claims snapshot ([`freshness`]), and the freshness of the
//! committed proofs files ([`stale_proofs`], M3c). All are pure functions of
//! the facts and the files, and their output is sorted, so it is
//! deterministic.
//!
//! **The join.** Only markers cross crates, so a function with claims that
//! reaches an impl method with no `#[warrant]` in another workspace crate
//! takes the table's entry for the impl's trait method as given, and that
//! crate's own check of the impl's body, which found that it does more, is
//! never seen. Each crate's facts record both halves: `exceeds`, an impl its
//! check found does more than the entry, and `vouched`, a place a function
//! with claims took an entry's word for an impl. A match is what the lint
//! would have reported had the impl been in the caller's crate, and is an
//! error.
//!
//! An impl that keeps to its entry only because it takes the entry's word
//! for another impl (a wrapper whose `next` calls another crate's `next`)
//! is recorded by its own crate's quiet check as `vouched` too, with
//! [`Held::Quiet`]; the join follows those to a fixed point, so the wrapper
//! counts as doing what what it calls does, and the error shows the chain.
//!
//! A place is reported only where the impl does more than the check
//! assumed and than the caller's claims allow: a caller the lint already
//! reported for the claims it assumed is not reported again.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use crate::facts::{DefHash, Exceeds, Facts, Held, Location, Vouched};
use crate::fingerprint::Kind;
use crate::proofs::{Expected, PROOFS_EXTENSION, ProofsFile};
use crate::prove::{LintUnit, Others, rests_unproven};
use crate::{Claims, Effect, Excess, Property};

/// One error `check` reports, rendered like the lint's diagnostics, with no
/// source snippet: `error: <message>`, then `  --> <file>:<line>:<column>`
/// where it has a place, then `  = note: ...` and `  = help: ...` lines.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Diagnostic {
    /// What is wrong, after `error: `.
    pub message: String,
    /// Where, relative to the workspace root (#73), if it is about a place
    /// in the source.
    pub at: Option<Location>,
    /// Each `  = note: ` line.
    pub notes: Vec<String>,
    /// Each `  = help: ` line.
    pub helps: Vec<String>,
}

impl fmt::Display for Diagnostic {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(f, "error: {}", self.message)?;
        if let Some(at) = &self.at {
            writeln!(f, "  --> {at}")?;
        }
        for note in &self.notes {
            writeln!(f, "  = note: {note}")?;
        }
        for help in &self.helps {
            writeln!(f, "  = help: {help}")?;
        }
        Ok(())
    }
}

/// A function as the facts name it.
struct Node<'a> {
    crate_name: &'a str,
    path: &'a str,
}

/// What calls to an impl method that does more than its entry are checked
/// against once every crate's findings are joined, and why.
#[derive(Clone)]
struct Effective<'a> {
    /// The claims, or `None` for unknown.
    treated: Option<Claims>,
    /// What its own crate's check found, if it found it does more.
    own: Option<&'a Exceeds>,
    /// The last place in its body that made it worse once joined: its
    /// crate's check took an entry's word for another impl, which does
    /// more.
    cause: Option<&'a Vouched>,
}

/// The places where a function with claims took a table entry's word for
/// an impl method with no `#[warrant]` that, by its own crate's check (or,
/// through the impls it relies on, other crates'), does more than the
/// caller's claims allow. Sorted by the caller's unit, the caller, the
/// place in its body and what it does there; one diagnostic per place,
/// pointing at it where the facts say where it is (#73).
pub fn vouched_beyond(units: &[Facts]) -> Vec<Diagnostic> {
    let mut nodes: BTreeMap<DefHash, Node<'_>> = BTreeMap::new();
    let mut effective: BTreeMap<DefHash, Effective<'_>> = BTreeMap::new();
    for unit in units {
        for function in &unit.functions {
            nodes.entry(function.hash).or_insert_with(|| Node {
                crate_name: &unit.crate_name,
                path: &function.path,
            });
        }
        for exceeds in &unit.exceeds {
            effective
                .entry(exceeds.impl_fn)
                .or_insert_with(|| Effective {
                    treated: exceeds.treated.clone(),
                    own: Some(exceeds),
                    cause: None,
                });
        }
    }

    // Impls checked quietly that took an entry's word for an impl that does
    // more do more themselves, until nothing changes. Each step only makes
    // claims weaker, so this ends.
    let mut quiet: Vec<&Vouched> = units
        .iter()
        .flat_map(|unit| &unit.vouched)
        .filter(|vouched| matches!(vouched.held, Held::Quiet(_)))
        .collect();
    quiet.sort_by(|a, b| (a.caller, a.impl_fn, &a.via).cmp(&(b.caller, b.impl_fn, &b.via)));
    quiet.dedup();
    loop {
        let mut changed = false;
        for &vouched in &quiet {
            if vouched.caller == vouched.impl_fn {
                continue;
            }
            let Some(reached) = effective.get(&vouched.impl_fn) else {
                continue;
            };
            let current = effective
                .get(&vouched.caller)
                .map_or_else(|| Some(vouched.claims.clone()), |e| e.treated.clone());
            let worse = weaken(current.clone(), reached.treated.as_ref(), &vouched.claims);
            if worse != current {
                let own = effective.get(&vouched.caller).and_then(|e| e.own);
                effective.insert(
                    vouched.caller,
                    Effective {
                        treated: worse,
                        own,
                        cause: Some(vouched),
                    },
                );
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }

    type Key = (String, String, Option<Location>, String);
    let mut found: Vec<(Key, Diagnostic)> = Vec::new();
    for unit in units {
        let heading = format!("{} ({})", unit.crate_name, unit.kind);
        for vouched in &unit.vouched {
            if matches!(vouched.held, Held::Quiet(_)) {
                continue;
            }
            let Some(reached) = effective.get(&vouched.impl_fn) else {
                continue;
            };
            // The lint already reports what goes beyond the claims it used.
            if !vouched.used.excess_in_body_of(&vouched.claims).is_empty() {
                continue;
            }
            let excess = match &reached.treated {
                Some(claims) => {
                    let excess = claims.excess_in_body_of(&vouched.claims);
                    if excess.is_empty() {
                        continue;
                    }
                    Some(excess)
                }
                None => None,
            };
            let caller = nodes
                .get(&vouched.caller)
                .map_or("(a function in no unit)", |node| node.path);
            let diagnostic = report(&nodes, &effective, &heading, caller, vouched, excess);
            let key = (
                heading.clone(),
                caller.to_owned(),
                vouched.at.clone(),
                vouched.via.clone(),
            );
            found.push((key, diagnostic));
        }
    }
    found.sort();
    found.dedup();
    found
        .into_iter()
        .map(|(_, diagnostic)| diagnostic)
        .collect()
}

/// The claims an impl checked quietly against `bound` (its entry's,
/// without assertions) is left with, `current` so far, once it is known
/// that something its body took the entry's word for has `reached`:
/// unknown if that has an effect `bound` does not allow, or is unknown;
/// otherwise `current` less the properties `reached` does not keep.
fn weaken(current: Option<Claims>, reached: Option<&Claims>, bound: &Claims) -> Option<Claims> {
    let mut current = current?;
    let excess = reached?.excess_in_body_of(bound);
    if !excess.effects.is_empty() {
        return None;
    }
    if excess.nondeterministic {
        current.properties.remove(&Property::Deterministic);
    }
    if !excess.retry_hazards.is_empty() {
        current.properties.remove(&Property::Idempotent);
    }
    Some(current)
}

/// The diagnostic for one place: `excess` is what the impl's joined claims
/// allow beyond the caller's, `None` if they are unknown.
fn report(
    nodes: &BTreeMap<DefHash, Node<'_>>,
    effective: &BTreeMap<DefHash, Effective<'_>>,
    heading: &str,
    caller: &str,
    vouched: &Vouched,
    excess: Option<Excess>,
) -> Diagnostic {
    let via = &vouched.via;
    let claims = &vouched.claims;
    let message = match &excess {
        None => {
            let checked = claims.checked_properties();
            if checked.is_empty() {
                format!(
                    "`{caller}` {via}, whose claims are unknown, so the claim `{claims}` {} is \
                     not fully checked",
                    claim_owner(&vouched.held, caller)
                )
            } else {
                let names: Vec<String> = checked.iter().map(|p| format!("`{p}`")).collect();
                format!(
                    "`{caller}` {} but {via}, whose claims are unknown",
                    caller_is(&vouched.held, &names.join(" and "))
                )
            }
        }
        Some(excess) if !excess.effects.is_empty() => format!(
            "`{caller}` {via}, which has {} that {}",
            list_effects(&excess.effects),
            caller_lacks(&vouched.held, caller)
        ),
        Some(excess) => {
            let property = if excess.nondeterministic {
                Property::Deterministic
            } else {
                Property::Idempotent
            };
            format!(
                "`{caller}` {} but {via}, which is not",
                caller_is(&vouched.held, &format!("`{property}`"))
            )
        }
    };

    let mut notes = Vec::new();
    let mut root: Option<&Node<'_>> = None;
    let mut seen: BTreeSet<DefHash> = BTreeSet::new();
    let mut at = vouched.impl_fn;
    while seen.insert(at) {
        let Some(step) = effective.get(&at) else {
            break;
        };
        let node = nodes.get(&at);
        let (crate_name, path) = node.map_or(("(no unit)", "(a function in no unit)"), |node| {
            (node.crate_name, node.path)
        });
        root = node.or(root);
        if let Some(cause) = step.cause {
            let trait_fn = match &cause.held {
                Held::Quiet(trait_fn) => trait_fn.as_str(),
                _ => "its trait method",
            };
            notes.push(format!(
                "in `{crate_name}`, `{path}` has no `#[warrant]` claim, and was checked against the \
                 claims the table gives `{trait_fn}`, `{}`, taking the table's word for what it \
                 calls: it {}",
                cause.claims, cause.via
            ));
            at = cause.impl_fn;
            continue;
        }
        let Some(own) = step.own else {
            break;
        };
        // In the lint's words for the impl's own warning (#54, #56).
        let more = match &own.may {
            Some(calls) => format!("calls {calls}, whose claims are unknown, so it may do more"),
            None => "does more".to_owned(),
        };
        notes.push(format!(
            "in `{crate_name}`, `{path}` has no `#[warrant]` claim, and {more} than the claims \
             the table gives `{}`, `{}`",
            own.trait_fn, own.entry
        ));
        const SHOWN: usize = 3;
        for does in own.does.iter().take(SHOWN) {
            notes.push(format!("it {does}"));
        }
        if own.does.len() > SHOWN {
            notes.push(format!(
                "and {} more calls {}",
                own.does.len() - SHOWN,
                if own.may.is_some() {
                    "whose claims are unknown"
                } else {
                    "that do not keep to them"
                }
            ));
        }
        notes.push(own.entry_note.clone());
        break;
    }
    let treated = match effective.get(&vouched.impl_fn).map(|e| &e.treated) {
        Some(Some(claims)) => format!("are checked as if it claimed `{claims}`"),
        _ => "are told its claims are unknown".to_owned(),
    };
    notes.push(format!(
        "only markers cross crates, so the check of `{heading}` took the table's claims for it, \
         `{}`; joined with what each crate's check found, calls to it {treated}",
        vouched.used
    ));
    let mut helps = Vec::new();
    if let Some(root) = root {
        helps.push(format!(
            "declare what `{}` does with `#[warrant(...)]` in `{}`; code that calls it is then \
             checked against that",
            root.path, root.crate_name
        ));
    }
    Diagnostic {
        message,
        at: vouched.at.clone(),
        notes,
        helps,
    }
}

/// "is declared `pure`", as the lint says it of a caller held the way
/// `held` says.
fn caller_is(held: &Held, properties: &str) -> String {
    match held {
        Held::Declared | Held::Quiet(_) => format!("is declared {properties}"),
        Held::Default => format!("is held to {properties} by default"),
        Held::Trait(trait_fn) => format!("implements `{trait_fn}`, which is {properties},"),
    }
}

/// Whose claim is not fully checked, completing "the claim `effects(fs)`
/// ...".
fn claim_owner(held: &Held, caller: &str) -> String {
    match held {
        Held::Declared | Held::Quiet(_) => format!("on `{caller}`"),
        Held::Default => "it has by default".to_owned(),
        Held::Trait(trait_fn) => format!("it inherits from `{trait_fn}`"),
    }
}

/// Who does not allow an effect, completing "has effect `fs` that ...".
fn caller_lacks(held: &Held, caller: &str) -> String {
    match held {
        Held::Default => format!("the default claim on `{caller}` does not include"),
        Held::Trait(trait_fn) => {
            format!("`{trait_fn}`, the trait method it implements, does not declare")
        }
        Held::Declared | Held::Quiet(_) => format!("`{caller}` does not declare"),
    }
}

/// "effect `fs`", "effects `fs`, `network`".
fn list_effects(effects: &[Effect]) -> String {
    let names: Vec<String> = effects.iter().map(|e| format!("`{e}`")).collect();
    let noun = if effects.len() == 1 {
        "effect"
    } else {
        "effects"
    };
    format!("{noun} {}", names.join(", "))
}

/// The committed claims snapshot against what the lint computed for each
/// unit of this run: a file that differs (edited by hand, or not committed
/// after a change), one that is missing, one there for a unit that claims
/// nothing, and an orphan, a file no unit produced (a crate or binary
/// removed or renamed). `dir` is the snapshot directory, relative to the
/// workspace root; `before` its files, `(name, text)`, as they were before
/// the run, which is what is compared, and `after` as the run left them,
/// for the help (the lint rewrites a unit's file when cargo checks it
/// again). Files of targets the run did not check (`unchecked`, as file
/// names) are neither compared nor orphans. Sorted by file name.
pub fn freshness(
    units: &[Facts],
    dir: &str,
    before: &[(String, String)],
    after: &[(String, String)],
    unchecked: &[String],
) -> Vec<Diagnostic> {
    // A unit's snapshot, by file: a proc-macro crate is two units with the
    // same file and the same text.
    let mut expected: BTreeMap<String, (String, Option<&str>)> = BTreeMap::new();
    for unit in units {
        expected.entry(unit.snapshot_file()).or_insert_with(|| {
            (
                format!("{} ({})", unit.crate_name, unit.kind),
                unit.snapshot.as_deref(),
            )
        });
    }
    let text_in = |files: &[(String, String)], name: &str| {
        files
            .iter()
            .find(|(file, _)| file == name)
            .map(|(_, text)| text.clone())
    };
    let mut names: BTreeSet<&str> = expected.keys().map(String::as_str).collect();
    names.extend(before.iter().map(|(name, _)| name.as_str()));
    let mut found = Vec::new();
    for name in names {
        let path = format!("{dir}/{name}");
        let was = text_in(before, name);
        let now = text_in(after, name);
        let Some((heading, computed)) = expected.get(name) else {
            if unchecked.iter().any(|file| file == name) {
                continue;
            }
            found.push(Diagnostic {
                message: format!("`{path}` belongs to no crate checked in this run"),
                at: None,
                notes: vec![
                    "a crate or binary removed from the workspace, or renamed, leaves its file \
                     behind; warrant-lint never removes it"
                        .to_owned(),
                ],
                helps: vec![format!("delete `{path}`, and commit that")],
            });
            continue;
        };
        let computed = computed.map(str::to_owned);
        if was == computed {
            continue;
        }
        let rewritten = now == computed;
        let (message, notes) = match (&was, &computed) {
            (None, _) => (
                format!(
                    "`{path}` is missing: warrant-lint computed a claims snapshot for `{heading}`"
                ),
                Vec::new(),
            ),
            (Some(_), None) => (
                format!(
                    "`{path}` should not exist: `{heading}` claims nothing, so warrant-lint writes \
                     no claims snapshot for it"
                ),
                Vec::new(),
            ),
            (Some(was), Some(computed)) => (
                format!("`{path}` is not what warrant-lint computed for `{heading}`"),
                vec![first_difference(was, computed)],
            ),
        };
        let help = match (rewritten, &computed) {
            (true, Some(_)) => format!(
                "warrant-lint wrote it again in this run: review the change, and commit `{path}`"
            ),
            (true, None) => {
                format!("warrant-lint removed it in this run: commit the removal of `{path}`")
            }
            (false, computed) => format!(
                "warrant-lint {} it when cargo checks `{heading}` again, which it did not in \
                 this run; restore the committed file, or change a source file of the crate and \
                 run again",
                if computed.is_some() {
                    "writes"
                } else {
                    "removes"
                }
            ),
        };
        found.push(Diagnostic {
            message,
            at: None,
            notes,
            helps: vec![help],
        });
    }
    found
}

/// The committed proofs files (M3c) against the fingerprints the lint
/// computed for each unit of this run: an entry whose function's
/// fingerprint is no longer the one it records, or that names no function
/// of the crate, is stale, and the lint charges again what its proof
/// discharged, so `check` fails until the proofs are rerun. `dir` is the
/// snapshot directory, relative to the workspace root; `files` the proofs
/// files in it, `(name, text)`. A file of a target the run did not check
/// (`unchecked`, as `<crate>.<kind>` names) is not compared; one of no
/// target at all is an orphan, as a claims snapshot is. The units' facts
/// carry the fingerprints (`fp` records) only when `dylint.toml` names a
/// verifier, so the caller passes no files when it does not: nothing is
/// read then, by the lint or here. A file whose header is not what `cargo
/// warrant prove` writes now (`expected`: another verifier commit than
/// `dylint.toml` pins, other settings, a pointer width it does not cover,
/// #102) is stale whole, as the lint honours none of its entries. A proof
/// is stale too when its function rests on one of another unit that has no
/// entry in that unit's file now (`others`, #118): its own fingerprint
/// covers its crate only. Sorted by file name.
pub fn stale_proofs(
    units: &[Facts],
    dir: &str,
    files: &[(String, String)],
    unchecked: &[String],
    expected: &Expected,
    others: &Others,
) -> Vec<Diagnostic> {
    let mut files: Vec<&(String, String)> = files.iter().collect();
    files.sort();
    let mut found = Vec::new();
    for (name, text) in files {
        let path = format!("{dir}/{name}");
        let Some(stem) = name.strip_suffix(&format!(".{PROOFS_EXTENSION}")) else {
            continue;
        };
        let unit = units
            .iter()
            .find(|unit| format!("{}.{}", unit.crate_name, unit.kind) == stem);
        if unit.is_none() && unchecked.iter().any(|target| target == stem) {
            continue;
        }
        let help = format!(
            "rerun `cargo warrant prove` and commit `{path}`; until then warrant-lint charges \
             the panics these proofs discharged"
        );
        let file = match ProofsFile::parse(text) {
            Ok(file) => file,
            Err(error) => {
                found.push(Diagnostic {
                    message: format!("`{path}` cannot be read: {error}"),
                    at: None,
                    notes: Vec::new(),
                    helps: vec![help],
                });
                continue;
            }
        };
        let Some(unit) = unit else {
            found.push(Diagnostic {
                message: format!("`{path}` belongs to no crate checked in this run"),
                at: None,
                notes: vec![
                    "a crate or binary removed from the workspace, or renamed, leaves its file \
                     behind"
                        .to_owned(),
                ],
                helps: vec![format!("delete `{path}`, and commit that")],
            });
            continue;
        };
        let heading = format!("{} ({})", unit.crate_name, unit.kind);
        if format!("{}.{}", file.crate_name, file.kind) != stem {
            found.push(Diagnostic {
                message: format!(
                    "`{path}` says it is for `{} ({})`, not `{heading}`",
                    file.crate_name, file.kind
                ),
                at: None,
                notes: Vec::new(),
                helps: vec![help],
            });
            continue;
        }
        let reasons = file.header.mismatches(expected);
        if !reasons.is_empty() {
            found.push(Diagnostic {
                message: format!(
                    "stale proofs: `{path}` is not what `cargo warrant prove` writes now, so \
                     warrant-lint honours none of its entries"
                ),
                at: None,
                notes: reasons
                    .into_iter()
                    .map(|reason| format!("the file {reason}"))
                    .collect(),
                helps: vec![format!(
                    "rerun `cargo warrant prove` under the verifier `dylint.toml` pins, and \
                     commit `{path}`; until then warrant-lint charges the panics these proofs \
                     discharged"
                )],
            });
            continue;
        }
        let mut notes = Vec::new();
        let mut unproven = Vec::new();
        let functions = LintUnit::of(unit);
        // Its own functions are covered by the fingerprints.
        let own: BTreeSet<DefHash> = functions.functions.iter().map(|f| f.hash).collect();
        let others: Others = others
            .iter()
            .filter(|(hash, _)| !own.contains(hash))
            .map(|(hash, is)| (*hash, is.clone()))
            .collect();
        for entry in &file.entries {
            let item = unit
                .items
                .iter()
                .find(|item| item.kind == Kind::Fn && item.path == entry.path);
            let Some(item) = item else {
                notes.push(format!("`{}` is no function of `{heading}`", entry.path));
                continue;
            };
            let now = unit
                .fingerprints
                .iter()
                .find(|(function, _)| *function == item.hash)
                .map(|(_, digest)| *digest);
            match now {
                Some(now) if now == entry.fingerprint => {
                    if entry.verdict.is_proof() {
                        let why = rests_unproven(&functions, &entry.path, &others);
                        if !why.is_empty() {
                            unproven.push(format!("`{}`: {}", entry.path, why.join("; ")));
                        }
                    }
                }
                Some(now) => notes.push(format!(
                    "`{}`'s fingerprint is {now}, and its proof is of {}",
                    entry.path, entry.fingerprint
                )),
                None => notes.push(format!(
                    "warrant-lint computed no fingerprint for `{}`",
                    entry.path
                )),
            }
        }
        if !unproven.is_empty() {
            let count = unproven.len();
            found.push(Diagnostic {
                message: format!(
                    "stale proofs: {count} {} in `{path}` {} on a function of another crate that \
                     has no proof",
                    if count == 1 { "entry" } else { "entries" },
                    if count == 1 { "rests" } else { "rest" },
                ),
                at: None,
                notes: unproven,
                helps: vec![
                    "rerun `cargo warrant prove` and commit the proofs files; warrant-lint, which \
                     checks one crate at a time, still honours these entries"
                        .to_owned(),
                ],
            });
        }
        if notes.is_empty() {
            continue;
        }
        let count = notes.len();
        found.push(Diagnostic {
            message: format!(
                "stale proofs: {count} {} in `{path}` no longer {} the code of `{heading}`",
                if count == 1 { "entry" } else { "entries" },
                if count == 1 { "matches" } else { "match" },
            ),
            at: None,
            notes,
            helps: vec![help],
        });
    }
    found
}

/// A proofs file (`path`) of a unit whose package (`package`) does not
/// enable Flux (#125): left from when it did, so nothing proves its entries
/// again, and `check` reports it before they go stale.
pub fn proofs_not_enabled(path: &str, package: &str) -> Diagnostic {
    Diagnostic {
        message: format!("`{path}` is left from when `{package}` enabled Flux"),
        at: None,
        notes: vec![format!(
            "`cargo warrant prove` proves only packages with `[package.metadata.flux] enabled = \
             true` in their `Cargo.toml`, and `{package}` does not have it, so nothing renews \
             these proofs"
        )],
        helps: vec![format!(
            "run `cargo warrant prove`, which removes the file, or delete it, and commit that; to \
             keep the proofs, enable Flux for `{package}` again"
        )],
    }
}

/// Where two texts first differ, by line, as a note.
fn first_difference(file: &str, computed: &str) -> String {
    let mut file_lines = file.lines();
    let mut computed_lines = computed.lines();
    let mut number = 1;
    loop {
        match (file_lines.next(), computed_lines.next()) {
            (Some(a), Some(b)) if a == b => number += 1,
            (Some(a), Some(b)) => {
                return format!(
                    "line {number} is `{a}` in the file, and warrant-lint computed `{b}`"
                );
            }
            (Some(a), None) => {
                return format!(
                    "line {number} is `{a}` in the file, and warrant-lint computed no more lines"
                );
            }
            (None, Some(b)) => {
                return format!(
                    "the file ends before line {number}, which warrant-lint computed as `{b}`"
                );
            }
            (None, None) => {
                return "the lines are the same, but not the line endings".to_owned();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::facts::Function;

    fn claims(text: &str) -> Claims {
        Claims::parse(text).unwrap()
    }

    fn unit(name: &str, functions: &[(u128, &str)]) -> Facts {
        let (crate_name, kind) = name.split_once('.').unwrap();
        Facts {
            lint_version: "0.0.0".to_owned(),
            crate_name: crate_name.to_owned(),
            kind: kind.to_owned(),
            functions: functions
                .iter()
                .map(|&(n, path)| Function {
                    hash: DefHash(n),
                    path: path.to_owned(),
                    line: None,
                })
                .collect(),
            ..Facts::default()
        }
    }

    const NEXT: &str = "std::iter::Iterator::next";
    const NOTE: &str = "the claims on `std::iter::Iterator::next` come from the table";

    fn exceeds(impl_fn: u128, treated: Option<&str>, does: &[&str]) -> Exceeds {
        Exceeds {
            impl_fn: DefHash(impl_fn),
            trait_fn: NEXT.to_owned(),
            entry: claims("pure, deterministic"),
            treated: treated.map(claims),
            may: None,
            entry_note: NOTE.to_owned(),
            does: does.iter().map(|d| (*d).to_owned()).collect(),
        }
    }

    fn vouched(caller: u128, held: Held, by: &str, impl_fn: u128, via: &str) -> Vouched {
        Vouched {
            caller: DefHash(caller),
            held,
            claims: claims(by),
            impl_fn: DefHash(impl_fn),
            used: claims("pure, deterministic"),
            at: None,
            via: via.to_owned(),
        }
    }

    fn at(text: &str) -> Option<Location> {
        Some(Location::parse(text).unwrap())
    }

    /// `store`'s `Ticks` reads the clock; `app` iterates it from functions
    /// with several claims, and `store` itself from one.
    fn shop() -> Vec<Facts> {
        let mut store = unit(
            "store.lib",
            &[
                (1, "<ticks::Ticks as std::iter::Iterator>::next"),
                (2, "uses"),
            ],
        );
        store.exceeds.push(exceeds(
            1,
            None,
            &["calls `std::time::Instant::now`, which has effect `clock`"],
        ));
        let mut app = unit(
            "app.bin",
            &[
                (10, "total"),
                (11, "timed"),
                (12, "unclaimed"),
                (13, "<Wrap as std::iter::Iterator>::next"),
                (14, "wrapped"),
            ],
        );
        let ticks = "calls `<store::ticks::Ticks as std::iter::Iterator>::next`";
        app.vouched = vec![
            Vouched {
                at: at("app/src/total.rs:12:5"),
                ..vouched(10, Held::Declared, "pure", 1, ticks)
            },
            // Before the other place in `total`, by line.
            Vouched {
                at: at("app/src/total.rs:9:13"),
                ..vouched(
                    10,
                    Held::Declared,
                    "pure",
                    1,
                    "calls `std::iter::Iterator::count`, which may call \
                     `<store::ticks::Ticks as std::iter::Iterator>::next`",
                )
            },
            vouched(11, Held::Default, "effects(clock)", 1, ticks),
            vouched(
                13,
                Held::Quiet(NEXT.to_owned()),
                "deterministic, pure",
                1,
                ticks,
            ),
            vouched(
                14,
                Held::Declared,
                "deterministic",
                13,
                "calls `<Wrap as std::iter::Iterator>::next`",
            ),
        ];
        vec![store, app]
    }

    #[test]
    fn an_impl_that_does_more_reached_from_another_crate() {
        let found: Vec<String> = vouched_beyond(&shop())
            .iter()
            .map(Diagnostic::to_string)
            .collect();
        assert_eq!(
            found.concat(),
            "\
error: `timed` calls `<store::ticks::Ticks as std::iter::Iterator>::next`, whose claims are unknown, so the claim `effects(clock)` it has by default is not fully checked
  = note: in `store`, `<ticks::Ticks as std::iter::Iterator>::next` has no `#[warrant]` claim, and does more than the claims the table gives `std::iter::Iterator::next`, `deterministic, pure`
  = note: it calls `std::time::Instant::now`, which has effect `clock`
  = note: the claims on `std::iter::Iterator::next` come from the table
  = note: only markers cross crates, so the check of `app (bin)` took the table's claims for it, `deterministic, pure`; joined with what each crate's check found, calls to it are told its claims are unknown
  = help: declare what `<ticks::Ticks as std::iter::Iterator>::next` does with `#[warrant(...)]` in `store`; code that calls it is then checked against that
error: `total` is declared `pure` but calls `std::iter::Iterator::count`, which may call `<store::ticks::Ticks as std::iter::Iterator>::next`, whose claims are unknown
  --> app/src/total.rs:9:13
  = note: in `store`, `<ticks::Ticks as std::iter::Iterator>::next` has no `#[warrant]` claim, and does more than the claims the table gives `std::iter::Iterator::next`, `deterministic, pure`
  = note: it calls `std::time::Instant::now`, which has effect `clock`
  = note: the claims on `std::iter::Iterator::next` come from the table
  = note: only markers cross crates, so the check of `app (bin)` took the table's claims for it, `deterministic, pure`; joined with what each crate's check found, calls to it are told its claims are unknown
  = help: declare what `<ticks::Ticks as std::iter::Iterator>::next` does with `#[warrant(...)]` in `store`; code that calls it is then checked against that
error: `total` is declared `pure` but calls `<store::ticks::Ticks as std::iter::Iterator>::next`, whose claims are unknown
  --> app/src/total.rs:12:5
  = note: in `store`, `<ticks::Ticks as std::iter::Iterator>::next` has no `#[warrant]` claim, and does more than the claims the table gives `std::iter::Iterator::next`, `deterministic, pure`
  = note: it calls `std::time::Instant::now`, which has effect `clock`
  = note: the claims on `std::iter::Iterator::next` come from the table
  = note: only markers cross crates, so the check of `app (bin)` took the table's claims for it, `deterministic, pure`; joined with what each crate's check found, calls to it are told its claims are unknown
  = help: declare what `<ticks::Ticks as std::iter::Iterator>::next` does with `#[warrant(...)]` in `store`; code that calls it is then checked against that
error: `wrapped` is declared `deterministic` but calls `<Wrap as std::iter::Iterator>::next`, whose claims are unknown
  = note: in `app`, `<Wrap as std::iter::Iterator>::next` has no `#[warrant]` claim, and was checked against the claims the table gives `std::iter::Iterator::next`, `deterministic, pure`, taking the table's word for what it calls: it calls `<store::ticks::Ticks as std::iter::Iterator>::next`
  = note: in `store`, `<ticks::Ticks as std::iter::Iterator>::next` has no `#[warrant]` claim, and does more than the claims the table gives `std::iter::Iterator::next`, `deterministic, pure`
  = note: it calls `std::time::Instant::now`, which has effect `clock`
  = note: the claims on `std::iter::Iterator::next` come from the table
  = note: only markers cross crates, so the check of `app (bin)` took the table's claims for it, `deterministic, pure`; joined with what each crate's check found, calls to it are told its claims are unknown
  = help: declare what `<ticks::Ticks as std::iter::Iterator>::next` does with `#[warrant(...)]` in `store`; code that calls it is then checked against that
"
        );
    }

    /// The note on an impl says "may do more", as the lint's warning on it
    /// does, when all its findings are calls whose claims are unknown, and
    /// "does more" otherwise (#56); either way calls to it are unknown.
    #[test]
    fn an_impl_that_may_do_more_and_one_that_does() {
        let mut store = unit(
            "store.lib",
            &[
                (1, "<ticks::Hook as std::ops::Drop>::drop"),
                (2, "<ticks::Ticks as std::iter::Iterator>::next"),
            ],
        );
        let unknown = |name: &str| format!("calls `{name}`, whose effects are unknown");
        let hook_does = [
            unknown("ext::a"),
            unknown("ext::b"),
            unknown("ext::c"),
            unknown("ext::d"),
        ];
        store.exceeds.push(Exceeds {
            trait_fn: "std::ops::Drop::drop".to_owned(),
            may: Some("`ext::a`, `ext::b`, `ext::c` and others".to_owned()),
            entry_note: "the claims on `std::ops::Drop::drop` come from the table".to_owned(),
            ..exceeds(
                1,
                None,
                &hook_does.iter().map(String::as_str).collect::<Vec<_>>(),
            )
        });
        let ticks_does = [
            "calls `std::time::Instant::now`, which has effect `clock`".to_owned(),
            unknown("ext::b"),
            unknown("ext::c"),
            unknown("ext::d"),
        ];
        store.exceeds.push(exceeds(
            2,
            None,
            &ticks_does.iter().map(String::as_str).collect::<Vec<_>>(),
        ));
        let mut app = unit("app.bin", &[(10, "ring"), (11, "first")]);
        app.vouched = vec![
            vouched(
                10,
                Held::Declared,
                "pure",
                1,
                "drops a value of type `store::ticks::Hook`, running \
                 `<store::ticks::Hook as std::ops::Drop>::drop`",
            ),
            vouched(
                11,
                Held::Declared,
                "pure",
                2,
                "calls `<store::ticks::Ticks as std::iter::Iterator>::next`",
            ),
        ];
        let found: Vec<String> = vouched_beyond(&[store, app])
            .iter()
            .map(Diagnostic::to_string)
            .collect();
        assert_eq!(
            found.concat(),
            "\
error: `first` is declared `pure` but calls `<store::ticks::Ticks as std::iter::Iterator>::next`, whose claims are unknown
  = note: in `store`, `<ticks::Ticks as std::iter::Iterator>::next` has no `#[warrant]` claim, and does more than the claims the table gives `std::iter::Iterator::next`, `deterministic, pure`
  = note: it calls `std::time::Instant::now`, which has effect `clock`
  = note: it calls `ext::b`, whose effects are unknown
  = note: it calls `ext::c`, whose effects are unknown
  = note: and 1 more calls that do not keep to them
  = note: the claims on `std::iter::Iterator::next` come from the table
  = note: only markers cross crates, so the check of `app (bin)` took the table's claims for it, `deterministic, pure`; joined with what each crate's check found, calls to it are told its claims are unknown
  = help: declare what `<ticks::Ticks as std::iter::Iterator>::next` does with `#[warrant(...)]` in `store`; code that calls it is then checked against that
error: `ring` is declared `pure` but drops a value of type `store::ticks::Hook`, running `<store::ticks::Hook as std::ops::Drop>::drop`, whose claims are unknown
  = note: in `store`, `<ticks::Hook as std::ops::Drop>::drop` has no `#[warrant]` claim, and calls `ext::a`, `ext::b`, `ext::c` and others, whose claims are unknown, so it may do more than the claims the table gives `std::ops::Drop::drop`, `deterministic, pure`
  = note: it calls `ext::a`, whose effects are unknown
  = note: it calls `ext::b`, whose effects are unknown
  = note: it calls `ext::c`, whose effects are unknown
  = note: and 1 more calls whose claims are unknown
  = note: the claims on `std::ops::Drop::drop` come from the table
  = note: only markers cross crates, so the check of `app (bin)` took the table's claims for it, `deterministic, pure`; joined with what each crate's check found, calls to it are told its claims are unknown
  = help: declare what `<ticks::Hook as std::ops::Drop>::drop` does with `#[warrant(...)]` in `store`; code that calls it is then checked against that
"
        );
    }

    #[test]
    fn properties_alone_and_what_the_lint_already_reports() {
        // `Stamp`'s `clone` misses `deterministic` only: a `pure` caller is
        // fine, a `deterministic` one is not.
        let mut store = unit("store.lib", &[(1, "<Stamp as std::clone::Clone>::clone")]);
        store.exceeds.push(Exceeds {
            trait_fn: "std::clone::Clone::clone".to_owned(),
            ..exceeds(
                1,
                Some("pure"),
                &["calls `halve`, which is not `deterministic`"],
            )
        });
        let mut app = unit(
            "app.bin",
            &[(10, "pure_one"), (11, "det_one"), (12, "both")],
        );
        let via = "calls `<store::Stamp as std::clone::Clone>::clone`";
        app.vouched = vec![
            vouched(10, Held::Declared, "pure", 1, via),
            vouched(11, Held::Declared, "deterministic", 1, via),
            // Asserted: its body is not checked for it.
            vouched(12, Held::Declared, "pure, assert(deterministic)", 1, via),
        ];
        // A caller whose check already found the entry's claims too much
        // was reported by the lint.
        app.vouched.push(Vouched {
            used: claims("effects(fs)"),
            ..vouched(10, Held::Declared, "pure", 1, "calls `x`")
        });
        let found = vouched_beyond(&[store, app]);
        assert_eq!(found.len(), 1, "{found:?}");
        assert_eq!(
            found[0].message,
            "`det_one` is declared `deterministic` but calls \
             `<store::Stamp as std::clone::Clone>::clone`, which is not"
        );
        assert_eq!(
            found[0].notes.last().unwrap(),
            "only markers cross crates, so the check of `app (bin)` took the table's claims for \
             it, `deterministic, pure`; joined with what each crate's check found, calls to it \
             are checked as if it claimed `pure`"
        );
    }

    #[test]
    fn weakening_follows_wrappers_to_a_fixed_point() {
        // `c` wraps `b`, which wraps `a`, which misses `deterministic`;
        // listed out of order.
        let mut lib = unit("lib.lib", &[(1, "a"), (2, "b"), (3, "c")]);
        lib.exceeds
            .push(exceeds(1, Some("pure"), &["calls `f`, which is not"]));
        let quiet = || Held::Quiet(NEXT.to_owned());
        lib.vouched = vec![
            vouched(3, quiet(), "deterministic, pure", 2, "calls `b`"),
            vouched(2, quiet(), "deterministic, pure", 1, "calls `a`"),
        ];
        let mut app = unit("app.bin", &[(10, "user")]);
        app.vouched = vec![vouched(10, Held::Declared, "deterministic", 3, "calls `c`")];
        let found = vouched_beyond(&[lib, app]);
        assert_eq!(found.len(), 1);
        assert_eq!(
            found[0].message,
            "`user` is declared `deterministic` but calls `c`, which is not"
        );
        assert!(found[0].notes[0].starts_with("in `lib`, `c` has no"));
        assert!(found[0].notes[1].starts_with("in `lib`, `b` has no"));
        assert!(found[0].notes[2].starts_with("in `lib`, `a` has no"));
        assert_eq!(
            found[0].helps,
            [
                "declare what `a` does with `#[warrant(...)]` in `lib`; code that calls it is then \
              checked against that"
            ]
        );
        // A cycle of wrappers ends.
        let mut lib = unit("lib.lib", &[(1, "a"), (2, "b")]);
        lib.vouched = vec![
            vouched(1, Held::Quiet(NEXT.to_owned()), "pure", 2, "calls `b`"),
            vouched(2, Held::Quiet(NEXT.to_owned()), "pure", 1, "calls `a`"),
        ];
        assert!(vouched_beyond(&[lib]).is_empty());
    }

    #[test]
    fn under_effects_and_inherited_claims() {
        let mut store = unit("store.lib", &[(1, "t")]);
        store
            .exceeds
            .push(exceeds(1, Some("pure"), &["calls `g`, which is not"]));
        let mut app = unit("app.bin", &[(10, "<M as store::N>::n")]);
        app.vouched = vec![Vouched {
            used: claims("effects(fs)"),
            ..vouched(
                10,
                Held::Trait("store::N::n".to_owned()),
                "effects(fs)",
                1,
                "calls `t`",
            )
        }];
        app.exceeds.push(Exceeds {
            treated: Some(claims("effects(network)")),
            ..exceeds(2, None, &[])
        });
        app.vouched.push(vouched(
            10,
            Held::Trait("store::N::n".to_owned()),
            "idempotent, effects(fs)",
            2,
            "calls `u`",
        ));
        let found = vouched_beyond(&[store, app]);
        assert_eq!(found.len(), 1, "{found:?}");
        assert_eq!(
            found[0].message,
            "`<M as store::N>::n` calls `u`, which has effect `network` that `store::N::n`, the \
             trait method it implements, does not declare"
        );
    }

    fn files(files: &[(&str, &str)]) -> Vec<(String, String)> {
        files
            .iter()
            .map(|(name, text)| (name.to_string(), text.to_string()))
            .collect()
    }

    #[test]
    fn freshness_of_the_snapshot() {
        let mut store = unit("store.lib", &[]);
        store.snapshot = Some("# h\na = pure\nb = pure\n".to_owned());
        let mut sim = unit("sim.lib", &[]);
        sim.snapshot = Some("# h\ns = pure\n".to_owned());
        let mut app = unit("app.bin", &[]);
        app.snapshot = Some("# h\n".to_owned());
        let labels = unit("labels.lib", &[]);
        let units = [store, sim, app, labels.clone(), labels];
        let fresh = files(&[
            ("store.lib.claims", "# h\na = pure\nb = pure\n"),
            ("sim.lib.claims", "# h\ns = pure\n"),
            ("app.bin.claims", "# h\n"),
        ]);
        assert!(freshness(&units, "warrant", &fresh, &fresh, &[]).is_empty());

        let before = files(&[
            ("store.lib.claims", "# h\na = pure\nb = effects(fs)\n"),
            ("labels.lib.claims", "# h\n"),
            ("old.lib.claims", "# h\n"),
            ("gone.bin.claims", "# h\n"),
            ("app.bin.claims", "# h\nx = pure\n"),
        ]);
        let after = files(&[
            ("store.lib.claims", "# h\na = pure\nb = pure\n"),
            ("labels.lib.claims", "# h\n"),
            ("old.lib.claims", "# h\n"),
            ("gone.bin.claims", "# h\n"),
            ("app.bin.claims", "# h\nx = pure\n"),
        ]);
        let found: Vec<String> = freshness(
            &units,
            "warrant",
            &before,
            &after,
            &["gone.bin.claims".to_owned()],
        )
        .iter()
        .map(Diagnostic::to_string)
        .collect();
        assert_eq!(
            found.concat(),
            "\
error: `warrant/app.bin.claims` is not what warrant-lint computed for `app (bin)`
  = note: line 2 is `x = pure` in the file, and warrant-lint computed no more lines
  = help: warrant-lint writes it when cargo checks `app (bin)` again, which it did not in this run; restore the committed file, or change a source file of the crate and run again
error: `warrant/labels.lib.claims` should not exist: `labels (lib)` claims nothing, so warrant-lint writes no claims snapshot for it
  = help: warrant-lint removes it when cargo checks `labels (lib)` again, which it did not in this run; restore the committed file, or change a source file of the crate and run again
error: `warrant/old.lib.claims` belongs to no crate checked in this run
  = note: a crate or binary removed from the workspace, or renamed, leaves its file behind; warrant-lint never removes it
  = help: delete `warrant/old.lib.claims`, and commit that
error: `warrant/sim.lib.claims` is missing: warrant-lint computed a claims snapshot for `sim (lib)`
  = help: warrant-lint writes it when cargo checks `sim (lib)` again, which it did not in this run; restore the committed file, or change a source file of the crate and run again
error: `warrant/store.lib.claims` is not what warrant-lint computed for `store (lib)`
  = note: line 3 is `b = effects(fs)` in the file, and warrant-lint computed `b = pure`
  = help: warrant-lint wrote it again in this run: review the change, and commit `warrant/store.lib.claims`
"
        );
        assert_eq!(
            first_difference("a\n", "a\nb\n"),
            "the file ends before line 2, which warrant-lint computed as `b`"
        );
    }

    #[test]
    fn stale_proofs_files() {
        use crate::fingerprint::{Digest, Item};
        let mut fx = unit("fx.lib", &[(1, "lerp"), (2, "mul_fx")]);
        for (hash, path) in [(1, "lerp"), (2, "mul_fx")] {
            fx.items.push(Item {
                hash: DefHash(hash),
                path: path.to_owned(),
                kind: Kind::Fn,
                digest: Digest(0),
                cfg: false,
            });
        }
        fx.fingerprints = vec![(DefHash(1), Digest(0x11)), (DefHash(2), Digest(0x22))];
        fx.sites = [1, 2]
            .map(|hash| crate::facts::Site {
                function: DefHash(hash),
                at: None,
                key: "key".to_owned(),
                body: None,
            })
            .to_vec();
        let header = "# warrant proofs v2: crate `fx` (lib). Written by cargo warrant prove; do not edit.\n\
                      # verifier: flux 0123456789abcdef0123456789abcdef01234567\n\
                      # settings: check-overflow=strict\n\
                      # pointer widths: 32, 64\n";
        let expected = Expected {
            commit: Some("0123456789abcdef0123456789abcdef01234567".to_owned()),
            settings: Some(vec!["check-overflow=strict".to_owned()]),
            pointer_widths: vec![64],
            widths_from: "is the width of the target checked".to_owned(),
        };
        let fresh = format!(
            "{header}lerp = verified  # fp 0000000000000011\n\
             mul_fx = verified, requires  # fp 0000000000000022\n"
        );
        let units = [fx];
        let files = [("fx.lib.proofs".to_owned(), fresh.clone())];
        assert_eq!(
            stale_proofs(&units, "warrant", &files, &[], &expected, &Others::new()),
            Vec::new()
        );
        let stale = format!(
            "{header}gone = verified  # fp 0000000000000033\n\
             lerp = verified  # fp 0000000000000012\n\
             mul_fx = verified, requires  # fp 0000000000000022\n"
        );
        let files = [
            ("fx.lib.proofs".to_owned(), stale),
            ("old.lib.proofs".to_owned(), header.replace("`fx`", "`old`")),
            ("skipped.bin.proofs".to_owned(), "not read".to_owned()),
            ("store.lib.claims".to_owned(), "not proofs".to_owned()),
        ];
        let found = stale_proofs(
            &units,
            "warrant",
            &files,
            &["skipped.bin".to_owned()],
            &expected,
            &Others::new(),
        );
        let text: Vec<String> = found.iter().map(ToString::to_string).collect();
        assert_eq!(
            text,
            [
                "error: stale proofs: 2 entries in `warrant/fx.lib.proofs` no longer match the \
                 code of `fx (lib)`\n  \
                 = note: `gone` is no function of `fx (lib)`\n  \
                 = note: `lerp`'s fingerprint is 0000000000000011, and its proof is of \
                 0000000000000012\n  \
                 = help: rerun `cargo warrant prove` and commit `warrant/fx.lib.proofs`; until \
                 then warrant-lint charges the panics these proofs discharged\n",
                "error: `warrant/old.lib.proofs` belongs to no crate checked in this run\n  \
                 = note: a crate or binary removed from the workspace, or renamed, leaves its \
                 file behind\n  \
                 = help: delete `warrant/old.lib.proofs`, and commit that\n",
            ]
        );
        // Entries of functions that call one of another crate, which has no
        // entry there now (#118).
        let mut resting = units.clone();
        let shr = DefHash::parse("000000000000000000000000000000aa").unwrap();
        for item in units[0].items.iter() {
            resting[0].rests.push(crate::facts::Rest {
                from: item.hash,
                to: shr,
                how: crate::facts::RestKind::Calls,
                path: "kern::shr".to_owned(),
            });
        }
        let files = [("fx.lib.proofs".to_owned(), fresh.clone())];
        let others: Others = [(
            shr,
            crate::prove::Elsewhere::NoEntry(
                "which has no fresh entry in `warrant/kern.lib.proofs`".to_owned(),
            ),
        )]
        .into();
        let found = stale_proofs(&resting, "warrant", &files, &[], &expected, &others);
        let text: Vec<String> = found.iter().map(ToString::to_string).collect();
        assert_eq!(
            text,
            [
                "error: stale proofs: 2 entries in `warrant/fx.lib.proofs` rest on a function of \
              another crate that has no proof\n  \
              = note: `lerp`: it calls `kern::shr`, which has no fresh entry in \
              `warrant/kern.lib.proofs`, and its proof rests on that one's\n  \
              = note: `mul_fx`: it calls `kern::shr`, which has no fresh entry in \
              `warrant/kern.lib.proofs`, and its proof rests on that one's\n  \
              = help: rerun `cargo warrant prove` and commit the proofs files; warrant-lint, \
              which checks one crate at a time, still honours these entries\n"
            ]
        );
        // Proven under another commit than the pin, and not for 16-bit
        // targets, which `pointer_widths` lists: stale whole, though every
        // fingerprint matches.
        let files = [("fx.lib.proofs".to_owned(), fresh.clone())];
        let pinned = Expected {
            commit: Some("94a22733fc198adc88b5f84855c2846dea4874d6".to_owned()),
            pointer_widths: vec![16, 32, 64],
            widths_from: "`pointer_widths = [16, 32, 64]` lists".to_owned(),
            ..expected.clone()
        };
        let found = stale_proofs(&units, "warrant", &files, &[], &pinned, &Others::new());
        let text: Vec<String> = found.iter().map(ToString::to_string).collect();
        assert_eq!(
            text,
            [
                "error: stale proofs: `warrant/fx.lib.proofs` is not what `cargo warrant prove` \
              writes now, so warrant-lint honours none of its entries\n  \
              = note: the file was proven with flux 0123456789abcdef0123456789abcdef01234567, \
              and `dylint.toml` pins 94a22733fc198adc88b5f84855c2846dea4874d6\n  \
              = note: the file covers 32- and 64-bit targets, not 16-bit ones, which \
              `pointer_widths = [16, 32, 64]` lists\n  \
              = help: rerun `cargo warrant prove` under the verifier `dylint.toml` pins, and \
              commit `warrant/fx.lib.proofs`; until then warrant-lint charges the panics these \
              proofs discharged\n"
            ]
        );
        // Other settings than `prove` uses now.
        let other = Expected {
            settings: Some(vec![
                "check-overflow=strict".to_owned(),
                "no-panic".to_owned(),
            ]),
            ..expected.clone()
        };
        let found = stale_proofs(&units, "warrant", &files, &[], &other, &Others::new());
        assert_eq!(
            found[0].notes,
            [
                "the file states the settings `check-overflow=strict`, and `cargo warrant prove` \
              uses `check-overflow=strict, no-panic`"
            ]
        );
        let files = [(
            "fx.lib.proofs".to_owned(),
            "# warrant claims v10".to_owned(),
        )];
        let found = stale_proofs(&units, "warrant", &files, &[], &expected, &Others::new());
        assert_eq!(found.len(), 1);
        assert!(
            found[0]
                .message
                .starts_with("`warrant/fx.lib.proofs` cannot be read: line 1:"),
            "{}",
            found[0].message
        );
    }
}
