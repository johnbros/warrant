//! Who a voided claim affects (Milestone 2, M2b, #49, provisional): the
//! callers at head of each function whose line a diff voids, joined from
//! every unit's [`Facts`] into a [`Graph`], for
//! `cargo warrant diff --consumers` ([`Report::add_consumers`]).
//!
//! Each caller is classified by what it claims (its line at head, or the
//! trait method's claims an impl without one is held to), compared with the
//! voided function's new claims by the lint's own rule
//! ([`Claims::excess_in_body_of`]):
//!
//! - *propagated*: its own line is voided in the same diff, and its
//!   consumers are listed under its own entry;
//! - *asserted*: it asserts a property the callee no longer has, so the lint
//!   passes its body and the assertion is now in doubt; also a caller whose
//!   claims come from a claims-table entry (marked `table`, #52) and no
//!   longer cover the callee's, since nothing checks its body at all;
//! - *absorbed*: its claims already cover the callee's new ones;
//! - *silenced*: an `allow`, `expect` or `warn` mark on its line covers the
//!   finding: the lint found it and the build passed (#41, #61);
//! - *breaks*: its claims do not cover the callee's, and the lint reports
//!   it;
//! - *unclaimed*: it has no claims, so nothing checks what it relies on.
//!
//! A callee that lost its claims is unknown to its callers, except where
//! the lint follows it (#66): a caller with claims in the same crate has
//! the callee's body checked against its claims, as the facts' `follows`
//! records say, with what was found there. Such a caller is *absorbed* if
//! nothing was, and otherwise *silenced* or *breaks* by those findings'
//! lints.
//!
//! Callers are followed breadth-first over sorted edges, and each is shown
//! once, with one shortest chain to the voided function, so the output is
//! deterministic. Propagation continues through unclaimed callers only: a
//! caller with claims is where the lint compares, and its own callers rely
//! on its claims, which its class says the fate of (absorbed: they still
//! hold; asserted, silenced: they are in doubt; breaks: the lint fails
//! there; propagated: they are voided, under their own entry). A narrowed
//! trait method declaration lists its implementors instead: *absorbed* if
//! their own claims fit the new bound, *breaks* or *silenced* if not,
//! *inherits* if they have none and are held to it.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;

use crate::diff::markdown::code;
use crate::diff::{Affects, Change, Class, Report, What, sort_entries};
use crate::facts::{DefHash, Facts, KeyLevel};
use crate::fingerprint::{self, Origins, Package, Scope};
use crate::{Claims, Excess, Marks};

/// The functions of every unit of one build, joined by their hashes: who
/// calls whom, which impl method implements which trait method, and each
/// function's line in its unit's claims snapshot.
#[derive(Clone, Debug, Default)]
pub struct Graph {
    nodes: BTreeMap<DefHash, Node>,
    /// Callee to callers.
    callers: BTreeMap<DefHash, BTreeSet<DefHash>>,
    /// Trait method to the impl methods of it.
    implementors: BTreeMap<DefHash, BTreeSet<DefHash>>,
    /// Impl method to its trait method, and whether it is held to it.
    impl_of: BTreeMap<DefHash, (DefHash, bool)>,
    /// `(caller, helper)` to the lints of what the lint found the helper
    /// does beyond the caller's claims, for each call it followed (#66).
    follows: BTreeMap<(DefHash, DefHash), Vec<String>>,
    /// `(snapshot file, path)` to the functions printed so.
    by_path: BTreeMap<(String, String), Vec<DefHash>>,
    /// Each unit, for [`Graph::dump`] and the snapshot comparison.
    units: Vec<Facts>,
    /// Every unit's items a fingerprint covers, by hash: `(crate, path)`.
    items: BTreeMap<DefHash, (String, String)>,
    /// The packages outside the workspace, by crate name, for the
    /// fingerprints [`Graph::dump`] prints.
    packages: BTreeMap<String, BTreeSet<Package>>,
}

#[derive(Clone, Debug)]
struct Node {
    /// The unit's snapshot file, `store.lib.claims`.
    file: String,
    /// The crate's name.
    crate_name: String,
    /// `crate (kind)`, as the report's headings say.
    heading: String,
    path: String,
    line: Option<(Claims, Marks)>,
}

impl Graph {
    /// Joins the facts of every unit of a build. A function two units
    /// share a hash for is taken from the first.
    pub fn new(units: impl IntoIterator<Item = Facts>) -> Graph {
        let mut graph = Graph::default();
        for unit in units {
            let file = unit.snapshot_file();
            for function in &unit.functions {
                if graph.nodes.contains_key(&function.hash) {
                    continue;
                }
                graph
                    .by_path
                    .entry((file.clone(), function.path.clone()))
                    .or_default()
                    .push(function.hash);
                graph.nodes.insert(
                    function.hash,
                    Node {
                        file: file.clone(),
                        crate_name: unit.crate_name.clone(),
                        heading: format!("{} ({})", unit.crate_name, unit.kind),
                        path: function.path.clone(),
                        line: function.line.clone(),
                    },
                );
            }
            for &(caller, callee) in unit.calls.iter().chain(&unit.reached) {
                graph.callers.entry(callee).or_default().insert(caller);
            }
            for relation in &unit.impls {
                graph
                    .implementors
                    .entry(relation.trait_fn)
                    .or_default()
                    .insert(relation.impl_fn);
                graph
                    .impl_of
                    .insert(relation.impl_fn, (relation.trait_fn, relation.inherits));
            }
            for follows in &unit.follows {
                graph
                    .follows
                    .insert((follows.caller, follows.helper), follows.lints.clone());
            }
            for item in &unit.items {
                graph
                    .items
                    .entry(item.hash)
                    .or_insert_with(|| (unit.crate_name.clone(), item.path.clone()));
            }
            graph.units.push(unit);
        }
        graph
    }

    /// Sets the packages outside the workspace, by crate name, that the
    /// fingerprints [`Graph::dump`] prints name (`cargo metadata`); a crate
    /// outside the workspace and the toolchain with none is open.
    pub fn with_packages(mut self, packages: BTreeMap<String, BTreeSet<Package>>) -> Graph {
        self.packages = packages;
        self
    }

    /// The snapshot files whose text in the facts differs from `files`
    /// (`(file name, text)`, as on disk): changed, missing, or there when the
    /// unit has none. Sorted, without repeats.
    pub fn stale_snapshots(&self, files: &[(String, String)]) -> Vec<String> {
        let mut stale: Vec<String> = self
            .units
            .iter()
            .filter(|unit| {
                let name = unit.snapshot_file();
                let on_disk = files
                    .iter()
                    .find(|(file, _)| *file == name)
                    .map(|(_, text)| text.as_str());
                on_disk != unit.snapshot.as_deref()
            })
            .map(Facts::snapshot_file)
            .collect();
        stale.sort();
        stale.dedup();
        stale
    }

    /// The joined graph printed by paths, never hashes, which depend on the
    /// machine: one section per unit, by heading, with its functions (and
    /// their lines), its impl methods' trait methods, its calls, its impls
    /// that do more than their table entries, the places it took an entry's
    /// word for an impl in the workspace (M2c), the helpers with no claims
    /// its functions with claims were checked through (#66), the items a
    /// fingerprint covers, each with its own digest and, for a function,
    /// its fingerprint in the crate scope (M3c), what they reach in the
    /// workspace and their ends, and the length of its snapshot. A function
    /// or item in another unit is followed by ` in <crate>`. Units whose
    /// sections print the same (a proc-macro crate checked and built) are
    /// printed once.
    pub fn dump(&self) -> String {
        let mut sections: Vec<String> = self.units.iter().map(|unit| self.section(unit)).collect();
        sections.sort();
        sections.dedup();
        sections.concat()
    }

    fn section(&self, unit: &Facts) -> String {
        let name = |hash: &DefHash| match self.nodes.get(hash) {
            Some(node) if node.crate_name == unit.crate_name => node.path.clone(),
            Some(node) => format!("{} in {}", node.path, node.crate_name),
            None => match self.items.get(hash) {
                Some((crate_name, path)) if *crate_name == unit.crate_name => path.clone(),
                Some((crate_name, path)) => format!("{path} in {crate_name}"),
                None => "(a function in no unit)".to_owned(),
            },
        };
        let mut lines: Vec<String> = Vec::new();
        for function in &unit.functions {
            lines.push(format!(
                "fn {}{}",
                function.path,
                line_text(function.line.as_ref())
            ));
        }
        for relation in &unit.impls {
            lines.push(format!(
                "impl {} of {}{}",
                name(&relation.impl_fn),
                name(&relation.trait_fn),
                if relation.inherits { ", inherits" } else { "" }
            ));
        }
        for (caller, callee) in &unit.calls {
            lines.push(format!("call {} -> {}", name(caller), name(callee)));
        }
        for (caller, impl_fn) in &unit.reached {
            lines.push(format!("reached {} -> {}", name(caller), name(impl_fn)));
        }
        for exceeds in &unit.exceeds {
            let treated = exceeds
                .treated
                .as_ref()
                .map_or_else(|| "unknown".to_owned(), |claims| format!("`{claims}`"));
            let mut line = format!(
                "exceeds {} of {} = {}, treated as {treated}{}",
                name(&exceeds.impl_fn),
                exceeds.trait_fn,
                exceeds.entry,
                if exceeds.may.is_some() {
                    ", may do more"
                } else {
                    ""
                }
            );
            for does in &exceeds.does {
                line.push_str(&format!("; it {does}"));
            }
            lines.push(line);
        }
        for vouched in &unit.vouched {
            lines.push(format!(
                "vouched {} ({}: {}) -> {}, taken as {}: {}{}",
                name(&vouched.caller),
                vouched.held,
                vouched.claims,
                name(&vouched.impl_fn),
                vouched.used,
                vouched.via,
                vouched
                    .at
                    .as_ref()
                    .map_or_else(String::new, |at| format!(", at {at}"))
            ));
        }
        for root in &unit.wire {
            lines.push(format!(
                "wire {} -> {}::{} = {}",
                name(&root.root),
                root.crate_name,
                root.path,
                root.value
            ));
        }
        for also in &unit.also {
            lines.push(format!(
                "also {} -> {}::{} = {}",
                name(&also.root),
                also.crate_name,
                also.path,
                also.value
            ));
        }
        for claim in &unit.codec {
            lines.push(format!(
                "codec {} {} -> {}::{}",
                claim.property,
                name(&claim.encoder),
                claim.decoder_keyed.crate_name,
                claim.decoder_path
            ));
        }
        for tested in &unit.tested {
            lines.push(format!(
                "tested {} {} {} -> {}",
                tested.test, tested.property, tested.encoder.key, tested.decoder.key
            ));
        }
        for given in &unit.given {
            lines.push(format!(
                "given {} as {}",
                name(&given.impl_fn),
                given.trait_path
            ));
        }
        for follows in &unit.follows {
            let found = if follows.lints.is_empty() {
                "keeps to its claims".to_owned()
            } else {
                format!("finds {}", follows.lints.join(", "))
            };
            lines.push(format!(
                "follows {} -> {}, {found}",
                name(&follows.caller),
                name(&follows.helper)
            ));
        }
        let origins = Origins {
            workspace: self
                .units
                .iter()
                .map(|unit| unit.crate_name.clone())
                .collect(),
            packages: self.packages.clone(),
        };
        let scope = Scope::of(unit);
        for item in &unit.items {
            let mut line = format!("item {} {} {}", item.kind, item.path, item.digest);
            if item.kind == fingerprint::Kind::Fn
                && let Some(closure) = scope.closure(item.hash, &origins)
            {
                line.push_str(&format!(", fp {}", closure.fingerprint));
                // The lint's own, written when it was given a verifier (v9),
                // differs only if it saw the workspace's packages otherwise.
                if let Some((_, lints)) = unit
                    .fingerprints
                    .iter()
                    .find(|(function, _)| *function == item.hash)
                    && *lints != closure.fingerprint
                {
                    line.push_str(&format!(" (the lint's: {lints})"));
                }
            }
            if item.cfg {
                line.push_str(", holds a cfg");
            }
            lines.push(line);
        }
        for (from, to) in &unit.uses {
            lines.push(format!("uses {} -> {}", name(from), name(to)));
        }
        for end in &unit.ends {
            lines.push(format!(
                "end {} -> {} ({}), {}",
                name(&end.from),
                end.path,
                end.crate_name,
                end.kind
            ));
        }
        // The Flux attributes `cargo warrant prove` reads (v11), each with
        // the function it bears on and where it is.
        for record in &unit.flux {
            lines.push(format!(
                "flux {} {}: {}",
                name(&record.function),
                record.attribute.place(),
                record.attribute.text
            ));
        }
        // What Flux passes without checking in each function, and the
        // functions it rests on (v18).
        for (function, gap) in &unit.gaps {
            lines.push(format!("gap {}: {}", name(function), gap.reason()));
        }
        for rest in &unit.rests {
            lines.push(format!(
                "rests {} -> {}, {}",
                name(&rest.from),
                rest.path,
                rest.how.name()
            ));
        }
        // Its modules, and the level of `warrant_unmatched_default` in its
        // root, when it is not the default (v20).
        for module in &unit.modules {
            lines.push(format!("module {module}"));
        }
        match unit.key_level {
            KeyLevel::Allow => lines.push("keys allow".to_owned()),
            KeyLevel::Warn => {}
            KeyLevel::Deny => lines.push("keys deny".to_owned()),
        }
        // `fn`, `impl`, `call`, `exceeds`, `vouched`, `follows`, `item`,
        // `uses`, `end`, `flux`, `gap`, `rests`, `module`, `keys`, then by
        // text.
        lines.sort_by(|a, b| {
            let rank = |line: &str| {
                [
                    "fn ", "impl ", "call ", "exceeds ", "vouched ", "follows ", "item ", "uses ",
                    "end ", "flux ", "gap ", "rests ", "module ", "keys ",
                ]
                .iter()
                .position(|prefix| line.starts_with(prefix))
            };
            (rank(a), a).cmp(&(rank(b), b))
        });
        lines.dedup();
        let mut text = format!("{} ({})\n", unit.crate_name, unit.kind);
        for line in lines {
            text.push_str(&format!("  {line}\n"));
        }
        let snapshot = match &unit.snapshot {
            Some(snapshot) => format!("{} lines", snapshot.lines().count()),
            None => "none".to_owned(),
        };
        text.push_str(&format!("  snapshot: {snapshot}\n"));
        text
    }

    /// Whether `file` has a function printed as `path`.
    fn has(&self, file: &str, path: &str) -> bool {
        self.by_path
            .contains_key(&(file.to_owned(), path.to_owned()))
    }

    /// The functions of `file` printed as `path`, by hash.
    fn at(&self, file: &str, path: &str) -> &[DefHash] {
        self.by_path
            .get(&(file.to_owned(), path.to_owned()))
            .map(Vec::as_slice)
            .unwrap_or_default()
    }

    /// What `hash` is checked against: its own line, or, for an impl method
    /// held to its trait method's declared contract, the trait method's
    /// claims without their assertions. `None` if it has neither.
    fn governing(&self, hash: DefHash) -> Option<Governing<'_>> {
        let node = self.nodes.get(&hash)?;
        if let Some((claims, marks)) = &node.line {
            return Some(Governing {
                claims: claims.clone(),
                marks: Some(marks),
                line: (&node.file, &node.path),
                held_to: None,
            });
        }
        let &(trait_fn, true) = self.impl_of.get(&hash)? else {
            return None;
        };
        let trait_node = self.nodes.get(&trait_fn)?;
        let (claims, _) = trait_node.line.as_ref()?;
        Some(Governing {
            claims: claims.without_assertions(),
            marks: None,
            line: (&trait_node.file, &trait_node.path),
            held_to: Some(trait_fn),
        })
    }

    /// Who may run `hash` and relies on what it claims: its callers; for an
    /// impl method, the callers of its trait method, through which it may
    /// run (an over-approximation); and for a trait method, the callers of
    /// the impl methods held to it.
    fn callers_of(&self, hash: DefHash) -> BTreeSet<DefHash> {
        let mut callers = self.callers.get(&hash).cloned().unwrap_or_default();
        if let Some((trait_fn, _)) = self.impl_of.get(&hash) {
            callers.extend(self.callers.get(trait_fn).into_iter().flatten());
        }
        for impl_fn in self.implementors.get(&hash).into_iter().flatten() {
            if self
                .impl_of
                .get(impl_fn)
                .is_some_and(|&(_, inherits)| inherits)
            {
                callers.extend(self.callers.get(impl_fn).into_iter().flatten());
            }
        }
        callers
    }

    /// `hashes` in the order the report lists them: by file, path, hash.
    fn sorted(&self, hashes: impl IntoIterator<Item = DefHash>) -> Vec<DefHash> {
        let mut hashes: Vec<DefHash> = hashes.into_iter().collect();
        hashes.sort_by_key(|hash| {
            let node = &self.nodes[hash];
            (node.file.clone(), node.path.clone(), *hash)
        });
        hashes
    }
}

/// A function's line, as ` = claims` and `  # marks` if it has any.
fn line_text(line: Option<&(Claims, Marks)>) -> String {
    match line {
        Some((claims, marks)) if marks.is_empty() => format!(" = {claims}"),
        Some((claims, marks)) => format!(" = {claims}  # {marks}"),
        None => String::new(),
    }
}

/// What a function is checked against.
struct Governing<'a> {
    claims: Claims,
    /// Its line's marks; `None` when the claims are a trait method's.
    marks: Option<&'a Marks>,
    /// The line the claims come from, `(file, path)`.
    line: (&'a str, &'a str),
    /// The trait method whose claims they are, if they are one's.
    held_to: Option<DefHash>,
}

/// How a consumer is affected; see the module's documentation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Kind {
    Propagated,
    Absorbed,
    Asserted,
    Silenced,
    Breaks,
    Unclaimed,
    Inherits,
}

impl Kind {
    const fn name(self) -> &'static str {
        match self {
            Kind::Propagated => "propagated",
            Kind::Absorbed => "absorbed",
            Kind::Asserted => "asserted",
            Kind::Silenced => "silenced",
            Kind::Breaks => "breaks",
            Kind::Unclaimed => "unclaimed",
            Kind::Inherits => "inherits",
        }
    }

    /// Whether its own callers are followed: it has no claims they could
    /// rely on, so what it calls reaches them unchecked.
    const fn continues(self) -> bool {
        matches!(self, Kind::Unclaimed)
    }
}

/// One consumer, ready to print.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Consumer {
    kind: Kind,
    /// Its unit's snapshot file and heading, which it is listed under.
    file: String,
    heading: String,
    /// How many calls away from the voided function it is.
    depth: usize,
    path: String,
    /// What it is checked against, if anything.
    claims: Option<Claims>,
    /// Its line's marks, if it has a line and they are not empty.
    marks: Option<Marks>,
    /// The trait method whose claims it is held to, when they are those.
    held_to: Option<Name>,
    /// What it calls on the way: `through` (or `calls`, naming the voided
    /// function itself when an entry voids more than one), and the names;
    /// `None` when it calls the voided function directly.
    through: Option<(&'static str, Vec<Name>)>,
}

/// A function named in a consumer's line: its path, and its crate when
/// that is not the consumer's.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Name {
    path: String,
    crate_name: Option<String>,
}

impl fmt::Display for Name {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.crate_name {
            Some(crate_name) => write!(f, "{} in {crate_name}", self.path),
            None => f.write_str(&self.path),
        }
    }
}

impl fmt::Display for Consumer {
    /// `kind: path = claims, held to ...  # marks  (through ...)`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.kind.name(), self.path)?;
        if let Some(claims) = &self.claims {
            write!(f, " = {claims}")?;
        }
        if let Some(trait_fn) = &self.held_to {
            write!(f, ", held to {trait_fn}")?;
        }
        if let Some(marks) = &self.marks {
            write!(f, "  # {marks}")?;
        }
        if let Some((word, names)) = &self.through {
            let names: Vec<String> = names.iter().map(Name::to_string).collect();
            write!(f, "  ({word} {})", names.join(" -> "))?;
        }
        Ok(())
    }
}

impl Consumer {
    /// The consumer as a Markdown list item's text, without its kind, which
    /// it is listed under (#77): paths, claims and marks in code spans.
    fn markdown(&self) -> String {
        let name = |name: &Name| match &name.crate_name {
            Some(crate_name) => format!("{} in {}", code(&name.path), code(crate_name)),
            None => code(&name.path),
        };
        let mut text = format!("{} in {}", code(&self.path), code(&self.heading));
        if let Some(claims) = &self.claims {
            text.push_str(&format!(" = {}", code(&claims.to_string())));
        }
        if let Some(trait_fn) = &self.held_to {
            text.push_str(&format!(", held to {}", name(trait_fn)));
        }
        if let Some(marks) = &self.marks {
            text.push_str(&format!(" {}", code(&format!("# {marks}"))));
        }
        if let Some((word, names)) = &self.through {
            let names: Vec<String> = names.iter().map(name).collect();
            text.push_str(&format!(" ({word} {})", names.join(" → ")));
        }
        text
    }
}

/// Who an entry affects, rendered under it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Affected {
    /// Callers, if the change affects callers.
    callers: Option<Vec<Consumer>>,
    /// Implementors, if it narrows a trait method declaration's claims.
    implementors: Option<Vec<Consumer>>,
}

impl fmt::Display for Affected {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (word, list) in [
            ("consumers", &self.callers),
            ("implementors", &self.implementors),
        ] {
            let Some(list) = list else { continue };
            if list.is_empty() {
                writeln!(f, "      {word}: none")?;
                continue;
            }
            writeln!(f, "      {word}:")?;
            let mut heading = None;
            for consumer in list {
                if heading != Some(&consumer.heading) {
                    writeln!(f, "        {}", consumer.heading)?;
                    heading = Some(&consumer.heading);
                }
                writeln!(f, "          {consumer}")?;
            }
        }
        Ok(())
    }
}

/// The order the Markdown report lists consumers in, by kind: what the
/// lint fails or lets through first, what is fine last.
const MARKDOWN_KINDS: [Kind; 7] = [
    Kind::Breaks,
    Kind::Silenced,
    Kind::Asserted,
    Kind::Unclaimed,
    Kind::Inherits,
    Kind::Propagated,
    Kind::Absorbed,
];

impl Affected {
    /// The Markdown list items under a voided entry (#77), each line
    /// indented by `indent`: `consumers` and `implementors`, each grouped
    /// by kind, in [`MARKDOWN_KINDS`]' order, in the order the text lists
    /// them within a kind.
    pub(crate) fn markdown(&self, indent: &str) -> String {
        let mut out = String::new();
        for (word, list) in [
            ("consumers", &self.callers),
            ("implementors", &self.implementors),
        ] {
            let Some(list) = list else { continue };
            if list.is_empty() {
                out.push_str(&format!("{indent}- {word}: none\n"));
                continue;
            }
            out.push_str(&format!("{indent}- {word} ({}):\n", list.len()));
            for kind in MARKDOWN_KINDS {
                let of_kind: Vec<&Consumer> = list.iter().filter(|c| c.kind == kind).collect();
                if of_kind.is_empty() {
                    continue;
                }
                out.push_str(&format!(
                    "{indent}  - {} ({}):\n",
                    kind.name(),
                    of_kind.len()
                ));
                for consumer in of_kind {
                    out.push_str(&format!("{indent}    - {}\n", consumer.markdown()));
                }
            }
        }
        out
    }
}

impl Report {
    /// Adds a warning, printed before the report.
    pub fn warn(&mut self, warning: impl Into<String>) {
        self.warnings.push(warning.into());
    }

    /// Adds a note, printed before the report, after the warnings.
    pub fn note(&mut self, note: impl Into<String>) {
        self.notes.push(note.into());
    }

    /// Lists, under each voided entry, who it affects at head, from the
    /// head's facts: the callers of each function whose line it voids,
    /// classified (see the module's documentation), and for a narrowed trait
    /// method declaration, its implementors.
    ///
    /// First, a line removed whose path is still a function at head lost
    /// its claims or its coverage rather than being deleted or renamed, so
    /// it is voided, with its callers; one whose path is gone stays
    /// coverage.
    pub fn add_consumers(&mut self, graph: &Graph) {
        for file in &mut self.files {
            for entry in &mut file.entries {
                if entry.class == Class::Coverage
                    && let What::Function {
                        path,
                        old: Some(_),
                        new: None,
                    } = &entry.what
                    && graph.has(&file.name, path)
                {
                    entry.class = Class::Voided;
                    entry.changes.push(Change::affecting(
                        Class::Voided,
                        "still a function at head: it lost its claims or its coverage".to_owned(),
                        Affects::Callers,
                    ));
                }
            }
            sort_entries(&mut file.entries);
        }

        let mut voided: BTreeSet<(String, String)> = BTreeSet::new();
        for file in &self.files {
            for entry in file.entries.iter().filter(|e| e.class == Class::Voided) {
                for path in voided_paths(&entry.what) {
                    voided.insert((file.name.clone(), path.to_owned()));
                }
            }
        }

        for file in &mut self.files {
            for entry in file.entries.iter_mut().filter(|e| e.class == Class::Voided) {
                let paths = voided_paths(&entry.what);
                if paths.is_empty() {
                    continue;
                }
                let subjects = graph.sorted(
                    paths
                        .iter()
                        .flat_map(|path| graph.at(&file.name, path))
                        .copied(),
                );
                let callers = entry.changes.is_empty()
                    || entry.changes.iter().any(|c| c.affects == Affects::Callers);
                let implementors = entry
                    .changes
                    .iter()
                    .any(|c| c.affects == Affects::Implementors);
                entry.consumers = Some(Affected {
                    callers: callers.then(|| graph.consumers(&subjects, &voided)),
                    implementors: implementors.then(|| graph.implementors_of(&subjects, &voided)),
                });
            }
        }
    }
}

/// The paths of the lines a voided entry voids: its own, or, for a
/// default, those of the lines it covers whose only change is its own.
fn voided_paths(what: &What) -> Vec<&str> {
    match what {
        What::Function { path, .. } | What::Duplicates { path } => vec![path.as_str()],
        What::Default { covered, .. } => covered.iter().map(String::as_str).collect(),
        // `dylint.toml`'s entries are never in a file's report: the facts
        // have no edges to functions outside the workspace, which is what
        // most of them are about.
        // A wire block (M4a) is about an encoding, not a function's claims.
        // An evidence line (M4b) is about tests, not a function's claims.
        What::File { .. }
        | What::Setting { .. }
        | What::Config { .. }
        | What::Wire { .. }
        | What::Evidence { .. } => Vec::new(),
    }
}

/// The lints a finding of `excess` is reported under.
fn lints_of(excess: &Excess) -> Vec<&'static str> {
    let mut lints = Vec::new();
    if !excess.effects.is_empty() {
        lints.push("warrant_effects");
    }
    if !excess.retry_hazards.is_empty() {
        lints.push("warrant_idempotent");
    }
    if excess.nondeterministic {
        lints.push("warrant_deterministic");
    }
    lints
}

/// Whether `marks` silence every one of `lints`: each is allowed,
/// expected or left at warn level on the line, so a finding of it passes
/// the build.
fn silences(marks: Option<&Marks>, lints: &[&str]) -> bool {
    marks.is_some_and(|marks| {
        lints.iter().all(|lint| {
            marks
                .allowed()
                .chain(marks.expected())
                .chain(marks.warned())
                .any(|silenced| silenced == *lint)
        })
    })
}

impl Graph {
    /// The callers of `subjects`, breadth-first, each classified against
    /// the claims of the subject it reaches.
    fn consumers(
        &self,
        subjects: &[DefHash],
        voided: &BTreeSet<(String, String)>,
    ) -> Vec<Consumer> {
        let new_claims: BTreeMap<DefHash, Option<Claims>> = subjects
            .iter()
            .map(|&subject| (subject, self.governing(subject).map(|g| g.claims)))
            .collect();
        let mut seen: BTreeSet<DefHash> = subjects.iter().copied().collect();
        // A function, the subject it reaches, and what it calls on the way
        // there (the subject last), empty for a subject.
        let mut queue: VecDeque<(DefHash, DefHash, Vec<DefHash>)> = subjects
            .iter()
            .map(|&subject| (subject, subject, Vec::new()))
            .collect();
        let mut found = Vec::new();
        while let Some((callee, subject, chain)) = queue.pop_front() {
            for caller in self.sorted(self.callers_of(callee)) {
                if !self.nodes.contains_key(&caller) || !seen.insert(caller) {
                    continue;
                }
                let kind = self.classify(caller, callee, new_claims[&subject].as_ref(), voided);
                let mut caller_chain = vec![callee];
                caller_chain.extend(&chain);
                found.push(self.consumer(caller, kind, &caller_chain, subjects.len() > 1));
                if kind.continues() {
                    queue.push_back((caller, subject, caller_chain));
                }
            }
        }
        sort_consumers(&mut found);
        found
    }

    /// How `caller` is affected by a callee that now claims `new` (`None`:
    /// no claims at all), reached through `callee`, what it calls on the
    /// way (the subject itself, or a function with no claims that calls
    /// it).
    fn classify(
        &self,
        caller: DefHash,
        callee: DefHash,
        new: Option<&Claims>,
        voided: &BTreeSet<(String, String)>,
    ) -> Kind {
        let Some(governing) = self.governing(caller) else {
            return Kind::Unclaimed;
        };
        let (file, path) = governing.line;
        if voided.contains(&(file.to_owned(), path.to_owned())) {
            return Kind::Propagated;
        }
        // A claims-table entry is an unchecked assertion: the lint checks
        // nothing in the body of a function whose claims come from one
        // (#52), so a callee that no longer fits them puts the entry in
        // doubt, and nothing reports it.
        let tabled = governing.marks.is_some_and(Marks::is_table);
        // A callee with no claims in the caller's own crate is followed into
        // its body, which the lint checked against the caller's claims
        // (#66): what it found there decides.
        let followed = self.follows.get(&(caller, callee));
        let lints: Vec<&str> = match new {
            None if tabled => return Kind::Asserted,
            None if followed.is_some_and(Vec::is_empty) => return Kind::Absorbed,
            None if followed.is_some() => {
                followed.into_iter().flatten().map(String::as_str).collect()
            }
            None => {
                // An unknown callee: an error under a checked property, a
                // warning otherwise.
                if governing.claims.checked_properties().is_empty() {
                    vec!["warrant_unknown_callee"]
                } else {
                    vec!["warrant_unverified"]
                }
            }
            Some(new) => {
                let in_body = new.excess_in_body_of(&governing.claims);
                if in_body.is_empty() {
                    // What an assertion skips is exactly what the lint does
                    // not check in the body.
                    return if new.excess_over(&governing.claims).is_empty() {
                        Kind::Absorbed
                    } else {
                        Kind::Asserted
                    };
                }
                if tabled {
                    return Kind::Asserted;
                }
                lints_of(&in_body)
            }
        };
        if silences(governing.marks, &lints) {
            Kind::Silenced
        } else {
            Kind::Breaks
        }
    }

    /// The impl methods of each subject that is a trait method declaration,
    /// against its new claims.
    fn implementors_of(
        &self,
        subjects: &[DefHash],
        voided: &BTreeSet<(String, String)>,
    ) -> Vec<Consumer> {
        let mut found = Vec::new();
        for &subject in subjects {
            let Some((bound, _)) = &self.nodes[&subject].line else {
                continue;
            };
            let impls = self.implementors.get(&subject).cloned().unwrap_or_default();
            for impl_fn in self.sorted(impls) {
                if !self.nodes.contains_key(&impl_fn) {
                    continue;
                }
                let node = &self.nodes[&impl_fn];
                let kind = match &node.line {
                    _ if voided.contains(&(node.file.clone(), node.path.clone())) => {
                        Kind::Propagated
                    }
                    Some((claims, marks)) => {
                        let excess = claims.excess_over(bound);
                        if excess.is_empty() {
                            Kind::Absorbed
                        } else if silences(Some(marks), &lints_of(&excess)) {
                            Kind::Silenced
                        } else {
                            Kind::Breaks
                        }
                    }
                    None if self.impl_of.get(&impl_fn).is_some_and(|&(_, i)| i) => Kind::Inherits,
                    None => Kind::Unclaimed,
                };
                found.push(self.consumer(impl_fn, kind, &[subject], subjects.len() > 1));
            }
        }
        sort_consumers(&mut found);
        found
    }

    /// `hash`, affected as `kind`, reaching the voided function through
    /// `chain` (what it calls, the voided function last). With
    /// `name_subject`, the voided function is named too: an entry voids
    /// more than one.
    fn consumer(
        &self,
        hash: DefHash,
        kind: Kind,
        chain: &[DefHash],
        name_subject: bool,
    ) -> Consumer {
        let node = &self.nodes[&hash];
        let name = |hash: &DefHash| {
            let other = &self.nodes[hash];
            Name {
                path: other.path.clone(),
                crate_name: (other.crate_name != node.crate_name).then(|| other.crate_name.clone()),
            }
        };
        let governing = self.governing(hash);
        let marks = governing
            .as_ref()
            .and_then(|governing| governing.marks)
            .filter(|marks| !marks.is_empty())
            .cloned();
        let held_to = governing
            .as_ref()
            .and_then(|governing| governing.held_to)
            .map(|trait_fn| name(&trait_fn));
        let claims = governing.map(|governing| governing.claims);
        let shown = if name_subject {
            chain
        } else {
            &chain[..chain.len().saturating_sub(1)]
        };
        let through = (!shown.is_empty()).then(|| {
            let word = if name_subject && shown.len() == 1 {
                "calls"
            } else {
                "through"
            };
            (word, shown.iter().map(name).collect())
        });
        Consumer {
            kind,
            file: node.file.clone(),
            heading: node.heading.clone(),
            depth: chain.len(),
            path: node.path.clone(),
            claims,
            marks,
            held_to,
            through,
        }
    }
}

/// By file, then by how far from the voided function, then by path.
fn sort_consumers(consumers: &mut [Consumer]) {
    consumers.sort_by(|a, b| {
        (&a.file, a.depth, &a.path, a.kind).cmp(&(&b.file, b.depth, &b.path, b.kind))
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::diff::diff;
    use crate::facts::{Function, ImplOf};

    /// A unit of crate `name.kind` with functions `(n, path, line)`,
    /// impls `(impl, trait, inherits)` and calls `(caller, callee)`.
    fn unit(
        name: &str,
        functions: &[(u128, &str, &str)],
        impls: &[(u128, u128, bool)],
        calls: &[(u128, u128)],
    ) -> Facts {
        let (crate_name, kind) = name.split_once('.').unwrap();
        Facts {
            lint_version: "0.0.0".to_owned(),
            crate_name: crate_name.to_owned(),
            kind: kind.to_owned(),
            functions: functions
                .iter()
                .map(|&(n, path, line)| Function {
                    hash: DefHash(n),
                    path: path.to_owned(),
                    line: (!line.is_empty()).then(|| {
                        let (claims, marks) = line.split_once("  # ").unwrap_or((line, ""));
                        let marks = if marks.is_empty() {
                            Marks::new()
                        } else {
                            Marks::parse(marks).unwrap()
                        };
                        (Claims::parse(claims).unwrap(), marks)
                    }),
                })
                .collect(),
            impls: impls
                .iter()
                .map(|&(i, t, inherits)| ImplOf {
                    impl_fn: DefHash(i),
                    trait_fn: DefHash(t),
                    inherits,
                })
                .collect(),
            calls: calls
                .iter()
                .map(|&(a, b)| (DefHash(a), DefHash(b)))
                .collect(),
            snapshot: None,
            ..Facts::default()
        }
    }

    fn file(name: &str, body: &str) -> (String, String) {
        let (crate_name, kind) = name.split_once('.').unwrap();
        (
            format!("{name}.claims"),
            format!(
                "# warrant claims v{}: crate `{crate_name}` ({kind}). Written by \
                 warrant-lint; do not edit.\n{body}",
                crate::SNAPSHOT_VERSION
            ),
        )
    }

    /// `store`'s `quote` gains `db_write`; `app`'s callers cover each class.
    #[test]
    fn each_class_of_caller() {
        let base = [
            file("store.lib", "quote = effects(db_read)\n"),
            file(
                "app.bin",
                "absorbs = effects(db_read, db_write)\n\
                 asserts = assert(idempotent), effects(db_read, db_write)\n\
                 breaks = effects(db_read)\n\
                 propagates = effects(db_read)\n\
                 silences = effects(db_read)  # allow(warrant_effects)\n\
                 top = effects(db_read)\n\
                 warns = effects(db_read)  # warn(warrant_effects)\n",
            ),
        ];
        let head = [
            file("store.lib", "quote = effects(db_read, db_write)\n"),
            file(
                "app.bin",
                "absorbs = effects(db_read, db_write)\n\
                 asserts = assert(idempotent), effects(db_read, db_write)\n\
                 breaks = effects(db_read)\n\
                 propagates = effects(db_read, db_write)\n\
                 silences = effects(db_read)  # allow(warrant_effects)\n\
                 top = effects(db_read)\n\
                 warns = effects(db_read)  # warn(warrant_effects)\n",
            ),
        ];
        let mut report = diff(base, head).unwrap();
        let graph = Graph::new([
            unit(
                "store.lib",
                &[(1, "quote", "effects(db_read, db_write)")],
                &[],
                &[],
            ),
            unit(
                "app.bin",
                &[
                    (10, "absorbs", "effects(db_read, db_write)"),
                    (
                        11,
                        "asserts",
                        "assert(idempotent), effects(db_read, db_write)",
                    ),
                    (12, "breaks", "effects(db_read)"),
                    (13, "propagates", "effects(db_read, db_write)"),
                    (14, "silences", "effects(db_read)  # allow(warrant_effects)"),
                    (15, "helper", ""),
                    (16, "top", "effects(db_read)"),
                    (17, "main", ""),
                    (18, "warns", "effects(db_read)  # warn(warrant_effects)"),
                ],
                &[],
                &[
                    (10, 1),
                    (11, 1),
                    (12, 1),
                    (13, 1),
                    (14, 1),
                    (15, 1),
                    (16, 15),
                    (17, 13),
                    (17, 10),
                    (18, 1),
                ],
            ),
        ]);
        report.add_consumers(&graph);
        assert_eq!(
            report.to_string(),
            "\
app (bin)
  voided:
    propagates = effects(db_read) -> effects(db_read, db_write)
      effect added: db_write
      consumers:
        app (bin)
          unclaimed: main
store (lib)
  voided:
    quote = effects(db_read) -> effects(db_read, db_write)
      effect added: db_write
      consumers:
        app (bin)
          absorbed: absorbs = effects(db_read, db_write)
          asserted: asserts = assert(idempotent), effects(db_read, db_write)
          breaks: breaks = effects(db_read)
          unclaimed: helper
          propagated: propagates = effects(db_read, db_write)
          silenced: silences = effects(db_read)  # allow(warrant_effects)
          silenced: warns = effects(db_read)  # warn(warrant_effects)
          breaks: top = effects(db_read)  (through helper)
"
        );
    }

    /// Lines from claims-table entries (#52): one widened in `dylint.toml`
    /// is voided like any other, with its callers in other crates; a caller
    /// whose claims come from an entry has its body checked by nothing, so
    /// one that no longer covers its callee is *asserted*, not *breaks*.
    #[test]
    fn lines_from_the_claims_table() {
        let base = [
            file(
                "store.lib",
                "legacy::sku = effects(db_read)  # table\nquote = effects(db_read)\n",
            ),
            file(
                "app.bin",
                "generated = effects(db_read)  # table\n\
                 generated_wide = effects(db_read, db_write)  # table\n\
                 sku_for = effects(db_read)\n",
            ),
        ];
        let head = [
            file(
                "store.lib",
                "legacy::sku = effects(db_read, network)  # table\n\
                 quote = effects(db_read, db_write)\n",
            ),
            base[1].clone(),
        ];
        let mut report = diff(base, head).unwrap();
        let graph = Graph::new([
            unit(
                "store.lib",
                &[
                    (1, "quote", "effects(db_read, db_write)"),
                    (2, "legacy::sku", "effects(db_read, network)  # table"),
                ],
                &[],
                &[],
            ),
            unit(
                "app.bin",
                &[
                    (10, "generated", "effects(db_read)  # table"),
                    (11, "generated_wide", "effects(db_read, db_write)  # table"),
                    (12, "sku_for", "effects(db_read)"),
                    (13, "main", ""),
                ],
                &[],
                &[(10, 1), (11, 1), (12, 2), (13, 10), (13, 12)],
            ),
        ]);
        report.add_consumers(&graph);
        assert_eq!(
            report.to_string(),
            "\
store (lib)
  voided:
    legacy::sku = effects(db_read) -> effects(db_read, network)  # table
      effect added: network
      consumers:
        app (bin)
          breaks: sku_for = effects(db_read)
    quote = effects(db_read) -> effects(db_read, db_write)
      effect added: db_write
      consumers:
        app (bin)
          asserted: generated = effects(db_read)  # table
          absorbed: generated_wide = effects(db_read, db_write)  # table
"
        );

        // A callee removed: unknown to the caller from the table too.
        let base = [file("store.lib", "quote = effects(db_read)\n")];
        let head = [file("store.lib", "")];
        let mut report = diff(base, head).unwrap();
        let graph = Graph::new([
            unit("store.lib", &[(1, "quote", "")], &[], &[]),
            unit(
                "app.bin",
                &[(10, "generated", "effects(db_read)  # table")],
                &[],
                &[(10, 1)],
            ),
        ]);
        report.add_consumers(&graph);
        assert!(
            report
                .to_string()
                .ends_with("          asserted: generated = effects(db_read)  # table\n"),
            "{report}"
        );
    }

    /// A removed line whose function is still there is voided, with its
    /// callers, who now call something unknown; one whose function is gone
    /// stays coverage.
    #[test]
    fn removed_lines_refined() {
        let base = [file(
            "store.lib",
            "gone = pure\nkept = pure\nuser = pure\nloose = effects(fs)\n",
        )];
        let head = [file("store.lib", "user = pure\nloose = effects(fs)\n")];
        let mut report = diff(base, head).unwrap();
        assert!(!report.is_voided());
        let graph = Graph::new([unit(
            "store.lib",
            &[
                (1, "kept", ""),
                (2, "user", "pure"),
                (3, "loose", "effects(fs)"),
            ],
            &[],
            &[(2, 1), (3, 1)],
        )]);
        report.add_consumers(&graph);
        assert!(report.is_voided());
        assert_eq!(
            report.to_string(),
            "\
store (lib)
  voided:
    removed: kept = pure
      still a function at head: it lost its claims or its coverage
      consumers:
        store (lib)
          breaks: loose = effects(fs)
          breaks: user = pure
  coverage:
    removed: gone = pure
"
        );
    }

    /// A trait method declaration widened lists the callers through the
    /// A callee that lost its claims is followed into its body by callers
    /// with claims in its own crate (#66): they are classified by what the
    /// lint found there, from the `follows` records, also through a helper
    /// with no claims; callers in other crates still see an unknown callee.
    #[test]
    fn removed_lines_followed() {
        use crate::facts::Follows;

        let base = [file(
            "store.lib",
            "kept = pure\nuser = pure\nloose = effects(fs)\nquiet = pure  # allow(warrant_effects)\n\
             far = pure\n",
        )];
        let head = [file(
            "store.lib",
            "user = pure\nloose = effects(fs)\nquiet = pure  # allow(warrant_effects)\nfar = pure\n",
        )];
        let mut report = diff(base, head).unwrap();
        let mut store = unit(
            "store.lib",
            &[
                (1, "kept", ""),
                (2, "user", "pure"),
                (3, "loose", "effects(fs)"),
                (4, "quiet", "pure  # allow(warrant_effects)"),
                (5, "helper", ""),
                (6, "far", "pure"),
            ],
            &[],
            &[(2, 1), (3, 1), (4, 1), (5, 1), (6, 5)],
        );
        let follows = |caller, helper, lints: &[&str]| Follows {
            caller: DefHash(caller),
            helper: DefHash(helper),
            lints: lints.iter().map(|lint| (*lint).to_owned()).collect(),
        };
        store.follows = vec![
            follows(2, 1, &[]),
            follows(3, 1, &["warrant_effects"]),
            follows(4, 1, &["warrant_effects"]),
            follows(6, 5, &["warrant_effects"]),
        ];
        let app = unit("app.bin", &[(10, "main", "effects(fs)")], &[], &[(10, 1)]);
        report.add_consumers(&Graph::new([store, app]));
        assert_eq!(
            report.to_string(),
            "\
store (lib)
  voided:
    removed: kept = pure
      still a function at head: it lost its claims or its coverage
      consumers:
        app (bin)
          breaks: main = effects(fs)
        store (lib)
          unclaimed: helper
          breaks: loose = effects(fs)
          silenced: quiet = pure  # allow(warrant_effects)
          absorbed: user = pure
          breaks: far = pure  (through helper)
"
        );
    }

    /// A trait method declaration widened lists the callers through the
    /// trait and the callers of impls held to it; narrowed, its
    /// implementors.
    #[test]
    fn trait_method_declarations() {
        let trait_unit = |line: &str| unit("store.lib", &[(1, "Notifier::notify", line)], &[], &[]);
        let app = unit(
            "app.bin",
            &[
                (10, "<Mailer as store::Notifier>::notify", ""),
                (
                    11,
                    "<Pager as store::Notifier>::notify",
                    "effects(console, network)",
                ),
                (12, "<Quiet as store::Notifier>::notify", "pure"),
                (13, "send_all", "effects(network)"),
                (14, "mail", "effects(network)"),
            ],
            &[(10, 1, true), (11, 1, false), (12, 1, false)],
            &[(13, 1), (14, 10)],
        );
        let widened = [file(
            "store.lib",
            "Notifier::notify = effects(console, network)  # trait\n",
        )];
        let original = [file(
            "store.lib",
            "Notifier::notify = effects(network)  # trait\n",
        )];
        let narrowed = [file("store.lib", "Notifier::notify = pure  # trait\n")];

        let mut report = diff(original.clone(), widened).unwrap();
        report.add_consumers(&Graph::new([
            trait_unit("effects(console, network)  # trait"),
            app.clone(),
        ]));
        assert_eq!(
            report.to_string(),
            "\
store (lib)
  voided:
    Notifier::notify = effects(network) -> effects(console, network)  # trait
      effect added: console (callers through the trait)
      consumers:
        app (bin)
          breaks: mail = effects(network)
          breaks: send_all = effects(network)
"
        );

        let mut report = diff(original, narrowed).unwrap();
        report.add_consumers(&Graph::new([trait_unit("pure  # trait"), app]));
        assert_eq!(
            report.to_string(),
            "\
store (lib)
  voided:
    Notifier::notify = effects(network) -> pure  # trait
      effect removed: network (implementors of the trait)
      property added: idempotent (implementors of the trait)
      property added: pure (implementors of the trait)
      implementors:
        app (bin)
          inherits: <Mailer as store::Notifier>::notify = pure, held to Notifier::notify in store
          breaks: <Pager as store::Notifier>::notify = effects(console, network)
          absorbed: <Quiet as store::Notifier>::notify = pure
"
        );
    }

    /// A default whose claims are voided lists the callers of every
    /// function whose line changed only as it did, naming which one each
    /// calls.
    #[test]
    fn a_voided_default() {
        let base = [file(
            "sim.lib",
            "# default `sim` = deterministic, pure\n\
             step = deterministic, pure  # default `sim`\n\
             tick = deterministic, pure  # default `sim`\n",
        )];
        let head = [file(
            "sim.lib",
            "# default `sim` = pure\n\
             step = pure  # default `sim`\n\
             tick = pure  # default `sim`\n",
        )];
        let mut report = diff(base, head).unwrap();
        report.add_consumers(&Graph::new([
            unit(
                "sim.lib",
                &[
                    (1, "step", "pure  # default `sim`"),
                    (2, "tick", "pure  # default `sim`"),
                ],
                &[],
                &[],
            ),
            unit(
                "app.bin",
                &[(10, "replay", "deterministic, pure"), (11, "draw", "pure")],
                &[],
                &[(10, 1), (11, 2), (10, 2)],
            ),
        ]));
        assert_eq!(
            report.to_string(),
            "\
sim (lib)
  voided:
    default `sim` = deterministic, pure -> pure  (2 functions)
      property removed: deterministic
      consumers:
        app (bin)
          absorbed: draw = pure  (calls tick in sim)
          breaks: replay = deterministic, pure  (calls step in sim)
"
        );
    }

    #[test]
    fn dump_and_stale_snapshots() {
        let mut store = unit(
            "store.lib",
            &[
                (1, "quote", "effects(db_read)"),
                (2, "helper", ""),
                (4, "<Hook as std::ops::Drop>::drop", ""),
            ],
            &[],
            &[(1, 2)],
        );
        store.snapshot = Some("# header\nquote = effects(db_read)\n".to_owned());
        store.exceeds.push(crate::facts::Exceeds {
            impl_fn: DefHash(2),
            trait_fn: "std::iter::Iterator::next".to_owned(),
            entry: Claims::parse("pure, deterministic").unwrap(),
            treated: None,
            may: None,
            entry_note: "the table".to_owned(),
            does: vec!["calls `now`, which has effect `clock`".to_owned()],
        });
        store.exceeds.push(crate::facts::Exceeds {
            impl_fn: DefHash(4),
            trait_fn: "std::ops::Drop::drop".to_owned(),
            entry: Claims::parse("pure, deterministic").unwrap(),
            treated: None,
            may: Some("`ext::f`".to_owned()),
            entry_note: "the table".to_owned(),
            does: vec!["calls `ext::f`, whose effects are unknown".to_owned()],
        });
        let mut app = unit(
            "app.bin",
            &[(10, "<X as store::T>::m", ""), (11, "main", "")],
            &[(10, 3, false)],
            &[(11, 1), (11, 10)],
        );
        app.vouched.push(crate::facts::Vouched {
            caller: DefHash(11),
            held: crate::facts::Held::Declared,
            claims: Claims::parse("pure").unwrap(),
            impl_fn: DefHash(2),
            used: Claims::parse("pure, deterministic").unwrap(),
            at: crate::facts::Location::parse("app/src/main.rs:4:5"),
            via: "calls `<store::Y as std::iter::Iterator>::next`".to_owned(),
        });
        let graph = Graph::new([store.clone(), app, store]);
        assert_eq!(
            graph.dump(),
            "\
app (bin)
  fn <X as store::T>::m
  fn main
  impl <X as store::T>::m of (a function in no unit)
  call main -> <X as store::T>::m
  call main -> quote in store
  vouched main (declared: pure) -> helper in store, taken as deterministic, pure: calls `<store::Y as std::iter::Iterator>::next`, at app/src/main.rs:4:5
  snapshot: none
store (lib)
  fn <Hook as std::ops::Drop>::drop
  fn helper
  fn quote = effects(db_read)
  call quote -> helper
  exceeds <Hook as std::ops::Drop>::drop of std::ops::Drop::drop = deterministic, pure, treated as unknown, may do more; it calls `ext::f`, whose effects are unknown
  exceeds helper of std::iter::Iterator::next = deterministic, pure, treated as unknown; it calls `now`, which has effect `clock`
  snapshot: 2 lines
"
        );
        let on_disk = [
            ("app.bin.claims".to_owned(), "x".to_owned()),
            (
                "store.lib.claims".to_owned(),
                "# header\nquote = effects(db_read)\n".to_owned(),
            ),
        ];
        assert_eq!(graph.stale_snapshots(&on_disk), ["app.bin.claims"]);
        assert!(graph.stale_snapshots(&on_disk[1..]).is_empty());
    }
}
