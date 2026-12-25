//! Collecting the facts the lint writes (Milestone 2, M2b, #49,
//! provisional): `cargo-warrant` runs `cargo dylint` on the whole workspace
//! with cargo's JSON messages, prints the diagnostics as cargo would, and
//! reads each workspace unit's facts file (`warrant_core::facts`).
//!
//! A unit is found two ways. Its `compiler-artifact` message names its
//! output, beside which the lint wrote `<crate><extra-filename>.warrant-facts`
//! when it last checked it; that covers units cargo did not recheck. A unit
//! the lint fails emits no such message, so the run also sets
//! `WARRANT_FACTS_RUN` to a fresh directory in which the lint notes every
//! facts file it writes; cargo does not track the variable, so setting it
//! rechecks nothing.
//!
//! A unit last checked by a lint that wrote no facts (an older one) has a
//! file that is missing or of another version. Its package is cleaned in
//! Dylint's target directory (`cargo clean -p`) and the run repeated once;
//! if that does not produce the file, it is an error.
//!
//! The run is on the whole workspace unless the arguments select packages
//! as cargo does (`-p`, `--package`, `--exclude`; #53). Then cargo checks
//! the selected packages and the workspace members they depend on, and the
//! lint runs on all of them (Dylint wraps rustc for every workspace member
//! cargo compiles), so the facts the cross-crate join needs are there.
//! Which packages those are is asked of `cargo tree` with the same
//! arguments before the run, so a selection that matches nothing fails at
//! once, and the members left out are told apart from those cargo did not
//! get to.
//!
//! The *test pass* (M4b, #100) is a second run with `--tests` among `cargo
//! check`'s arguments ([`collect_tests`]): it checks the workspace's test
//! targets (each library and binary built as a test harness, and each
//! integration test), whose facts hold only the `tested` records of the
//! evidence for codec claims. Its artifact messages are the test builds'
//! (`profile.test`); the units of the first run are fresh, so cargo does
//! not check them again.

mod stderr;

use std::collections::{BTreeMap, BTreeSet};
use std::io::{BufRead, BufReader, IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use serde_json::Value;
use warrant_core::facts::{FACTS_EXTENSION, Facts, FactsError};
use warrant_core::fingerprint::Package;

use crate::say;
use stderr::Summaries;

/// The variable the lint reads the run's directory from.
const RUN_VARIABLE: &str = "WARRANT_FACTS_RUN";

/// What a run of `cargo dylint` left: every workspace unit's facts, and the
/// workspace targets no unit was found for.
pub struct Collected {
    /// Each unit's facts, by the path of its file.
    pub units: Vec<Facts>,
    /// `crate (kind)` of each library or binary target of a workspace member
    /// with no facts: cargo did not get to it (a crate it depends on failed
    /// to build), or the arguments left it out.
    pub unchecked: Vec<String>,
    /// `(crate, kind)` of each of those, for the snapshot's file names.
    pub unchecked_targets: Vec<(String, String)>,
    /// `(crate, kind)` of each library or binary target of a workspace
    /// member that the arguments' package selection left out (a member
    /// neither selected nor a dependency of one, or the binary of a member
    /// that is only a dependency), and that has no facts: not checked, and
    /// not expected to be.
    pub unselected_targets: Vec<(String, String)>,
    /// How many errors rustc reported in the (last) run: the lint's, and
    /// any compile error (not counting "aborting due to" summaries). Only
    /// the lint's after [`collect_quietly`], which prints the others.
    pub errors: usize,
    /// The errors printed by a run that does not print the lint's findings.
    shown: BTreeSet<String>,
    /// Whether `cargo dylint` exited with success.
    pub succeeded: bool,
}

/// The package whose checks the lint links to claims (M4b, M4c).
const TESTING_PACKAGE: &str = "warrant-testing";

/// Whether a member of the workspace at `root` depends on
/// `warrant-testing` (M4c): whether a test may link golden bytes to a wire
/// group, so that the test targets need checking for them.
pub fn uses_warrant_testing(root: &Path) -> Result<bool, String> {
    Ok(Workspace::read(root)?
        .members
        .values()
        .any(|member| member.testing))
}

/// What `cargo metadata` says about the workspace.
pub(crate) struct Workspace {
    /// Member package ids to members.
    pub(crate) members: BTreeMap<String, Member>,
    /// `(crate, kind)` of every member's library and binary targets.
    pub(crate) targets: BTreeSet<(String, String)>,
    /// The target directory; Dylint checks in `dylint/target/<toolchain>`
    /// under it.
    pub(crate) target_dir: PathBuf,
}

/// A workspace member.
pub(crate) struct Member {
    pub(crate) name: String,
    pub(crate) version: String,
    /// The directory of its manifest.
    pub(crate) dir: PathBuf,
    /// `(crate, kind)` of its library and binary targets.
    pub(crate) targets: Vec<(String, String)>,
    /// Whether its library is a proc-macro crate.
    pub(crate) proc_macro: bool,
    /// The root source file of each of its targets, of every kind.
    pub(crate) sources: Vec<PathBuf>,
    /// Whether Flux checks it: `[package.metadata.flux] enabled = true`
    /// (`cargo warrant prove`, M3c).
    pub(crate) flux: bool,
    /// Whether Flux ignores its items unless an attribute says otherwise:
    /// `[package.metadata.flux.ignore] default = true` (#102).
    pub(crate) flux_ignore: bool,
    /// The members it depends on, normally or to build, by package id
    /// (#110): path dependencies on a member's directory.
    pub(crate) depends_on: Vec<String>,
    /// Whether it depends on `warrant-testing`, of any kind (M4c): only
    /// then can its tests call `warrant_testing::golden`.
    pub(crate) testing: bool,
}

/// What the arguments given for `cargo dylint` say about which packages to
/// check, as cargo reads them.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct Packages {
    /// Packages named with `-p` or `--package`.
    named: bool,
    /// Packages left out with `--exclude`.
    excluded: bool,
    /// The whole workspace asked for (`--workspace`, or `--all` among
    /// `cargo check`'s arguments).
    workspace: bool,
    /// For `cargo tree`, to resolve the same packages: the selection, the
    /// features, the target, and how to treat the lockfile and the network.
    pub(crate) tree_args: Vec<String>,
}

impl Packages {
    /// Reads `dylint_args`: `cargo dylint`'s own arguments (its `-p` and
    /// `--workspace` are passed on to `cargo check`), then, after a `--`
    /// among them, `cargo check`'s.
    pub(crate) fn read(dylint_args: &[String]) -> Packages {
        let (dylint, check) = split(dylint_args);
        let mut packages = Packages::default();
        packages.scan(dylint, &[("-p", "--package")], &["--workspace"]);
        packages.scan(
            check,
            &[
                ("-p", "--package"),
                ("", "--exclude"),
                ("-F", "--features"),
                ("", "--target"),
            ],
            &[
                "--workspace",
                "--all",
                "--all-features",
                "--no-default-features",
                "--locked",
                "--frozen",
                "--offline",
            ],
        );
        packages
    }

    /// Records the options among `args` that take a value (`with_value`, a
    /// short name or `""` and a long one: `-p x`, `-px`, `--package x`,
    /// `--package=x`) or are `flags`; any other argument is not about
    /// packages.
    fn scan(&mut self, args: &[String], with_value: &[(&str, &str)], flags: &[&str]) {
        let mut args = args.iter();
        while let Some(arg) = args.next() {
            if flags.contains(&arg.as_str()) {
                let flag = if arg == "--all" || arg == "--workspace" {
                    self.workspace = true;
                    "--workspace"
                } else {
                    arg
                };
                self.tree_args.push(flag.to_owned());
                continue;
            }
            for &(short, long) in with_value {
                let value = if arg == long || (!short.is_empty() && arg == short) {
                    args.next().cloned()
                } else if let Some(value) = arg
                    .strip_prefix(long)
                    .and_then(|value| value.strip_prefix('='))
                {
                    Some(value.to_owned())
                } else if let Some(value) = arg
                    .strip_prefix(short)
                    .filter(|value| !short.is_empty() && !value.is_empty())
                {
                    Some(value.strip_prefix('=').unwrap_or(value).to_owned())
                } else {
                    continue;
                };
                match long {
                    "--package" => self.named = true,
                    "--exclude" => self.excluded = true,
                    _ => {}
                }
                self.tree_args.push(long.to_owned());
                self.tree_args.extend(value);
                break;
            }
        }
    }

    /// Whether the arguments choose packages, so the run may leave part of
    /// the workspace out.
    pub(crate) fn select(&self) -> bool {
        self.named || self.excluded
    }

    /// Whether `cargo-warrant` adds `--workspace`: unless the arguments
    /// name packages (which `--workspace` would override) or ask for the
    /// workspace themselves. `--exclude` alone goes with it.
    fn add_workspace(&self) -> bool {
        !self.named && !self.workspace
    }
}

/// `dylint_args` split at the first `--`: `cargo dylint`'s own, and
/// `cargo check`'s.
pub(crate) fn split(dylint_args: &[String]) -> (&[String], &[String]) {
    match dylint_args.iter().position(|arg| arg == "--") {
        Some(index) => (&dylint_args[..index], &dylint_args[index + 1..]),
        None => (dylint_args, &[]),
    }
}

/// One unit's facts file, and the package it is of, if an artifact message
/// named it.
struct Unit {
    file: PathBuf,
    package: Option<String>,
}

/// What became of reading one unit's facts.
enum Read {
    Facts(Box<Facts>),
    /// Missing, or written by another version of the lint or the format.
    Stale(String),
}

/// Runs `cargo dylint` in `root` with `dylint_args` (by default `--all`;
/// anything after a `--` among them goes to `cargo check`) on the whole
/// workspace, or on the packages they select, prints its diagnostics to
/// stderr, and collects every workspace unit's facts. First it notes on
/// stderr if the workspace pins warrant-lint at another commit
/// (`crate::version::rev_note`). Its warnings about keys of `dylint.toml`
/// that name nothing are replaced by what [`unmatched_keys`] finds (#126).
pub fn collect(root: &Path, dylint_args: &[String]) -> Result<Collected, String> {
    collect_printing(root, dylint_args, Mode::Printed, BTreeSet::new())
}

/// [`collect`], without printing the lint's diagnostics (its errors are
/// still counted), nor cargo's word that a crate failed for them: for `cargo
/// warrant prove`, which wants only the facts, and to which the lint's
/// findings before the proofs are written are noise. An error of rustc's own
/// (the crate does not compile) is printed, and not counted (#127).
pub fn collect_quietly(root: &Path, dylint_args: &[String]) -> Result<Collected, String> {
    collect_printing(root, dylint_args, Mode::Quiet, BTreeSet::new())
}

/// [`collect_quietly`], with the lint's findings capped at warnings
/// (`--cap-lints=warn` in `DYLINT_RUSTFLAGS`, which reaches only the
/// workspace's crates), so that a crate's denied findings don't stop cargo
/// before the units that depend on it: for `cargo warrant prove`, which
/// needs every unit's fingerprints (#110). The lint writes no claims
/// snapshot under the cap, and the findings are not counted as errors. An
/// error the cap does not reach is printed, unless `before`, the run this
/// one follows, printed it.
pub fn collect_capped(
    root: &Path,
    dylint_args: &[String],
    before: Collected,
) -> Result<Collected, String> {
    collect_printing(root, dylint_args, Mode::Capped, before.shown)
}

/// How [`collect_printing`] runs the lint, and what it does with its
/// diagnostics.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    /// Printed to stderr.
    Printed,
    /// Only counted, but for rustc's own errors ([`collect_quietly`]).
    Quiet,
    /// Capped at warnings, and printed as in `Quiet` ([`collect_capped`]).
    Capped,
}

fn collect_printing(
    root: &Path,
    dylint_args: &[String],
    mode: Mode,
    shown: BTreeSet<String>,
) -> Result<Collected, String> {
    // The facts are the lint's: say if the lint Dylint builds is at another
    // commit than this binary (#84).
    // (Once: a capped run follows another.)
    if let Some(note) = crate::version::rev_note(root, dylint_args).filter(|_| mode != Mode::Capped)
    {
        say!("{note}");
    }
    let workspace = Workspace::read(root)?;
    let packages = Packages::read(dylint_args);
    let run_dir = workspace
        .target_dir
        .join(format!("warrant-run-{}", std::process::id()));
    let result = collect_in(
        root,
        dylint_args,
        &packages,
        &workspace,
        &run_dir,
        mode,
        shown,
    );
    let _ = std::fs::remove_dir_all(&run_dir);
    result
}

/// What the test pass left (M4b): the facts of the test units, and the
/// errors it reported.
pub struct TestPass {
    /// Each test unit's facts (kind `test`).
    pub units: Vec<Facts>,
    /// The errors rustc reported, rendered: the lint's, and any compile
    /// error (not counting "aborting due to" summaries).
    pub errors: Vec<String>,
    /// Whether `cargo dylint` exited with success.
    pub succeeded: bool,
}

/// Runs `cargo dylint` in `root` with `dylint_args` as [`collect`] does,
/// with `--tests` added to `cargo check`'s arguments, and collects the
/// facts of the test units, without printing the diagnostics (those of the
/// units the first run checked would be said twice): the errors are
/// returned instead. For the evidence of codec claims (M4b), after a
/// [`collect`] that passed.
pub fn collect_tests(root: &Path, dylint_args: &[String]) -> Result<TestPass, String> {
    let workspace = Workspace::read(root)?;
    let packages = Packages::read(dylint_args);
    let run_dir = workspace
        .target_dir
        .join(format!("warrant-test-run-{}", std::process::id()));
    let mut args: Vec<String> = dylint_args.to_vec();
    if !args.iter().any(|arg| arg == "--") {
        args.push("--".to_owned());
    }
    args.push("--tests".to_owned());
    let result = gather(
        root,
        &args,
        &packages,
        &workspace,
        &run_dir,
        true,
        Mode::Printed,
    );
    let _ = std::fs::remove_dir_all(&run_dir);
    let Gathered {
        facts,
        diagnostics,
        succeeded,
        summaries: _,
    } = result?;
    Ok(TestPass {
        units: facts
            .into_iter()
            .filter(|unit| unit.kind == "test")
            .collect(),
        errors: diagnostics
            .into_iter()
            .filter(|reported| reported.error)
            .map(|reported| reported.rendered)
            .collect(),
        succeeded,
    })
}

/// What [`gather`] read: the facts, the diagnostics, each with whether it
/// is an error, whether `cargo dylint` succeeded, and the lines held back
/// of its stderr, unless the mode is [`Mode::Printed`].
struct Gathered {
    facts: Vec<Facts>,
    diagnostics: Vec<Reported>,
    succeeded: bool,
    summaries: Summaries,
}

/// Runs `cargo dylint` and reads the facts of the units it names,
/// rechecking those whose facts are missing or stale once. With `tests`,
/// the units are the test builds'.
fn gather(
    root: &Path,
    dylint_args: &[String],
    packages: &Packages,
    workspace: &Workspace,
    run_dir: &Path,
    tests: bool,
    mode: Mode,
) -> Result<Gathered, String> {
    let (mut units, mut diagnostics, mut status, mut summaries) =
        run(root, dylint_args, packages, workspace, run_dir, tests, mode)?;
    let mut read = read_all(&units)?;
    let stale: BTreeSet<String> = units
        .iter()
        .zip(&read)
        .filter(|(_, read)| matches!(read, Read::Stale(_)))
        .filter_map(|(unit, _)| unit.package.clone())
        .collect();
    if !stale.is_empty() {
        let names: Vec<&str> = stale.iter().map(String::as_str).collect();
        say!(
            "warrant: rechecking {}: the facts warrant-lint writes are missing or from another \
             version",
            names.join(", ")
        );
        clean(root, workspace, &stale)?;
        (units, diagnostics, status, summaries) =
            run(root, dylint_args, packages, workspace, run_dir, tests, mode)?;
        read = read_all(&units)?;
    }
    let mut facts = Vec::new();
    for (unit, read) in units.into_iter().zip(read) {
        match read {
            Read::Facts(unit_facts) => facts.push(*unit_facts),
            Read::Stale(problem) => {
                return Err(format!(
                    "no usable facts for `{}` even after a recheck: {problem}; is \
                     `cargo dylint` running warrant-lint {}?",
                    unit.file.display(),
                    env!("CARGO_PKG_VERSION")
                ));
            }
        }
    }
    Ok(Gathered {
        facts,
        diagnostics,
        succeeded: status,
        summaries,
    })
}

fn collect_in(
    root: &Path,
    dylint_args: &[String],
    packages: &Packages,
    workspace: &Workspace,
    run_dir: &Path,
    mode: Mode,
    mut shown: BTreeSet<String>,
) -> Result<Collected, String> {
    // Before the run, so that a selection cargo can't resolve fails fast.
    let expected = workspace.expected(root, packages)?;
    let Gathered {
        facts,
        diagnostics,
        succeeded: status,
        summaries,
    } = gather(root, dylint_args, packages, workspace, run_dir, false, mode)?;
    let counted = |reported: &Reported| {
        reported.error && (mode == Mode::Printed || reported.of_warrant_lint())
    };
    let mut errors = diagnostics
        .iter()
        .filter(|reported| counted(reported))
        .count();
    // Test units are the test pass's.
    let facts: Vec<Facts> = facts
        .into_iter()
        .filter(|unit| unit.kind != "test")
        .collect();
    if mode != Mode::Printed {
        print_unexplained(&diagnostics, &summaries, &mut shown);
    } else {
        // The lint's warnings about keys that name nothing may be old ones
        // cargo had cached, so they are decided here (#126). An error of
        // the lint's is not: cargo never caches a crate that fails.
        for reported in &diagnostics {
            if reported.unmatched.is_none() || reported.error {
                say::stderr(reported.rendered.as_bytes());
            }
        }
        for (error, unmatched) in unmatched_keys(root, workspace, &facts) {
            let printed = |reported: &Reported| {
                reported.error && reported.unmatched.as_ref() == Some(&unmatched.message)
            };
            if !diagnostics.iter().any(printed) {
                say::stderr(render(error, &unmatched).as_bytes());
                errors += usize::from(error);
            }
        }
    }
    let found: BTreeSet<(String, String)> = facts
        .iter()
        .map(|unit| (unit.crate_name.clone(), unit.kind.clone()))
        .collect();
    let unchecked_targets: Vec<(String, String)> = expected.difference(&found).cloned().collect();
    let unselected_targets: Vec<(String, String)> = workspace
        .targets
        .iter()
        .filter(|target| !expected.contains(*target) && !found.contains(*target))
        .cloned()
        .collect();
    let unchecked = unchecked_targets
        .iter()
        .map(|(name, kind)| format!("{name} ({kind})"))
        .collect();
    Ok(Collected {
        units: facts,
        unchecked,
        unchecked_targets,
        unselected_targets,
        errors,
        shown,
        succeeded: status,
    })
}

/// The keys of `dylint.toml`'s `[warrant_lint.default]` and
/// `[warrant_lint.implicit_panics]` that name nothing (#126), from what
/// cargo says of the workspace now and the modules of the `units` checked,
/// each with whether it is an error ([`warrant_core::unmatched::report`]).
/// None if `dylint.toml` does not read, which the lint reports.
fn unmatched_keys(
    root: &Path,
    workspace: &Workspace,
    units: &[Facts],
) -> Vec<(bool, warrant_core::unmatched::Unmatched)> {
    let Some(settings) = std::fs::read_to_string(root.join("dylint.toml"))
        .ok()
        .and_then(|text| crate::settings(&text).ok())
    else {
        return Vec::new();
    };
    let keys = warrant_core::unmatched::keys(&settings.defaults, &settings.implicit_modules);
    if keys.is_empty() {
        return Vec::new();
    }
    let crates: Vec<warrant_core::unmatched::Crate> = workspace
        .members
        .values()
        .flat_map(|member| {
            member
                .targets
                .iter()
                .map(|(name, kind)| warrant_core::unmatched::Crate {
                    name: name.clone(),
                    bin: kind == "bin",
                    dir: member.dir.display().to_string(),
                    package: member.name.clone(),
                })
        })
        .collect();
    // The dependencies, whose crates only a name that is no member's needs.
    let known = if keys
        .iter()
        .any(|key| !crates.iter().any(|krate| krate.name == key.krate()))
    {
        known_crates(root)
    } else {
        None
    };
    warrant_core::unmatched::report(&keys, &crates, known.as_ref(), units)
}

/// A key that names nothing, as rustc renders a diagnostic with no place in
/// the source.
fn render(error: bool, unmatched: &warrant_core::unmatched::Unmatched) -> String {
    let level = if error { "error" } else { "warning" };
    let mut text = format!("{level}: {}\n", unmatched.message);
    for note in &unmatched.notes {
        text.push_str(&format!("  = note: {note}\n"));
    }
    for help in &unmatched.helps {
        text.push_str(&format!("  = help: {help}\n"));
    }
    text.push('\n');
    text
}

impl Workspace {
    pub(crate) fn read(root: &Path) -> Result<Workspace, String> {
        let output = cargo()
            .current_dir(root)
            .args([
                "metadata",
                "--color",
                "never",
                "--format-version",
                "1",
                "--no-deps",
                "--offline",
            ])
            .output()
            .map_err(|error| format!("could not run `cargo metadata`: {error}"))?;
        if !output.status.success() {
            return Err(format!(
                "`cargo metadata` failed: {}",
                cargo_error(&output.stderr)
            ));
        }
        let metadata: Value = serde_json::from_slice(&output.stdout)
            .map_err(|error| format!("`cargo metadata` printed something unreadable: {error}"))?;
        let unreadable = || "`cargo metadata` printed something unexpected".to_owned();
        let member_ids: BTreeSet<&str> = metadata["workspace_members"]
            .as_array()
            .ok_or_else(unreadable)?
            .iter()
            .filter_map(Value::as_str)
            .collect();
        let mut members = BTreeMap::new();
        let mut targets = BTreeSet::new();
        let mut dependency_dirs: Vec<(String, PathBuf)> = Vec::new();
        for package in metadata["packages"].as_array().ok_or_else(unreadable)? {
            let (Some(id), Some(name)) = (package["id"].as_str(), package["name"].as_str()) else {
                return Err(unreadable());
            };
            if !member_ids.contains(id) {
                continue;
            }
            let (Some(version), Some(dir)) = (
                package["version"].as_str(),
                package["manifest_path"]
                    .as_str()
                    .and_then(|path| Path::new(path).parent()),
            ) else {
                return Err(unreadable());
            };
            let mut member = Member {
                name: name.to_owned(),
                version: version.to_owned(),
                dir: dir.to_path_buf(),
                targets: Vec::new(),
                proc_macro: false,
                sources: Vec::new(),
                flux: package["metadata"]["flux"]["enabled"].as_bool() == Some(true),
                flux_ignore: package["metadata"]["flux"]["ignore"]["default"].as_bool()
                    == Some(true),
                depends_on: Vec::new(),
                testing: false,
            };
            for dependency in package["dependencies"].as_array().into_iter().flatten() {
                member.testing |= dependency["name"].as_str() == Some(TESTING_PACKAGE);
                if dependency["kind"].as_str() == Some("dev") {
                    continue;
                }
                if let Some(path) = dependency["path"].as_str() {
                    dependency_dirs.push((id.to_owned(), PathBuf::from(path)));
                }
            }
            for target in package["targets"].as_array().ok_or_else(unreadable)? {
                let kinds: Vec<&str> = target["kind"]
                    .as_array()
                    .ok_or_else(unreadable)?
                    .iter()
                    .filter_map(Value::as_str)
                    .collect();
                if let Some(source) = target["src_path"].as_str() {
                    member.sources.push(PathBuf::from(source));
                }
                member.proc_macro |= kinds.contains(&"proc-macro");
                let kind = if kinds.contains(&"bin") {
                    "bin"
                } else if kinds.iter().any(|kind| is_library(kind)) {
                    "lib"
                } else {
                    continue;
                };
                let crate_name = target["name"].as_str().ok_or_else(unreadable)?;
                let target = (crate_name.replace('-', "_"), kind.to_owned());
                targets.insert(target.clone());
                member.targets.push(target);
            }
            members.insert(id.to_owned(), member);
        }
        let by_dir: BTreeMap<PathBuf, String> = members
            .iter()
            .map(|(id, member): (&String, &Member)| (member.dir.clone(), id.clone()))
            .collect();
        for (id, dir) in dependency_dirs {
            if let (Some(on), Some(member)) = (by_dir.get(&dir), members.get_mut(&id))
                && !member.depends_on.contains(on)
            {
                member.depends_on.push(on.clone());
            }
        }
        let target_dir = metadata["target_directory"]
            .as_str()
            .ok_or_else(unreadable)?;
        Ok(Workspace {
            members,
            targets,
            target_dir: PathBuf::from(target_dir),
        })
    }

    /// `(crate, kind)` of the targets a run with `packages` is expected to
    /// check: every target, unless the arguments select packages; then the
    /// library and binary targets of the members selected, and the library
    /// of each member they depend on, normally or to build, as `cargo tree`
    /// resolves the same arguments.
    fn expected(
        &self,
        root: &Path,
        packages: &Packages,
    ) -> Result<BTreeSet<(String, String)>, String> {
        if !packages.select() {
            return Ok(self.targets.clone());
        }
        let mut command = cargo();
        command
            .current_dir(root)
            .args([
                "tree",
                "--color",
                "never",
                "--edges",
                "normal,build",
                "--prefix",
                "depth",
                "--format",
                "{p}",
            ])
            .args(&packages.tree_args);
        if packages.add_workspace() {
            command.arg("--workspace");
        }
        let output = command
            .output()
            .map_err(|error| format!("could not run `cargo tree`: {error}"))?;
        if !output.status.success() {
            let stderr = cargo_error(&output.stderr);
            let stderr = stderr.as_str();
            return Err(format!(
                "could not resolve the packages the arguments select: {}",
                stderr.strip_prefix("error: ").unwrap_or(stderr)
            ));
        }
        let (selected, dependencies) = self.tree_members(&String::from_utf8_lossy(&output.stdout));
        let mut expected = BTreeSet::new();
        for (id, member) in &self.members {
            for target in &member.targets {
                if selected.contains(id.as_str())
                    || (target.1 == "lib" && dependencies.contains(id.as_str()))
                {
                    expected.insert(target.clone());
                }
            }
        }
        Ok(expected)
    }

    /// How `cargo tree --format {p}` prints each member, to its package id.
    pub(crate) fn printed(&self) -> BTreeMap<String, &str> {
        // A path package is printed `<name> v<version>[ (proc-macro)] (<dir>)`.
        let mut printed = BTreeMap::new();
        for (id, member) in &self.members {
            let (name, version, dir) = (&member.name, &member.version, member.dir.display());
            printed.insert(format!("{name} v{version} ({dir})"), id.as_str());
            printed.insert(
                format!("{name} v{version} (proc-macro) ({dir})"),
                id.as_str(),
            );
        }
        printed
    }

    /// The members in what `cargo tree --prefix depth --format {p}`
    /// printed, by package id: those at depth 0 (selected), and those
    /// deeper (depended on).
    fn tree_members(&self, tree: &str) -> (BTreeSet<&str>, BTreeSet<&str>) {
        let printed = self.printed();
        let mut selected = BTreeSet::new();
        let mut dependencies = BTreeSet::new();
        for line in tree.lines() {
            let package = line.trim_start_matches(|c: char| c.is_ascii_digit());
            let depth = &line[..line.len() - package.len()];
            // `(*)`: printed in full above.
            let package = package.strip_suffix(" (*)").unwrap_or(package);
            if let Some(&id) = printed.get(package) {
                if depth == "0" {
                    selected.insert(id);
                } else {
                    dependencies.insert(id);
                }
            }
        }
        (selected, dependencies)
    }
}

/// Whether a target of kind `kind` is a library.
fn is_library(kind: &str) -> bool {
    matches!(
        kind,
        "lib" | "rlib" | "dylib" | "cdylib" | "staticlib" | "proc-macro"
    )
}

/// What `cargo metadata` says about the workspace and its dependencies, if
/// it can without the network.
fn full_metadata(root: &Path) -> Option<Value> {
    let output = cargo()
        .current_dir(root)
        .args([
            "metadata",
            "--color",
            "never",
            "--format-version",
            "1",
            "--offline",
        ])
        .output()
        .ok()?;
    serde_json::from_slice(&output.stdout).ok()
}

/// The crate names a key of `dylint.toml` may start with (#126): those of
/// every target of a workspace member, examples and tests included, and of
/// every library they depend on. `None` if `cargo metadata` can't say.
fn known_crates(root: &Path) -> Option<BTreeSet<String>> {
    let metadata = full_metadata(root)?;
    let members: BTreeSet<&str> = metadata["workspace_members"]
        .as_array()?
        .iter()
        .filter_map(Value::as_str)
        .collect();
    let mut known = BTreeSet::new();
    for package in metadata["packages"].as_array()? {
        let member = members.contains(package["id"].as_str()?);
        for target in package["targets"].as_array()? {
            let library = target["kind"]
                .as_array()?
                .iter()
                .filter_map(Value::as_str)
                .any(is_library);
            if member || library {
                known.insert(target["name"].as_str()?.replace('-', "_"));
            }
        }
    }
    Some(known)
}

/// The packages outside the workspace, by the crate names of their
/// libraries, as `cargo metadata` gives them, for the fingerprints `cargo
/// warrant facts` prints (M3c): each with its version and where it comes
/// from, `registry` or `git <commit>`. A path dependency outside the
/// workspace is left out (nothing identifies its code, so a fingerprint
/// counts it open). Empty if `cargo metadata` can't say without the
/// network.
pub(crate) fn packages(root: &Path) -> BTreeMap<String, BTreeSet<Package>> {
    let mut packages: BTreeMap<String, BTreeSet<Package>> = BTreeMap::new();
    let Some(metadata) = full_metadata(root) else {
        return packages;
    };
    let members: BTreeSet<&str> = metadata["workspace_members"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .collect();
    for package in metadata["packages"].as_array().into_iter().flatten() {
        let (Some(id), Some(name), Some(version)) = (
            package["id"].as_str(),
            package["name"].as_str(),
            package["version"].as_str(),
        ) else {
            continue;
        };
        let source = match package["source"].as_str() {
            Some(source) if source.starts_with("registry+") || source.starts_with("sparse+") => {
                "registry".to_owned()
            }
            Some(source) if source.starts_with("git+") => match source.rsplit_once('#') {
                Some((_, commit)) => format!("git {commit}"),
                None => continue,
            },
            _ => continue,
        };
        if members.contains(id) {
            continue;
        }
        for target in package["targets"].as_array().into_iter().flatten() {
            let library = target["kind"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .any(is_library);
            if let (true, Some(crate_name)) = (library, target["name"].as_str()) {
                packages
                    .entry(crate_name.replace('-', "_"))
                    .or_default()
                    .insert(Package {
                        name: name.to_owned(),
                        version: version.to_owned(),
                        source: source.clone(),
                    });
            }
        }
    }
    packages
}

/// `cargo`, as the one that ran this command if it did.
pub(crate) fn cargo() -> Command {
    Command::new(std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into()))
}

/// The variable that turns on the backtraces `std::backtrace` and `anyhow`
/// capture for errors, apart from panics.
const LIB_BACKTRACE_VARIABLE: &str = "RUST_LIB_BACKTRACE";

/// Keeps library backtraces out of `cargo dylint`'s errors unless the user
/// asked for them with `RUST_LIB_BACKTRACE` (`user_set`). `cargo dylint`
/// reports a failed build with an `anyhow` error, which carries a stack
/// backtrace whenever `RUST_BACKTRACE` is set, as it often is in a
/// developer's shell or CI: a page of `cargo dylint`'s own frames under the
/// lint's diagnostics, about nothing the user can fix. A panic's backtrace
/// still follows `RUST_BACKTRACE`.
fn quiet_lib_backtraces(command: &mut Command, user_set: bool) {
    if !user_set {
        command.env(LIB_BACKTRACE_VARIABLE, "0");
    }
}

/// The variable cargo reads whether to colour its output from.
const COLOR_VARIABLE: &str = "CARGO_TERM_COLOR";

/// Keeps cargo's colours in `cargo dylint`'s output, now piped through
/// `cargo-warrant` rather than written to the terminal: when this process's
/// stderr is a terminal (`terminal`), cargo is told to colour as it would
/// have, unless the user said whether to with `CARGO_TERM_COLOR`
/// (`user_set`). A `--color` among `cargo check`'s arguments still wins.
fn keep_colours(command: &mut Command, terminal: bool, user_set: bool) {
    if terminal && !user_set {
        command.env(COLOR_VARIABLE, "always");
    }
}

/// Settles cargo-dylint's error block (#75; [`stderr`]): removes the command
/// file it names, if it is plainly cargo-dylint's, in `temp_dir`, and
/// prints the block to `out`, without the file's name if it is gone, unless
/// it only says the build failed and the run printed error diagnostics
/// (`errors`), which explain why and which `cargo warrant` counts in its
/// summary.
fn print_error_block(
    block: &stderr::ErrorBlock,
    errors: bool,
    temp_dir: &Path,
    mut out: impl Write,
) {
    let gone = block
        .command_file()
        .is_some_and(|file| stderr::remove_command_file(&file, temp_dir));
    if errors && block.compilation_failed() {
        return;
    }
    let _ = out.write_all(&block.printed(gone));
    let _ = out.flush();
}

/// Prints what a run that does not print the lint's findings must not hide
/// (#127): each error that is not one of Warrant's lints', and cargo's
/// summary of each crate that failed for more than those. An error among
/// `shown`, those printed so far, is not said again, and the others are
/// added.
fn print_unexplained(
    diagnostics: &[Reported],
    summaries: &Summaries,
    shown: &mut BTreeSet<String>,
) {
    let mut explained = BTreeSet::new();
    let mut others = BTreeSet::new();
    for reported in diagnostics.iter().filter(|reported| reported.error) {
        let packages = if reported.of_warrant_lint() || !shown.insert(reported.rendered.clone()) {
            &mut explained
        } else {
            say::stderr(reported.rendered.as_bytes());
            &mut others
        };
        packages.extend(reported.package.clone());
    }
    let explained = explained.difference(&others).cloned().collect();
    say::stderr(&summaries.printed(&explained));
}

/// A diagnostic of a run.
struct Reported {
    /// As cargo renders it.
    rendered: String,
    error: bool,
    /// The lint's name, or rustc's code for the error, if it has one.
    code: Option<String>,
    /// The workspace's package it is in.
    package: Option<String>,
    /// The message, if it is the lint's about a key of `dylint.toml` that
    /// names nothing ([`unmatched_keys`]).
    unmatched: Option<String>,
}

impl Reported {
    /// Whether it is of one of Warrant's lints, all named `warrant_...`.
    fn of_warrant_lint(&self) -> bool {
        self.code
            .as_ref()
            .is_some_and(|code| code.starts_with("warrant_"))
    }
}

/// What one run of `cargo dylint` gave: the units, each diagnostic, whether
/// it succeeded, and the lines held back of its stderr.
type Run = (Vec<Unit>, Vec<Reported>, bool, Summaries);

/// Runs `cargo dylint` once, and returns the units of the workspace it
/// checked or found checked (sorted by facts file, without repeats), each
/// diagnostic as cargo renders it, in order, with whether it is an error
/// (rustc's "aborting due to" summary is not counted), whether it exited
/// with success, and, unless `mode` is [`Mode::Printed`], cargo's summaries
/// of the crates that failed, which are then not printed.
fn run(
    root: &Path,
    dylint_args: &[String],
    packages: &Packages,
    workspace: &Workspace,
    run_dir: &Path,
    tests: bool,
    mode: Mode,
) -> Result<Run, String> {
    let _ = std::fs::remove_dir_all(run_dir);
    std::fs::create_dir_all(run_dir)
        .map_err(|error| format!("could not create `{}`: {error}", run_dir.display()))?;
    let (ours, check) = split(dylint_args);
    let mut command = cargo();
    command.current_dir(root).arg("dylint");
    if ours.is_empty() {
        command.arg("--all");
    } else {
        command.args(ours);
    }
    if packages.add_workspace() {
        command.arg("--workspace");
    }
    quiet_lib_backtraces(
        &mut command,
        std::env::var_os(LIB_BACKTRACE_VARIABLE).is_some(),
    );
    command
        .args(["--", "--message-format=json", "--keep-going"])
        .args(check)
        .env(RUN_VARIABLE, run_dir)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    keep_colours(
        &mut command,
        std::io::stderr().is_terminal(),
        std::env::var_os(COLOR_VARIABLE).is_some(),
    );
    if mode == Mode::Capped {
        let mut flags = std::env::var("DYLINT_RUSTFLAGS").unwrap_or_default();
        if !flags.is_empty() {
            flags.push(' ');
        }
        flags.push_str("--cap-lints=warn");
        command.env("DYLINT_RUSTFLAGS", flags);
    }
    let mut child = command
        .spawn()
        .map_err(|error| format!("could not run `cargo dylint`: {error}"))?;
    let stdout = child.stdout.take().expect("stdout is piped");
    let child_stderr = child.stderr.take().expect("stderr is piped");
    // Forwarded as it comes, but for the error block it may end with.
    let forwarding = std::thread::spawn(move || {
        let mut summaries = Summaries::default();
        let hold = (mode != Mode::Printed).then_some(&mut summaries);
        let block = stderr::forward(child_stderr, std::io::stderr(), hold);
        (block, summaries)
    });
    let mut units: BTreeMap<PathBuf, Option<String>> = BTreeMap::new();
    let mut diagnostics = Vec::new();
    for line in BufReader::new(stdout).lines() {
        let line =
            line.map_err(|error| format!("could not read `cargo dylint`'s output: {error}"))?;
        let Ok(message) = serde_json::from_str::<Value>(&line) else {
            continue;
        };
        match message["reason"].as_str() {
            Some("compiler-message") => {
                if let Some(rendered) = message["message"]["rendered"].as_str() {
                    let error = message["message"]["level"].as_str() == Some("error")
                        && !rendered.starts_with("error: aborting due to");
                    let code = message["message"]["code"]["code"].as_str();
                    let unmatched = code == Some(warrant_core::unmatched::LINT);
                    diagnostics.push(Reported {
                        rendered: rendered.to_owned(),
                        error,
                        code: code.map(str::to_owned),
                        package: message["package_id"]
                            .as_str()
                            .and_then(|id| workspace.members.get(id))
                            .map(|member| member.name.clone()),
                        unmatched: unmatched
                            .then(|| message["message"]["message"].as_str().map(str::to_owned))
                            .flatten(),
                    });
                }
            }
            Some("compiler-artifact") => {
                if let Some((file, package)) = artifact_facts(&message, workspace, tests) {
                    units.insert(file, Some(package));
                }
            }
            _ => {}
        }
    }
    let status = child
        .wait()
        .map_err(|error| format!("could not run `cargo dylint`: {error}"))?;
    let (block, summaries) = forwarding.join().unwrap_or_default();
    if let Some(block) = block {
        let errors = diagnostics.iter().any(|reported| reported.error);
        print_error_block(
            &block,
            errors,
            &std::env::temp_dir(),
            std::io::stderr().lock(),
        );
    }
    // The units the lint ran on in this run, failed ones included.
    let entries = std::fs::read_dir(run_dir)
        .map_err(|error| format!("could not read `{}`: {error}", run_dir.display()))?;
    for entry in entries {
        let path = entry
            .map_err(|error| format!("could not read `{}`: {error}", run_dir.display()))?
            .path();
        let text = std::fs::read_to_string(&path)
            .map_err(|error| format!("could not read `{}`: {error}", path.display()))?;
        units.entry(PathBuf::from(text.trim_end())).or_insert(None);
    }
    if units.is_empty() && !status.success() {
        // Nobody else will print them.
        for reported in diagnostics.iter().filter(|reported| reported.error) {
            say::stderr(reported.rendered.as_bytes());
        }
        say::stderr(&summaries.printed(&BTreeSet::new()));
        return Err(
            "`cargo dylint` failed before checking any crate of the workspace; see above"
                .to_owned(),
        );
    }
    Ok((
        units
            .into_iter()
            .map(|(file, package)| Unit { file, package })
            .collect(),
        diagnostics,
        status.success(),
        summaries,
    ))
}

/// For a `compiler-artifact` message of a library or binary of a
/// workspace member (not a test build, not a build script), where its facts
/// file is, and the package's name. With `tests`, of a test build instead
/// (M4b): a library or binary built as a test harness, or an integration
/// test.
fn artifact_facts(
    message: &Value,
    workspace: &Workspace,
    tests: bool,
) -> Option<(PathBuf, String)> {
    let package = &workspace.members.get(message["package_id"].as_str()?)?.name;
    if (message["profile"]["test"].as_bool() == Some(true)) != tests {
        return None;
    }
    let target = &message["target"];
    let kinds: Vec<&str> = target["kind"]
        .as_array()?
        .iter()
        .filter_map(Value::as_str)
        .collect();
    if !kinds
        .iter()
        .any(|kind| *kind == "bin" || is_library(kind) || (tests && *kind == "test"))
    {
        return None;
    }
    // `<dir>/lib<crate><extra>.rmeta`, `<dir>/<crate><extra>` and the like.
    let prefix = format!("{}-", target["name"].as_str()?.replace('-', "_"));
    message["filenames"]
        .as_array()?
        .iter()
        .filter_map(Value::as_str)
        .find_map(|file| {
            let path = Path::new(file);
            let name = path.file_name()?.to_str()?;
            let name = name
                .strip_prefix("lib")
                .filter(|n| n.starts_with(&prefix))
                .unwrap_or(name);
            if !name.starts_with(&prefix) {
                return None;
            }
            let stem = name.split_once('.').map_or(name, |(stem, _)| stem);
            Some(path.parent()?.join(format!("{stem}.{FACTS_EXTENSION}")))
        })
        .map(|file| (file, package.clone()))
}

/// Reads each unit's facts.
fn read_all(units: &[Unit]) -> Result<Vec<Read>, String> {
    units
        .iter()
        .map(|unit| {
            let text = match std::fs::read_to_string(&unit.file) {
                Ok(text) => text,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    return Ok(Read::Stale("the file is missing".to_owned()));
                }
                Err(error) => {
                    return Err(format!("could not read `{}`: {error}", unit.file.display()));
                }
            };
            match Facts::parse(&text) {
                Ok(facts) if facts.lint_version == env!("CARGO_PKG_VERSION") => {
                    Ok(Read::Facts(Box::new(facts)))
                }
                Ok(facts) => Ok(Read::Stale(format!(
                    "written by warrant-lint {}",
                    facts.lint_version
                ))),
                Err(error @ (FactsError::Version(_) | FactsError::NotAHeader)) => {
                    Ok(Read::Stale(error.to_string()))
                }
                Err(error) => Err(format!("`{}`: {error}", unit.file.display())),
            }
        })
        .collect()
}

/// Removes the check results of `packages` from each of Dylint's target
/// directories, so the next run checks them again.
fn clean(root: &Path, workspace: &Workspace, packages: &BTreeSet<String>) -> Result<(), String> {
    let dylint = workspace.target_dir.join("dylint").join("target");
    let Ok(entries) = std::fs::read_dir(&dylint) else {
        return Ok(());
    };
    let mut dirs: Vec<PathBuf> = entries
        .filter_map(|entry| Some(entry.ok()?.path()))
        .filter(|path| path.is_dir())
        .collect();
    dirs.sort();
    for dir in dirs {
        let mut command = cargo();
        command
            .current_dir(root)
            .args(["clean", "--quiet", "--offline", "--target-dir"])
            .arg(&dir);
        for package in packages {
            command.args(["-p", package]);
        }
        // Not on this process's stderr, which may be closed (#127).
        let output = command
            .output()
            .map_err(|error| format!("could not run `cargo clean`: {error}"))?;
        say::stderr(&output.stderr);
        if !output.status.success() {
            return Err(format!("`cargo clean` failed in `{}`", dir.display()));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn packages(args: &[&str]) -> Packages {
        Packages::read(&strings(args))
    }

    fn strings(args: &[&str]) -> Vec<String> {
        args.iter().map(|arg| arg.to_string()).collect()
    }

    /// The variables set on a command, by name.
    fn envs(command: &Command) -> Vec<(String, Option<String>)> {
        command
            .get_envs()
            .map(|(name, value)| {
                (
                    name.to_string_lossy().into_owned(),
                    value.map(|value| value.to_string_lossy().into_owned()),
                )
            })
            .collect()
    }

    #[test]
    fn library_backtraces_are_off_unless_asked_for() {
        let mut command = Command::new("cargo");
        quiet_lib_backtraces(&mut command, false);
        assert_eq!(
            envs(&command),
            [("RUST_LIB_BACKTRACE".to_owned(), Some("0".to_owned()))]
        );
        // The user's own setting is inherited, whatever it is.
        let mut command = Command::new("cargo");
        quiet_lib_backtraces(&mut command, true);
        assert_eq!(envs(&command), []);
    }

    #[test]
    fn colours_as_on_the_terminal() {
        // Piped through `cargo-warrant` to a terminal: coloured, as cargo
        // would have on its own.
        let mut command = Command::new("cargo");
        keep_colours(&mut command, true, false);
        assert_eq!(
            envs(&command),
            [("CARGO_TERM_COLOR".to_owned(), Some("always".to_owned()))]
        );
        // Not to a terminal, or with the user's own setting: inherited.
        for (terminal, user_set) in [(false, false), (true, true), (false, true)] {
            let mut command = Command::new("cargo");
            keep_colours(&mut command, terminal, user_set);
            assert_eq!(envs(&command), []);
        }
    }

    #[test]
    fn the_error_block_is_settled() {
        let dir = std::env::temp_dir().join(format!("warrant-block-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join(".tmpXy12Z9");
        let block = |file: &Path| {
            let text = format!(
                "Error: \rError: Compilation failed with toolchain `x`\n\nCaused by:\n    \
                 `cargo` command failed; the full command can be found in `{}`\n",
                file.display()
            );
            let mut out = Vec::new();
            stderr::forward(text.as_bytes(), &mut out, None).unwrap()
        };
        let settled = |file: &Path, errors: bool| {
            let mut out = Vec::new();
            print_error_block(&block(file), errors, &dir, &mut out);
            String::from_utf8(out).unwrap()
        };
        // With errors printed, the block is dropped; without, it is kept,
        // but no longer names the file. The file is removed either way.
        for (errors, printed) in [
            (true, ""),
            (
                false,
                "Error: \rError: Compilation failed with toolchain `x`\n\nCaused by:\n    \
                 `cargo` command failed\n",
            ),
        ] {
            std::fs::write(&file, "\"cargo\" \"check\"\n").unwrap();
            assert_eq!(settled(&file, errors), printed);
            assert!(!file.exists(), "{errors}");
        }
        // A file of another shape is left, and still named when the block
        // is kept.
        let other = dir.join("command.txt");
        std::fs::write(&other, "").unwrap();
        assert_eq!(settled(&other, true), "");
        assert!(settled(&other, false).contains("the full command can be found in"));
        assert!(other.exists());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn package_selection_in_the_arguments() {
        // None: the whole workspace, as before.
        let none = packages(&[
            "--path",
            "lint",
            "--",
            "--locked",
            "--message-format",
            "short",
        ]);
        assert_eq!(
            none,
            Packages {
                tree_args: strings(&["--locked"]),
                ..Packages::default()
            }
        );
        assert!(!none.select() && none.add_workspace());

        // `cargo check`'s, in each spelling.
        let check = packages(&[
            "--all",
            "--",
            "-p",
            "a",
            "-pb",
            "--package",
            "c",
            "--package=d",
            "-F",
            "x",
            "--features=y",
            "--target",
            "t",
            "--all-features",
        ]);
        assert_eq!(
            check.tree_args,
            strings(&[
                "--package",
                "a",
                "--package",
                "b",
                "--package",
                "c",
                "--package",
                "d",
                "--features",
                "x",
                "--features",
                "y",
                "--target",
                "t",
                "--all-features",
            ])
        );
        assert!(check.named && check.select() && !check.add_workspace());

        // `--exclude` alone goes with the `--workspace` `cargo-warrant`
        // adds; `--all` among `cargo check`'s is `--workspace`.
        let exclude = packages(&["--all", "--", "--exclude", "tool"]);
        assert!(exclude.excluded && exclude.select() && exclude.add_workspace());
        let exclude = packages(&["--all", "--", "--all", "--exclude=tool"]);
        assert_eq!(
            exclude.tree_args,
            strings(&["--workspace", "--exclude", "tool"])
        );
        assert!(exclude.select() && !exclude.add_workspace());

        // `cargo dylint`'s own `-p` and `--workspace`, passed on to `cargo
        // check`; its `--all` is about libraries.
        let dylint = packages(&["--all", "-p", "a", "--path", "lint"]);
        assert_eq!(dylint.tree_args, strings(&["--package", "a"]));
        assert!(dylint.select() && !dylint.add_workspace());
        let dylint = packages(&["--all", "--workspace"]);
        assert!(!dylint.select() && !dylint.add_workspace());
    }

    #[test]
    fn members_in_cargo_tree_output() {
        let member = |name: &str, dir: &str| Member {
            name: name.to_owned(),
            version: "0.1.0".to_owned(),
            dir: PathBuf::from(dir),
            targets: Vec::new(),
            proc_macro: false,
            sources: Vec::new(),
            flux: false,
            flux_ignore: false,
            depends_on: Vec::new(),
            testing: false,
        };
        let workspace = Workspace {
            members: BTreeMap::from([
                ("a-id".to_owned(), member("a", "/w/a")),
                ("b-id".to_owned(), member("b", "/w/b")),
                ("m-id".to_owned(), member("m", "/w/m")),
                ("tool-id".to_owned(), member("tool", "/w/tool")),
            ]),
            targets: BTreeSet::new(),
            target_dir: PathBuf::from("/w/target"),
        };
        // A package of the same name elsewhere is not the member.
        let tree = "\
0a v0.1.0 (/w/a)
1m v0.1.0 (proc-macro) (/w/m)
2syn v2.0.0
1b v0.1.0 (/w/b)
1a v0.1.0 (/elsewhere/a)
10a v0.1.0 (/w/a) (*)

0b v0.1.0 (/w/b) (*)
";
        let (selected, dependencies) = workspace.tree_members(tree);
        assert_eq!(selected, BTreeSet::from(["a-id", "b-id"]));
        assert_eq!(dependencies, BTreeSet::from(["a-id", "b-id", "m-id"]));
    }
}

/// What a failed `cargo` command printed to stderr, from its first `error`
/// line on. Cargo also prints status lines there, such as `Blocking waiting
/// for file lock on package cache` when another cargo holds the lock, which
/// depend on what else runs at the time and must not reach the output
/// (determinism). Without an `error` line, all of it, trimmed.
pub(crate) fn cargo_error(stderr: &[u8]) -> String {
    let stderr = String::from_utf8_lossy(stderr);
    let start = stderr
        .lines()
        .position(|line| line.starts_with("error"))
        .unwrap_or(0);
    stderr
        .lines()
        .skip(start)
        .collect::<Vec<_>>()
        .join("\n")
        .trim()
        .to_owned()
}

#[cfg(test)]
mod cargo_error_tests {
    use super::cargo_error;

    #[test]
    fn status_lines_before_the_error_are_dropped() {
        assert_eq!(
            cargo_error(
                b"    Blocking waiting for file lock on package cache\n\
                  error: package ID specification `nosuch` did not match any packages\n"
            ),
            "error: package ID specification `nosuch` did not match any packages"
        );
        assert_eq!(
            cargo_error(b"error: a\n\nCaused by:\n  b\n"),
            "error: a\n\nCaused by:\n  b"
        );
        assert_eq!(cargo_error(b"  something else \n"), "something else");
    }
}
