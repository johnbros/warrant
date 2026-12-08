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

use std::collections::{BTreeMap, BTreeSet};
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use serde_json::Value;
use warrant_core::facts::{FACTS_EXTENSION, Facts, FactsError};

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
    /// How many errors rustc reported in the (last) run: the lint's, and
    /// any compile error (not counting "aborting due to" summaries).
    pub errors: usize,
    /// Whether `cargo dylint` exited with success.
    pub succeeded: bool,
}

/// What `cargo metadata` says about the workspace.
struct Workspace {
    /// Member package ids to package names.
    members: BTreeMap<String, String>,
    /// `(crate, kind)` of every member's library and binary targets.
    targets: BTreeSet<(String, String)>,
    /// The target directory; Dylint checks in `dylint/target/<toolchain>`
    /// under it.
    target_dir: PathBuf,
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
/// anything after a `--` among them goes to `cargo check`), prints its
/// diagnostics to stderr, and collects every workspace unit's facts.
pub fn collect(root: &Path, dylint_args: &[String]) -> Result<Collected, String> {
    let workspace = Workspace::read(root)?;
    let run_dir = workspace
        .target_dir
        .join(format!("warrant-run-{}", std::process::id()));
    let result = collect_in(root, dylint_args, &workspace, &run_dir);
    let _ = std::fs::remove_dir_all(&run_dir);
    result
}

fn collect_in(
    root: &Path,
    dylint_args: &[String],
    workspace: &Workspace,
    run_dir: &Path,
) -> Result<Collected, String> {
    let (mut units, mut diagnostics, mut status) = run(root, dylint_args, workspace, run_dir)?;
    let mut read = read_all(&units)?;
    let stale: BTreeSet<String> = units
        .iter()
        .zip(&read)
        .filter(|(_, read)| matches!(read, Read::Stale(_)))
        .filter_map(|(unit, _)| unit.package.clone())
        .collect();
    if !stale.is_empty() {
        let names: Vec<&str> = stale.iter().map(String::as_str).collect();
        eprintln!(
            "warrant: rechecking {}: the facts warrant-lint writes are missing or from another \
             version",
            names.join(", ")
        );
        clean(root, workspace, &stale)?;
        (units, diagnostics, status) = run(root, dylint_args, workspace, run_dir)?;
        read = read_all(&units)?;
    }
    for (rendered, _) in &diagnostics {
        eprint!("{rendered}");
    }
    let errors = diagnostics.iter().filter(|(_, error)| *error).count();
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
    let found: BTreeSet<(String, String)> = facts
        .iter()
        .map(|unit| (unit.crate_name.clone(), unit.kind.clone()))
        .collect();
    let unchecked_targets: Vec<(String, String)> =
        workspace.targets.difference(&found).cloned().collect();
    let unchecked = unchecked_targets
        .iter()
        .map(|(name, kind)| format!("{name} ({kind})"))
        .collect();
    Ok(Collected {
        units: facts,
        unchecked,
        unchecked_targets,
        errors,
        succeeded: status,
    })
}

impl Workspace {
    fn read(root: &Path) -> Result<Workspace, String> {
        let output = cargo()
            .current_dir(root)
            .args([
                "metadata",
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
                String::from_utf8_lossy(&output.stderr).trim()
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
        for package in metadata["packages"].as_array().ok_or_else(unreadable)? {
            let (Some(id), Some(name)) = (package["id"].as_str(), package["name"].as_str()) else {
                return Err(unreadable());
            };
            if !member_ids.contains(id) {
                continue;
            }
            members.insert(id.to_owned(), name.to_owned());
            for target in package["targets"].as_array().ok_or_else(unreadable)? {
                let kinds: Vec<&str> = target["kind"]
                    .as_array()
                    .ok_or_else(unreadable)?
                    .iter()
                    .filter_map(Value::as_str)
                    .collect();
                let kind = if kinds.contains(&"bin") {
                    "bin"
                } else if kinds.iter().any(|kind| is_library(kind)) {
                    "lib"
                } else {
                    continue;
                };
                let crate_name = target["name"].as_str().ok_or_else(unreadable)?;
                targets.insert((crate_name.replace('-', "_"), kind.to_owned()));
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
}

/// Whether a target of kind `kind` is a library.
fn is_library(kind: &str) -> bool {
    matches!(
        kind,
        "lib" | "rlib" | "dylib" | "cdylib" | "staticlib" | "proc-macro"
    )
}

/// `cargo`, as the one that ran this command if it did.
fn cargo() -> Command {
    Command::new(std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into()))
}

/// What one run of `cargo dylint` gave: the units, each diagnostic as
/// cargo renders it with whether it is an error, and whether it succeeded.
type Run = (Vec<Unit>, Vec<(String, bool)>, bool);

/// Runs `cargo dylint` once, and returns the units of the workspace it
/// checked or found checked (sorted by facts file, without repeats), each
/// diagnostic as cargo renders it, in order, with whether it is an error
/// (rustc's "aborting due to" summary is not counted), and whether it
/// exited with success.
fn run(
    root: &Path,
    dylint_args: &[String],
    workspace: &Workspace,
    run_dir: &Path,
) -> Result<Run, String> {
    let _ = std::fs::remove_dir_all(run_dir);
    std::fs::create_dir_all(run_dir)
        .map_err(|error| format!("could not create `{}`: {error}", run_dir.display()))?;
    let (ours, check): (&[String], &[String]) = match dylint_args.iter().position(|arg| arg == "--")
    {
        Some(index) => (&dylint_args[..index], &dylint_args[index + 1..]),
        None => (dylint_args, &[]),
    };
    let mut command = cargo();
    command.current_dir(root).arg("dylint");
    if ours.is_empty() {
        command.arg("--all");
    } else {
        command.args(ours);
    }
    command
        .args(["--workspace", "--", "--message-format=json", "--keep-going"])
        .args(check)
        .env(RUN_VARIABLE, run_dir)
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit());
    let mut child = command
        .spawn()
        .map_err(|error| format!("could not run `cargo dylint`: {error}"))?;
    let stdout = child.stdout.take().expect("stdout is piped");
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
                    diagnostics.push((rendered.to_owned(), error));
                }
            }
            Some("compiler-artifact") => {
                if let Some((file, package)) = artifact_facts(&message, workspace) {
                    units.insert(file, Some(package));
                }
            }
            _ => {}
        }
    }
    let status = child
        .wait()
        .map_err(|error| format!("could not run `cargo dylint`: {error}"))?;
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
    ))
}

/// For a `compiler-artifact` message of a library or binary of a
/// workspace member (not a test build, not a build script), where its facts
/// file is, and the package's name.
fn artifact_facts(message: &Value, workspace: &Workspace) -> Option<(PathBuf, String)> {
    let package = workspace.members.get(message["package_id"].as_str()?)?;
    if message["profile"]["test"].as_bool() == Some(true) {
        return None;
    }
    let target = &message["target"];
    let kinds: Vec<&str> = target["kind"]
        .as_array()?
        .iter()
        .filter_map(Value::as_str)
        .collect();
    if !kinds.iter().any(|kind| *kind == "bin" || is_library(kind)) {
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
        let status = command
            .status()
            .map_err(|error| format!("could not run `cargo clean`: {error}"))?;
        if !status.success() {
            return Err(format!("`cargo clean` failed in `{}`", dir.display()));
        }
    }
    Ok(())
}
