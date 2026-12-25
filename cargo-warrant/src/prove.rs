//! `cargo warrant prove` and `prove --check` (M3c-3, provisional;
//! `docs/DESIGN.md`, *Proven by a verifier*): runs Flux on the workspace's
//! members that enable it, with the settings a proof needs, and writes each
//! unit's proofs file, `<snapshot dir>/<crate>.<lib|bin>.proofs`, or with
//! `--check` compares them with the committed ones.
//!
//! A proofs file left by a unit whose package does not enable Flux any more
//! is removed when the unit is among those asked for ([`Left`], #125), with
//! no need of Flux when that is all there is to do. No other file is: one of
//! a unit Flux could not check is left as it is.
//!
//! In order:
//!
//! 1. `dylint.toml` must pin the Flux commit, `[warrant_lint] verifier = {
//!    name = "flux", commit = "<commit>" }`, and `cargo flux -Vv` must say
//!    the Flux installed is built from it, from an unmodified tree.
//! 2. `cargo dylint` checks the workspace, as `check` does, for each
//!    function's fingerprint, site and Flux attributes (facts v11); its
//!    findings are not printed, being from before the proofs.
//! 3. For each pointer width `pointer_widths` in `dylint.toml` lists (the
//!    host's when it lists none), the selected members' Flux builds are
//!    cleaned (`cargo flux clean`), so Flux checks every one again, and
//!    `cargo flux check` runs with `no-panic`, strict overflow checks, std's
//!    specs, no Lean and no raw dereferences
//!    ([`warrant_core::prove::SETTINGS`]), `--Fpointer-width`, and the
//!    dumps the reading needs. Flags from the environment and
//!    `build.fluxflags` are cleared (`FLUX_ENCODED_FLAGS` set empty). This
//!    binary wraps rustc for the workspace's members
//!    (`RUSTC_WORKSPACE_WRAPPER`, [`wrap`]), giving each unit Flux checks a
//!    log directory of its own, since Flux writes its call graph under one
//!    name whatever the crate, and the `-L` std's specs need.
//! 4. What Flux wrote at each width is read ([`flux`]) and judged per
//!    function (`warrant_core::prove`), each entry with the lint's
//!    fingerprint for it and the verdict that holds at every width.
//!
//! Two hidden variables serve the tests, which can't assume Flux:
//! `WARRANT_PROVE_REPLAY=<dir>` reads a recording instead of running Flux
//! (step 3, and the version), and `WARRANT_PROVE_RECORD=<dir>` writes one
//! after a real run: `version.txt`; per width, `<width>/messages.json` (the
//! error messages, by target) and per unit `<width>/<crate>.<kind>/` with
//! the timings, the call graph (file paths relative to the workspace root)
//! and the signatures of the unit's functions; and per unit
//! `<crate>.<kind>.lint`, the lint's view of its functions, for the unit
//! tests (`prove` does not read it).

mod flux;

use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};

use serde_json::Value;
use warrant_core::facts::Facts;
use warrant_core::proofs::{
    Expected, ProofsFile, ProofsHeader, Verifier, is_commit, proofs_file_name,
};
use warrant_core::prove::{
    FLUX_WIDTHS, FluxError, FluxUnit, LintUnit, Others, SETTINGS, differences,
};
use warrant_core::widths::width_phrase;

use crate::collect::{self, Workspace};

/// The flags for the dumps the reading needs: the functions checked, the
/// call graph, the signatures, and the note naming each error's item.
const DUMPS: [&str; 4] = [
    "--Ftimings=true",
    "--Fdump-dep-graph=true",
    "--Fdump-rty=true",
    "--Frerun-hint=true",
];

/// Set for the wrapped rustc: the directory the units' log directories go
/// in. Its presence makes this binary a rustc wrapper ([`wrap`]).
pub const WRAP_LOG: &str = "WARRANT_PROVE_LOG";

/// Set for the wrapped rustc: the Flux sysroot's `lib`, for `-L`.
const WRAP_LIB: &str = "WARRANT_PROVE_LIB";

/// Set for the wrapped rustc in a further run: a file of lines
/// `<crate>.<kind>\t<pattern>`, the `-Finclude` patterns for each unit
/// whose errors stopped the units that depend on it in an earlier run.
const WRAP_INCLUDE: &str = "WARRANT_PROVE_INCLUDE";

/// Read Flux's output from this directory instead of running it (tests).
const REPLAY: &str = "WARRANT_PROVE_REPLAY";

/// Write what Flux wrote to this directory after a run (to record tests).
const RECORD: &str = "WARRANT_PROVE_RECORD";

/// `cargo warrant prove`'s arguments.
#[derive(Debug, PartialEq, Eq)]
pub struct Prove {
    /// Compare with the committed files instead of writing them.
    pub check: bool,
    /// The packages to prove (`-p`); all members if empty.
    pub packages: Vec<String>,
    /// Prove the selected members' libraries (`--lib`).
    pub lib: bool,
    /// Prove these binaries of the selected members (`--bin`).
    pub bins: Vec<String>,
    /// What to pass to `cargo dylint`.
    pub dylint: Vec<String>,
}

/// What a run ends with: what to print on stdout, and the exit status.
pub struct Outcome {
    pub report: String,
    pub code: ExitCode,
}

/// A unit Flux checks: its crate's name, and `lib` or `bin`.
type Unit = (String, String);

/// `kern (lib)`.
fn heading(unit: &Unit) -> String {
    format!("{} ({})", unit.0, unit.1)
}

/// `` `kern` (lib) ``.
fn named(unit: &Unit) -> String {
    format!("`{}` ({})", unit.0, unit.1)
}

/// Runs `prove` in the workspace at `root`.
pub fn prove(root: &Path, command: &Prove) -> Result<Outcome, String> {
    let dylint_toml = match std::fs::read_to_string(root.join("dylint.toml")) {
        Ok(text) => text,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(error) => return Err(format!("could not read `dylint.toml`: {error}")),
    };
    let pin = pinned_commit(&dylint_toml)?;
    let dir = crate::snapshot_dir(&dylint_toml).map_err(|problem| {
        format!("`dylint.toml` in the working tree: {problem}; the proofs files go there")
    })?;
    let widths = proof_widths(&dylint_toml)?;
    let replay = std::env::var_os(REPLAY).map(PathBuf::from);

    // The units to prove: those `--lib` and `--bin` choose (all, if
    // neither is given) of the selected members that enable Flux.
    let workspace = Workspace::read(root)?;
    for name in &command.packages {
        if !workspace
            .members
            .values()
            .any(|member| member.name == *name)
        {
            return Err(format!("`-p {name}` names no member of the workspace"));
        }
    }
    let selected: Vec<&collect::Member> = workspace
        .members
        .values()
        .filter(|member| command.packages.is_empty() || command.packages.contains(&member.name))
        .collect();
    let proved: Vec<&collect::Member> = selected.iter().copied().filter(|m| m.flux).collect();
    let units: BTreeSet<Unit> = proved
        .iter()
        .flat_map(|member| member.targets.iter().cloned())
        .collect();
    // The proofs files of the other selected members' chosen units, left
    // from when they enabled Flux (#125).
    let flux_units = flux_units(&workspace);
    let left = left_files(root, &dir, &selected, &flux_units, command);
    if proved.is_empty() && left.is_empty() {
        return Err(
            "no selected member enables Flux (`[package.metadata.flux] enabled = true` in its \
             `Cargo.toml`), so there is nothing to prove"
                .to_owned(),
        );
    }
    let packages: Vec<String> = proved.iter().map(|member| member.name.clone()).collect();
    let left_units: BTreeSet<&Unit> = left.iter().map(|left| &left.unit).collect();
    let chosen = choose(&units, &left_units, command.lib, &command.bins)?;
    if chosen.is_empty() {
        // Nothing for Flux to check, so it need not be installed.
        return left_alone(&left, command.check);
    }

    // 1. The Flux installed is the one pinned.
    let version_text = match &replay {
        Some(dir) => read(&dir.join("version.txt"))?,
        None => cargo_flux_version()?,
    };
    let version = flux::read_version(&version_text)?;
    if !is_commit(&version.commit) {
        return Err(format!(
            "the Flux installed says it was built from `{}`, which is not a full commit (a `*` \
             after it means the tree it was built from had changes), so what it checks can't be \
             pinned; build it from a clean checkout of `{pin}`",
            version.commit
        ));
    }
    if version.commit != pin {
        return Err(format!(
            "the Flux installed is built from {} ({}), and `dylint.toml` pins {pin}: install \
             Flux at the pinned commit (see README's *Proofs from Flux*), or, to move the pin, \
             set `commit` in `[warrant_lint] verifier` to the installed one and rerun `cargo \
             warrant prove`",
            version.commit, version.date
        ));
    }

    let dependencies = unit_dependencies(&workspace);
    let mut notes: Vec<String> = selected
        .iter()
        .filter(|member| !member.flux && !left.iter().any(|left| left.package == member.name))
        .map(|member| {
            format!(
                "`{}` does not enable Flux (`[package.metadata.flux] enabled = true`), so it has \
                 no proofs",
                member.name
            )
        })
        .collect();

    // 2. The lint's facts, for the fingerprints and sites.
    let dylint = dylint_args(&command.dylint, &packages);
    let mut collected = collect::collect_quietly(root, &dylint)?;
    if collected.errors > 0 {
        notes.push(format!(
            "warrant-lint reported {} before these proofs (not shown); `cargo warrant check` \
             reports what remains once they are written",
            plural(collected.errors, "error")
        ));
        // Its denied findings in a unit stop cargo before the units that
        // depend on it, which then have no facts: run it again with its
        // findings capped at warnings, for theirs (#110).
        let reached = |collected: &collect::Collected, unit: &Unit| {
            collected
                .units
                .iter()
                .any(|facts| facts.crate_name == unit.0 && facts.kind == unit.1)
        };
        if chosen.iter().any(|unit| !reached(&collected, unit)) {
            collected = collect::collect_capped(root, &dylint)?;
        }
    }
    let lint_units: BTreeMap<Unit, LintUnit> = collected
        .units
        .iter()
        .map(|facts| {
            (
                (facts.crate_name.clone(), facts.kind.clone()),
                LintUnit::of(facts),
            )
        })
        .collect();
    // Whether Flux ignores each unit's items by default.
    let ignore_default: BTreeMap<Unit, bool> = proved
        .iter()
        .flat_map(|member| {
            member
                .targets
                .iter()
                .map(|target| (target.clone(), member.flux_ignore))
        })
        .collect();
    let header = ProofsHeader {
        verifier: Verifier::Flux,
        commit: pin.clone(),
        settings: warrant_core::prove::settings(),
        pointer_widths: widths.clone(),
    };

    // What a proof in one unit finds of the functions of the others it
    // rests on (#118): which units Flux checks at all, and what a proofs
    // file this run does not write must say to be honoured.
    let honoured = expected(&dylint_toml)?;

    // 3. Flux, once per pointer width, and again while a unit chosen waits
    // on one Flux reported errors in.
    let context = Context {
        root,
        units: &units,
        chosen: &chosen,
        dependencies: &dependencies,
        lint_units: &lint_units,
        ignore_default: &ignore_default,
        header: &header,
    };
    let mut runs: Vec<WidthRun> = Vec::new();
    match &replay {
        Some(dir) => {
            eprintln!(
                "warrant: replaying Flux's output recorded in `{}`",
                dir.display()
            );
            for &width in &widths {
                runs.push(replayed(&dir.join(width.to_string()), width, &context)?);
            }
        }
        None => {
            let _ = std::fs::remove_dir_all(workspace.target_dir.join("warrant-prove"));
            let sysroot = version.sysroot.as_deref().ok_or(
                "`cargo flux -Vv` printed no `sysroot:` line, which std's specs need (`-L`)",
            )?;
            for &width in &widths {
                let base = workspace
                    .target_dir
                    .join("warrant-prove")
                    .join(width.to_string());
                runs.push(run_width(
                    &context,
                    &packages,
                    &base,
                    Path::new(sysroot),
                    width,
                )?);
            }
            // A further run left a unit's own errors out of what Flux
            // built for it; a later `cargo flux` must not reuse that.
            if runs.iter().any(|run| run.further) {
                clean(root, &packages)?;
            }
        }
    }

    // 4. Each chosen unit's verdicts.
    let mut report = format!(
        "Flux {} ({}), with {}, for {} targets\n",
        version.commit,
        version.date,
        header.settings_text(),
        width_phrase(&widths)
    );
    let mut printed_stderr = false;
    let mut problems = Vec::new();
    let mut differing = Vec::new();
    let mut recorded = Vec::new();
    let mut changed = false;
    let mut gaps = Gaps::default();
    let mut others = Others::new();
    let units: BTreeSet<&Unit> = chosen.iter().chain(lint_units.keys()).collect();
    for unit in in_order(units, &dependencies) {
        if let Some(lint) = lint_units.get(unit) {
            // Until this run judges it, if it does.
            let text = || {
                let file = root
                    .join(&dir)
                    .join(proofs_file_name(&lint.crate_name, &lint.kind));
                std::fs::read_to_string(file).ok()
            };
            let known = unjudged(
                lint,
                flux_units.contains(unit),
                &dir,
                text,
                &honoured,
                &others,
            );
            others.extend(known);
        }
        if !chosen.contains(unit) {
            continue;
        }
        let (crate_name, kind) = unit;
        let name = heading(unit);
        let Some(lint) = lint_units.get(unit) else {
            problems.push(format!(
                "{name} was not checked by warrant-lint (did cargo stop at a crate it depends \
                 on?), so there are no fingerprints for its proofs; its proofs file is left as \
                 it is"
            ));
            continue;
        };
        let mut flux_runs: Vec<(u32, FluxUnit)> = Vec::new();
        let mut blocked: Vec<(u32, Vec<Unit>)> = Vec::new();
        let mut left_out: BTreeSet<&Unit> = BTreeSet::new();
        for run in &runs {
            let flux_unit = match run.units.get(unit) {
                Some(reached) => {
                    left_out.extend(&reached.left_out);
                    let mut flux_unit = flux::read_unit(&reached.dir, crate_name, root)?;
                    flux_unit.errors = reached.errors.clone();
                    flux_unit
                }
                None => {
                    let blockers: Vec<Unit> = dependencies
                        .get(unit)
                        .into_iter()
                        .flatten()
                        .filter(|on| run.units.get(*on).is_some_and(|r| !r.errors.is_empty()))
                        .cloned()
                        .collect();
                    if !blockers.is_empty() {
                        blocked.push((run.width, blockers));
                    }
                    FluxUnit::default()
                }
            };
            flux_runs.push((
                run.width,
                FluxUnit {
                    ignore_default: ignore_default.get(unit).copied().unwrap_or(false),
                    ..flux_unit
                },
            ));
        }
        recorded.push((unit.clone(), lint));
        if !blocked.is_empty() {
            problems.push(format!(
                "{name}: {}\nits proofs file is left as it is",
                not_checked(&blocked, &widths)
            ));
            continue;
        }
        let proven = match warrant_core::prove::prove(lint, &flux_runs, &header, &others) {
            Ok(proven) => proven,
            Err(error) => {
                if error.is_unfinished() && !printed_stderr {
                    for run in &runs {
                        let _ = std::io::stderr().write_all(&run.stderr);
                    }
                    printed_stderr = true;
                }
                problems.push(format!("{name}: {error}\nits proofs file is left as it is"));
                continue;
            }
        };
        gaps.add(&proven);
        others.extend(proven.elsewhere(lint));
        let file = format!("{dir}/{}", proofs_file_name(crate_name, kind));
        let path = root.join(&file);
        let committed = match std::fs::read_to_string(&path) {
            Ok(text) => Some(text),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
            Err(error) => return Err(format!("could not read `{file}`: {error}")),
        };
        let text = proven.text();
        let what = if command.check {
            let lines = differences(committed.as_deref(), text.as_deref());
            if lines.is_empty() {
                match text {
                    Some(_) => format!("`{file}` is up to date"),
                    None => "no proofs, and no file".to_owned(),
                }
            } else {
                differing.push(file.clone());
                let mut what = format!("`{file}` differs:");
                for line in lines {
                    what.push_str(&format!("\n    {line}"));
                }
                what
            }
        } else {
            let what = write_proofs(&path, &file, committed.as_deref(), text.as_deref())?;
            changed |= committed != text;
            what
        };
        report.push_str(&proven.summary(&what));
        if !left_out.is_empty() {
            let left_out: Vec<String> = left_out.into_iter().map(named).collect();
            report.push_str(&format!(
                "  note: Flux checked it in a further run, since cargo stops at a unit's errors \
                 before the units that depend on it: in that run, the functions of {} that \
                 Flux did not verify were left out (`-Finclude`), so a call to one fails here \
                 as not included\n",
                and_list(&left_out)
            ));
        }
    }
    report.push_str(&settle(&left, command.check)?);
    if let Some(record) = std::env::var_os(RECORD) {
        let record = PathBuf::from(record);
        write_recording(&record, &version_text, &runs, root, &recorded)?;
        eprintln!("warrant: recorded Flux's output in `{}`", record.display());
    }
    for note in &notes {
        report.push_str(&format!("note: {note}\n"));
    }
    for problem in &problems {
        report.push_str(&format!("error: {problem}\n"));
    }
    let not_checked = plural(problems.len(), "unit");
    let code = if command.check {
        let mut why = Vec::new();
        if !differing.is_empty() {
            why.push(format!(
                "{} what Flux proves now; run `cargo warrant prove` and commit {}",
                if differing.len() == 1 {
                    "1 proofs file differs from".to_owned()
                } else {
                    format!("{} proofs files differ from", differing.len())
                },
                if differing.len() == 1 { "it" } else { "them" }
            ));
        }
        why.extend(left_differs(&left));
        if !problems.is_empty() {
            why.push(format!("{not_checked} not checked"));
        }
        if why.is_empty() {
            report.push_str("prove --check passed\n");
        } else {
            report.push_str(&format!("prove --check failed: {}\n", why.join("; ")));
        }
        if !problems.is_empty() {
            2
        } else {
            u8::from(!differing.is_empty() || !left.is_empty())
        }
    } else {
        if changed {
            report.push_str(
                "next: `cargo warrant check` checks the workspace with these proofs, writing the \
                 `by(flux)` marks they make into the claims snapshots; commit both\n",
            );
        } else if !left.is_empty() {
            report.push_str(NEXT_WITHOUT);
        }
        if !problems.is_empty() {
            report.push_str(&format!("prove failed: {not_checked} not checked\n"));
            2
        } else if let Some(gaps) = gaps.text() {
            report.push_str(&format!(
                "prove: not every function is proven ({gaps}); the proofs files record the \
                 rest\n"
            ));
            1
        } else {
            0
        }
    };
    Ok(Outcome {
        report,
        code: ExitCode::from(code),
    })
}

/// A proofs file of a unit whose package does not enable Flux: left from
/// when it did (#125). Nothing proves its entries again, so `prove` removes
/// it once the unit is among those it is asked for.
struct Left {
    unit: Unit,
    /// The unit's package.
    package: String,
    /// The file, from the workspace root, and where it is.
    file: String,
    path: PathBuf,
}

/// The files left ([`Left`]) for the units `--lib` and `--bin` choose of
/// the `selected` members. Not for a unit of `flux_units`: another package
/// may build a binary of the same name, and the file is that one's.
fn left_files(
    root: &Path,
    dir: &str,
    selected: &[&collect::Member],
    flux_units: &BTreeSet<Unit>,
    command: &Prove,
) -> Vec<Left> {
    let every = !command.lib && command.bins.is_empty();
    let mut left: Vec<Left> = selected
        .iter()
        .filter(|member| !member.flux)
        .flat_map(|member| member.targets.iter().map(|unit| (&member.name, unit)))
        .filter(|(_, unit)| {
            let named = match unit.1.as_str() {
                "lib" => command.lib,
                _ => command
                    .bins
                    .iter()
                    .any(|bin| bin.replace('-', "_") == unit.0),
            };
            (every || named) && !flux_units.contains(*unit)
        })
        .map(|(package, unit)| {
            let file = format!("{dir}/{}", proofs_file_name(&unit.0, &unit.1));
            Left {
                unit: unit.clone(),
                package: package.clone(),
                path: root.join(&file),
                file,
            }
        })
        .filter(|left| left.path.is_file())
        .collect();
    left.sort_by(|a, b| a.file.cmp(&b.file));
    left.dedup_by(|a, b| a.file == b.file);
    left
}

/// Removes the files left, or, with `--check`, says that `prove` would: a
/// line for each.
fn settle(left: &[Left], check: bool) -> Result<String, String> {
    let mut text = String::new();
    for Left {
        unit,
        package,
        file,
        path,
    } in left
    {
        let what = if check {
            format!("so `{file}` should go")
        } else {
            std::fs::remove_file(path)
                .map_err(|error| format!("could not remove `{file}`: {error}"))?;
            format!("so removed `{file}`")
        };
        text.push_str(&format!(
            "{}: `{package}` does not enable Flux any more (`[package.metadata.flux] enabled = \
             true`), {what}\n",
            heading(unit)
        ));
    }
    Ok(text)
}

/// Why `prove --check` fails for the files left, if there are any.
fn left_differs(left: &[Left]) -> Option<String> {
    let (files, them) = match left.len() {
        0 => return None,
        1 => ("1 proofs file is".to_owned(), "it"),
        count => (format!("{count} proofs files are"), "them"),
    };
    Some(format!(
        "{files} left from a package that does not enable Flux; run `cargo warrant prove`, which \
         removes {them}, or delete {them}, and commit that"
    ))
}

/// What to do after files left were removed and none written.
const NEXT_WITHOUT: &str = "next: `cargo warrant check` checks the workspace without these \
    proofs, taking the `by(flux)` marks they made out of the claims snapshots; commit both\n";

/// What `prove` ends with when the files left are all there is to do.
fn left_alone(left: &[Left], check: bool) -> Result<Outcome, String> {
    let mut report = settle(left, check)?;
    if let (true, Some(why)) = (check, left_differs(left)) {
        report.push_str(&format!("prove --check failed: {why}\n"));
    } else {
        report.push_str(NEXT_WITHOUT);
    }
    Ok(Outcome {
        report,
        code: ExitCode::from(u8::from(check)),
    })
}

/// The proofs files among `files`, `(name, text)` in the snapshot
/// directory, of the workspace's units whose package does not enable Flux
/// (#125): each name, with the package's.
pub fn not_enabled(
    root: &Path,
    files: &[(String, String)],
) -> Result<Vec<(String, String)>, String> {
    let workspace = Workspace::read(root)?;
    let flux_units = flux_units(&workspace);
    let packages: BTreeMap<String, &String> = workspace
        .members
        .values()
        .flat_map(|member| member.targets.iter().map(|unit| (&member.name, unit)))
        .filter(|(_, unit)| !flux_units.contains(*unit))
        .map(|(package, unit)| (proofs_file_name(&unit.0, &unit.1), package))
        .collect();
    Ok(files
        .iter()
        .filter_map(|(name, _)| Some((name.clone(), (*packages.get(name)?).clone())))
        .collect())
}

/// The units of the members that enable Flux.
fn flux_units(workspace: &Workspace) -> BTreeSet<Unit> {
    workspace
        .members
        .values()
        .filter(|member| member.flux)
        .flat_map(|member| member.targets.iter().cloned())
        .collect()
}

/// `units`, each after those it depends on, which have fewer of their own.
fn in_order<'a>(
    units: BTreeSet<&'a Unit>,
    dependencies: &BTreeMap<Unit, BTreeSet<Unit>>,
) -> Vec<&'a Unit> {
    let mut order: Vec<&Unit> = units.into_iter().collect();
    order.sort_by_key(|unit| (dependencies.get(*unit).map_or(0, BTreeSet::len), *unit));
    order
}

/// What a proof finds of the functions of `lint`, a unit no run judges: by
/// its committed proofs file (`text`, in `dir`), if its package enables
/// Flux (`flux`) and the file says what is `honoured`; otherwise by what
/// Flux sees where they are called.
fn unjudged(
    lint: &LintUnit,
    flux: bool,
    dir: &str,
    text: impl Fn() -> Option<String>,
    honoured: &Expected,
    others: &Others,
) -> Others {
    if !flux {
        return warrant_core::prove::not_flux(lint, others);
    }
    let file = text()
        .and_then(|text| ProofsFile::parse(&text).ok())
        .filter(|file| file.header.mismatches(honoured).is_empty());
    let path = format!("{dir}/{}", proofs_file_name(&lint.crate_name, &lint.kind));
    warrant_core::prove::committed(lint, &path, file.as_ref())
}

/// What the committed proofs files, `(name, text)` in `dir`, say of the
/// functions of `units` for the proofs in others that rest on them, for
/// `cargo warrant check` (#118).
pub fn committed(
    root: &Path,
    units: &[Facts],
    dir: &str,
    files: &[(String, String)],
    honoured: &Expected,
) -> Result<Others, String> {
    let workspace = Workspace::read(root)?;
    let flux_units = flux_units(&workspace);
    let lint_units: BTreeMap<Unit, LintUnit> = units
        .iter()
        .map(|facts| {
            (
                (facts.crate_name.clone(), facts.kind.clone()),
                LintUnit::of(facts),
            )
        })
        .collect();
    let mut others = Others::new();
    for unit in in_order(lint_units.keys().collect(), &unit_dependencies(&workspace)) {
        let name = proofs_file_name(&unit.0, &unit.1);
        let text = || {
            files
                .iter()
                .find(|(file, _)| *file == name)
                .map(|(_, text)| text.clone())
        };
        let known = unjudged(
            &lint_units[unit],
            flux_units.contains(unit),
            dir,
            text,
            honoured,
            &others,
        );
        others.extend(known);
    }
    Ok(others)
}

/// The functions of the units proven that have no entry for want of a
/// proof: failed, not recorded, or not checked (those the source has Flux
/// ignore or trust are its choice).
#[derive(Default)]
struct Gaps {
    failed: usize,
    withheld: usize,
    unchecked: usize,
}

impl Gaps {
    fn add(&mut self, proven: &warrant_core::prove::Proven) {
        self.failed += proven.failed.len();
        self.withheld += proven.withheld.len();
        self.unchecked += proven.unchecked.len();
    }

    /// `5 failed, 4 not recorded`, or `None` if there are none.
    fn text(&self) -> Option<String> {
        let parts: Vec<String> = [
            (self.failed, "failed"),
            (self.withheld, "not recorded"),
            (self.unchecked, "not checked"),
        ]
        .into_iter()
        .filter(|(count, _)| *count > 0)
        .map(|(count, what)| format!("{count} {what}"))
        .collect();
        (!parts.is_empty()).then(|| parts.join(", "))
    }
}

/// Why a unit was not checked, when cargo stopped before it at units it
/// depends on that Flux reported errors in, at each width in `blocked`:
/// ``not checked: `kern` (lib) has Flux errors``.
fn not_checked(blocked: &[(u32, Vec<Unit>)], widths: &[u32]) -> String {
    let phrase = |units: &[Unit]| {
        let names: Vec<String> = units.iter().map(named).collect();
        format!(
            "not checked: {} {} Flux errors",
            and_list(&names),
            if names.len() == 1 { "has" } else { "have" }
        )
    };
    let same = blocked.windows(2).all(|pair| pair[0].1 == pair[1].1);
    if same && blocked.len() == widths.len() {
        return phrase(&blocked[0].1);
    }
    blocked
        .iter()
        .map(|(width, units)| format!("for {width}-bit targets: {}", phrase(units)))
        .collect::<Vec<_>>()
        .join("; ")
}

/// `a`, `a and b`, `a, b and c`.
fn and_list(items: &[String]) -> String {
    match items {
        [] => String::new(),
        [one] => one.clone(),
        [rest @ .., last] => format!("{} and {last}", rest.join(", ")),
    }
}

/// The units `--lib` and `--bin` choose of `units`: all of them when
/// neither is given. One of `left`, whose package does not enable Flux and
/// whose proofs file goes (#125), may be named, and is not proved.
fn choose(
    units: &BTreeSet<Unit>,
    left: &BTreeSet<&Unit>,
    lib: bool,
    bins: &[String],
) -> Result<BTreeSet<Unit>, String> {
    if !lib && bins.is_empty() {
        return Ok(units.clone());
    }
    let mut chosen = BTreeSet::new();
    if lib {
        let libs: Vec<&Unit> = units.iter().filter(|unit| unit.1 == "lib").collect();
        if libs.is_empty() && !left.iter().any(|unit| unit.1 == "lib") {
            return Err("`--lib`: no selected member that enables Flux has a library".to_owned());
        }
        chosen.extend(libs.into_iter().cloned());
    }
    for bin in bins {
        let unit = (bin.replace('-', "_"), "bin".to_owned());
        if left.contains(&unit) {
            continue;
        }
        if !units.contains(&unit) {
            return Err(format!(
                "`--bin {bin}` names no binary of a selected member that enables Flux"
            ));
        }
        chosen.insert(unit);
    }
    Ok(chosen)
}

/// The units each unit of the workspace's members depends on, directly or
/// not: the libraries of the members its member depends on, and for a
/// binary its own member's library. Cargo builds them first, and stops
/// before a unit when one of them fails.
fn unit_dependencies(workspace: &Workspace) -> BTreeMap<Unit, BTreeSet<Unit>> {
    let libraries = |member: &collect::Member| -> Vec<Unit> {
        member
            .targets
            .iter()
            .filter(|target| target.1 == "lib")
            .cloned()
            .collect()
    };
    let mut dependencies = BTreeMap::new();
    for member in workspace.members.values() {
        let mut on = BTreeSet::new();
        let mut seen = BTreeSet::new();
        let mut stack: Vec<&String> = member.depends_on.iter().collect();
        while let Some(id) = stack.pop() {
            if !seen.insert(id) {
                continue;
            }
            if let Some(dependency) = workspace.members.get(id) {
                on.extend(libraries(dependency));
                stack.extend(&dependency.depends_on);
            }
        }
        for target in &member.targets {
            let mut these = on.clone();
            if target.1 == "bin" {
                these.extend(libraries(member));
            }
            these.remove(target);
            dependencies.insert(target.clone(), these);
        }
    }
    dependencies
}

/// What the runs of one pointer width need from `prove`.
struct Context<'a> {
    root: &'a Path,
    /// Every unit of the members Flux checks.
    units: &'a BTreeSet<Unit>,
    /// The units to prove.
    chosen: &'a BTreeSet<Unit>,
    dependencies: &'a BTreeMap<Unit, BTreeSet<Unit>>,
    lint_units: &'a BTreeMap<Unit, LintUnit>,
    ignore_default: &'a BTreeMap<Unit, bool>,
    header: &'a ProofsHeader,
}

/// What Flux left at one pointer width.
struct WidthRun {
    width: u32,
    /// Each unit Flux got to, with what it left for it.
    units: BTreeMap<Unit, Reached>,
    /// What it printed on stderr, each run in turn.
    stderr: Vec<u8>,
    /// Whether it took a further run to reach a unit.
    further: bool,
}

/// What Flux left for one unit it got to (it wrote timings).
struct Reached {
    /// The unit's log directory.
    dir: PathBuf,
    /// The errors it reported for the unit.
    errors: Vec<FluxError>,
    /// Those error messages as cargo printed them, normalised, for a
    /// recording.
    messages: Vec<String>,
    /// The units it depends on whose functions Flux did not verify were
    /// left out of the run that got to it, since cargo stopped at their
    /// errors in an earlier one.
    left_out: Vec<Unit>,
}

/// Runs Flux at `width` on `packages`, after cleaning their Flux builds,
/// with this binary wrapping rustc to give each unit `<base>/<run>/<crate>.
/// <kind>/`. Cargo stops before a unit when a unit it depends on fails, and
/// Flux fails a unit it reports errors in, so a unit chosen that one of
/// those stopped gets a further run: with each unit Flux reported errors in
/// checked only for its functions that have a proofs entry (`-Finclude`,
/// by where each starts), so it compiles, and a call to any other of its
/// functions is Flux's error in the caller ("not included when checking
/// external crate"). Repeated while that reaches more units.
fn run_width(
    context: &Context,
    packages: &[String],
    base: &Path,
    sysroot: &Path,
    width: u32,
) -> Result<WidthRun, String> {
    clean(context.root, packages)?;
    let mut include: BTreeMap<Unit, Vec<String>> = BTreeMap::new();
    let mut tried: BTreeSet<Unit> = BTreeSet::new();
    let mut units: BTreeMap<Unit, Reached> = BTreeMap::new();
    let mut stderr = Vec::new();
    for run in 1.. {
        let log = base.join(run.to_string());
        std::fs::create_dir_all(&log)
            .map_err(|error| format!("could not create `{}`: {error}", log.display()))?;
        let include_file = if include.is_empty() {
            None
        } else {
            let file = base.join(format!("include-{run}.txt"));
            let text: String = include
                .iter()
                .flat_map(|((name, kind), patterns)| {
                    patterns
                        .iter()
                        .map(move |pattern| format!("{name}.{kind}\t{pattern}\n"))
                })
                .collect();
            std::fs::write(&file, text)
                .map_err(|error| format!("could not write `{}`: {error}", file.display()))?;
            Some(file)
        };
        let (messages, err) = run_flux(
            context.root,
            packages,
            &log,
            sysroot,
            width,
            include_file.as_deref(),
        )?;
        stderr.extend(err);
        let mut errors = flux::read_messages(&messages, context.root);
        let mut raw = flux::error_messages(&messages);
        for unit in context.units {
            let dir = log.join(format!("{}.{}", unit.0, unit.1));
            if units.contains_key(unit) || !dir.join(flux::timings_file(&unit.0)).is_file() {
                continue;
            }
            let left_out = include
                .keys()
                .filter(|on| {
                    context
                        .dependencies
                        .get(unit)
                        .is_some_and(|d| d.contains(*on))
                })
                .cloned()
                .collect();
            units.insert(
                unit.clone(),
                Reached {
                    dir,
                    errors: errors.remove(unit).unwrap_or_default(),
                    messages: raw.remove(unit).unwrap_or_default(),
                    left_out,
                },
            );
        }
        let waiting: Vec<&Unit> = context
            .chosen
            .iter()
            .filter(|unit| !units.contains_key(*unit))
            .collect();
        let mut further = false;
        for (unit, reached) in &units {
            if reached.errors.is_empty() || !tried.insert(unit.clone()) {
                continue;
            }
            if let Some(patterns) = kept(context, unit, reached, width)? {
                further |= waiting.iter().any(|waiting| {
                    context
                        .dependencies
                        .get(*waiting)
                        .is_some_and(|on| on.contains(unit))
                });
                include.insert(unit.clone(), patterns);
            }
        }
        if !further {
            return Ok(WidthRun {
                width,
                units,
                stderr,
                further: run > 1,
            });
        }
    }
    unreachable!("the loop returns")
}

/// The `-Finclude` patterns that keep only `unit`'s functions with a
/// proofs entry at `width`, from what Flux left for it; `None` when Flux's
/// errors fail the unit as a whole, so which functions those are is not
/// known.
fn kept(
    context: &Context,
    unit: &Unit,
    reached: &Reached,
    width: u32,
) -> Result<Option<Vec<String>>, String> {
    let Some(lint) = context.lint_units.get(unit) else {
        return Ok(None);
    };
    let mut flux_unit = flux::read_unit(&reached.dir, &unit.0, context.root)?;
    flux_unit.errors = reached.errors.clone();
    flux_unit.ignore_default = context.ignore_default.get(unit).copied().unwrap_or(false);
    Ok(warrant_core::prove::prove(
        lint,
        &[(width, flux_unit)],
        context.header,
        // What rests on another unit is kept either way.
        &Others::new(),
    )
    .ok()
    .map(|proven| warrant_core::prove::include_patterns(lint, &proven)))
}

/// What a recording holds for one pointer width, in `dir`: the error
/// messages, each unit's log directory, and `left-out.txt`, a line
/// `<crate>.<kind>\t<crate>.<kind>` for each unit a further run got to and
/// each unit whose functions Flux did not verify it left out.
fn replayed(dir: &Path, width: u32, context: &Context) -> Result<WidthRun, String> {
    let messages = read(&dir.join("messages.json"))?;
    let mut errors = flux::read_messages(&messages, context.root);
    let mut left_out: BTreeMap<Unit, Vec<Unit>> = BTreeMap::new();
    let list = dir.join(LEFT_OUT);
    if list.is_file() {
        for line in read(&list)?.lines() {
            let unit = |text: &str| {
                text.rsplit_once('.')
                    .map(|(name, kind)| (name.to_owned(), kind.to_owned()))
            };
            let Some((Some(of), Some(out))) =
                line.split_once('\t').map(|(of, out)| (unit(of), unit(out)))
            else {
                return Err(format!("`{}`: not a line: {line}", list.display()));
            };
            left_out.entry(of).or_default().push(out);
        }
    }
    let mut units = BTreeMap::new();
    for unit in context.units {
        let unit_dir = dir.join(format!("{}.{}", unit.0, unit.1));
        if unit_dir.join(flux::timings_file(&unit.0)).is_file() {
            units.insert(
                unit.clone(),
                Reached {
                    dir: unit_dir,
                    errors: errors.remove(unit).unwrap_or_default(),
                    messages: Vec::new(),
                    left_out: left_out.remove(unit).unwrap_or_default(),
                },
            );
        }
    }
    Ok(WidthRun {
        width,
        units,
        stderr: Vec::new(),
        further: false,
    })
}

/// The file of a recording that lists what further runs left out.
const LEFT_OUT: &str = "left-out.txt";

/// The pointer widths to prove at: those `pointer_widths` in `dylint.toml`
/// lists, or the host's when it lists none. Each must be one Flux checks
/// at.
fn proof_widths(dylint_toml: &str) -> Result<Vec<u32>, String> {
    let settings = crate::settings(dylint_toml)
        .map_err(|problem| format!("`dylint.toml` in the working tree: {problem}"))?;
    let widths: Vec<u32> = match &settings.pointer_widths {
        Some(widths) => widths.widths().collect(),
        None => vec![usize::BITS],
    };
    if let Some(width) = widths.iter().find(|width| !FLUX_WIDTHS.contains(width)) {
        return Err(format!(
            "`pointer_widths` in `dylint.toml` lists {width}, and Flux checks only at {} bits \
             (`--Fpointer-width`), so no proof can cover {width}-bit targets",
            FLUX_WIDTHS
                .iter()
                .map(u32::to_string)
                .collect::<Vec<_>>()
                .join(" or ")
        ));
    }
    Ok(widths)
}

/// What a proofs file's header must say for the lint to honour it, from
/// `dylint.toml`'s text (#102): the commit `[warrant_lint] verifier` pins,
/// if it pins one; `prove`'s settings; and every pointer width
/// `pointer_widths` lists, or the host's when it lists none (the lint
/// checks with the target's).
pub fn expected(dylint_toml: &str) -> Result<Expected, String> {
    let settings = crate::settings(dylint_toml)?;
    let (pointer_widths, widths_from) = match &settings.pointer_widths {
        Some(widths) => {
            let widths: Vec<u32> = widths.widths().collect();
            let list = widths
                .iter()
                .map(u32::to_string)
                .collect::<Vec<_>>()
                .join(", ");
            (widths, format!("`pointer_widths = [{list}]` lists"))
        }
        None => (
            vec![usize::BITS],
            "is the width of the target checked".to_owned(),
        ),
    };
    Ok(Expected {
        commit: pinned_commit(dylint_toml).ok(),
        settings: Some(warrant_core::prove::settings()),
        pointer_widths,
        widths_from,
    })
}

/// `cargo dylint`'s arguments for the facts of `packages`: those given
/// (`--all` if none come before a `--`), each package's `-p`, then what
/// goes to `cargo check`.
fn dylint_args(given: &[String], packages: &[String]) -> Vec<String> {
    let (ours, check) = match given.iter().position(|arg| arg == "--") {
        Some(index) => (&given[..index], &given[index..]),
        None => (given, &[][..]),
    };
    let mut args = if ours.is_empty() {
        vec!["--all".to_owned()]
    } else {
        ours.to_vec()
    };
    for name in packages {
        args.extend(["-p".to_owned(), name.clone()]);
    }
    args.extend(check.iter().cloned());
    args
}

/// `n thing` or `n things`.
fn plural(n: usize, thing: &str) -> String {
    if n == 1 {
        format!("1 {thing}")
    } else {
        format!("{n} {thing}s")
    }
}

/// Writes `text` to the proofs file at `path` (`file` from the root), or
/// removes it when `text` is `None`, and says what it did.
fn write_proofs(
    path: &Path,
    file: &str,
    committed: Option<&str>,
    text: Option<&str>,
) -> Result<String, String> {
    match (committed, text) {
        (Some(old), Some(new)) if old == new => Ok(format!("`{file}` unchanged")),
        (_, Some(new)) => {
            if let Some(parent) = path.parent() {
                std::fs::create_dir_all(parent)
                    .map_err(|error| format!("could not create `{}`: {error}", parent.display()))?;
            }
            std::fs::write(path, new)
                .map_err(|error| format!("could not write `{file}`: {error}"))?;
            Ok(format!("wrote `{file}`"))
        }
        (Some(_), None) => {
            std::fs::remove_file(path)
                .map_err(|error| format!("could not remove `{file}`: {error}"))?;
            Ok(format!("no proofs, so removed `{file}`"))
        }
        (None, None) => Ok("no proofs, so no file".to_owned()),
    }
}

/// The Flux commit `dylint.toml` pins: `[warrant_lint] verifier = { name =
/// "flux", commit = "<commit>" }`.
fn pinned_commit(dylint_toml: &str) -> Result<String, String> {
    const FORM: &str = "`[warrant_lint] verifier = { name = \"flux\", commit = \"<the commit Flux \
                        is built from>\" }`";
    let table: toml::Table = dylint_toml
        .parse()
        .map_err(|error| format!("`dylint.toml` in the working tree: {error}"))?;
    let verifier = table
        .get("warrant_lint")
        .and_then(|section| section.get("verifier"));
    let commit = match verifier {
        None => {
            return Err(format!(
                "`dylint.toml` names no verifier; `cargo warrant prove` needs {FORM}"
            ));
        }
        Some(toml::Value::String(name)) if name == "flux" => {
            return Err(format!(
                "`dylint.toml` names Flux but pins no commit of it, and `cargo warrant prove` \
                 runs only the Flux pinned (its daily releases are deleted after 30 days, so a \
                 release is no pin): write {FORM}; `cargo flux -Vv` prints the commit of the \
                 Flux installed"
            ));
        }
        Some(toml::Value::Table(table))
            if table.get("name").and_then(toml::Value::as_str) == Some("flux") =>
        {
            match table.get("commit").and_then(toml::Value::as_str) {
                Some(commit) if is_commit(commit) => commit.to_owned(),
                Some(commit) => {
                    return Err(format!(
                        "`[warrant_lint] verifier`'s `commit` is `{commit}`, not a full git \
                         commit (40 or 64 lowercase hex digits)"
                    ));
                }
                None => {
                    return Err(format!(
                        "`[warrant_lint] verifier` pins no `commit`; `cargo warrant prove` needs \
                         {FORM}"
                    ));
                }
            }
        }
        Some(other) => {
            let other = match other {
                toml::Value::String(name) => format!("`\"{name}\"`"),
                other => format!("a {}", other.type_str()),
            };
            return Err(format!(
                "`[warrant_lint] verifier` is {other}; `cargo warrant prove` needs {FORM}"
            ));
        }
    };
    Ok(commit)
}

/// `cargo flux -Vv`'s output.
fn cargo_flux_version() -> Result<String, String> {
    let output = cargo_flux()
        .args(["flux", "-Vv"])
        .output()
        .map_err(|error| {
            format!(
                "could not run `cargo-flux` ({error}); is Flux installed? See README's *Proofs \
                 from Flux*"
            )
        })?;
    if !output.status.success() {
        return Err(format!(
            "`cargo flux -Vv` failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    String::from_utf8(output.stdout).map_err(|_| "`cargo flux -Vv` printed non-UTF-8".to_owned())
}

/// `cargo-flux`, run directly rather than through `cargo`, whose own
/// toolchain need not be Flux's (`cargo-flux` picks its own). Flux's flags
/// from the environment (`FLUXFLAGS`) and from `.flux/config.toml`'s
/// `build.fluxflags` are cleared: the first of `FLUX_ENCODED_FLAGS`,
/// `FLUXFLAGS` and `build.fluxflags` that is set gives them, so an empty
/// `FLUX_ENCODED_FLAGS` gives none.
fn cargo_flux() -> Command {
    let mut command = Command::new("cargo-flux");
    command
        .env_remove("RUSTUP_TOOLCHAIN")
        .env_remove("FLUXFLAGS")
        .env("FLUX_ENCODED_FLAGS", "");
    command
}

/// `-p <name>` for each of `packages`.
fn selection(packages: &[String]) -> Vec<String> {
    packages
        .iter()
        .flat_map(|name| ["-p".to_owned(), name.clone()])
        .collect()
}

/// Cleans `packages`' Flux builds: Flux caches its results, and only a
/// function it checks gets into its timings.
fn clean(root: &Path, packages: &[String]) -> Result<(), String> {
    let clean = cargo_flux()
        .current_dir(root)
        .args(["flux", "clean"])
        .args(selection(packages))
        .output()
        .map_err(|error| format!("could not run `cargo flux clean`: {error}"))?;
    if !clean.status.success() {
        let _ = std::io::stderr().write_all(&clean.stderr);
        return Err("`cargo flux clean` failed; see above".to_owned());
    }
    Ok(())
}

/// Runs `cargo flux check` on `packages` at `pointer_width`, with
/// `--keep-going`, so that a unit's errors stop only the units that depend
/// on it, and this binary wrapping rustc to give each unit
/// `log/<crate>.<kind>/` and the `-Finclude` patterns `include` lists for
/// it. Returns cargo's JSON messages, and what it printed on stderr.
fn run_flux(
    root: &Path,
    packages: &[String],
    log: &Path,
    sysroot: &Path,
    pointer_width: u32,
    include: Option<&Path>,
) -> Result<(String, Vec<u8>), String> {
    let wrapper = std::env::current_exe()
        .map_err(|error| format!("could not find this binary, to wrap rustc with: {error}"))?;
    eprintln!(
        "warrant: running Flux on {} for {pointer_width}-bit targets{}",
        packages.join(", "),
        if include.is_some() {
            ", again for the units its errors stopped"
        } else {
            ""
        }
    );
    let mut command = cargo_flux();
    command
        .current_dir(root)
        .args(["flux", "check", "--keep-going", "--message-format", "json"])
        .args(selection(packages))
        .args(SETTINGS.iter().map(|(_, flag)| *flag))
        .arg(format!("--Fpointer-width={pointer_width}"))
        .args(DUMPS)
        .env("RUSTC_WORKSPACE_WRAPPER", wrapper)
        .env(WRAP_LOG, log)
        .env(WRAP_LIB, sysroot.join("lib"))
        .env_remove(WRAP_INCLUDE);
    if let Some(include) = include {
        command.env(WRAP_INCLUDE, include);
    }
    let output = command
        .stderr(Stdio::piped())
        .output()
        .map_err(|error| format!("could not run `cargo flux check`: {error}"))?;
    let messages = String::from_utf8(output.stdout)
        .map_err(|_| "`cargo flux check` printed non-UTF-8".to_owned())?;
    if messages.trim().is_empty() {
        let _ = std::io::stderr().write_all(&output.stderr);
        return Err("`cargo flux check` printed no messages; see above".to_owned());
    }
    Ok((messages, output.stderr))
}

/// This binary as the rustc wrapper `prove` runs Flux with: `args` are the
/// rustc to run (Flux's driver) and its arguments. For a crate Flux checks
/// (`-Fverify=on` among them), it gives it a log directory of its own,
/// `<log>/<crate>.<lib|bin>`, emptied first, the `-L` std's specs need, and
/// in a further run the `-Finclude` patterns listed for it; anything else
/// (cargo asking rustc's version, a crate Flux only compiles) runs as it
/// is.
pub fn wrap(log: &Path, args: &[String]) -> ExitCode {
    let Some((rustc, args)) = args.split_first() else {
        eprintln!("warrant: run as a rustc wrapper with no rustc to run");
        return ExitCode::from(2);
    };
    let mut args = args.to_vec();
    let value = |name: &str| {
        args.iter()
            .position(|arg| arg == name)
            .and_then(|index| args.get(index + 1))
            .cloned()
    };
    let verified = args.iter().any(|arg| arg.starts_with("-Fverify=on"));
    if let (true, Some(crate_name)) = (verified, value("--crate-name")) {
        let kind = if value("--crate-type").as_deref() == Some("bin") {
            "bin"
        } else {
            "lib"
        };
        let dir = log.join(format!("{crate_name}.{kind}"));
        let _ = std::fs::remove_dir_all(&dir);
        if let Err(error) = std::fs::create_dir_all(&dir) {
            eprintln!("warrant: could not create `{}`: {error}", dir.display());
            return ExitCode::from(2);
        }
        args.push(format!("-Flog-dir={}", dir.display()));
        if let Some(lib) = std::env::var_os(WRAP_LIB) {
            args.push("-L".to_owned());
            args.push(PathBuf::from(lib).display().to_string());
        }
        if let Some(include) = std::env::var_os(WRAP_INCLUDE) {
            let text = match std::fs::read_to_string(&include) {
                Ok(text) => text,
                Err(error) => {
                    eprintln!(
                        "warrant: could not read `{}`: {error}",
                        PathBuf::from(include).display()
                    );
                    return ExitCode::from(2);
                }
            };
            let unit = format!("{crate_name}.{kind}");
            for line in text.lines() {
                if let Some((of, pattern)) = line.split_once('\t')
                    && of == unit
                {
                    args.push(format!("-Finclude={pattern}"));
                }
            }
        }
    }
    match Command::new(rustc).args(&args).status() {
        Ok(status) => ExitCode::from(status.code().map_or(101, |code| code as u8)),
        Err(error) => {
            eprintln!("warrant: could not run `{rustc}`: {error}");
            ExitCode::from(2)
        }
    }
}

/// Writes a recording of the runs to `dir`: see the module's docs.
fn write_recording(
    dir: &Path,
    version: &str,
    runs: &[WidthRun],
    root: &Path,
    units: &[(Unit, &LintUnit)],
) -> Result<(), String> {
    let write = |path: PathBuf, text: String| {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|error| format!("could not create `{}`: {error}", parent.display()))?;
        }
        std::fs::write(&path, text)
            .map_err(|error| format!("could not write `{}`: {error}", path.display()))
    };
    let _ = std::fs::remove_dir_all(dir);
    // The sysroot's line names a directory of this machine.
    let version: String = version
        .lines()
        .filter(|line| !line.starts_with("sysroot: "))
        .map(|line| format!("{line}\n"))
        .collect();
    write(dir.join("version.txt"), version)?;
    for run in runs {
        let out_run = dir.join(run.width.to_string());
        let mut kept = String::new();
        let mut left_out = String::new();
        for ((name, kind), lint) in units {
            let Some(reached) = run.units.get(&(name.clone(), kind.clone())) else {
                continue;
            };
            for line in &reached.messages {
                kept.push_str(line);
                kept.push('\n');
            }
            for (on, on_kind) in &reached.left_out {
                left_out.push_str(&format!("{name}.{kind}\t{on}.{on_kind}\n"));
            }
            let unit_dir = &reached.dir;
            let out = out_run.join(format!("{name}.{kind}"));
            let timings = flux::timings_file(name);
            if let Ok(text) = std::fs::read_to_string(unit_dir.join(&timings)) {
                write(out.join(&timings), text)?;
            }
            if let Ok(text) = std::fs::read_to_string(unit_dir.join(flux::CALL_GRAPH)) {
                let mut graph: Value = serde_json::from_str(&text)
                    .map_err(|error| format!("`{}`: {error}", flux::CALL_GRAPH))?;
                for node in graph.as_array_mut().into_iter().flatten() {
                    let file = node["span"]["file"].as_str().map(str::to_owned);
                    if let Some(file) = file {
                        let relative = flux::location(&file, 1, 1, root)
                            .map(|at| at.file)
                            .unwrap_or(file);
                        node["span"]["file"] = Value::String(relative);
                    }
                }
                let text = serde_json::to_string_pretty(&graph).unwrap_or_default();
                write(out.join(flux::CALL_GRAPH), format!("{text}\n"))?;
            }
            for function in &lint.functions {
                let file = format!("{name}.{}.rty", function.key);
                if let Ok(text) = std::fs::read_to_string(unit_dir.join(&file)) {
                    write(out.join(&file), text)?;
                }
            }
        }
        write(out_run.join("messages.json"), kept)?;
        if !left_out.is_empty() {
            write(out_run.join(LEFT_OUT), left_out)?;
        }
    }
    for ((name, kind), lint) in units {
        write(dir.join(format!("{name}.{kind}.lint")), lint_text(lint))?;
    }
    Ok(())
}

/// The lint's view of a unit's functions, as a recording keeps it: a line
/// `fn <path> <fingerprint> <site> <key> <body>` for each, and `flux <path>
/// <depth> <scope> <attribute>` for each Flux attribute, `gap <path> <at>
/// <what>` for each thing in it Flux passes without checking, and `rests
/// <path> <how> <path>` for each function it rests on (#118),
/// tab-separated. The functions' hashes, which depend on where the
/// workspace is, are left out.
fn lint_text(lint: &LintUnit) -> String {
    let mut text = String::new();
    for function in &lint.functions {
        let at = function
            .at
            .as_ref()
            .map(ToString::to_string)
            .unwrap_or_else(|| "-".to_owned());
        let body = function
            .body
            .as_ref()
            .map(ToString::to_string)
            .unwrap_or_else(|| "-".to_owned());
        text.push_str(&format!(
            "fn\t{}\t{}\t{at}\t{}\t{body}\n",
            function.path, function.fingerprint, function.key
        ));
        for attribute in &function.flux {
            text.push_str(&format!(
                "flux\t{}\t{}\t{}\t{}\n",
                function.path, attribute.depth, attribute.scope, attribute.text
            ));
        }
        for gap in &function.gaps {
            text.push_str(&format!("gap\t{}\t{gap}\n", function.path));
        }
        for rest in &function.rests {
            text.push_str(&format!(
                "rests\t{}\t{}\t{}\n",
                function.path,
                rest.how.name(),
                rest.path
            ));
        }
    }
    text
}

/// A file's text.
fn read(path: &Path) -> Result<String, String> {
    std::fs::read_to_string(path)
        .map_err(|error| format!("could not read `{}`: {error}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use warrant_core::facts::{DefHash, Gap, Rest, RestKind};
    use warrant_core::fingerprint::Digest;
    use warrant_core::flux::Attribute;
    use warrant_core::proofs::Verdict;
    use warrant_core::prove::LintFunction;

    #[test]
    fn pins() {
        let commit = "94a22733fc198adc88b5f84855c2846dea4874d6";
        assert_eq!(
            pinned_commit(&format!(
                "[warrant_lint]\nverifier = {{ name = \"flux\", commit = \"{commit}\" }}\n"
            )),
            Ok(commit.to_owned())
        );
        for (text, starts) in [
            ("", "`dylint.toml` names no verifier"),
            (
                "[warrant_lint]\nverifier = \"flux\"\n",
                "`dylint.toml` names Flux but pins no commit of it",
            ),
            (
                "[warrant_lint]\nverifier = { name = \"flux\" }\n",
                "`[warrant_lint] verifier` pins no `commit`",
            ),
            (
                "[warrant_lint]\nverifier = { name = \"flux\", commit = \"94a2273\" }\n",
                "`[warrant_lint] verifier`'s `commit` is `94a2273`, not a full git commit",
            ),
            (
                "[warrant_lint]\nverifier = \"kani\"\n",
                "`[warrant_lint] verifier` is `\"kani\"`",
            ),
        ] {
            let error = pinned_commit(text).unwrap_err();
            assert!(error.starts_with(starts), "{text}: {error}");
        }
    }

    /// A hash made up from a function's path, which a recording gives alone.
    fn made_up_hash(path: &str) -> DefHash {
        DefHash::parse(&Digest::of(path).to_string().repeat(2)).unwrap()
    }

    /// The functions of `fixtures/fx`'s unit of `kind` as warrant-lint's
    /// facts gave them in the run Flux was recorded in (`fx.<kind>.lint`,
    /// [`lint_text`]).
    fn fx(recorded: &Path, kind: &str) -> LintUnit {
        let text = read(&recorded.join(format!("fx.{kind}.lint"))).unwrap();
        let mut functions: Vec<LintFunction> = Vec::new();
        for line in text.lines() {
            match line.split('\t').collect::<Vec<_>>()[..] {
                ["fn", path, fp, at, key, body] => functions.push(LintFunction {
                    hash: made_up_hash(path),
                    path: path.to_owned(),
                    fingerprint: Digest::parse(fp).unwrap(),
                    at: warrant_core::facts::Location::parse(at),
                    key: key.to_owned(),
                    flux: Vec::new(),
                    body: warrant_core::facts::Extent::parse(body),
                    gaps: Vec::new(),
                    rests: Vec::new(),
                }),
                ["gap", _, ref gap @ ..] => {
                    let function = functions.last_mut().unwrap();
                    function.gaps.push(Gap::parse(gap).unwrap());
                }
                ["rests", _, how, path] => {
                    let function = functions.last_mut().unwrap();
                    function.rests.push(Rest {
                        from: function.hash,
                        to: made_up_hash(path),
                        how: RestKind::parse(how).unwrap(),
                        path: path.to_owned(),
                    });
                }
                ["flux", path, depth, scope, text] => {
                    let function = functions.last_mut().unwrap();
                    assert_eq!(function.path, path);
                    function.flux.push(Attribute {
                        depth: depth.parse().unwrap(),
                        scope: scope.to_owned(),
                        text: text.to_owned(),
                    });
                }
                _ => panic!("not a line of `fx.lib.lint`: {line}"),
            }
        }
        let unit = LintUnit {
            crate_name: "fx".to_owned(),
            kind: kind.to_owned(),
            functions,
        };
        assert_eq!(lint_text(&unit), text);
        unit
    }

    /// The recording, read as `prove` reads it, against the fixture's
    /// functions: with no Flux, the verdicts real Flux gave at 32 and 64
    /// bits, and the proofs file `prove` wrote from them.
    #[test]
    fn recorded_flux_output() {
        let manifest = Path::new(env!("CARGO_MANIFEST_DIR"));
        let recorded = manifest.join("tests/flux");
        let root = Path::new("/nowhere");
        let version = flux::read_version(&read(&recorded.join("version.txt")).unwrap()).unwrap();
        assert_eq!(version.commit, "94a22733fc198adc88b5f84855c2846dea4874d6");
        let widths =
            proof_widths(&read(&manifest.join("../fixtures/fx/dylint.toml")).unwrap()).unwrap();
        assert_eq!(widths, [32, 64]);
        let runs = |kind: &str| -> Vec<(u32, FluxUnit)> {
            widths
                .iter()
                .map(|width| {
                    let dir = recorded.join(width.to_string());
                    let errors =
                        flux::read_messages(&read(&dir.join("messages.json")).unwrap(), root);
                    let mut unit =
                        flux::read_unit(&dir.join(format!("fx.{kind}")), "fx", root).unwrap();
                    unit.errors = errors[&("fx".to_owned(), kind.to_owned())].clone();
                    (*width, unit)
                })
                .collect()
        };
        let header = ProofsHeader {
            verifier: Verifier::Flux,
            commit: version.commit.clone(),
            settings: warrant_core::prove::settings(),
            pointer_widths: widths.clone(),
        };
        let lib = fx(&recorded, "lib");
        let proven =
            warrant_core::prove::prove(&lib, &runs("lib"), &header, &Others::new()).unwrap();
        // The library's functions, as the binary names them.
        let verdicts = proven.elsewhere(&lib);
        let others: Others = lib
            .functions
            .iter()
            .map(|function| {
                let hash = made_up_hash(&format!("fx::{}", function.path));
                (hash, verdicts[&function.hash].clone())
            })
            .collect();
        let committed = read(&manifest.join("../fixtures/fx/warrant/fx.lib.proofs")).unwrap();
        assert_eq!(proven.text().as_deref(), Some(committed.as_str()));
        assert_eq!(proven.summary("wrote `warrant/fx.lib.proofs`"), SUMMARY);
        // What a further run keeps of the library: its functions that Flux
        // verified, by where each starts.
        let patterns = warrant_core::prove::include_patterns(&lib, &proven);
        assert_eq!(
            patterns.len(),
            proven.file.entries.len() + proven.withheld.len()
        );
        assert!(
            patterns.contains(&"span:src/lib.rs:30:1".to_owned()),
            "{patterns:?}"
        );
        // The binary, which that run got to: a call to a function left out
        // fails.
        let bin = fx(&recorded, "bin");
        let proven = warrant_core::prove::prove(&bin, &runs("bin"), &header, &others).unwrap();
        let committed = read(&manifest.join("../fixtures/fx/warrant/fx.bin.proofs")).unwrap();
        assert_eq!(proven.text().as_deref(), Some(committed.as_str()));
        assert_eq!(proven.with(Verdict::Verified), ["square"]);
        let failed: Vec<&str> = proven.failed.iter().map(|f| f.path.as_str()).collect();
        assert_eq!(failed, ["main", "ratio"]);
        let withheld: Vec<&str> = proven.withheld.iter().map(|w| w.path.as_str()).collect();
        assert_eq!(withheld, ["shifted", "sum3"]);
        // At 64 bits alone, `next_index` verifies.
        let header64 = ProofsHeader {
            pointer_widths: vec![64],
            ..header
        };
        let proven =
            warrant_core::prove::prove(&lib, &runs("lib")[1..], &header64, &Others::new()).unwrap();
        assert!(proven.with(Verdict::Verified).contains(&"next_index"));
    }

    /// What `prove` prints for the fixture, from the recording.
    const SUMMARY: &str = "\
fx (lib): 11 verified (2 under their `requires`), 1 trusted, 5 failed, 10 not recorded, 1 ignored; wrote `warrant/fx.lib.proofs`
  verified: <Fx as std::clone::Clone>::clone, <Fx as std::ops::Add>::add, Fx::half, Pair::first, clamp24, loose::halve, mul24_clamped, shift_low, table::get
  verified, requires: mul24, positive
  trusted: isqrt
  failed: calls_ignored
    use of ignored function `triple_ignored`: help: try ignoring or trusting this code (src/lib.rs:175:5)
  failed: div_or_zero
    assertion might fail: possible division with overflow (src/lib.rs:43:17)
  failed: mul24_unclamped
    refinement type error: a precondition cannot be proved (src/lib.rs:37:5)
  failed for 32-bit targets: next_index
    arithmetic operation may overflow (src/lib.rs:151:5)
  failed: nth
    call to alloc[2c3a]::vec::{impl#16}::index may panic: MightPanic(Transitive) (src/lib.rs:101:23)
  not recorded: <Dial as std::ops::Drop>::drop
    the shift `self.0 = 1 << self.0` (src/lib.rs:220:9) panics if its amount is not in 0..=31, which Flux does not check and warrant-lint can't rule out; bound the amount in the shift itself, as `n & 31` does
  not recorded: add_twice
    it calls `add_unchecked`, whose proof is not recorded, and its proof rests on that one's
  not recorded: add_unchecked
    `check_overflow = \"none\"` in `#[flux::opts]` on the function overrides the `check_overflow = \"strict\"` the proofs file's settings state
  not recorded: drops_dial
    it may drop a value whose destructor is `<Dial as std::ops::Drop>::drop`, whose proof is not recorded, and its proof rests on that one's
  not recorded: loose::mul
    `check_overflow = \"none\"` in `#[flux::opts]` on module `loose` overrides the `check_overflow = \"strict\"` the proofs file's settings state
  not recorded: scale_down
    it calls `shift_by`, whose proof is not recorded, and its proof rests on that one's
  not recorded: scale_down_later
    it calls `shift_by`, whose proof is not recorded, and its proof rests on that one's
  not recorded: scale_with
    `shift(x, n)` (src/lib.rs:211:5) calls through a function pointer, and Flux does not check that the function it calls can't panic
  not recorded: shift_by
    the shift `x >> n` (src/lib.rs:183:5) panics if its amount is not in 0..=63, which Flux does not check and warrant-lint can't rule out; bound the amount in the shift itself, as `n & 63` does
  not recorded: sum_should_fail
    it is marked `#[flux::should_fail]`, so Flux reports it only if it verifies
  ignored by Flux: triple_ignored
  note: `positive` is proven not to panic only where the `#[flux::no_panic_if]` on the function holds, so its proof holds only under a `requires`
";

    #[test]
    fn widths_and_what_check_expects() {
        let pin = "[warrant_lint]\nverifier = { name = \"flux\", commit = \
                   \"94a22733fc198adc88b5f84855c2846dea4874d6\" }\n";
        assert_eq!(proof_widths(pin), Ok(vec![usize::BITS]));
        let both = format!("{pin}pointer_widths = [64, 32]\n");
        assert_eq!(proof_widths(&both), Ok(vec![32, 64]));
        let error = proof_widths(&format!("{pin}pointer_widths = [16, 32]\n")).unwrap_err();
        assert!(
            error.starts_with(
                "`pointer_widths` in `dylint.toml` lists 16, and Flux checks only at 32 or 64 \
                 bits"
            ),
            "{error}"
        );
        let pinned = expected(&both).unwrap();
        assert_eq!(
            pinned.commit.as_deref(),
            Some("94a22733fc198adc88b5f84855c2846dea4874d6")
        );
        assert_eq!(pinned.pointer_widths, [32, 64]);
        assert_eq!(pinned.widths_from, "`pointer_widths = [32, 64]` lists");
        assert_eq!(pinned.settings, Some(warrant_core::prove::settings()));
        // A verifier with no pin: any commit is honoured.
        let unpinned = expected("[warrant_lint]\nverifier = \"flux\"\n").unwrap();
        assert_eq!(unpinned.commit, None);
        assert_eq!(unpinned.pointer_widths, [usize::BITS]);
    }

    /// `--lib` and `--bin`, the units cargo builds before each, and what
    /// `prove` says of a unit cargo stopped before (#110).
    #[test]
    fn targets_and_what_stops_them() {
        let unit = |name: &str, kind: &str| (name.to_owned(), kind.to_owned());
        let member = |name: &str, targets: &[Unit], on: &[&str]| collect::Member {
            name: name.to_owned(),
            version: "0.1.0".to_owned(),
            dir: PathBuf::from(format!("/w/{name}")),
            targets: targets.to_vec(),
            proc_macro: false,
            sources: Vec::new(),
            flux: true,
            flux_ignore: false,
            depends_on: on.iter().map(|id| format!("{id}-id")).collect(),
            testing: false,
        };
        // `app` (a library and two binaries) depends on `kern`, which
        // depends on `base`.
        let workspace = Workspace {
            members: BTreeMap::from([
                (
                    "app-id".to_owned(),
                    member(
                        "app",
                        &[
                            unit("app", "lib"),
                            unit("app", "bin"),
                            unit("app_cli", "bin"),
                        ],
                        &["kern"],
                    ),
                ),
                (
                    "kern-id".to_owned(),
                    member("kern", &[unit("kern", "lib")], &["base"]),
                ),
                (
                    "base-id".to_owned(),
                    member("base", &[unit("base", "lib")], &[]),
                ),
            ]),
            targets: BTreeSet::new(),
            target_dir: PathBuf::from("/w/target"),
        };
        let dependencies = unit_dependencies(&workspace);
        let on = |name: &str, kind: &str| -> Vec<Unit> {
            dependencies[&unit(name, kind)].iter().cloned().collect()
        };
        assert_eq!(on("base", "lib"), []);
        assert_eq!(on("kern", "lib"), [unit("base", "lib")]);
        assert_eq!(on("app", "lib"), [unit("base", "lib"), unit("kern", "lib")]);
        assert_eq!(
            on("app_cli", "bin"),
            [unit("app", "lib"), unit("base", "lib"), unit("kern", "lib")]
        );

        let units: BTreeSet<Unit> = dependencies.keys().cloned().collect();
        let none = BTreeSet::new();
        assert_eq!(choose(&units, &none, false, &[]), Ok(units.clone()));
        assert_eq!(
            choose(&units, &none, true, &strings(&["app-cli"])),
            Ok(BTreeSet::from([
                unit("app", "lib"),
                unit("app_cli", "bin"),
                unit("base", "lib"),
                unit("kern", "lib")
            ]))
        );
        assert_eq!(
            choose(&units, &none, false, &strings(&["kern"])),
            Err("`--bin kern` names no binary of a selected member that enables Flux".to_owned())
        );
        let binaries: BTreeSet<Unit> = BTreeSet::from([unit("app", "bin")]);
        assert_eq!(
            choose(&binaries, &none, true, &[]),
            Err("`--lib`: no selected member that enables Flux has a library".to_owned())
        );
        // A unit whose proofs file is left behind may be named, and is not
        // proved (#125).
        let old = [unit("old", "lib"), unit("old_cli", "bin")];
        assert_eq!(
            choose(
                &binaries,
                &old.iter().collect(),
                true,
                &strings(&["old-cli", "app"])
            ),
            Ok(binaries.clone())
        );

        assert_eq!(
            not_checked(&[(32, vec![unit("kern", "lib")])], &[32]),
            "not checked: `kern` (lib) has Flux errors"
        );
        assert_eq!(
            not_checked(
                &[
                    (32, vec![unit("base", "lib"), unit("kern", "lib")]),
                    (64, vec![unit("base", "lib"), unit("kern", "lib")])
                ],
                &[32, 64]
            ),
            "not checked: `base` (lib) and `kern` (lib) have Flux errors"
        );
        assert_eq!(
            not_checked(&[(32, vec![unit("kern", "lib")])], &[32, 64]),
            "for 32-bit targets: not checked: `kern` (lib) has Flux errors"
        );
    }

    #[test]
    fn dylint_arguments() {
        let packages = strings(&["fx"]);
        assert_eq!(dylint_args(&[], &packages), strings(&["--all", "-p", "fx"]));
        assert_eq!(
            dylint_args(&strings(&["--path", "lint", "--", "--locked"]), &packages),
            strings(&["--path", "lint", "-p", "fx", "--", "--locked"])
        );
    }

    fn strings(args: &[&str]) -> Vec<String> {
        args.iter().map(|arg| (*arg).to_owned()).collect()
    }
}
