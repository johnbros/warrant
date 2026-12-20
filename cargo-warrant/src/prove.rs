//! `cargo warrant prove` and `prove --check` (M3c-3, provisional;
//! `docs/DESIGN.md`, *Proven by a verifier*): runs Flux on the workspace's
//! members that enable it, with the settings a proof needs, and writes each
//! unit's proofs file, `<snapshot dir>/<crate>.<lib|bin>.proofs`, or with
//! `--check` compares them with the committed ones.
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
use warrant_core::proofs::{Expected, ProofsHeader, Verifier, is_commit, proofs_file_name};
use warrant_core::prove::{FLUX_WIDTHS, FluxUnit, LintUnit, SETTINGS, differences};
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
    /// What to pass to `cargo dylint`.
    pub dylint: Vec<String>,
}

/// What a run ends with: what to print on stdout, and the exit status.
pub struct Outcome {
    pub report: String,
    pub code: ExitCode,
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

    // The units to prove: the selected members that enable Flux.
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
    if proved.is_empty() {
        return Err(
            "no selected member enables Flux (`[package.metadata.flux] enabled = true` in its \
             `Cargo.toml`), so there is nothing to prove"
                .to_owned(),
        );
    }
    let packages: Vec<String> = proved.iter().map(|member| member.name.clone()).collect();
    let mut notes: Vec<String> = selected
        .iter()
        .filter(|member| !member.flux)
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
    let collected = collect::collect_quietly(root, &dylint)?;
    if collected.errors > 0 {
        notes.push(format!(
            "warrant-lint reported {} before these proofs (not shown); `cargo warrant check` \
             reports what remains once they are written",
            plural(collected.errors, "error")
        ));
    }
    let lint_units: BTreeMap<(String, String), LintUnit> = collected
        .units
        .iter()
        .map(|facts| {
            (
                (facts.crate_name.clone(), facts.kind.clone()),
                LintUnit::of(facts),
            )
        })
        .collect();

    // 3. Flux, once per pointer width.
    let mut runs: Vec<Run> = Vec::new();
    match &replay {
        Some(dir) => eprintln!(
            "warrant: replaying Flux's output recorded in `{}`",
            dir.display()
        ),
        None => {
            let _ = std::fs::remove_dir_all(workspace.target_dir.join("warrant-prove"));
        }
    }
    for &width in &widths {
        let run = match &replay {
            Some(dir) => {
                let log = dir.join(width.to_string());
                let messages = read(&log.join("messages.json"))?;
                Run {
                    width,
                    log,
                    messages,
                    stderr: Vec::new(),
                }
            }
            None => {
                let log = workspace
                    .target_dir
                    .join("warrant-prove")
                    .join(width.to_string());
                std::fs::create_dir_all(&log)
                    .map_err(|error| format!("could not create `{}`: {error}", log.display()))?;
                let sysroot = version.sysroot.as_deref().ok_or(
                    "`cargo flux -Vv` printed no `sysroot:` line, which std's specs need (`-L`)",
                )?;
                let (messages, stderr) =
                    run_flux(root, &packages, &log, Path::new(sysroot), width)?;
                Run {
                    width,
                    log,
                    messages,
                    stderr,
                }
            }
        };
        runs.push(run);
    }
    let errors: Vec<_> = runs
        .iter()
        .map(|run| flux::read_messages(&run.messages, root))
        .collect();

    // 4. Each unit's verdicts.
    let header = ProofsHeader {
        verifier: Verifier::Flux,
        commit: pin.clone(),
        settings: warrant_core::prove::settings(),
        pointer_widths: widths.clone(),
    };
    let targets: BTreeSet<(String, String)> = proved
        .iter()
        .flat_map(|member| member.targets.iter().cloned())
        .collect();
    // Whether Flux ignores each target's items by default.
    let ignore_default: BTreeMap<&(String, String), bool> = proved
        .iter()
        .flat_map(|member| {
            member
                .targets
                .iter()
                .map(|target| (target, member.flux_ignore))
        })
        .collect();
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
    for (crate_name, kind) in &targets {
        let unit = format!("{crate_name} ({kind})");
        let Some(lint) = lint_units.get(&(crate_name.clone(), kind.clone())) else {
            problems.push(format!(
                "{unit} was not checked by warrant-lint (did cargo stop at a crate it depends \
                 on?), so there are no fingerprints for its proofs; its proofs file is left as \
                 it is"
            ));
            continue;
        };
        let key = (crate_name.clone(), kind.clone());
        let mut flux_runs: Vec<(u32, FluxUnit)> = Vec::new();
        for (run, errors) in runs.iter().zip(&errors) {
            let unit_dir = run.log.join(format!("{crate_name}.{kind}"));
            let mut flux_unit = flux::read_unit(&unit_dir, crate_name, root)?;
            flux_unit.errors = errors.get(&key).cloned().unwrap_or_default();
            flux_unit.ignore_default = ignore_default.get(&key).copied().unwrap_or(false);
            flux_runs.push((run.width, flux_unit));
        }
        recorded.push((crate_name.clone(), kind.clone(), lint));
        let proven = match warrant_core::prove::prove(lint, &flux_runs, &header) {
            Ok(proven) => proven,
            Err(error) => {
                if error.is_unfinished() && !printed_stderr {
                    for run in &runs {
                        let _ = std::io::stderr().write_all(&run.stderr);
                    }
                    printed_stderr = true;
                }
                problems.push(format!("{unit}: {error}\nits proofs file is left as it is"));
                continue;
            }
        };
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
    }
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
    let failed = !problems.is_empty() || !differing.is_empty();
    if command.check {
        if differing.is_empty() && problems.is_empty() {
            report.push_str("prove --check passed\n");
        } else {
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
            if !problems.is_empty() {
                why.push(format!("{} not proven", plural(problems.len(), "unit")));
            }
            report.push_str(&format!("prove --check failed: {}\n", why.join("; ")));
        }
    } else if !problems.is_empty() {
        report.push_str(&format!(
            "prove failed: {} not proven\n",
            plural(problems.len(), "unit")
        ));
    } else if changed {
        report.push_str(
            "next: `cargo warrant check` checks the workspace with these proofs, writing the \
             `by(flux)` marks they make into the claims snapshots; commit both\n",
        );
    }
    Ok(Outcome {
        report,
        code: ExitCode::from(if failed { 1 } else { 0 }),
    })
}

/// One run of Flux, at one pointer width.
struct Run {
    width: u32,
    /// The directory the units' log directories are in.
    log: PathBuf,
    /// Cargo's JSON messages.
    messages: String,
    /// What it printed on stderr.
    stderr: Vec<u8>,
}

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

/// Cleans `packages`' Flux builds and runs `cargo flux check` on them at
/// `pointer_width`, with this binary wrapping rustc to give each unit
/// `log/<crate>.<kind>/`. Returns cargo's JSON messages, and what it
/// printed on stderr.
fn run_flux(
    root: &Path,
    packages: &[String],
    log: &Path,
    sysroot: &Path,
    pointer_width: u32,
) -> Result<(String, Vec<u8>), String> {
    let selection: Vec<String> = packages
        .iter()
        .flat_map(|name| ["-p".to_owned(), name.clone()])
        .collect();
    let clean = cargo_flux()
        .current_dir(root)
        .args(["flux", "clean"])
        .args(&selection)
        .output()
        .map_err(|error| format!("could not run `cargo flux clean`: {error}"))?;
    if !clean.status.success() {
        let _ = std::io::stderr().write_all(&clean.stderr);
        return Err("`cargo flux clean` failed; see above".to_owned());
    }
    let wrapper = std::env::current_exe()
        .map_err(|error| format!("could not find this binary, to wrap rustc with: {error}"))?;
    eprintln!(
        "warrant: running Flux on {} for {pointer_width}-bit targets",
        packages.join(", ")
    );
    let output = cargo_flux()
        .current_dir(root)
        .args(["flux", "check", "--message-format", "json"])
        .args(&selection)
        .args(SETTINGS.iter().map(|(_, flag)| *flag))
        .arg(format!("--Fpointer-width={pointer_width}"))
        .args(DUMPS)
        .env("RUSTC_WORKSPACE_WRAPPER", wrapper)
        .env(WRAP_LOG, log)
        .env(WRAP_LIB, sysroot.join("lib"))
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
/// `<log>/<crate>.<lib|bin>`, emptied first, and the `-L` std's specs need;
/// anything else (cargo asking rustc's version, a crate Flux only compiles)
/// runs as it is.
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
    runs: &[Run],
    root: &Path,
    units: &[(String, String, &LintUnit)],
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
    let wanted: BTreeSet<(&str, &str)> = units
        .iter()
        .map(|(name, kind, _)| (name.as_str(), kind.as_str()))
        .collect();
    for run in runs {
        let out_run = dir.join(run.width.to_string());
        let mut kept = String::new();
        for line in run.messages.lines() {
            let Ok(message) = serde_json::from_str::<Value>(line) else {
                continue;
            };
            if message["reason"].as_str() != Some("compiler-message") {
                continue;
            }
            let Some((name, kind)) = flux::unit_of(&message["target"]) else {
                continue;
            };
            if !wanted.contains(&(name.as_str(), kind.as_str()))
                || !message["message"]["level"]
                    .as_str()
                    .is_some_and(|level| level.starts_with("error"))
            {
                continue;
            }
            let normalized = serde_json::json!({
                "reason": "compiler-message",
                "target": { "name": message["target"]["name"], "kind": message["target"]["kind"] },
                "message": message["message"],
            });
            kept.push_str(&normalized.to_string());
            kept.push('\n');
        }
        write(out_run.join("messages.json"), kept)?;
        for (name, kind, lint) in units {
            let unit_dir = run.log.join(format!("{name}.{kind}"));
            let out = out_run.join(format!("{name}.{kind}"));
            let timings = format!("{name}-timings.json");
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
    }
    for (name, kind, lint) in units {
        write(dir.join(format!("{name}.{kind}.lint")), lint_text(lint))?;
    }
    Ok(())
}

/// The lint's view of a unit's functions, as a recording keeps it: a line
/// `fn <path> <fingerprint> <site> <key>` for each, and `flux <path> <depth>
/// <scope> <attribute>` for each Flux attribute, tab-separated.
fn lint_text(lint: &LintUnit) -> String {
    let mut text = String::new();
    for function in &lint.functions {
        let at = function
            .at
            .as_ref()
            .map(ToString::to_string)
            .unwrap_or_else(|| "-".to_owned());
        text.push_str(&format!(
            "fn\t{}\t{}\t{at}\t{}\n",
            function.path, function.fingerprint, function.key
        ));
        for attribute in &function.flux {
            text.push_str(&format!(
                "flux\t{}\t{}\t{}\t{}\n",
                function.path, attribute.depth, attribute.scope, attribute.text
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

    /// `fixtures/fx`'s functions as warrant-lint's facts gave them in the
    /// run Flux was recorded in (`fx.lib.lint`, [`lint_text`]).
    fn fx(recorded: &Path) -> LintUnit {
        let text = read(&recorded.join("fx.lib.lint")).unwrap();
        let mut functions: Vec<LintFunction> = Vec::new();
        for line in text.lines() {
            match line.split('\t').collect::<Vec<_>>()[..] {
                ["fn", path, fp, at, key] => functions.push(LintFunction {
                    path: path.to_owned(),
                    fingerprint: Digest::parse(fp).unwrap(),
                    at: warrant_core::facts::Location::parse(at),
                    key: key.to_owned(),
                    flux: Vec::new(),
                }),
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
            kind: "lib".to_owned(),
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
        let runs: Vec<(u32, FluxUnit)> = widths
            .iter()
            .map(|width| {
                let dir = recorded.join(width.to_string());
                let errors = flux::read_messages(&read(&dir.join("messages.json")).unwrap(), root);
                let mut unit = flux::read_unit(&dir.join("fx.lib"), "fx", root).unwrap();
                unit.errors = errors[&("fx".to_owned(), "lib".to_owned())].clone();
                (*width, unit)
            })
            .collect();
        let header = ProofsHeader {
            verifier: Verifier::Flux,
            commit: version.commit.clone(),
            settings: warrant_core::prove::settings(),
            pointer_widths: widths,
        };
        let proven = warrant_core::prove::prove(&fx(&recorded), &runs, &header).unwrap();
        let committed = read(&manifest.join("../fixtures/fx/warrant/fx.lib.proofs")).unwrap();
        assert_eq!(proven.text().as_deref(), Some(committed.as_str()));
        assert_eq!(proven.summary("wrote `warrant/fx.lib.proofs`"), SUMMARY);
        // At 64 bits alone, `next_index` verifies.
        let header64 = ProofsHeader {
            pointer_widths: vec![64],
            ..header
        };
        let proven = warrant_core::prove::prove(&fx(&recorded), &runs[1..], &header64).unwrap();
        assert!(proven.with(Verdict::Verified).contains(&"next_index"));
    }

    /// What `prove` prints for the fixture, from the recording.
    const SUMMARY: &str = "\
fx (lib): 10 verified (2 under their `requires`), 1 trusted, 4 failed, 4 not recorded, 1 ignored; wrote `warrant/fx.lib.proofs`
  verified: <Fx as std::clone::Clone>::clone, <Fx as std::ops::Add>::add, Fx::half, Pair::first, clamp24, loose::halve, mul24_clamped, table::get
  verified, requires: mul24, positive
  trusted: isqrt
  failed: div_or_zero
    assertion might fail: possible division with overflow (src/lib.rs:43:17)
  failed: mul24_unclamped
    refinement type error: a precondition cannot be proved (src/lib.rs:37:5)
  failed for 32-bit targets: next_index
    arithmetic operation may overflow (src/lib.rs:151:5)
  failed: nth
    call to alloc[2c3a]::vec::{impl#16}::index may panic: MightPanic(Transitive) (src/lib.rs:101:23)
  not recorded: add_twice
    it calls `add_unchecked`, whose proof is not recorded, and its proof rests on that one's
  not recorded: add_unchecked
    `check_overflow = \"none\"` in `#[flux::opts]` on the function overrides the `check_overflow = \"strict\"` the proofs file's settings state
  not recorded: loose::mul
    `check_overflow = \"none\"` in `#[flux::opts]` on module `loose` overrides the `check_overflow = \"strict\"` the proofs file's settings state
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
