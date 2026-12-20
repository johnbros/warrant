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
//!    function's fingerprint and site (facts v10); its findings are not
//!    printed, being from before the proofs.
//! 3. The selected members' Flux builds are cleaned (`cargo flux clean`), so
//!    Flux checks every one again, and `cargo flux check` runs with
//!    `no-panic`, strict overflow checks, std's specs and the target's
//!    pointer width ([`SETTINGS`]), and with the dumps the reading needs.
//!    This binary wraps rustc for the workspace's members
//!    (`RUSTC_WORKSPACE_WRAPPER`, [`wrap`]), giving each unit Flux checks a
//!    log directory of its own, since Flux writes its call graph under one
//!    name whatever the crate, and the `-L` std's specs need.
//! 4. What Flux wrote is read ([`flux`]) and judged per function
//!    (`warrant_core::prove`), each entry with the lint's fingerprint for
//!    it.
//!
//! Two hidden variables serve the tests, which can't assume Flux:
//! `WARRANT_PROVE_REPLAY=<dir>` reads a recording instead of running Flux
//! (step 3, and the version), and `WARRANT_PROVE_RECORD=<dir>` writes one
//! after a real run: `version.txt`, `messages.json` (the error messages,
//! by target), and per unit `<crate>.<kind>/` with the timings, the call
//! graph (file paths relative to the workspace root) and the signatures of
//! the unit's functions.

mod flux;

use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};

use serde_json::Value;
use warrant_core::proofs::{ProofsHeader, Verifier, is_commit, proofs_file_name};
use warrant_core::prove::{LintUnit, ProveError, differences};

use crate::collect::{self, Workspace};

/// The settings a proof is made with, as the proofs header writes them,
/// and the Flux flag for each. The pointer width is the header's own line.
pub const SETTINGS: [(&str, &str); 3] = [
    ("check-overflow=strict", "--Fcheck-overflow=strict"),
    ("no-panic", "--Fno-panic=true"),
    ("std-extern-specs", "--Fstd-extern-specs=true"),
];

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

    // 3. Flux.
    let pointer_width = usize::BITS;
    let (log, messages, stderr) = match &replay {
        Some(dir) => {
            eprintln!(
                "warrant: replaying Flux's output recorded in `{}`",
                dir.display()
            );
            (dir.clone(), read(&dir.join("messages.json"))?, Vec::new())
        }
        None => {
            let log = workspace.target_dir.join("warrant-prove");
            let _ = std::fs::remove_dir_all(&log);
            std::fs::create_dir_all(&log)
                .map_err(|error| format!("could not create `{}`: {error}", log.display()))?;
            let sysroot = version.sysroot.as_deref().ok_or(
                "`cargo flux -Vv` printed no `sysroot:` line, which std's specs need (`-L`)",
            )?;
            let (messages, stderr) =
                run_flux(root, &packages, &log, Path::new(sysroot), pointer_width)?;
            (log, messages, stderr)
        }
    };
    let errors = flux::read_messages(&messages, root);

    // 4. Each unit's verdicts.
    let header = ProofsHeader {
        verifier: Verifier::Flux,
        commit: pin.clone(),
        settings: SETTINGS
            .iter()
            .map(|(name, _)| (*name).to_owned())
            .collect(),
        pointer_width,
    };
    let targets: BTreeSet<(String, String)> = proved
        .iter()
        .flat_map(|member| member.targets.iter().cloned())
        .collect();
    let mut report = format!(
        "Flux {} ({}), with {}, for {pointer_width}-bit targets\n",
        version.commit,
        version.date,
        header.settings_text()
    );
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
        let unit_dir = log.join(format!("{crate_name}.{kind}"));
        let mut flux_unit = flux::read_unit(&unit_dir, crate_name, root)?;
        flux_unit.errors = errors
            .get(&(crate_name.clone(), kind.clone()))
            .cloned()
            .unwrap_or_default();
        recorded.push((crate_name.clone(), kind.clone(), unit_dir.clone(), lint));
        let proven = match warrant_core::prove::prove(lint, &flux_unit, &header) {
            Ok(proven) => proven,
            Err(error) => {
                if matches!(error, ProveError::Unfinished(_)) && !stderr.is_empty() {
                    let _ = std::io::stderr().write_all(&stderr);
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
        write_recording(&record, &version_text, &messages, root, &recorded)?;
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
/// toolchain need not be Flux's (`cargo-flux` picks its own).
fn cargo_flux() -> Command {
    let mut command = Command::new("cargo-flux");
    command.env_remove("RUSTUP_TOOLCHAIN");
    command
}

/// Cleans `packages`' Flux builds and runs `cargo flux check` on them, with
/// this binary wrapping rustc to give each unit `log/<crate>.<kind>/`.
/// Returns cargo's JSON messages, and what it printed on stderr.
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
    eprintln!("warrant: running Flux on {}", packages.join(", "));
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

/// Writes a recording of a run to `dir`: see the module's docs.
fn write_recording(
    dir: &Path,
    version: &str,
    messages: &str,
    root: &Path,
    units: &[(String, String, PathBuf, &LintUnit)],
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
        .map(|(name, kind, ..)| (name.as_str(), kind.as_str()))
        .collect();
    let mut kept = String::new();
    for line in messages.lines() {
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
    write(dir.join("messages.json"), kept)?;
    for (name, kind, unit_dir, lint) in units {
        let out = dir.join(format!("{name}.{kind}"));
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
    Ok(())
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

    /// `fixtures/fx`'s functions as warrant-lint's facts give them: each
    /// path, fingerprint, site and key, from the run Flux was recorded in.
    fn fx() -> LintUnit {
        let functions = [
            (
                "<Fx as std::clone::Clone>::clone",
                "0f4ef10b2e4de0ae",
                "src/lib.rs:55:10",
                "{impl#4}-clone",
            ),
            (
                "<Fx as std::ops::Add>::add",
                "d024e682196fb97f",
                "src/lib.rs:70:5",
                "{impl#1}-add",
            ),
            (
                "Fx::half",
                "c965a194f0ab033b",
                "src/lib.rs:61:5",
                "{impl#0}-half",
            ),
            (
                "Pair::first",
                "fab5d12cce57ac9a",
                "src/lib.rs:81:5",
                "{impl#2}-first",
            ),
            ("clamp24", "7f38afa00f9d29d9", "src/lib.rs:18:1", "clamp24"),
            (
                "div_or_zero",
                "0ec5f591ddde85eb",
                "src/lib.rs:42:1",
                "div_or_zero",
            ),
            ("isqrt", "fbddf1660aa44bb7", "src/lib.rs:50:1", "isqrt"),
            ("mul24", "c21c614a9d1d3f2d", "src/lib.rs:11:1", "mul24"),
            (
                "mul24_clamped",
                "acc64919a0571d05",
                "src/lib.rs:30:1",
                "mul24_clamped",
            ),
            (
                "mul24_unclamped",
                "ace0b2edf328da28",
                "src/lib.rs:36:1",
                "mul24_unclamped",
            ),
            ("nth", "78b7b78b39181457", "src/lib.rs:100:1", "nth"),
            (
                "table::get",
                "3fb3fefb352e3023",
                "src/lib.rs:92:5",
                "table-get",
            ),
        ];
        LintUnit {
            crate_name: "fx".to_owned(),
            kind: "lib".to_owned(),
            functions: functions
                .iter()
                .map(|(path, fp, at, key)| LintFunction {
                    path: (*path).to_owned(),
                    fingerprint: Digest::parse(fp).unwrap(),
                    at: warrant_core::facts::Location::parse(at),
                    key: (*key).to_owned(),
                })
                .collect(),
        }
    }

    /// The recording, read as `prove` reads it, against the fixture's
    /// functions: with no Flux, the verdicts real Flux gave, and the proofs
    /// file `prove` wrote from them.
    #[test]
    fn recorded_flux_output() {
        let manifest = Path::new(env!("CARGO_MANIFEST_DIR"));
        let recorded = manifest.join("tests/flux");
        let root = Path::new("/nowhere");
        let version = flux::read_version(&read(&recorded.join("version.txt")).unwrap()).unwrap();
        assert_eq!(version.commit, "94a22733fc198adc88b5f84855c2846dea4874d6");
        let errors = flux::read_messages(&read(&recorded.join("messages.json")).unwrap(), root);
        let mut unit = flux::read_unit(&recorded.join("fx.lib"), "fx", root).unwrap();
        unit.errors = errors[&("fx".to_owned(), "lib".to_owned())].clone();
        let header = ProofsHeader {
            verifier: Verifier::Flux,
            commit: version.commit.clone(),
            settings: SETTINGS
                .iter()
                .map(|(name, _)| (*name).to_owned())
                .collect(),
            pointer_width: 64,
        };
        let proven = warrant_core::prove::prove(&fx(), &unit, &header).unwrap();
        let committed = read(&manifest.join("../fixtures/fx/warrant/fx.lib.proofs")).unwrap();
        assert_eq!(proven.text().as_deref(), Some(committed.as_str()));
        assert_eq!(
            proven.summary("wrote `warrant/fx.lib.proofs`"),
            "fx (lib): 8 verified (1 under their `requires`), 1 trusted, 3 failed; wrote \
             `warrant/fx.lib.proofs`\n  \
             verified: <Fx as std::clone::Clone>::clone, <Fx as std::ops::Add>::add, \
             Fx::half, Pair::first, clamp24, mul24_clamped, table::get\n  \
             verified, requires: mul24\n  \
             trusted: isqrt\n  \
             failed: div_or_zero\n    \
             assertion might fail: possible division with overflow (src/lib.rs:43:17)\n  \
             failed: mul24_unclamped\n    \
             refinement type error: a precondition cannot be proved (src/lib.rs:37:5)\n  \
             failed: nth\n    \
             call to alloc[2c3a]::vec::{impl#16}::index may panic: MightPanic(Transitive) \
             (src/lib.rs:101:23)\n"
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
