//! `cargo warrant`: the Warrant command line (Milestone 2, provisional).
//!
//! `cargo warrant diff <base> [<head>]` compares the claims snapshots
//! committed at two git revisions (`<head>` defaults to the working tree)
//! and reports what each change means for callers (`warrant_core::diff`).
//! Nothing is built: each side's files are read with `git`, from the
//! directory that side's own `dylint.toml` names (`[warrant_lint]
//! snapshot`), relative to the workspace root, so the diff runs anywhere,
//! on stable. Each side's `[warrant_lint] implicit_panics` (#57) is read from
//! the same file and compared too.
//!
//! With `--consumers` (M2b, #49), the head must be the working tree: the
//! workspace is checked with `cargo dylint`, whose diagnostics are printed,
//! and the facts the lint writes for each unit ([`collect`]) say who calls
//! each function whose claims are voided (`warrant_core::consumers`).
//!
//! `cargo warrant check` (M2c, #50) checks the workspace the same way and
//! fails if the lint reports an error, if a function with claims took a
//! table entry's word for another crate's impl that its own crate found
//! does more (`warrant_core::check::vouched_beyond`), or if the committed
//! claims snapshot is not what the lint computed
//! (`warrant_core::check::freshness`), so it alone can gate CI. With
//! `--since <base>` (#59) it checks only the members that changed since
//! `<base>` or could hold claims, and what they depend on ([`since`]).
//!
//! This binary only finds the root, reads the files, calls the diff or the
//! check, prints and exits: 0 when nothing is voided (or found), 1 when
//! something is, 2 when the diff or check could not be made.

mod collect;
mod since;

use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

use warrant_core::check::Diagnostic;
use warrant_core::consumers::Graph;
use warrant_core::diff::{ImplicitPanics, Settings};

const USAGE: &str = "\
Usage: cargo warrant diff [--dir <dir>] <base> [<head>]
       cargo warrant diff --consumers [--dir <dir>] <base> [-- <dylint args>...]
       cargo warrant check [--since <base>] [-- <dylint args>...]
       cargo warrant facts [-- <dylint args>...]

`diff` compares the claims snapshots committed at git revision <base> with
those at <head>, or in the working tree if <head> is not given, and reports the
claims each change voids, weakens or strengthens, and what it covers. Run it
anywhere in a Cargo workspace; nothing is built.

With `--consumers`, it also lists who each voided claim affects: the callers
at head of each function whose claims it voids, each classified as propagated,
absorbed, asserted, silenced, breaks or unclaimed, and, for a trait method
whose claims narrowed, its implementors. The head must be the working tree:
the workspace is checked with `cargo dylint` (by default `cargo dylint --all`;
<dylint args> replace `--all`, and anything after a further `--` goes to `cargo
check`), whose diagnostics are printed, and warrant-lint's facts about each
crate are read from cargo's target directory. If those arguments select
packages as cargo does (`-p`, `--package`, `--exclude`), only the selected
packages and the workspace members they depend on are checked, and each
member's target left out is listed in a note.

`check` checks the workspace the same way, and reports an error for each:
error the lint reported (printed above the report); crate cargo did not get
to; place where a function with claims took a table entry's word for an impl
with no claim in another workspace crate (or one that relies on such an impl)
that the impl's own crate found does more than the entry, which the lint
alone can't see; and claims snapshot file that differs from what the lint
computed, is missing, or belongs to no crate. The files are compared as they
were before the run, which may rewrite them; those of targets the arguments
left out are not compared, and named in the notes. It writes nothing itself.

With `--since <base>`, `check` selects the packages itself: the members with
files changed between git revision <base> and the working tree (or whose
snapshot file changed), those that may hold claims (a snapshot file, a
`dylint.toml` key naming them, `warrant` in their files, a trait with claims
they may implement, macros that may write claims into them), and the members
they depend on. The others are listed in notes as not selected. A change to
`dylint.toml`, `Cargo.lock`, the root `Cargo.toml`, the toolchain file or
`.cargo/` checks the whole workspace, and a note says why.

`facts` checks the workspace the same way and prints the facts, joined, by
path: a debugging aid.

Options:
  --dir <dir>   The snapshot directory on both sides, relative to the workspace
                root. By default, each side's `dylint.toml` names it
                (`[warrant_lint] snapshot`).
  --consumers   List who each voided claim affects (see above).
  --since <base>
                For `check`: check what changed since <base> and what may hold
                claims (see above).
  -h, --help    Print this help.

Exit status: 0 when nothing is voided (for `check`, nothing found), 1 when
something is, 2 when the diff or check could not be made.
";

fn main() -> ExitCode {
    // Run as `cargo warrant ...`, cargo calls `cargo-warrant warrant ...`.
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    if args.first().map(String::as_str) == Some("warrant") {
        args.remove(0);
    }
    let command = match parse_args(&args) {
        Ok(Some(command)) => command,
        Ok(None) => {
            print!("{USAGE}");
            return ExitCode::SUCCESS;
        }
        Err(error) => {
            eprintln!("error: {error}\n\n{USAGE}");
            return ExitCode::from(2);
        }
    };
    let result = match &command {
        Subcommand::Diff(diff) => run(diff),
        Subcommand::Check { dylint, since } => {
            check(dylint, since.as_deref()).map(|(notes, found)| {
                for note in &notes {
                    println!("note: {note}");
                }
                if !notes.is_empty() {
                    println!();
                }
                if found.is_empty() {
                    println!("check passed");
                    Exit::Code(ExitCode::SUCCESS)
                } else {
                    for (index, diagnostic) in found.iter().enumerate() {
                        if index > 0 {
                            println!();
                        }
                        print!("{diagnostic}");
                    }
                    let plural = if found.len() == 1 { "" } else { "s" };
                    println!("\ncheck failed: {} error{plural}", found.len());
                    Exit::Code(ExitCode::from(1))
                }
            })
        }
        Subcommand::Facts { dylint } => facts(dylint).map(|text| {
            print!("{text}");
            Exit::Code(ExitCode::SUCCESS)
        }),
    };
    match result {
        Ok(Exit::Report(report)) => {
            print!("{report}");
            ExitCode::from(if report.is_voided() { 1 } else { 0 })
        }
        Ok(Exit::Code(code)) => code,
        Err(error) => {
            eprintln!("error: {error}");
            ExitCode::from(2)
        }
    }
}

/// What a command ends with, short of an error.
enum Exit {
    /// A diff's report, printed, and its exit status.
    Report(warrant_core::diff::Report),
    Code(ExitCode),
}

/// The command asked for.
#[derive(Debug, PartialEq, Eq)]
enum Subcommand {
    Diff(Diff),
    /// `cargo warrant check`, with what to pass to `cargo dylint`, and the
    /// base revision of `--since`.
    Check {
        dylint: Vec<String>,
        since: Option<String>,
    },
    /// `cargo warrant facts`, with what to pass to `cargo dylint`.
    Facts {
        dylint: Vec<String>,
    },
}

/// `cargo warrant diff`'s arguments.
#[derive(Debug, PartialEq, Eq)]
struct Diff {
    base: String,
    /// `None` for the working tree.
    head: Option<String>,
    /// Overrides each side's `dylint.toml`.
    dir: Option<String>,
    /// List who each voided claim affects, checking the workspace with
    /// `cargo dylint` and these arguments.
    consumers: Option<Vec<String>>,
}

/// The command the arguments (after `warrant`) ask for; `None` for help.
fn parse_args(args: &[String]) -> Result<Option<Subcommand>, String> {
    let Some((command, rest)) = args.split_first() else {
        return Err("no command given".to_owned());
    };
    // Whatever follows `--` goes to `cargo dylint`.
    let (rest, dylint) = match rest.iter().position(|arg| arg == "--") {
        Some(index) => (&rest[..index], Some(rest[index + 1..].to_vec())),
        None => (rest, None),
    };
    match command.as_str() {
        "-h" | "--help" | "help" => return Ok(None),
        "diff" => {}
        "check" | "facts" => {
            let mut since = None;
            let mut rest = rest.iter();
            while let Some(arg) = rest.next() {
                if arg == "-h" || arg == "--help" {
                    return Ok(None);
                }
                let value = if command == "check" && arg == "--since" {
                    Some(rest.next().ok_or("`--since` needs a revision")?.clone())
                } else if command == "check" {
                    arg.strip_prefix("--since=").map(str::to_owned)
                } else {
                    None
                };
                let Some(value) = value else {
                    return Err(format!("unexpected argument `{arg}`"));
                };
                if since.replace(value).is_some() {
                    return Err("`--since` given twice".to_owned());
                }
            }
            let dylint = dylint.unwrap_or_default();
            return Ok(Some(if command == "check" {
                Subcommand::Check { dylint, since }
            } else {
                Subcommand::Facts { dylint }
            }));
        }
        other => return Err(format!("unknown command `{other}`")),
    }
    let mut revisions = Vec::new();
    let mut dir = None;
    let mut consumers = false;
    let mut rest = rest.iter();
    while let Some(arg) = rest.next() {
        if arg == "--consumers" {
            consumers = true;
            continue;
        }
        let value = if arg == "--dir" {
            Some(rest.next().ok_or("`--dir` needs a directory")?.clone())
        } else {
            arg.strip_prefix("--dir=").map(str::to_owned)
        };
        if let Some(value) = value {
            if dir.replace(value).is_some() {
                return Err("`--dir` given twice".to_owned());
            }
        } else if arg == "-h" || arg == "--help" {
            return Ok(None);
        } else if arg.starts_with('-') {
            return Err(format!("unknown option `{arg}`"));
        } else {
            revisions.push(arg.clone());
        }
    }
    let mut revisions = revisions.into_iter();
    let base = revisions.next().ok_or("`diff` needs a base revision")?;
    let head = revisions.next();
    if let Some(extra) = revisions.next() {
        return Err(format!("unexpected argument `{extra}`"));
    }
    if let Some(dir) = &dir {
        check_dir(dir).map_err(|problem| format!("`--dir` {problem}"))?;
    }
    if dylint.is_some() && !consumers {
        return Err(
            "arguments after `--` are for `cargo dylint`, which only `--consumers` \
                    runs"
                .to_owned(),
        );
    }
    if consumers && let Some(head) = &head {
        return Err(format!(
            "`--consumers` reads who calls what from building the head, so the head must be the \
             working tree: check out `{head}` and run without it"
        ));
    }
    Ok(Some(Subcommand::Diff(Diff {
        base,
        head,
        dir,
        consumers: consumers.then(|| dylint.unwrap_or_default()),
    })))
}

fn run(command: &Diff) -> Result<Exit, String> {
    let root = workspace_root()?;
    let base = Side::revision(&root, &command.base)?;
    let head = match &command.head {
        Some(revision) => Side::revision(&root, revision)?,
        None => Side::WorkingTree,
    };
    let (base_dir, base_files) = base.snapshot_files(&root, command.dir.as_deref())?;
    // Read before the build, like the base's files (#55).
    let base_settings = base.settings(&root)?;
    let head_settings = head.settings(&root)?;
    // A file named by its path from the workspace root.
    let named = |error: warrant_core::diff::DiffError, head_dir: &str| {
        let (side, dir) = match error.side {
            warrant_core::diff::Side::Base => (&base, base_dir.as_str()),
            warrant_core::diff::Side::Head => (&head, head_dir),
        };
        format!("{}{dir}/{error}", side.prefix())
    };
    let graph = match &command.consumers {
        Some(dylint) => {
            // Everything that can fail without the build fails before it
            // (#55): the base's files are read and parsed, and the head's
            // directory found. The check rewrites the head's files, so
            // they are read after it.
            warrant_core::diff::diff(base_files.clone(), Vec::new())
                .map_err(|error| named(error, ""))?;
            if command.dir.is_none() {
                head.configured_dir(&root)?;
            }
            Some(collect::collect(&root, dylint)?)
        }
        None => None,
    };
    let (head_dir, head_files) = head.snapshot_files(&root, command.dir.as_deref())?;
    let mut report = warrant_core::diff::diff_with_settings(
        base_files,
        head_files.clone(),
        base_settings,
        head_settings,
    )
    .map_err(|error| named(error, &head_dir))?;
    if let Some(collected) = graph {
        for unchecked in &collected.unchecked {
            report.warn(format!(
                "`{unchecked}` was not checked (did cargo stop at a crate it depends on?), so \
                 its functions are not among the consumers"
            ));
        }
        for (name, kind) in &collected.unselected_targets {
            report.note(format!(
                "{NOT_SELECTED}{name} ({kind}), so its functions are not among the consumers"
            ));
        }
        let graph = Graph::new(collected.units);
        let stale = graph.stale_snapshots(&head_files);
        if !stale.is_empty() {
            report.warn(format!(
                "the claims snapshot in `{head_dir}` is stale: {} differ from what warrant-lint \
                 computed; consumers are classified by what it computed",
                stale.join(", ")
            ));
        }
        report.add_consumers(&graph);
    }
    Ok(Exit::Report(report))
}

/// How a note on a target the arguments left out starts.
const NOT_SELECTED: &str = "not checked (not selected): ";

/// `cargo warrant check`: the targets the arguments left out, as notes,
/// and everything it finds, in order: the lint's errors (printed already,
/// counted here), crates not checked, impls vouched for beyond what they
/// do, and a stale snapshot. With `since`, the packages to check are
/// chosen first ([`since::plan`]), and the first note says which and why.
fn check(dylint: &[String], since: Option<&str>) -> Result<(Vec<String>, Vec<Diagnostic>), String> {
    let root = workspace_root()?;
    let mut notes = Vec::new();
    let planned;
    let dylint = match since {
        Some(base) => {
            let Side::Revision { commit, .. } = Side::revision(&root, base)? else {
                unreachable!("a revision");
            };
            let plan = since::plan(&root, base, &commit, dylint)?;
            notes.push(plan.note);
            planned = plan.dylint;
            planned.as_slice()
        }
        None => dylint,
    };
    // `None` if `dylint.toml` asks for no snapshot: nothing to compare.
    let dir = match Side::WorkingTree.configured_dir(&root) {
        Ok(dir) => Some(dir),
        Err(error) if error.ends_with(NO_SNAPSHOT) => None,
        Err(error) => return Err(error),
    };
    // The run rewrites the files of the crates cargo checks again, so the
    // files to compare are read first.
    let before = match &dir {
        Some(dir) => Side::WorkingTree.snapshot_files(&root, Some(dir))?.1,
        None => Vec::new(),
    };
    let collected = collect::collect(&root, dylint)?;
    let mut found = Vec::new();
    if collected.errors > 0 || !collected.succeeded {
        let what = match collected.errors {
            0 => "`cargo dylint` failed".to_owned(),
            1 => "`cargo dylint` reported 1 error".to_owned(),
            errors => format!("`cargo dylint` reported {errors} errors"),
        };
        found.push(Diagnostic {
            message: format!("{what}, printed above"),
            notes: Vec::new(),
            helps: Vec::new(),
        });
    }
    for unchecked in &collected.unchecked {
        found.push(Diagnostic {
            message: format!("`{unchecked}` was not checked"),
            notes: vec![
                "cargo did not get to it (did it stop at a crate it depends on?), or the \
                 arguments left it out, so neither its claims nor its snapshot are checked"
                    .to_owned(),
            ],
            helps: Vec::new(),
        });
    }
    found.extend(warrant_core::check::vouched_beyond(&collected.units));
    // A target left out is listed, with its snapshot file if it has one:
    // that file is not compared, so not judged stale or an orphan.
    let file = |(name, kind): &(String, String)| format!("{name}.{kind}.claims");
    notes.extend(collected.unselected_targets.iter().map(|target| {
        let (name, kind) = target;
        match &dir {
            Some(dir) if before.iter().any(|(f, _)| *f == file(target)) => format!(
                "{NOT_SELECTED}{name} ({kind}); its claims snapshot `{dir}/{}` is not \
                     compared",
                file(target)
            ),
            _ => format!("{NOT_SELECTED}{name} ({kind})"),
        }
    }));
    match &dir {
        Some(dir) => {
            let after = Side::WorkingTree.snapshot_files(&root, Some(dir))?.1;
            let unchecked: Vec<String> = collected
                .unchecked_targets
                .iter()
                .chain(&collected.unselected_targets)
                .map(file)
                .collect();
            found.extend(warrant_core::check::freshness(
                &collected.units,
                dir,
                &before,
                &after,
                &unchecked,
            ));
        }
        None => eprintln!(
            "warning: `dylint.toml` sets no `[warrant_lint] snapshot` directory, so there is no \
             claims snapshot to check"
        ),
    }
    Ok((notes, found))
}

/// `cargo warrant facts`: the joined facts of the workspace, by path.
fn facts(dylint: &[String]) -> Result<String, String> {
    let root = workspace_root()?;
    let collected = collect::collect(&root, dylint)?;
    let mut text = String::new();
    for unchecked in &collected.unchecked {
        text.push_str(&format!("warning: `{unchecked}` was not checked\n"));
    }
    for (name, kind) in &collected.unselected_targets {
        text.push_str(&format!("note: {NOT_SELECTED}{name} ({kind})\n"));
    }
    text.push_str(&Graph::new(collected.units).dump());
    Ok(text)
}

/// The root of the workspace the current directory is in, as cargo says,
/// the same root the lint writes the snapshot under.
fn workspace_root() -> Result<PathBuf, String> {
    let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    let output = Command::new(cargo)
        .args([
            "locate-project",
            "--color",
            "never",
            "--workspace",
            "--message-format",
            "plain",
            "--offline",
        ])
        .output()
        .map_err(|error| format!("could not run `cargo locate-project`: {error}"))?;
    if !output.status.success() {
        return Err(format!(
            "could not find the workspace root: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    let manifest = String::from_utf8(output.stdout)
        .map_err(|_| "`cargo locate-project` printed a path that is not UTF-8".to_owned())?;
    Path::new(manifest.trim())
        .parent()
        .map(Path::to_path_buf)
        .ok_or_else(|| format!("`{}` has no parent directory", manifest.trim()))
}

/// A side's snapshot directory and its files, `(file name, text)`.
type SideFiles = (String, Vec<(String, String)>);

/// Where one side's files come from.
enum Side {
    /// A git revision as given, and the commit it names.
    Revision { name: String, commit: String },
    /// The files on disk.
    WorkingTree,
}

impl Side {
    fn revision(root: &Path, name: &str) -> Result<Side, String> {
        let spec = format!("{name}^{{commit}}");
        let commit = git(
            root,
            &[
                "rev-parse",
                "--verify",
                "--quiet",
                "--end-of-options",
                &spec,
            ],
        )
        .map_err(|error| {
            if error.is_empty() {
                format!("`{name}` is not a revision of this repository")
            } else {
                format!("`{name}` is not a revision: {error}")
            }
        })?;
        Ok(Side::Revision {
            name: name.to_owned(),
            commit: utf8(commit, name)?.trim().to_owned(),
        })
    }

    /// What error messages about this side's files start with.
    fn prefix(&self) -> String {
        match self {
            Side::Revision { name, .. } => format!("{name}:"),
            Side::WorkingTree => String::new(),
        }
    }

    /// The snapshot directory, `dir` or, without it, the one this side's
    /// `dylint.toml` names, and the files in it, `(file name, text)`, by
    /// name. A directory that does not exist has none.
    fn snapshot_files(&self, root: &Path, dir: Option<&str>) -> Result<SideFiles, String> {
        let dir = match dir {
            Some(dir) => dir.to_owned(),
            None => self.configured_dir(root)?,
        };
        let dir = dir.trim_end_matches('/');
        let prefix = format!("{}{dir}/", self.prefix());
        let mut files = match self {
            Side::Revision { commit, .. } => {
                let Some(tree) = object(root, commit, dir)? else {
                    return Ok((dir.to_owned(), Vec::new()));
                };
                if git(root, &["cat-file", "-t", &tree])?.trim_ascii() != b"tree" {
                    return Err(format!("{}{dir}: not a directory", self.prefix()));
                }
                // `--full-tree`: from a subdirectory, `ls-tree` would only list the
                // part of the tree under that same subdirectory.
                let listing = git(root, &["ls-tree", "-z", "--full-tree", &tree])?;
                let mut files = Vec::new();
                for entry in listing.split(|&byte| byte == 0).filter(|e| !e.is_empty()) {
                    // `<mode> <type> <object>\t<name>`
                    let entry = utf8(entry.to_vec(), &prefix)?;
                    let (info, name) = entry.split_once('\t').unwrap_or_default();
                    let mut info = info.split(' ');
                    let (Some(_), Some("blob"), Some(blob)) =
                        (info.next(), info.next(), info.next())
                    else {
                        continue;
                    };
                    if name.ends_with(".claims") {
                        let text = git(root, &["cat-file", "blob", blob])?;
                        files.push((name.to_owned(), utf8(text, &format!("{prefix}{name}"))?));
                    }
                }
                files
            }
            Side::WorkingTree => {
                let entries = match std::fs::read_dir(root.join(dir)) {
                    Ok(entries) => entries,
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                        return Ok((dir.to_owned(), Vec::new()));
                    }
                    Err(error) => return Err(format!("could not read `{dir}`: {error}")),
                };
                let mut files = Vec::new();
                for entry in entries {
                    let entry =
                        entry.map_err(|error| format!("could not read `{dir}`: {error}"))?;
                    let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
                        continue;
                    };
                    if name.ends_with(".claims") && entry.path().is_file() {
                        let text = std::fs::read_to_string(entry.path())
                            .map_err(|error| format!("could not read `{dir}/{name}`: {error}"))?;
                        files.push((name, text));
                    }
                }
                files
            }
        };
        files.sort();
        Ok((dir.to_owned(), files))
    }

    /// The snapshot directory this side's `dylint.toml` names.
    fn configured_dir(&self, root: &Path) -> Result<String, String> {
        let (text, place) = self.dylint_toml(root)?;
        snapshot_dir(&text).map_err(|problem| format!("{place}: {problem}"))
    }

    /// The settings this side's `dylint.toml` makes that change what its
    /// lines were checked against: the defaults without one.
    fn settings(&self, root: &Path) -> Result<Settings, String> {
        let (text, place) = self.dylint_toml(root)?;
        settings(&text).map_err(|problem| format!("{place}: {problem}"))
    }

    /// This side's `dylint.toml`, empty if there is none, and how errors
    /// name it.
    fn dylint_toml(&self, root: &Path) -> Result<(String, String), String> {
        Ok(match self {
            Side::Revision { name, commit } => {
                let place = format!("`dylint.toml` at `{name}`");
                match object(root, commit, "dylint.toml")? {
                    Some(blob) => (
                        utf8(git(root, &["cat-file", "blob", &blob])?, &place)?,
                        place,
                    ),
                    None => (String::new(), place),
                }
            }
            Side::WorkingTree => {
                let place = "`dylint.toml` in the working tree".to_owned();
                match std::fs::read_to_string(root.join("dylint.toml")) {
                    Ok(text) => (text, place),
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                        (String::new(), place)
                    }
                    Err(error) => return Err(format!("could not read {place}: {error}")),
                }
            }
        })
    }
}

/// How [`snapshot_dir`]'s error for a `dylint.toml` that names no snapshot
/// directory ends.
const NO_SNAPSHOT: &str = "sets no `[warrant_lint] snapshot` directory; pass `--dir`";

/// The directory `[warrant_lint] snapshot` names in a `dylint.toml`'s text.
fn snapshot_dir(text: &str) -> Result<String, String> {
    let table: toml::Table = text.parse().map_err(|error| format!("{error}"))?;
    let value = table
        .get("warrant_lint")
        .and_then(|section| section.get("snapshot"))
        .ok_or(NO_SNAPSHOT)?;
    let dir = value
        .as_str()
        .ok_or("`warrant_lint.snapshot` must be a string naming a directory")?;
    check_dir(dir).map_err(|problem| format!("`warrant_lint.snapshot` {problem}"))?;
    Ok(dir.to_owned())
}

/// The settings in a `dylint.toml`'s text that `diff` compares: `[warrant_lint]
/// implicit_panics`, which must be `"charge"` or `"ignore"`, as the lint
/// requires.
fn settings(text: &str) -> Result<Settings, String> {
    let table: toml::Table = text.parse().map_err(|error| format!("{error}"))?;
    const MUST: &str = "`warrant_lint.implicit_panics` must be `\"charge\"` or `\"ignore\"`";
    let implicit_panics = match table
        .get("warrant_lint")
        .and_then(|section| section.get("implicit_panics"))
    {
        None => None,
        Some(value) => match value.as_str() {
            Some(text) => Some(
                ImplicitPanics::parse(text).ok_or_else(|| format!("{MUST}; found `\"{text}\"`"))?,
            ),
            None => return Err(format!("{MUST}; found a {}", value.type_str())),
        },
    };
    Ok(Settings { implicit_panics })
}

/// What the lint requires of the snapshot directory: relative, not empty.
fn check_dir(dir: &str) -> Result<(), &'static str> {
    if dir.is_empty() {
        Err("must not be empty")
    } else if Path::new(dir).has_root() {
        Err("must be relative to the workspace root, not absolute")
    } else {
        Ok(())
    }
}

/// The object at `path` (relative to the workspace root) in `commit`, if
/// there is one.
fn object(root: &Path, commit: &str, path: &str) -> Result<Option<String>, String> {
    let spec = format!("{commit}:./{path}");
    match git(
        root,
        &[
            "rev-parse",
            "--verify",
            "--quiet",
            "--end-of-options",
            &spec,
        ],
    ) {
        Ok(object) => Ok(Some(utf8(object, path)?.trim().to_owned())),
        Err(error) if error.is_empty() => Ok(None),
        Err(error) => Err(error),
    }
}

/// Runs `git` in `root` and returns what it printed; on failure, what it
/// printed to stderr (empty if nothing).
fn git(root: &Path, args: &[&str]) -> Result<Vec<u8>, String> {
    let output = Command::new("git")
        .current_dir(root)
        .args(args)
        .output()
        .map_err(|error| format!("could not run `git`: {error}"))?;
    if output.status.success() {
        Ok(output.stdout)
    } else {
        Err(String::from_utf8_lossy(&output.stderr).trim().to_owned())
    }
}

fn utf8(bytes: Vec<u8>, what: &str) -> Result<String, String> {
    String::from_utf8(bytes).map_err(|_| format!("{what}: not UTF-8"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(args: &[&str]) -> Result<Option<Subcommand>, String> {
        let args: Vec<String> = args.iter().map(|a| a.to_string()).collect();
        parse_args(&args)
    }

    fn diff(base: &str, head: Option<&str>, dir: Option<&str>) -> Option<Subcommand> {
        Some(Subcommand::Diff(Diff {
            base: base.to_owned(),
            head: head.map(str::to_owned),
            dir: dir.map(str::to_owned),
            consumers: None,
        }))
    }

    fn strings(args: &[&str]) -> Vec<String> {
        args.iter().map(|a| a.to_string()).collect()
    }

    #[test]
    fn consumers_and_facts_arguments() {
        assert_eq!(
            parse(&["diff", "--consumers", "main"]),
            Ok(Some(Subcommand::Diff(Diff {
                base: "main".to_owned(),
                head: None,
                dir: None,
                consumers: Some(Vec::new()),
            })))
        );
        assert_eq!(
            parse(&[
                "diff",
                "main",
                "--consumers",
                "--",
                "--path",
                "lint",
                "--",
                "-F",
                "x"
            ]),
            Ok(Some(Subcommand::Diff(Diff {
                base: "main".to_owned(),
                head: None,
                dir: None,
                consumers: Some(strings(&["--path", "lint", "--", "-F", "x"])),
            })))
        );
        assert_eq!(
            parse(&["facts"]),
            Ok(Some(Subcommand::Facts { dylint: Vec::new() }))
        );
        assert_eq!(
            parse(&["facts", "--", "--path", "lint"]),
            Ok(Some(Subcommand::Facts {
                dylint: strings(&["--path", "lint"])
            }))
        );
        assert_eq!(parse(&["facts", "--help"]), Ok(None));
        assert_eq!(
            parse(&["check"]),
            Ok(Some(Subcommand::Check {
                dylint: Vec::new(),
                since: None
            }))
        );
        assert_eq!(
            parse(&["check", "--", "--path", "lint"]),
            Ok(Some(Subcommand::Check {
                dylint: strings(&["--path", "lint"]),
                since: None
            }))
        );
        assert_eq!(
            parse(&["check", "HEAD"]),
            Err("unexpected argument `HEAD`".to_owned())
        );
        for args in [
            &["check", "--since", "main", "--", "--path", "lint"][..],
            &["check", "--since=main", "--", "--path", "lint"][..],
        ] {
            assert_eq!(
                parse(args),
                Ok(Some(Subcommand::Check {
                    dylint: strings(&["--path", "lint"]),
                    since: Some("main".to_owned())
                })),
                "{args:?}"
            );
        }
        for (args, error) in [
            (&["check", "--since"][..], "`--since` needs a revision"),
            (
                &["check", "--since", "a", "--since=b"][..],
                "`--since` given twice",
            ),
            (
                &["facts", "--since", "a"][..],
                "unexpected argument `--since`",
            ),
        ] {
            assert_eq!(parse(args), Err(error.to_owned()), "{args:?}");
        }
        for (args, error) in [
            (
                &["diff", "--consumers", "main", "HEAD"][..],
                "`--consumers` reads who calls what from building the head, so the head must be \
                 the working tree: check out `HEAD` and run without it",
            ),
            (
                &["diff", "main", "--", "--all"][..],
                "arguments after `--` are for `cargo dylint`, which only `--consumers` runs",
            ),
            (&["facts", "main"][..], "unexpected argument `main`"),
        ] {
            assert_eq!(parse(args), Err(error.to_owned()), "{args:?}");
        }
    }

    #[test]
    fn arguments() {
        assert_eq!(parse(&["diff", "main"]), Ok(diff("main", None, None)));
        assert_eq!(
            parse(&["diff", "main", "HEAD"]),
            Ok(diff("main", Some("HEAD"), None))
        );
        assert_eq!(
            parse(&["diff", "--dir", "claims", "main"]),
            Ok(diff("main", None, Some("claims")))
        );
        assert_eq!(
            parse(&["diff", "main", "HEAD", "--dir=claims"]),
            Ok(diff("main", Some("HEAD"), Some("claims")))
        );
        assert_eq!(parse(&["--help"]), Ok(None));
        assert_eq!(parse(&["diff", "-h"]), Ok(None));
        for (args, error) in [
            (&[][..], "no command given"),
            (&["chek"][..], "unknown command `chek`"),
            (&["diff"][..], "`diff` needs a base revision"),
            (&["diff", "a", "b", "c"][..], "unexpected argument `c`"),
            (&["diff", "a", "--dir"][..], "`--dir` needs a directory"),
            (&["diff", "a", "--json"][..], "unknown option `--json`"),
            (
                &["diff", "a", "--dir=/abs"][..],
                "`--dir` must be relative to the workspace root, not absolute",
            ),
            (
                &["diff", "a", "--dir=x", "--dir=y"][..],
                "`--dir` given twice",
            ),
        ] {
            assert_eq!(parse(args), Err(error.to_owned()), "{args:?}");
        }
    }

    #[test]
    fn the_snapshot_directory_from_dylint_toml() {
        assert_eq!(
            snapshot_dir("[warrant_lint]\nsnapshot = \"warrant\"\n"),
            Ok("warrant".to_owned())
        );
        assert_eq!(
            snapshot_dir(
                "[warrant_lint.claims]\n\"a::*\" = \"pure\"\n[warrant_lint]\nsnapshot = \"c/d\"\n"
            ),
            Ok("c/d".to_owned())
        );
        for (text, error) in [
            (
                "",
                "sets no `[warrant_lint] snapshot` directory; pass `--dir`",
            ),
            (
                "[warrant_lint]\n",
                "sets no `[warrant_lint] snapshot` directory; pass `--dir`",
            ),
            (
                "[warrant_lint]\nsnapshot = 1\n",
                "`warrant_lint.snapshot` must be a string naming a directory",
            ),
            (
                "[warrant_lint]\nsnapshot = \"\"\n",
                "`warrant_lint.snapshot` must not be empty",
            ),
        ] {
            assert_eq!(snapshot_dir(text), Err(error.to_owned()), "{text}");
        }
        assert!(snapshot_dir("[warrant_lint\n").is_err());
    }

    #[test]
    fn the_settings_from_dylint_toml() {
        let implicit = |value| {
            Ok(Settings {
                implicit_panics: value,
            })
        };
        assert_eq!(settings(""), implicit(None));
        assert_eq!(
            settings("[warrant_lint]\nsnapshot = \"w\"\n"),
            implicit(None)
        );
        assert_eq!(
            settings("[warrant_lint]\nimplicit_panics = \"charge\"\n"),
            implicit(Some(ImplicitPanics::Charge))
        );
        assert_eq!(
            settings("[warrant_lint]\nimplicit_panics = \"ignore\"\n"),
            implicit(Some(ImplicitPanics::Ignore))
        );
        assert_eq!(
            settings("[warrant_lint]\nimplicit_panics = \"yes\"\n"),
            Err(
                "`warrant_lint.implicit_panics` must be `\"charge\"` or `\"ignore\"`; found \
                 `\"yes\"`"
                    .to_owned()
            )
        );
        assert_eq!(
            settings("[warrant_lint]\nimplicit_panics = true\n"),
            Err(
                "`warrant_lint.implicit_panics` must be `\"charge\"` or `\"ignore\"`; found a \
                 boolean"
                    .to_owned()
            )
        );
    }
}
