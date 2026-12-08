//! `cargo warrant`: the Warrant command line (Milestone 2, provisional).
//!
//! `cargo warrant diff <base> [<head>]` compares the claims snapshots
//! committed at two git revisions (`<head>` defaults to the working tree)
//! and reports what each change means for callers (`warrant_core::diff`).
//! Nothing is built: each side's files are read with `git`, from the
//! directory that side's own `dylint.toml` names (`[warrant_lint]
//! snapshot`), relative to the workspace root, so the diff runs anywhere,
//! on stable.
//!
//! This binary only finds the root, reads the files, calls the diff,
//! prints and exits: 0 when nothing is voided, 1 when something is, 2 when
//! the diff could not be made.

use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

const USAGE: &str = "\
Usage: cargo warrant diff [--dir <dir>] <base> [<head>]

Compares the claims snapshots committed at git revision <base> with those at
<head>, or in the working tree if <head> is not given, and reports the claims
each change voids, weakens or strengthens, and what it covers. Run it anywhere
in a Cargo workspace; nothing is built.

Options:
  --dir <dir>  The snapshot directory on both sides, relative to the workspace
               root. By default, each side's `dylint.toml` names it
               (`[warrant_lint] snapshot`).
  -h, --help   Print this help.

Exit status: 0 when nothing is voided, 1 when something is, 2 when the diff
could not be made.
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
    match run(&command) {
        Ok(report) => {
            print!("{report}");
            ExitCode::from(if report.is_voided() { 1 } else { 0 })
        }
        Err(error) => {
            eprintln!("error: {error}");
            ExitCode::from(2)
        }
    }
}

/// `cargo warrant diff`'s arguments.
#[derive(Debug, PartialEq, Eq)]
struct Diff {
    base: String,
    /// `None` for the working tree.
    head: Option<String>,
    /// Overrides each side's `dylint.toml`.
    dir: Option<String>,
}

/// The command the arguments (after `warrant`) ask for; `None` for help.
fn parse_args(args: &[String]) -> Result<Option<Diff>, String> {
    let Some((command, rest)) = args.split_first() else {
        return Err("no command given".to_owned());
    };
    match command.as_str() {
        "-h" | "--help" | "help" => return Ok(None),
        "diff" => {}
        other => return Err(format!("unknown command `{other}`")),
    }
    let mut revisions = Vec::new();
    let mut dir = None;
    let mut rest = rest.iter();
    while let Some(arg) = rest.next() {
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
    Ok(Some(Diff { base, head, dir }))
}

fn run(command: &Diff) -> Result<warrant_core::diff::Report, String> {
    let root = workspace_root()?;
    let base = Side::revision(&root, &command.base)?;
    let head = match &command.head {
        Some(revision) => Side::revision(&root, revision)?,
        None => Side::WorkingTree,
    };
    let (base_dir, base_files) = base.snapshot_files(&root, command.dir.as_deref())?;
    let (head_dir, head_files) = head.snapshot_files(&root, command.dir.as_deref())?;
    warrant_core::diff::diff(base_files, head_files).map_err(|error| {
        // Named by its path from the workspace root.
        let (side, dir) = match error.side {
            warrant_core::diff::Side::Base => (&base, base_dir),
            warrant_core::diff::Side::Head => (&head, head_dir),
        };
        format!("{}{dir}/{error}", side.prefix())
    })
}

/// The root of the workspace the current directory is in, as cargo says,
/// the same root the lint writes the snapshot under.
fn workspace_root() -> Result<PathBuf, String> {
    let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    let output = Command::new(cargo)
        .args([
            "locate-project",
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
        let (text, place) = match self {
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
        };
        snapshot_dir(&text).map_err(|problem| format!("{place}: {problem}"))
    }
}

/// The directory `[warrant_lint] snapshot` names in a `dylint.toml`'s text.
fn snapshot_dir(text: &str) -> Result<String, String> {
    let table: toml::Table = text.parse().map_err(|error| format!("{error}"))?;
    let value = table
        .get("warrant_lint")
        .and_then(|section| section.get("snapshot"))
        .ok_or("sets no `[warrant_lint] snapshot` directory; pass `--dir`")?;
    let dir = value
        .as_str()
        .ok_or("`warrant_lint.snapshot` must be a string naming a directory")?;
    check_dir(dir).map_err(|problem| format!("`warrant_lint.snapshot` {problem}"))?;
    Ok(dir.to_owned())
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

    fn parse(args: &[&str]) -> Result<Option<Diff>, String> {
        let args: Vec<String> = args.iter().map(|a| a.to_string()).collect();
        parse_args(&args)
    }

    fn diff(base: &str, head: Option<&str>, dir: Option<&str>) -> Option<Diff> {
        Some(Diff {
            base: base.to_owned(),
            head: head.map(str::to_owned),
            dir: dir.map(str::to_owned),
        })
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
            (&["check"][..], "unknown command `check`"),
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
}
