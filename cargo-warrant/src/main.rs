//! `cargo warrant`: the Warrant command line (Milestone 2, provisional).
//!
//! `cargo warrant diff <base> [<head>]` compares the claims snapshots
//! committed at two git revisions (`<head>` defaults to the working tree)
//! and reports what each change means for callers (`warrant_core::diff`).
//! Nothing is built: each side's files are read with `git`, from the
//! directory that side's own `dylint.toml` names (`[warrant_lint]
//! snapshot`), relative to the workspace root, so the diff runs anywhere,
//! on stable. Each side's `[warrant_lint] implicit_panics` (#57, #70) and
//! `pointer_widths` (#72) are read from the same file and compared too, and
//! so are its `[warrant_lint.claims]`
//! and `[warrant_lint.default]` entries (#71), the claims entries against
//! warrant-lint's built-in table, compiled in here from the lint's own
//! files ([`builtin`]). With `--fail-on weakened`, a weakened warrant fails
//! the diff as a voided one does. With `--format markdown` (#77) the report
//! is printed as Markdown, for a pull request comment
//! (`warrant_core::diff::Report::markdown`); errors are text either way.
//!
//! `cargo warrant risk [<rev>]` (M3a, #61) reads one side the same way,
//! a revision or the working tree, and prints its risk map: what backs
//! each claim item, from the snapshot files and `dylint.toml` alone
//! (`warrant_core::risk`). It exits 0 whenever the map is made.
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
//! `cargo warrant prove` (M3c-3) runs Flux, at the commit `dylint.toml`
//! pins, on the members that enable it and writes each unit's proofs file,
//! or with `--check` compares them with the committed ones ([`prove`]).
//!
//! `cargo warrant wire [--base <rev>] [--keep <CONST>]...` (M4a) checks the
//! workspace the same way, groups the functions with a `wire(version = PATH)` claim by
//! constant, and writes each group's fingerprint into the wire files
//! (`warrant_core::wire`), refusing a group whose code changed under the
//! same version, against the files on disk or, with `--base` (#123), those
//! committed at a revision; `check` compares the files with the run. From M4b, when a
//! function makes a `roundtrip(...)` or `canonical(...)` claim (or a wire
//! file records one), both also check the test targets, a second run with
//! `--tests` ([`collect::collect_tests`]), and `wire` writes an evidence
//! line for each claim, the tests that run Warrant's check over its
//! encoder and decoder, which `check` compares.
//!
//! `cargo warrant --version` (#84) prints the commit the binary was built
//! from ([`version`]), and the commands that read the lint's facts note
//! when the workspace pins the lint at another commit.
//!
//! This binary only finds the root, reads the files, calls the diff or the
//! check, prints and exits: 0 when nothing is voided (or found), 1 when
//! something is, 2 when the diff or check could not be made.

// They panic on a closed stream: `finish` and `say!` don't (#121, #127).
#![cfg_attr(not(test), deny(clippy::print_stdout, clippy::print_stderr))]

mod collect;
mod prove;
mod say;
mod since;
mod version;

use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

use say::say;
use warrant_core::check::Diagnostic;
use warrant_core::consumers::Graph;
use warrant_core::diff::{Builtin, Class, Settings};
use warrant_core::implicit::{self, ImplicitPanics, Modules};
use warrant_core::proofs::PROOFS_EXTENSION;
use warrant_core::widths::{self, PointerWidths};
use warrant_core::wire::WIRE_EXTENSION;
use warrant_core::{Defaults, Table};

const USAGE: &str = "\
Usage: cargo warrant diff [--dir <dir>] [--fail-on <class>] [--format <format>]
                          <base> [<head>]
       cargo warrant diff --consumers [--dir <dir>] [--fail-on <class>]
                          [--format <format>] <base> [-- <dylint args>...]
       cargo warrant risk [--dir <dir>] [--format <format>] [<rev>]
       cargo warrant check [--since <base>] [-- <dylint args>...]
       cargo warrant wire [--base <rev>] [--keep <const>]... [-- <dylint args>...]
       cargo warrant facts [-- <dylint args>...]
       cargo warrant prove [--check] [-p <package>]... [--lib] [--bin <name>]...
                           [-- <dylint args>...]
       cargo warrant --version

`diff` compares the claims snapshots committed at git revision <base> with
those at <head>, or in the working tree if <head> is not given, and reports the
claims each change voids, weakens or strengthens, and what it covers. Run it
anywhere in a Cargo workspace; nothing is built. Changes to each side's
`dylint.toml` are listed first: `[warrant_lint] implicit_panics` and
`pointer_widths`, and the
`[warrant_lint.claims]` and `[warrant_lint.default]` entries no snapshot line
shows. Nothing checks those entries, so one added or claiming more weakens a
warrant, and one claiming more than warrant-lint's built-in table for its key
is voided.

`risk` prints the risk map of git revision <rev>, or of the working tree if
<rev> is not given: what backs each claim item its claims snapshots make
(the effects bound, and each property besides `pure`), from those files and
`dylint.toml` alone, with nothing built. An item is proven, conditional (only
apart from what callers pass), tested (a `roundtrip(...)` or `canonical(...)`
claim that a test runs Warrant's check over, from its wire file's evidence
line), asserted (by `assert(...)`, by a `table` line's `dylint.toml` entry,
or a codec claim no test backs), or silenced (the lint found something against it,
left by `allow`, `expect` or at warn level). `dylint.toml` entries no line
shows are listed as asserted by configuration, or as silenced by configuration
when they claim more than warrant-lint's built-in table for their key. It
reports and does not gate: the exit status is 0 whenever the map is made.

With `--consumers`, `diff` also lists who each voided claim affects: the callers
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
computed, is missing, or belongs to no crate; and version constant whose
wire group's fingerprint changed while it kept its value, or whose wire file
is stale or lower than the file's, and wire file whose evidence lines are
not what the test targets show (see `wire`). The files are compared as
they were before the run, which may rewrite them; those of targets the
arguments left out are not compared, and named in the notes. It writes
nothing itself.

With `--since <base>`, `check` selects the packages itself: the members with
files changed between git revision <base> and the working tree (or whose
snapshot file changed), those that may hold claims (a snapshot file, a
`dylint.toml` key naming them, `warrant` in their files, a trait with claims
they may implement, macros that may write claims into them), and the members
they depend on. The others are listed in notes as not selected. A change to
`dylint.toml`, `Cargo.lock`, the root `Cargo.toml`, the toolchain file or
`.cargo/` checks the whole workspace, and a note says why.

`wire` checks the workspace the same way, groups the functions with a
`#[warrant(wire(version = PATH))]` claim by the constant they name, and writes
each group's fingerprint (over the code they reach in the workspace, the
dependencies by version) to the wire file of the crate that defines the
constant, `<snapshot dir>/<crate>.<lib|bin>.wire`. A group whose fingerprint
changed under the same version is refused, with what moved: bump the
constant, or, if the bytes really are the same, pass `--keep <const>`
(`--keep codec::PROTOCOL_VERSION`), which writes it marked as kept. A version
lower than the file's is refused too. It needs every target of the workspace
checked, with no error.

With `--base <rev>`, `wire` compares each group with the wire files committed
at git revision <rev> (read as `diff` reads its base) instead of those in the
working tree, and says so first. Use it, with the revision the branch will
merge into, when a version the branch already raised needs its record written
again: nobody has the new version yet, so it need not rise twice, and the group
is written as it is, with no mark. `--keep` then says that the bytes are the
same as at <rev>; a keep the working tree's file already records stands. If <rev>
is older than a version already merged, the record written may hide a change to
it: `cargo warrant diff` against the merged revision reports it as voided.

When a function makes a `#[warrant(roundtrip(DECODER))]` or
`#[warrant(canonical(DECODER))]` claim, `wire` and `check` also check the
workspace's test targets (`cargo check --tests`, after the first run passed),
and `wire` writes an evidence line for each claim into the wire file of the
encoder's crate: the tests whose call to `warrant_testing::roundtrip` or
`warrant_testing::canonical` reaches the encoder in its encode closure and
the decoder in its decode closure, or `not tested`. A workspace with no such
claim and no evidence line has no test targets checked.

`facts` checks the workspace the same way and prints the facts, joined, by
path: a debugging aid. Each function's line among the items is followed by its
fingerprint (`fp`), the digest of its own source tokens and of everything it
reaches in its crate, which a proofs entry is honoured against.

`prove` runs Flux on the members that enable it (`[package.metadata.flux]
enabled = true`), or those named with `-p`, and writes each one's proofs file
in the snapshot directory: an entry for each function Flux verified at every
width `pointer_widths` lists (the host's when it lists none) under the settings
the file states, or took on trust, with the fingerprint the lint computes.
`dylint.toml` must pin the Flux
commit (`[warrant_lint] verifier = { name = \"flux\", commit = \"<commit>\" }`),
and `cargo flux -Vv` must name that commit. It runs `cargo dylint` first, as
`check` does, without printing its diagnostics. With `--check`, it writes
nothing and lists each entry that differs from the committed file. `--lib`
and `--bin <name>` prove only those targets of the members selected (Flux
still checks the units they depend on). When cargo stops at a unit's Flux
errors before a unit that depends on it, `prove` runs Flux again for it,
with that unit's functions that have no proofs entry left out, so that a
call to one fails the caller; a unit it still can't reach is not checked.
The proofs file of a unit whose package does not enable Flux any more is
removed when the unit is one of those selected; `check` and `prove --check`
report it.

`check`, `facts` and `diff --consumers` read facts the lint writes, so they
note on stderr when the workspace has Dylint build warrant-lint from a git
`rev` (`[workspace.metadata.dylint]`) other than the commit this binary was
built from. The note changes nothing else.

Options:
  --dir <dir>   The snapshot directory on both sides (for `risk`, of <rev>),
                relative to the workspace root. By default, each side's
                `dylint.toml` names it (`[warrant_lint] snapshot`).
  --consumers   List who each voided claim affects (see above).
  --fail-on <class>
                For `diff`: `voided` (the default) exits 1 when something is
                voided; `weakened` also when a warrant is weakened (a claim
                asserted rather than checked, a `dylint.toml` entry added or
                claiming more). Use `weakened` where agents write the code.
  --format <format>
                For `diff`: `text` (the default), or `markdown`, the same report
                for a pull request comment: a summary line with the verdict,
                then a section per class, cut short with a note past 60,000
                characters. For `risk`: `text` or `markdown`, the same map, not
                cut short. Errors are still text, on stderr.
  --since <base>
                For `check`: check what changed since <base> and what may hold
                claims (see above).
  --base <rev>  For `wire`: compare with the wire files committed at <rev>
                instead of those in the working tree (see above).
  --keep <const>
                For `wire`: write the changed fingerprint of this constant's
                group under its unchanged version, marked kept (repeatable).
  --check       For `prove`: compare with the committed proofs files instead of
                writing them.
  -p, --package <package>
                For `prove`: prove this member only (repeatable).
  --lib         For `prove`: prove the selected members' libraries.
  --bin <name>  For `prove`: prove this binary of the selected members
                (repeatable). With neither, every library and binary.
  -h, --help    Print this help.
  -V, --version Print the version and the commit this binary was built from,
                e.g. `cargo-warrant 0.0.0 (db0d429 2026-12-10)` (`-dirty` after
                the commit if the files built from differed from it; `commit
                unknown` if it was not built from a git checkout).

Exit status: 0 when nothing is voided (for `check`, nothing found; with
`--fail-on weakened`, nothing voided or weakened; for `risk`, always; for
`prove`, every function proven, Flux's own `trusted` and `ignore` aside, and
with `--check`, every file as committed; for `wire`, no group refused), 1
when something is (for `prove`, a function failed, not recorded or not
checked, while every unit was checked and its file written), 2 when the
diff, check, risk map, proofs or wire files could not be made (for `prove`,
also when a unit was not checked). It is the same when stdout is closed
before all of the output is read (`| head`).
";

fn main() -> ExitCode {
    // Run as `cargo warrant ...`, cargo calls `cargo-warrant warrant ...`.
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    // `prove` runs Flux with this binary wrapping rustc.
    if let Some(log) = std::env::var_os(prove::WRAP_LOG) {
        return prove::wrap(Path::new(&log), &args);
    }
    if args.first().map(String::as_str) == Some("warrant") {
        args.remove(0);
    }
    let command = match parse_args(&args) {
        Ok(Some(command)) => command,
        Ok(None) => return finish(USAGE, ExitCode::SUCCESS),
        Err(error) => {
            say!("error: {error}\n\n{USAGE}");
            return ExitCode::from(2);
        }
    };
    // What the command prints on stdout, and its exit status.
    let result = match &command {
        Subcommand::Diff(diff) => run(diff),
        Subcommand::Risk(command) => risk(command).map(|report| {
            let text = match command.format {
                Format::Text => report.to_string(),
                Format::Markdown => report.markdown(),
            };
            (text, ExitCode::SUCCESS)
        }),
        Subcommand::Check { dylint, since } => {
            check(dylint, since.as_deref()).map(|(notes, found)| check_text(&notes, &found))
        }
        Subcommand::Wire { keep, base, dylint } => wire(keep, base.as_deref(), dylint)
            .map(|(text, refused)| (text, ExitCode::from(u8::from(refused)))),
        Subcommand::Facts { dylint } => facts(dylint).map(|text| (text, ExitCode::SUCCESS)),
        Subcommand::Prove(command) => workspace_root()
            .and_then(|root| prove::prove(&root, command))
            .map(|outcome| (outcome.report, outcome.code)),
        Subcommand::Version => Ok((format!("{}\n", version::version()), ExitCode::SUCCESS)),
    };
    match result {
        Ok((text, code)) => finish(&text, code),
        Err(error) => {
            say!("error: {error}");
            ExitCode::from(2)
        }
    }
}

/// Writes `text` to stdout and returns the status to exit with: `code`,
/// also when stdout was closed before all of it was read (`| head -1`,
/// #121), which ends the output quietly. Every subcommand prints through
/// here, once it has finished: `print!` panics on a closed stdout. Text
/// that can't be written for another reason (a full disk) is an error.
/// What goes to stderr goes through [`say`].
fn finish(text: &str, code: ExitCode) -> ExitCode {
    let mut stdout = std::io::stdout().lock();
    match stdout
        .write_all(text.as_bytes())
        .and_then(|()| stdout.flush())
    {
        Err(error) if error.kind() != std::io::ErrorKind::BrokenPipe => {
            say!("error: could not write to stdout: {error}");
            ExitCode::from(2)
        }
        _ => code,
    }
}

/// What `check` prints, and its exit status: the notes, then what it found.
fn check_text(notes: &[String], found: &[Diagnostic]) -> (String, ExitCode) {
    let mut text = String::new();
    for note in notes {
        text.push_str(&format!("note: {note}\n"));
    }
    if !notes.is_empty() {
        text.push('\n');
    }
    if found.is_empty() {
        text.push_str("check passed\n");
        return (text, ExitCode::SUCCESS);
    }
    for (index, diagnostic) in found.iter().enumerate() {
        if index > 0 {
            text.push('\n');
        }
        text.push_str(&diagnostic.to_string());
    }
    let plural = if found.len() == 1 { "" } else { "s" };
    text.push_str(&format!("\ncheck failed: {} error{plural}\n", found.len()));
    (text, ExitCode::from(1))
}

/// How `diff` prints its report (`--format`, #77).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Format {
    /// The report's `Display`.
    Text,
    /// `Report::markdown`, for a pull request comment.
    Markdown,
}

/// The command asked for.
#[derive(Debug, PartialEq, Eq)]
enum Subcommand {
    Diff(Diff),
    Risk(Risk),
    /// `cargo warrant check`, with what to pass to `cargo dylint`, and the
    /// base revision of `--since`.
    Check {
        dylint: Vec<String>,
        since: Option<String>,
    },
    /// `cargo warrant wire` (M4a), with the constants to keep, the revision
    /// of `--base` (#123) and what to pass to `cargo dylint`.
    Wire {
        keep: Vec<String>,
        base: Option<String>,
        dylint: Vec<String>,
    },
    /// `cargo warrant facts`, with what to pass to `cargo dylint`.
    Facts {
        dylint: Vec<String>,
    },
    /// `cargo warrant prove` (M3c-3).
    Prove(prove::Prove),
    /// `cargo warrant --version` (#84).
    Version,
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
    /// The least severe class that fails the diff (exit 1):
    /// [`Class::Voided`], or [`Class::Weakened`] with `--fail-on weakened`.
    fail_on: Class,
    /// How the report is printed.
    format: Format,
}

/// `cargo warrant risk`'s arguments.
#[derive(Debug, PartialEq, Eq)]
struct Risk {
    /// `None` for the working tree.
    revision: Option<String>,
    /// Overrides the revision's `dylint.toml`.
    dir: Option<String>,
    /// How the map is printed.
    format: Format,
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
        "-V" | "--version" => {
            return match args.get(1) {
                Some(extra) => Err(format!("unexpected argument `{extra}`")),
                None => Ok(Some(Subcommand::Version)),
            };
        }
        "diff" | "risk" => {}
        "prove" => {
            let mut check = false;
            let mut lib = false;
            let mut bins = Vec::new();
            let mut packages = Vec::new();
            let mut rest = rest.iter();
            while let Some(arg) = rest.next() {
                let package = if arg == "-p" || arg == "--package" {
                    Some(
                        rest.next()
                            .ok_or(format!("`{arg}` needs a package"))?
                            .clone(),
                    )
                } else {
                    arg.strip_prefix("--package=").map(str::to_owned)
                };
                let bin = if arg == "--bin" {
                    Some(rest.next().ok_or("`--bin` needs a binary")?.clone())
                } else {
                    arg.strip_prefix("--bin=").map(str::to_owned)
                };
                if let Some(package) = package {
                    packages.push(package);
                } else if let Some(bin) = bin {
                    if bins.contains(&bin) {
                        return Err(format!("`--bin {bin}` given twice"));
                    }
                    bins.push(bin);
                } else if arg == "--lib" {
                    if lib {
                        return Err("`--lib` given twice".to_owned());
                    }
                    lib = true;
                } else if arg == "--check" {
                    if check {
                        return Err("`--check` given twice".to_owned());
                    }
                    check = true;
                } else if arg == "-h" || arg == "--help" {
                    return Ok(None);
                } else {
                    return Err(format!("unexpected argument `{arg}`"));
                }
            }
            return Ok(Some(Subcommand::Prove(prove::Prove {
                check,
                packages,
                lib,
                bins,
                dylint: dylint.unwrap_or_default(),
            })));
        }
        "wire" => {
            let mut keep = Vec::new();
            let mut base = None;
            let mut rest = rest.iter();
            while let Some(arg) = rest.next() {
                let revision = if arg == "--base" {
                    Some(rest.next().ok_or("`--base` needs a revision")?.clone())
                } else {
                    arg.strip_prefix("--base=").map(str::to_owned)
                };
                if let Some(revision) = revision {
                    if revision.is_empty() {
                        return Err("`--base` needs a revision".to_owned());
                    }
                    if base.replace(revision).is_some() {
                        return Err("`--base` given twice".to_owned());
                    }
                    continue;
                }
                let constant = if arg == "--keep" {
                    Some(rest.next().ok_or("`--keep` needs a constant")?.clone())
                } else {
                    arg.strip_prefix("--keep=").map(str::to_owned)
                };
                if let Some(constant) = constant {
                    if constant.is_empty() {
                        return Err("`--keep` needs a constant".to_owned());
                    }
                    if !keep.contains(&constant) {
                        keep.push(constant);
                    }
                } else if arg == "-h" || arg == "--help" {
                    return Ok(None);
                } else {
                    return Err(format!("unexpected argument `{arg}`"));
                }
            }
            return Ok(Some(Subcommand::Wire {
                keep,
                base,
                dylint: dylint.unwrap_or_default(),
            }));
        }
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
    let mut fail_on = None;
    let mut format = None;
    let mut rest = rest.iter();
    while let Some(arg) = rest.next() {
        if arg == "--consumers" {
            consumers = true;
            continue;
        }
        let class = if arg == "--fail-on" {
            Some(rest.next().ok_or("`--fail-on` needs a class")?.as_str())
        } else {
            arg.strip_prefix("--fail-on=")
        };
        if let Some(class) = class {
            let class = match class {
                "voided" => Class::Voided,
                "weakened" => Class::Weakened,
                other => {
                    return Err(format!(
                        "`--fail-on` must be `voided` (the default) or `weakened`; found \
                         `{other}`"
                    ));
                }
            };
            if fail_on.replace(class).is_some() {
                return Err("`--fail-on` given twice".to_owned());
            }
            continue;
        }
        let name = if arg == "--format" {
            Some(rest.next().ok_or("`--format` needs a format")?.as_str())
        } else {
            arg.strip_prefix("--format=")
        };
        if let Some(name) = name {
            let name = match name {
                "text" => Format::Text,
                "markdown" => Format::Markdown,
                other => {
                    return Err(format!(
                        "`--format` must be `text` (the default) or `markdown`; found `{other}`"
                    ));
                }
            };
            if format.replace(name).is_some() {
                return Err("`--format` given twice".to_owned());
            }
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
    if command == "risk" {
        if consumers {
            return Err("`--consumers` is for `diff`; `risk` builds nothing".to_owned());
        }
        if fail_on.is_some() {
            return Err("`--fail-on` is for `diff`; `risk` reports and exits 0".to_owned());
        }
        if dylint.is_some() {
            return Err("`risk` runs no `cargo dylint`, so it takes nothing after `--`".to_owned());
        }
        let mut revisions = revisions.into_iter();
        let revision = revisions.next();
        if let Some(extra) = revisions.next() {
            return Err(format!("unexpected argument `{extra}`"));
        }
        if let Some(dir) = &dir {
            check_dir(dir).map_err(|problem| format!("`--dir` {problem}"))?;
        }
        return Ok(Some(Subcommand::Risk(Risk {
            revision,
            dir,
            format: format.unwrap_or(Format::Text),
        })));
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
        fail_on: fail_on.unwrap_or(Class::Voided),
        format: format.unwrap_or(Format::Text),
    })))
}

fn run(command: &Diff) -> Result<(String, ExitCode), String> {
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
    // The golden files the wire files name (M4c), at both sides.
    let mut golden = warrant_core::diff::GoldenBytes::default();
    let paths: std::collections::BTreeSet<String> = warrant_core::diff::golden_paths(&base_files)
        .into_iter()
        .chain(warrant_core::diff::golden_paths(&head_files))
        .collect();
    for path in paths {
        golden.base.insert(path.clone(), base.file(&root, &path)?);
        golden.head.insert(path.clone(), head.file(&root, &path)?);
    }
    let mut report = warrant_core::diff::diff_with_golden(
        base_files,
        head_files.clone(),
        &base_settings,
        &head_settings,
        &builtin()?,
        &golden,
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
    let text = match command.format {
        Format::Text => report.to_string(),
        Format::Markdown => report.markdown(command.fail_on),
    };
    let failed = report.reaches(command.fail_on);
    Ok((text, ExitCode::from(u8::from(failed))))
}

/// `cargo warrant risk`: the risk map of a revision, or of the working
/// tree, read as `diff` reads a side.
fn risk(command: &Risk) -> Result<warrant_core::risk::Report, String> {
    let root = workspace_root()?;
    let side = match &command.revision {
        Some(revision) => Side::revision(&root, revision)?,
        None => Side::WorkingTree,
    };
    let (dir, files) = side.snapshot_files(&root, command.dir.as_deref())?;
    let settings = side.settings(&root)?;
    warrant_core::risk::risk(files, &settings, &builtin()?)
        .map_err(|error| format!("{}{dir}/{error}", side.prefix()))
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
    let read = match &dir {
        Some(dir) => Side::WorkingTree.snapshot_files(&root, Some(dir))?.1,
        None => Vec::new(),
    };
    let (before, proofs) = (claims_files(&read), proofs_files(&read));
    let wire_before = wire_files(&read);
    let dylint_toml = Side::WorkingTree.dylint_toml(&root)?.0;
    let verifier = names_verifier(&dylint_toml);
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
            at: None,
            notes: Vec::new(),
            helps: Vec::new(),
        });
    }
    for unchecked in &collected.unchecked {
        found.push(Diagnostic {
            message: format!("`{unchecked}` was not checked"),
            at: None,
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
            let after = claims_files(&Side::WorkingTree.snapshot_files(&root, Some(dir))?.1);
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
            // The wire groups (M4a), when there are wire files or a claim
            // asks for one.
            let wired =
                !wire_before.is_empty() || collected.units.iter().any(|unit| !unit.wire.is_empty());
            let groups = if wired {
                wire_groups(&root, &collected.units)
            } else {
                Vec::new()
            };
            // The evidence of the codec claims (M4b) and the golden bytes
            // (M4c), from the test pass, when a claim or a wire file asks
            // for it.
            let evidence = match evidence_pass(&root, dylint, &collected, &wire_before, &groups)? {
                Evidence::None => None,
                Evidence::Gathered(evidence) => Some(evidence),
                Evidence::NotCompared(note) => {
                    notes.push(note);
                    None
                }
                Evidence::Failed(errors) => {
                    for error in &errors {
                        say::stderr(error.as_bytes());
                    }
                    found.push(Diagnostic {
                        message: TEST_PASS_FAILED.to_owned(),
                        at: None,
                        notes: vec![TEST_PASS_NOTE.to_owned()],
                        helps: Vec::new(),
                    });
                    None
                }
            };
            // The wire files (M4a), when there are any or a claim asks for
            // one. A group naming a crate the run did not check is not
            // compared.
            if wired || evidence.is_some() {
                let left_out: Vec<&String> = collected
                    .unchecked_targets
                    .iter()
                    .chain(&collected.unselected_targets)
                    .map(|(name, _)| name)
                    .collect();
                found.extend(warrant_core::wire::check(
                    &groups,
                    evidence.as_ref(),
                    &wire_before,
                    dir,
                    &|krate| !left_out.iter().any(|name| *name == krate),
                ));
            }
            // The proofs files, read only when `dylint.toml` names a
            // verifier, as the lint reads them (M3c).
            if verifier {
                let unchecked: Vec<String> = collected
                    .unchecked_targets
                    .iter()
                    .chain(&collected.unselected_targets)
                    .map(|(name, kind)| format!("{name}.{kind}"))
                    .collect();
                let expected = prove::expected(&dylint_toml)
                    .map_err(|problem| format!("`dylint.toml`: {problem}"))?;
                let others = if proofs.is_empty() {
                    warrant_core::prove::Others::new()
                } else {
                    prove::committed(&root, &collected.units, dir, &proofs, &expected)?
                };
                // Those left by a package that no longer enables Flux
                // (#125), of the targets checked, are reported as that.
                let left: Vec<(String, String)> = if proofs.is_empty() {
                    Vec::new()
                } else {
                    prove::not_enabled(&root, &proofs)?
                        .into_iter()
                        .filter(|(name, _)| {
                            !unchecked
                                .iter()
                                .any(|unit| *name == format!("{unit}.{PROOFS_EXTENSION}"))
                        })
                        .collect()
                };
                found.extend(left.iter().map(|(name, package)| {
                    warrant_core::check::proofs_not_enabled(&format!("{dir}/{name}"), package)
                }));
                let proofs: Vec<(String, String)> = proofs
                    .into_iter()
                    .filter(|(name, _)| !left.iter().any(|(left, _)| left == name))
                    .collect();
                found.extend(warrant_core::check::stale_proofs(
                    &collected.units,
                    dir,
                    &proofs,
                    &unchecked,
                    &expected,
                    &others,
                ));
            } else if !proofs.is_empty() {
                notes.push(format!(
                    "`{dir}` holds proofs files, and `dylint.toml` names no `[warrant_lint] \
                     verifier`, so neither warrant-lint nor this check reads them"
                ));
            }
        }
        None => say!(
            "warning: `dylint.toml` sets no `[warrant_lint] snapshot` directory, so there is no \
             claims snapshot to check"
        ),
    }
    Ok((notes, found))
}

/// What the test pass (M4b) gave for the evidence of codec claims.
enum Evidence {
    /// No claim nor wire file asks for evidence: no test pass.
    None,
    /// The evidence lines, by wire file.
    Gathered(warrant_core::wire::Evidences),
    /// Not gathered, and why, as a note: the first run failed or left a
    /// target out.
    NotCompared(String),
    /// The test pass reported errors, rendered.
    Failed(Vec<String>),
}

/// What `check` reports when the test pass fails.
const TEST_PASS_FAILED: &str = "`cargo dylint` reported errors in the test targets, printed above";

/// Why the test pass ran, under [`TEST_PASS_FAILED`].
const TEST_PASS_NOTE: &str = "the test targets are checked for the evidence of the \
    `roundtrip(...)` and `canonical(...)` claims and for golden bytes, which is not compared \
    until they pass";

/// Whether the test targets need checking for evidence (M4b, M4c): the
/// first run's units make a `roundtrip(...)` or `canonical(...)` claim, a
/// wire file read before the run has an evidence or golden line, or the
/// units have wire roots and a member depends on `warrant-testing`, so a
/// test may check golden bytes against them.
fn wants_test_pass(
    root: &Path,
    units: &[warrant_core::facts::Facts],
    wire_before: &[(String, String)],
) -> Result<bool, String> {
    let claimed = units.iter().any(|unit| !unit.codec.is_empty());
    let recorded = wire_before.iter().any(|(_, text)| {
        warrant_core::wire::WireFile::parse(text)
            .is_ok_and(|file| !file.evidence.is_empty() || !file.golden.is_empty())
    });
    if claimed || recorded {
        return Ok(true);
    }
    Ok(units.iter().any(|unit| !unit.wire.is_empty()) && collect::uses_warrant_testing(root)?)
}

/// The evidence of the workspace's codec claims (M4b) and the golden bytes
/// of its wire groups `groups` (M4c): when [`wants_test_pass`] says so, the
/// test targets are checked (`--tests`, [`collect::collect_tests`]), their
/// `tested` records joined with the claims and their `golden` records with
/// the groups' roots, each golden file read from the working tree for its
/// count of values. Only after a first run that passed and checked every
/// target: a claim of any crate may be tested from any other.
fn evidence_pass(
    root: &Path,
    dylint: &[String],
    collected: &collect::Collected,
    wire_before: &[(String, String)],
    groups: &[warrant_core::wire::Group],
) -> Result<Evidence, String> {
    if !wants_test_pass(root, &collected.units, wire_before)? {
        return Ok(Evidence::None);
    }
    if collected.errors > 0 || !collected.succeeded {
        return Ok(Evidence::NotCompared(
            "the evidence lines of the wire files are not compared: the test targets are \
             checked for them only after a run that passes"
                .to_owned(),
        ));
    }
    if !collected.unchecked_targets.is_empty() || !collected.unselected_targets.is_empty() {
        return Ok(Evidence::NotCompared(
            "the evidence lines of the wire files are not compared: a claim may be tested \
             from any crate, and the run did not check them all"
                .to_owned(),
        ));
    }
    let tests = collect::collect_tests(root, dylint)?;
    if !tests.errors.is_empty() || !tests.succeeded {
        let mut errors = tests.errors;
        if errors.is_empty() {
            errors.push("error: `cargo dylint --tests` failed\n".to_owned());
        }
        return Ok(Evidence::Failed(errors));
    }
    let mut evidence = warrant_core::wire::evidence(&collected.units, &tests.units);
    let read = |path: &str| std::fs::read_to_string(root.join(path)).ok();
    (evidence.golden, evidence.outside) =
        warrant_core::wire::golden(groups, &collected.units, &tests.units, &read);
    Ok(Evidence::Gathered(evidence))
}

/// The wire groups of a run's units (M4a), with the workspace's crates and
/// its packages as `cargo metadata` names them.
fn wire_groups(
    root: &Path,
    units: &[warrant_core::facts::Facts],
) -> Vec<warrant_core::wire::Group> {
    let origins = warrant_core::fingerprint::Origins {
        workspace: units.iter().map(|unit| unit.crate_name.clone()).collect(),
        packages: collect::packages(root),
    };
    warrant_core::wire::groups(units, &origins)
}

/// `cargo warrant wire` (M4a): runs `cargo dylint`, computes the wire
/// groups and writes the wire files, keeping the changed fingerprints of
/// the constants in `keep`, against the files there or, with `base`, those
/// committed at that revision (#123). Returns what it did, and whether a group was
/// refused. Fails, writing nothing, when the run left a target unchecked
/// or reported an error: a group can reach any crate, so every one must
/// be checked.
fn wire(keep: &[String], base: Option<&str>, dylint: &[String]) -> Result<(String, bool), String> {
    let root = workspace_root()?;
    let dir = Side::WorkingTree.configured_dir(&root).map_err(|error| {
        if error.ends_with(NO_SNAPSHOT) {
            "`dylint.toml` sets no `[warrant_lint] snapshot` directory, which is where the wire \
             files go"
                .to_owned()
        } else {
            error
        }
    })?;
    let existing = wire_files(&Side::WorkingTree.snapshot_files(&root, Some(&dir))?.1);
    // Read before the build, which it need not wait for to fail.
    let base = match base {
        Some(rev) => Some(BaseWire::read(&root, rev)?),
        None => None,
    };
    let collected = collect::collect(&root, dylint)?;
    if collected.errors > 0 || !collected.succeeded {
        return Err(
            "`cargo dylint` reported errors, printed above; the wire files are written from a \
             run that passes: fix them first (`cargo warrant check`)"
                .to_owned(),
        );
    }
    let left_out: Vec<String> = collected
        .unchecked_targets
        .iter()
        .chain(&collected.unselected_targets)
        .map(|(name, kind)| format!("`{name}` ({kind})"))
        .collect();
    if !left_out.is_empty() {
        return Err(format!(
            "the run did not check {}, and a wire group can reach any crate of the workspace: \
             run `cargo warrant wire` on the whole workspace",
            left_out.join(", ")
        ));
    }
    let groups = wire_groups(&root, &collected.units);
    let evidence = match evidence_pass(&root, dylint, &collected, &existing, &groups)? {
        Evidence::None => warrant_core::wire::Evidences::new(),
        Evidence::Gathered(evidence) => evidence,
        // Refused above already: a run that failed, or left a target out.
        Evidence::NotCompared(note) => return Err(note),
        Evidence::Failed(errors) => {
            for error in &errors {
                say::stderr(error.as_bytes());
            }
            return Err(format!(
                "{TEST_PASS_FAILED}; the wire files are written from a run that passes: fix \
                 them first"
            ));
        }
    };
    let written = warrant_core::wire::write_against(
        &groups,
        &evidence,
        &existing,
        &dir,
        keep,
        base.as_ref().map(BaseWire::as_base).as_ref(),
    )?;
    let dir_path = root.join(&dir);
    for (name, text) in &written.files {
        let path = dir_path.join(name);
        match text {
            Some(text) => {
                std::fs::create_dir_all(&dir_path)
                    .map_err(|error| format!("could not create `{dir}`: {error}"))?;
                std::fs::write(&path, text)
                    .map_err(|error| format!("could not write `{dir}/{name}`: {error}"))?;
            }
            None => std::fs::remove_file(&path)
                .map_err(|error| format!("could not remove `{dir}/{name}`: {error}"))?,
        }
    }
    let mut text = written.to_string();
    if groups.is_empty() && evidence.is_empty() && existing.is_empty() {
        text.push_str(
            "no `wire(...)`, `roundtrip(...)` or `canonical(...)` claims, so there are no wire \
             files to write\n",
        );
    }
    Ok((text, written.refused()))
}

/// The wire files `cargo warrant wire --base <rev>` compares with (#123).
struct BaseWire {
    rev: String,
    commit: String,
    dir: String,
    files: Vec<(String, String)>,
}

impl BaseWire {
    /// Reads them as `diff` reads its base: the commit `rev` names, and the
    /// directory its own `dylint.toml` does. Fails if there is none, or a
    /// file there does not read.
    fn read(root: &Path, rev: &str) -> Result<BaseWire, String> {
        let side = Side::revision(root, rev)?;
        let (dir, files) = side.snapshot_files(root, None).map_err(|error| {
            // `wire` takes no `--dir`.
            match error.strip_suffix("; pass `--dir`") {
                Some(problem) => format!("{problem}, so it has no wire files to compare with"),
                None => error,
            }
        })?;
        let files = wire_files(&files);
        for (name, text) in &files {
            warrant_core::wire::WireFile::parse(text)
                .map_err(|error| format!("`{rev}:{dir}/{name}`: {error}"))?;
        }
        let Side::Revision { name, commit } = side else {
            unreachable!("a revision");
        };
        Ok(BaseWire {
            rev: name,
            commit,
            dir,
            files,
        })
    }

    fn as_base(&self) -> warrant_core::wire::Base<'_> {
        warrant_core::wire::Base {
            rev: &self.rev,
            commit: &self.commit,
            dir: &self.dir,
            files: &self.files,
        }
    }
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
    let packages = collect::packages(&root);
    // The test units (M4b), when a codec claim or a wire root asks for
    // them (M4c).
    let mut units = collected.units;
    if collected.errors == 0 && collected.succeeded && wants_test_pass(&root, &units, &[])? {
        let tests = collect::collect_tests(&root, dylint)?;
        for error in &tests.errors {
            text.push_str(&format!("warning: the test pass: {error}"));
        }
        units.extend(tests.units);
    }
    text.push_str(&Graph::new(units).with_packages(packages).dump());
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
            collect::cargo_error(&output.stderr)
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
    /// name: the claims snapshots and the proofs files (M3c). A directory
    /// that does not exist has none.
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
                    if is_side_file(name) {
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
                    if is_side_file(&name) && entry.path().is_file() {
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

    /// The file at `path` from the workspace root as this side holds it,
    /// `None` if it holds none there (M4c: a golden file a wire file
    /// names).
    fn file(&self, root: &Path, path: &str) -> Result<Option<Vec<u8>>, String> {
        match self {
            Side::Revision { commit, .. } => match object(root, commit, path)? {
                Some(blob) if git(root, &["cat-file", "-t", &blob])?.trim_ascii() == b"blob" => {
                    Ok(Some(git(root, &["cat-file", "blob", &blob])?))
                }
                _ => Ok(None),
            },
            Side::WorkingTree => match std::fs::read(root.join(path)) {
                Ok(bytes) => Ok(Some(bytes)),
                Err(error)
                    if matches!(
                        error.kind(),
                        std::io::ErrorKind::NotFound | std::io::ErrorKind::IsADirectory
                    ) =>
                {
                    Ok(None)
                }
                Err(error) => Err(format!("could not read `{path}`: {error}")),
            },
        }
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

/// Whether a file of the snapshot directory is one a side is read from: a
/// claims snapshot (`.claims`), a proofs file (`.proofs`, M3c) or a wire
/// file (`.wire`, M4a).
fn is_side_file(name: &str) -> bool {
    name.ends_with(".claims")
        || name.ends_with(&format!(".{PROOFS_EXTENSION}"))
        || name.ends_with(&format!(".{WIRE_EXTENSION}"))
}

/// Only the wire files of a side's files (M4a).
fn wire_files(files: &[(String, String)]) -> Vec<(String, String)> {
    files
        .iter()
        .filter(|(name, _)| name.ends_with(&format!(".{WIRE_EXTENSION}")))
        .cloned()
        .collect()
}

/// Only the claims snapshots of a side's files.
fn claims_files(files: &[(String, String)]) -> Vec<(String, String)> {
    files
        .iter()
        .filter(|(name, _)| name.ends_with(".claims"))
        .cloned()
        .collect()
}

/// Only the proofs files of a side's files (M3c).
fn proofs_files(files: &[(String, String)]) -> Vec<(String, String)> {
    files
        .iter()
        .filter(|(name, _)| name.ends_with(&format!(".{PROOFS_EXTENSION}")))
        .cloned()
        .collect()
}

/// Whether a `dylint.toml`'s text names a verifier (`[warrant_lint]
/// verifier`, M3c), so the lint reads the proofs files and writes the
/// fingerprints `check` compares them with. Its value is the lint's to
/// check.
fn names_verifier(text: &str) -> bool {
    text.parse::<toml::Table>().is_ok_and(|table| {
        table
            .get("warrant_lint")
            .and_then(|section| section.get("verifier"))
            .is_some()
    })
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
/// implicit_panics`, which must be `"charge"`, `"ignore"` or a list of kinds
/// ([`implicit_panics`]), `pointer_widths`, a list of widths
/// ([`pointer_widths`]), and the entries
/// of `[warrant_lint.claims]` and `[warrant_lint.default]`, each read as the
/// lint reads it (`warrant-lint/src/config.rs`), so what it rejects is an
/// error here too.
fn settings(text: &str) -> Result<Settings, String> {
    let table: toml::Table = text.parse().map_err(|error| format!("{error}"))?;
    let section = table.get("warrant_lint");
    let (implicit_panics, implicit_modules, implicit_table) =
        match section.and_then(|section| section.get("implicit_panics")) {
            None => (None, Modules::new(), false),
            Some(toml::Value::Table(entries)) => {
                let (default, modules) = implicit_table(entries)?;
                (default, modules, true)
            }
            Some(value) => (
                Some(implicit_panics(value, "`warrant_lint.implicit_panics`")?),
                Modules::new(),
                false,
            ),
        };
    let pointer_widths = match section.and_then(|section| section.get("pointer_widths")) {
        None => None,
        Some(value) => Some(pointer_widths(value)?),
    };
    let mut claims = Table::new();
    for (key, value) in entries(section, "claims")? {
        claims
            .insert(key, value, ())
            .map_err(|error| format!("`[warrant_lint.claims]` has an invalid entry {error}"))?;
    }
    let mut defaults = Defaults::new();
    for (key, value) in entries(section, "default")? {
        // The lint's rule (`Config::add_defaults`): std's crates are never
        // linted, so nothing would check a default for them.
        let krate = key.split("::").next().unwrap_or_default();
        if ["std", "core", "alloc", "proc_macro", "test"].contains(&krate) {
            return Err(format!(
                "`[warrant_lint.default]` has an invalid entry `\"{key}\" = \"{value}\"`: a \
                 default is checked against the functions it covers when their crate is linted, \
                 and `{krate}` never is; give its functions claims in `[warrant_lint.claims]` \
                 instead"
            ));
        }
        defaults
            .insert(key, value, ())
            .map_err(|error| format!("`[warrant_lint.default]` has an invalid entry {error}"))?;
    }
    Ok(Settings {
        implicit_panics,
        implicit_modules,
        implicit_table,
        pointer_widths,
        claims,
        defaults,
    })
}

/// `[warrant_lint.implicit_panics]`, the table form (#113), read as the
/// lint reads it: its `default`, and its entries for modules.
fn implicit_table(entries: &toml::Table) -> Result<(Option<ImplicitPanics>, Modules), String> {
    let mut default = None;
    let mut modules = Modules::new();
    for (key, value) in entries {
        if key == "default" {
            default = Some(implicit_panics(
                value,
                "`[warrant_lint.implicit_panics]` entry `default`",
            )?);
            continue;
        }
        let read = implicit_panics(
            value,
            &format!("`[warrant_lint.implicit_panics]` entry `\"{key}\"`"),
        )?;
        modules.insert(key, read).map_err(|problem| {
            format!("`[warrant_lint.implicit_panics]` has an invalid key `\"{key}\"`: {problem}")
        })?;
    }
    Ok((default, modules))
}

/// `[warrant_lint] implicit_panics`, read as the lint reads it (#57, #70):
/// `"charge"`, `"ignore"` or a list of kinds, each once. `what` names it
/// in the error.
fn implicit_panics(value: &toml::Value, what: &str) -> Result<ImplicitPanics, String> {
    let items: Vec<Result<&str, &str>>;
    let read = match value {
        toml::Value::String(text) => implicit::Value::Str(text),
        toml::Value::Array(array) => {
            items = array
                .iter()
                .map(|item| item.as_str().ok_or(item.type_str()))
                .collect();
            implicit::Value::List(&items)
        }
        other => implicit::Value::Other(other.type_str()),
    };
    ImplicitPanics::parse(read).map_err(|problem| {
        let found = match value {
            toml::Value::String(text) => format!("`\"{text}\"`"),
            toml::Value::Array(array) => {
                let items: Vec<String> = array
                    .iter()
                    .map(|item| match item.as_str() {
                        Some(text) => format!("\"{text}\""),
                        None => item.type_str().to_owned(),
                    })
                    .collect();
                format!("`[{}]`", items.join(", "))
            }
            other => format!("{} {}", article(other.type_str()), other.type_str()),
        };
        format!("{what} {problem}; found {found}")
    })
}

/// `[warrant_lint] pointer_widths`, read as the lint reads it (#72): a
/// list of pointer widths, each 16, 32 or 64 and listed once.
fn pointer_widths(value: &toml::Value) -> Result<PointerWidths, String> {
    let items: Vec<Result<i64, &str>>;
    let read = match value {
        toml::Value::Array(array) => {
            items = array
                .iter()
                .map(|item| item.as_integer().ok_or(item.type_str()))
                .collect();
            widths::Value::List(&items)
        }
        other => widths::Value::Other(other.type_str()),
    };
    PointerWidths::parse(read).map_err(|problem| {
        let shown = |item: &toml::Value| match item {
            toml::Value::Integer(n) => n.to_string(),
            toml::Value::String(text) => format!("\"{text}\""),
            other => other.type_str().to_owned(),
        };
        let found = match value {
            toml::Value::Array(array) => {
                let items: Vec<String> = array.iter().map(shown).collect();
                format!("`[{}]`", items.join(", "))
            }
            toml::Value::Integer(_) | toml::Value::String(_) => format!("`{}`", shown(value)),
            other => format!("{} {}", article(other.type_str()), other.type_str()),
        };
        format!("`warrant_lint.pointer_widths` {problem}; found {found}")
    })
}

/// "a" or "an", for a TOML type's name.
fn article(word: &str) -> &'static str {
    if word.starts_with(['a', 'e', 'i', 'o', 'u']) {
        "an"
    } else {
        "a"
    }
}

/// The `"key" = "claims"` entries of `[warrant_lint.<name>]` in `section`
/// (`[warrant_lint]`, if there is one), which must be a table of strings.
fn entries<'t>(
    section: Option<&'t toml::Value>,
    name: &str,
) -> Result<Vec<(&'t str, &'t str)>, String> {
    let Some(value) = section.and_then(|section| section.get(name)) else {
        return Ok(Vec::new());
    };
    let table = value
        .as_table()
        .ok_or_else(|| format!("`warrant_lint.{name}` must be a table of \"path\" = \"claims\""))?;
    table
        .iter()
        .map(|(key, value)| {
            value.as_str().map(|text| (key.as_str(), text)).ok_or_else(|| {
                format!(
                    "`[warrant_lint.{name}]` entry `\"{key}\"` must be a string of claims; found \
                     {} {}",
                    article(value.type_str()),
                    value.type_str()
                )
            })
        })
        .collect()
}

/// warrant-lint's built-in claims table, which a project's
/// `[warrant_lint.claims]` entries override: the lint's own `std.toml` and
/// `implicit_panics.toml`, compiled in. `cargo-warrant` is built from the
/// same repository as the lint (`cargo install --path` or `--git`; it is
/// not published), so the files are the lint's of the same revision; the
/// lint's version check on the facts (`--consumers`, `check`) assumes the
/// same.
fn builtin() -> Result<Builtin, String> {
    const STD: &str = include_str!("../../warrant-lint/std.toml");
    const IMPLICIT_PANICS: &str = include_str!("../../warrant-lint/implicit_panics.toml");
    let read = |text: &str, file: &str| -> Result<Table<()>, String> {
        let problem = |problem: String| format!("warrant-lint's built-in `{file}`: {problem}");
        let parsed: toml::Table = text.parse().map_err(|error| problem(format!("{error}")))?;
        let mut table = Table::new();
        for (key, value) in entries(parsed.get("warrant_lint"), "claims").map_err(problem)? {
            table
                .insert(key, value, ())
                .map_err(|error| problem(format!("{error}")))?;
        }
        Ok(table)
    };
    Ok(Builtin {
        table: read(STD, "std.toml")?,
        implicit_panics: read(IMPLICIT_PANICS, "implicit_panics.toml")?,
    })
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
    use warrant_core::implicit::PanicKind;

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
            fail_on: Class::Voided,
            format: Format::Text,
        }))
    }

    fn strings(args: &[&str]) -> Vec<String> {
        args.iter().map(|a| a.to_string()).collect()
    }

    #[test]
    fn prove_arguments() {
        assert_eq!(
            parse(&["prove"]),
            Ok(Some(Subcommand::Prove(prove::Prove {
                check: false,
                packages: Vec::new(),
                lib: false,
                bins: Vec::new(),
                dylint: Vec::new(),
            })))
        );
        assert_eq!(
            parse(&[
                "prove",
                "--check",
                "-p",
                "a",
                "--package=b",
                "--lib",
                "--bin",
                "cli",
                "--bin=tool",
                "--",
                "--path",
                "lint"
            ]),
            Ok(Some(Subcommand::Prove(prove::Prove {
                check: true,
                packages: strings(&["a", "b"]),
                lib: true,
                bins: strings(&["cli", "tool"]),
                dylint: strings(&["--path", "lint"]),
            })))
        );
        assert_eq!(
            parse(&["prove", "--bin"]),
            Err("`--bin` needs a binary".to_owned())
        );
        assert_eq!(
            parse(&["prove", "--lib", "--lib"]),
            Err("`--lib` given twice".to_owned())
        );
        assert_eq!(
            parse(&["prove", "--bin", "a", "--bin=a"]),
            Err("`--bin a` given twice".to_owned())
        );
        assert_eq!(parse(&["prove", "--help"]), Ok(None));
        assert_eq!(
            parse(&["prove", "-p"]),
            Err("`-p` needs a package".to_owned())
        );
        assert_eq!(
            parse(&["prove", "--check", "--check"]),
            Err("`--check` given twice".to_owned())
        );
        assert_eq!(
            parse(&["prove", "main"]),
            Err("unexpected argument `main`".to_owned())
        );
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
                fail_on: Class::Voided,
                format: Format::Text,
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
                fail_on: Class::Voided,
                format: Format::Text,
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
            parse(&["wire"]),
            Ok(Some(Subcommand::Wire {
                keep: Vec::new(),
                base: None,
                dylint: Vec::new()
            }))
        );
        assert_eq!(
            parse(&[
                "wire",
                "--keep",
                "codec::PROTOCOL_VERSION",
                "--keep=codec::SAVE_VERSION",
                "--keep",
                "codec::PROTOCOL_VERSION",
                "--",
                "--path",
                "lint"
            ]),
            Ok(Some(Subcommand::Wire {
                keep: strings(&["codec::PROTOCOL_VERSION", "codec::SAVE_VERSION"]),
                base: None,
                dylint: strings(&["--path", "lint"])
            }))
        );
        for args in [
            &["wire", "--base", "origin/main", "--keep", "a::B"][..],
            &["wire", "--keep=a::B", "--base=origin/main"][..],
        ] {
            assert_eq!(
                parse(args),
                Ok(Some(Subcommand::Wire {
                    keep: strings(&["a::B"]),
                    base: Some("origin/main".to_owned()),
                    dylint: Vec::new()
                }))
            );
        }
        assert_eq!(parse(&["wire", "--help"]), Ok(None));
        for (args, error) in [
            (&["wire", "--keep"][..], "`--keep` needs a constant"),
            (&["wire", "--keep="][..], "`--keep` needs a constant"),
            (&["wire", "--base"][..], "`--base` needs a revision"),
            (&["wire", "--base="][..], "`--base` needs a revision"),
            (
                &["wire", "--base", "a", "--base=b"][..],
                "`--base` given twice",
            ),
            (&["wire", "main"][..], "unexpected argument `main`"),
            (
                &["wire", "--since", "a"][..],
                "unexpected argument `--since`",
            ),
        ] {
            assert_eq!(parse(args), Err(error.to_owned()), "{args:?}");
        }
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
            (&["diff", "a", "--fail-on"][..], "`--fail-on` needs a class"),
            (
                &["diff", "a", "--fail-on", "strengthened"][..],
                "`--fail-on` must be `voided` (the default) or `weakened`; found `strengthened`",
            ),
            (
                &["diff", "a", "--fail-on=Weakened"][..],
                "`--fail-on` must be `voided` (the default) or `weakened`; found `Weakened`",
            ),
            (
                &["diff", "a", "--fail-on=voided", "--fail-on", "weakened"][..],
                "`--fail-on` given twice",
            ),
        ] {
            assert_eq!(parse(args), Err(error.to_owned()), "{args:?}");
        }
    }

    #[test]
    fn fail_on() {
        let fail_on = |args: &[&str]| match parse(args) {
            Ok(Some(Subcommand::Diff(diff))) => diff.fail_on,
            other => panic!("{args:?}: {other:?}"),
        };
        assert_eq!(fail_on(&["diff", "main"]), Class::Voided);
        assert_eq!(
            fail_on(&["diff", "--fail-on", "voided", "main"]),
            Class::Voided
        );
        assert_eq!(
            fail_on(&["diff", "main", "--fail-on", "weakened"]),
            Class::Weakened
        );
        assert_eq!(
            fail_on(&["diff", "--fail-on=weakened", "--consumers", "main"]),
            Class::Weakened
        );
        // Only `diff` takes it.
        assert_eq!(
            parse(&["check", "--fail-on", "weakened"]),
            Err("unexpected argument `--fail-on`".to_owned())
        );
    }

    /// `--format` (#77): `text` by default, `markdown`, in each spelling,
    /// with the other options; only for `diff`.
    #[test]
    fn format() {
        let format = |args: &[&str]| match parse(args) {
            Ok(Some(Subcommand::Diff(diff))) => diff.format,
            other => panic!("{args:?}: {other:?}"),
        };
        assert_eq!(format(&["diff", "main"]), Format::Text);
        assert_eq!(format(&["diff", "--format", "text", "main"]), Format::Text);
        assert_eq!(
            format(&["diff", "main", "--format", "markdown"]),
            Format::Markdown
        );
        assert_eq!(
            format(&[
                "diff",
                "--format=markdown",
                "--fail-on",
                "weakened",
                "--consumers",
                "main"
            ]),
            Format::Markdown
        );
        for (args, error) in [
            (&["diff", "a", "--format"][..], "`--format` needs a format"),
            (
                &["diff", "a", "--format", "json"][..],
                "`--format` must be `text` (the default) or `markdown`; found `json`",
            ),
            (
                &["diff", "a", "--format=text", "--format=markdown"][..],
                "`--format` given twice",
            ),
            (
                &["check", "--format", "markdown"][..],
                "unexpected argument `--format`",
            ),
        ] {
            assert_eq!(parse(args), Err(error.to_owned()), "{args:?}");
        }
    }

    /// `--version` and `-V`, alone (#84).
    #[test]
    fn version_arguments() {
        assert_eq!(parse(&["--version"]), Ok(Some(Subcommand::Version)));
        assert_eq!(parse(&["-V"]), Ok(Some(Subcommand::Version)));
        assert_eq!(
            parse(&["-V", "check"]),
            Err("unexpected argument `check`".to_owned())
        );
        assert_eq!(
            parse(&["--version", "--", "--all"]),
            Err("unexpected argument `--`".to_owned())
        );
        // A command's option, not a command.
        assert_eq!(
            parse(&["check", "--version"]),
            Err("unexpected argument `--version`".to_owned())
        );
    }

    /// `risk [<rev>]`, with `--dir` and `--format`, and nothing of `diff`'s
    /// own.
    #[test]
    fn risk_arguments() {
        let risk = |revision: Option<&str>, dir: Option<&str>, format| {
            Ok(Some(Subcommand::Risk(Risk {
                revision: revision.map(str::to_owned),
                dir: dir.map(str::to_owned),
                format,
            })))
        };
        assert_eq!(parse(&["risk"]), risk(None, None, Format::Text));
        assert_eq!(
            parse(&["risk", "main"]),
            risk(Some("main"), None, Format::Text)
        );
        assert_eq!(
            parse(&["risk", "--dir", "claims", "HEAD~1"]),
            risk(Some("HEAD~1"), Some("claims"), Format::Text)
        );
        assert_eq!(
            parse(&["risk", "--format=markdown", "--dir=claims"]),
            risk(None, Some("claims"), Format::Markdown)
        );
        assert_eq!(parse(&["risk", "--help"]), Ok(None));
        for (args, error) in [
            (&["risk", "a", "b"][..], "unexpected argument `b`"),
            (
                &["risk", "--consumers"][..],
                "`--consumers` is for `diff`; `risk` builds nothing",
            ),
            (
                &["risk", "--fail-on", "weakened"][..],
                "`--fail-on` is for `diff`; `risk` reports and exits 0",
            ),
            (
                &["risk", "--", "--all"][..],
                "`risk` runs no `cargo dylint`, so it takes nothing after `--`",
            ),
            (
                &["risk", "--format", "json"][..],
                "`--format` must be `text` (the default) or `markdown`; found `json`",
            ),
            (
                &["risk", "--dir", "/abs"][..],
                "`--dir` must be relative to the workspace root, not absolute",
            ),
            (&["risk", "--dir"][..], "`--dir` needs a directory"),
            (&["risk", "--since", "main"][..], "unknown option `--since`"),
        ] {
            assert_eq!(parse(args), Err(error.to_owned()), "{args:?}");
        }
    }

    /// The built-in tables compiled in from warrant-lint parse, and are the
    /// ones the lint ships: `HashMap::values` is not `deterministic`, and
    /// the implicit panics charge `i32::pow`, and the key of one impl's
    /// method (#78) is read as itself, not as `std::process::Stdio::*`.
    #[test]
    fn the_built_in_table() {
        let builtin = builtin().unwrap();
        assert!(builtin.table.len() > 100, "{}", builtin.table.len());
        let stdio_file = "<std::process::Stdio as std::convert::From<std::fs::File>>::from";
        let entry = builtin.table.lookup(stdio_file).unwrap();
        assert_eq!(
            (entry.pattern.to_string().as_str(), entry.text.as_str()),
            (stdio_file, "effects(fs)")
        );
        assert_eq!(
            builtin
                .table
                .lookup("std::collections::HashMap::values")
                .unwrap()
                .text,
            "pure"
        );
        assert_eq!(
            builtin
                .implicit_panics
                .lookup("i32::pow")
                .unwrap()
                .claims
                .to_string(),
            "deterministic, effects(may_panic)"
        );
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
                ..Settings::default()
            })
        };
        assert_eq!(settings(""), implicit(None));
        assert_eq!(
            settings("[warrant_lint]\nsnapshot = \"w\"\n"),
            implicit(None)
        );
        assert_eq!(
            settings("[warrant_lint]\nimplicit_panics = \"charge\"\n"),
            implicit(Some(ImplicitPanics::charge()))
        );
        assert_eq!(
            settings("[warrant_lint]\nimplicit_panics = \"ignore\"\n"),
            implicit(Some(ImplicitPanics::ignore()))
        );
        let listed = settings("[warrant_lint]\nimplicit_panics = [\"bounds\", \"overflow\"]\n")
            .unwrap()
            .implicit_panics
            .unwrap();
        assert_eq!(
            listed,
            ImplicitPanics::list(&[PanicKind::Bounds, PanicKind::Overflow])
        );
        assert_eq!(listed.written(), "[\"bounds\", \"overflow\"]");
        const MUST: &str = "`warrant_lint.implicit_panics` must be `\"charge\"`, `\"ignore\"` (the \
                            default) or a list of the kinds to charge, from `\"calls\"`, \
                            `\"bounds\"`, `\"division\"` and `\"overflow\"`";
        assert_eq!(
            settings("[warrant_lint]\nimplicit_panics = \"yes\"\n"),
            Err(format!("{MUST}; found `\"yes\"`"))
        );
        assert_eq!(
            settings("[warrant_lint]\nimplicit_panics = true\n"),
            Err(format!("{MUST}; found a boolean"))
        );
        assert_eq!(
            settings("[warrant_lint]\nimplicit_panics = [\"bounds\", \"bounds\"]\n"),
            Err(
                "`warrant_lint.implicit_panics` lists `\"bounds\"` more than once; found \
                 `[\"bounds\", \"bounds\"]`"
                    .to_owned()
            )
        );
        // The table form (#113).
        let table = settings(
            "[warrant_lint.implicit_panics]\ndefault = \"charge\"\n\"app::ops\" = [\"overflow\"]\n",
        )
        .unwrap();
        assert!(table.implicit_table);
        assert_eq!(table.implicit_panics, Some(ImplicitPanics::charge()));
        assert_eq!(
            table.scoped().for_module("app::ops::wide").1,
            ImplicitPanics::list(&[PanicKind::Overflow])
        );
        assert_eq!(
            settings("[warrant_lint.implicit_panics]\n\"app::*\" = \"charge\"\n"),
            Err(
                "`[warrant_lint.implicit_panics]` has an invalid key `\"app::*\"`: an entry \
                 covers the module it names and everything in it, so write the module's path \
                 without `::*`, e.g. `\"app\"`"
                    .to_owned()
            )
        );
        assert_eq!(
            settings("[warrant_lint.implicit_panics]\ndefault = 1\n"),
            Err(format!(
                "`[warrant_lint.implicit_panics]` entry `default` {}; found an integer",
                &MUST["`warrant_lint.implicit_panics` ".len()..]
            ))
        );
        assert!(
            settings(
                "[warrant_lint]\nimplicit_panics = \"charge\"\n[warrant_lint.implicit_panics]\n"
            )
            .is_err()
        );
        assert_eq!(
            settings("[warrant_lint]\nimplicit_panics = [\"index\"]\n"),
            Err(
                "`warrant_lint.implicit_panics` lists an unknown kind `\"index\"`; the kinds are \
                 `\"calls\"`, `\"bounds\"`, `\"division\"` and `\"overflow\"`; found `[\"index\"]`"
                    .to_owned()
            )
        );
    }

    /// `pointer_widths` (#72), read as the lint reads it.
    #[test]
    fn the_pointer_widths_from_dylint_toml() {
        let read = settings("[warrant_lint]\npointer_widths = [64, 32]\n")
            .unwrap()
            .pointer_widths
            .unwrap();
        assert_eq!(read, PointerWidths::list(&[32, 64]));
        assert_eq!(read.written(), "[64, 32]");
        assert_eq!(settings("").unwrap().pointer_widths, None);
        for (text, error) in [
            (
                "32",
                "must be a list of the pointer widths, in bits, of the machines the \
                    project's `deterministic` code must give the same results on, from 16, 32 \
                    and 64; found `32`",
            ),
            (
                "[]",
                "lists no width; list the pointer widths of the machines that must agree, \
                    or leave it unset for the width of the target being checked; found `[]`",
            ),
            (
                "[32, 128]",
                "lists `128`, which is not a pointer width: 16, 32 or 64; found \
                           `[32, 128]`",
            ),
            ("[32, 32]", "lists `32` more than once; found `[32, 32]`"),
            (
                "[\"32\"]",
                "must list widths as integers, from 16, 32 and 64; found a string in \
                          the list; found `[\"32\"]`",
            ),
        ] {
            assert_eq!(
                settings(&format!("[warrant_lint]\npointer_widths = {text}\n")),
                Err(format!("`warrant_lint.pointer_widths` {error}")),
                "{text}"
            );
        }
    }

    /// The project's entries, read as the lint reads them: what it rejects
    /// is an error.
    #[test]
    fn the_entries_from_dylint_toml() {
        let read = settings(
            "[warrant_lint]\nsnapshot = \"w\"\n\
             [warrant_lint.claims]\n\"std::collections::HashMap::values\" = \"pure, deterministic\"\n\
             \"sqlx::*\" = \"effects(db_read)\"\n\
             [warrant_lint.default]\n\"sim\" = \"pure, deterministic\"\n",
        )
        .unwrap();
        let claims: Vec<String> = read.claims.entries().map(ToString::to_string).collect();
        assert_eq!(
            claims,
            [
                "\"sqlx::*\" = \"effects(db_read)\"",
                "\"std::collections::HashMap::values\" = \"pure, deterministic\"",
            ]
        );
        let defaults: Vec<String> = read.defaults.entries().map(ToString::to_string).collect();
        assert_eq!(defaults, ["\"sim\" = \"pure, deterministic\""]);
        for (text, error) in [
            (
                "[warrant_lint]\nclaims = 1\n",
                "`warrant_lint.claims` must be a table of \"path\" = \"claims\"",
            ),
            (
                "[warrant_lint.claims]\n\"a::f\" = 1\n",
                "`[warrant_lint.claims]` entry `\"a::f\"` must be a string of claims; found an \
                 integer",
            ),
            (
                "[warrant_lint.claims]\n\"a::f\" = \"assert(idempotent)\"\n",
                "`[warrant_lint.claims]` has an invalid entry `\"a::f\" = \"assert(idempotent)\"`: \
                 invalid claims: every table entry is asserted already, since nothing checks it; \
                 write `idempotent`, not `assert(idempotent)`",
            ),
            (
                "[warrant_lint.default]\n\"sim::*\" = \"pure\"\n",
                "`[warrant_lint.default]` has an invalid entry `\"sim::*\" = \"pure\"`: invalid \
                 path: a default covers the module it names and everything in it, so write the \
                 module's path without `::*`, e.g. `\"sim\"`",
            ),
            (
                "[warrant_lint.default]\n\"core::num\" = \"pure\"\n",
                "`[warrant_lint.default]` has an invalid entry `\"core::num\" = \"pure\"`: a \
                 default is checked against the functions it covers when their crate is linted, \
                 and `core` never is; give its functions claims in `[warrant_lint.claims]` \
                 instead",
            ),
        ] {
            assert_eq!(settings(text), Err(error.to_owned()), "{text}");
        }
    }
}
