//! Embeds the git commit `cargo-warrant` is built from, for `cargo warrant
//! --version` (#84): `WARRANT_COMMIT` (the full hash), `WARRANT_COMMIT_DATE`
//! (its committer date, `YYYY-MM-DD`) and `WARRANT_COMMIT_DIRTY` (`dirty`
//! if the files the binary is built from differ from that commit), each
//! empty when unknown.
//!
//! The commit is asked of `git`. A checkout made by `cargo install --git`
//! (`$CARGO_HOME/git/checkouts/<repo>-<hash>/<short rev>/`) is a git
//! working tree with its own `.git`, at the commit installed, so that is
//! where the answer comes from. Anywhere else (a package extracted from a
//! tarball, a vendored copy, no `git`), the commit is unknown rather than
//! guessed: it is only taken if this package is `cargo-warrant/` in the
//! repository's top level and its files are tracked there, so a directory
//! that happens to sit inside some other repository is not given that
//! repository's commit. Nothing is read from the clock.

use std::path::{Path, PathBuf};
use std::process::Command;

/// The files the binary is built from, relative to the repository's top
/// level: a change to one marks the build `dirty`. Besides this package
/// and `warrant-core`, `src/main.rs` compiles in two of the lint's files.
const SOURCES: &[&str] = &[
    "cargo-warrant",
    "warrant-core",
    "warrant-lint/std.toml",
    "warrant-lint/implicit_panics.toml",
    "Cargo.toml",
    "Cargo.lock",
];

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    let manifest_dir = PathBuf::from(std::env::var_os("CARGO_MANIFEST_DIR").unwrap_or_default());
    let found = Repository::find(&manifest_dir);
    let (commit, date, dirty) = match &found {
        Some(repository) => (
            repository.commit.as_str(),
            repository.date.as_str(),
            if repository.dirty { "dirty" } else { "" },
        ),
        None => ("", "", ""),
    };
    println!("cargo:rustc-env=WARRANT_COMMIT={commit}");
    println!("cargo:rustc-env=WARRANT_COMMIT_DATE={date}");
    println!("cargo:rustc-env=WARRANT_COMMIT_DIRTY={dirty}");
    let Some(repository) = found else {
        return;
    };
    // Rerun on a new commit (`HEAD`, the branch it is on, or `packed-refs`
    // where branches are packed), and on a change to the files that decide
    // `dirty`; not on every build. Only paths that exist are named, since
    // cargo reruns a build script every time for one that does not.
    let sources = SOURCES.iter().map(|source| repository.top.join(source));
    for path in repository.watched.into_iter().chain(sources) {
        if path.exists() {
            println!("cargo:rerun-if-changed={}", path.display());
        }
    }
}

/// What `git` says about the repository this package was checked out in.
struct Repository {
    /// The top level of the working tree.
    top: PathBuf,
    commit: String,
    date: String,
    dirty: bool,
    /// The git files that change when `HEAD` moves.
    watched: Vec<PathBuf>,
}

impl Repository {
    fn find(manifest_dir: &Path) -> Option<Repository> {
        // This package must be `cargo-warrant/` in the top level, and
        // tracked there.
        let prefix = git(manifest_dir, &["rev-parse", "--show-prefix"])?;
        if prefix != "cargo-warrant/" {
            return None;
        }
        git(
            manifest_dir,
            &[
                "ls-files",
                "--error-unmatch",
                "--",
                "Cargo.toml",
                "build.rs",
            ],
        )?;
        let top = manifest_dir.parent()?.to_path_buf();
        let commit = git(&top, &["rev-parse", "--verify", "HEAD^{commit}"])?;
        if commit.len() < 7 || !commit.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return None;
        }
        // The committer's date, in the committer's time zone: a property
        // of the commit.
        let date = git(
            &top,
            &[
                "log",
                "-1",
                "--no-show-signature",
                "--date=short",
                "--format=%cd",
                &commit,
            ],
        )?;
        let mut status = vec![
            "status",
            "--porcelain",
            "--untracked-files=normal",
            "--ignore-submodules",
            "--",
        ];
        status.extend(SOURCES);
        let dirty = !git(&top, &status)?.is_empty();
        let mut watched = Vec::new();
        let mut watch = |name: &str| {
            if let Some(path) = git(&top, &["rev-parse", "--git-path", name]) {
                watched.push(top.join(path));
            }
        };
        watch("HEAD");
        watch("packed-refs");
        // The branch `HEAD` is on, if any (a detached `HEAD` is the commit
        // itself). Before the branch's first commit after its refs were
        // packed, its loose file is missing: watch the nearest directory
        // above it that exists, so the file's creation is seen.
        if let Some(branch) = git(&top, &["symbolic-ref", "--quiet", "HEAD"])
            && let Some(path) = git(&top, &["rev-parse", "--git-path", &branch])
        {
            let path = top.join(path);
            if let Some(existing) = path.ancestors().find(|path| path.exists()) {
                watched.push(existing.to_path_buf());
            }
        }
        Some(Repository {
            top,
            commit,
            date,
            dirty,
            watched,
        })
    }
}

/// What `git <args>` printed in `dir`, trimmed, or `None` if it could not
/// be run or failed. The variables that point `git` at another repository
/// are cleared, so the answer is about the one `dir` is in.
fn git(dir: &Path, args: &[&str]) -> Option<String> {
    let mut command = Command::new("git");
    command.current_dir(dir).args(args);
    for variable in [
        "GIT_DIR",
        "GIT_WORK_TREE",
        "GIT_INDEX_FILE",
        "GIT_COMMON_DIR",
        "GIT_OBJECT_DIRECTORY",
        "GIT_ALTERNATE_OBJECT_DIRECTORIES",
        "GIT_NAMESPACE",
        "GIT_CEILING_DIRECTORIES",
        "GIT_DISCOVERY_ACROSS_FILESYSTEM",
    ] {
        command.env_remove(variable);
    }
    let output = command.output().ok()?;
    if !output.status.success() {
        return None;
    }
    String::from_utf8(output.stdout)
        .ok()
        .map(|text| text.trim().to_owned())
}
