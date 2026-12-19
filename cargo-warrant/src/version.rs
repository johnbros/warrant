//! Which commit this binary was built from (#84): `cargo warrant
//! --version`, and the note that the lint a workspace pins is at another
//! commit.
//!
//! `build.rs` asks `git` for the commit and embeds it; where it can't (no
//! git checkout of this repository), the commit is unknown, never guessed.

use std::path::Path;

/// The full hash of the commit built from, or `None` if unknown.
fn commit() -> Option<&'static str> {
    Some(env!("WARRANT_COMMIT")).filter(|commit| !commit.is_empty())
}

/// What `--version` prints: `cargo-warrant 0.0.0 (db0d429 2026-12-10)`,
/// with `-dirty` after the commit if the files built from differ from it,
/// or `cargo-warrant 0.0.0 (commit unknown)`.
pub fn version() -> String {
    let package = env!("CARGO_PKG_VERSION");
    match commit() {
        Some(commit) => {
            let dirty = if env!("WARRANT_COMMIT_DIRTY").is_empty() {
                ""
            } else {
                "-dirty"
            };
            format!(
                "cargo-warrant {package} ({}{dirty} {})",
                short(commit),
                env!("WARRANT_COMMIT_DATE")
            )
        }
        None => format!("cargo-warrant {package} (commit unknown)"),
    }
}

/// The first seven digits of a hash.
fn short(commit: &str) -> &str {
    commit.get(..7).unwrap_or(commit)
}

/// The note, if any, that the workspace at `root` has Dylint build
/// Warrant's lint from a git `rev` other than the commit this binary was
/// built from: the facts it reads are the lint's, and their format and
/// meaning change between commits. `dylint_args` are those `cargo dylint`
/// is run with; naming a library there (`--git`, `--path`) or
/// `--no-metadata` makes Dylint ignore the workspace's libraries, so there
/// is nothing to compare. Any file that can't be read is passed over: the
/// note is a courtesy, and `cargo dylint` reports what is wrong with them.
pub(crate) fn rev_note(root: &Path, dylint_args: &[String]) -> Option<String> {
    let commit = commit()?;
    // Dylint reads the libraries from either file (not both).
    let files = ["Cargo.toml", "dylint.toml"]
        .map(|file| (file, std::fs::read_to_string(root.join(file)).ok()));
    note_for(&files, dylint_args, commit)
}

/// [`rev_note`] for the text of each file that may list the libraries
/// (`None` if it can't be read), and the hash built from.
fn note_for(
    files: &[(&str, Option<String>)],
    dylint_args: &[String],
    commit: &str,
) -> Option<String> {
    let (dylint, _) = crate::collect::split(dylint_args);
    let elsewhere = ["--git", "--path", "--no-metadata"];
    if dylint.iter().any(|arg| {
        elsewhere
            .iter()
            .any(|option| arg == option || arg.starts_with(&format!("{option}=")))
    }) {
        return None;
    }
    files.iter().find_map(|(file, text)| {
        let manifest: toml::Table = text.as_deref()?.parse().ok()?;
        lint_revs(&manifest)
            .into_iter()
            .find(|rev| !same_commit(rev, commit))
            .map(|rev| note(file, &rev, commit))
    })
}

/// The note for `rev` in `file`, against `commit`.
fn note(file: &str, rev: &str, commit: &str) -> String {
    format!(
        "note: `{file}` has Dylint build warrant-lint at rev `{rev}`, but this cargo-warrant \
         was built from `{}`; install both from the same rev, since cargo-warrant reads the \
         facts the lint writes",
        short(commit)
    )
}

/// The `rev` of each entry of `[workspace.metadata.dylint] libraries` in
/// `manifest` that builds Warrant's lint from git: its `pattern` (or one of
/// them) is the `warrant-lint` directory, or it has no pattern and its
/// repository is named `warrant`. Entries with a `path`, a `branch` or a
/// `tag` instead have no rev to compare.
fn lint_revs(manifest: &toml::Table) -> Vec<String> {
    let libraries = manifest
        .get("workspace")
        .and_then(|workspace| workspace.get("metadata"))
        .and_then(|metadata| metadata.get("dylint"))
        .and_then(|dylint| dylint.get("libraries"))
        .and_then(toml::Value::as_array);
    let Some(libraries) = libraries else {
        return Vec::new();
    };
    libraries
        .iter()
        .filter_map(|library| {
            let git = library.get("git")?.as_str()?;
            let rev = library.get("rev")?.as_str()?;
            let warrant = match library.get("pattern") {
                Some(toml::Value::String(pattern)) => is_lint_dir(pattern),
                Some(toml::Value::Array(patterns)) => patterns
                    .iter()
                    .filter_map(toml::Value::as_str)
                    .any(is_lint_dir),
                Some(_) => false,
                None => {
                    let url = git.trim_end_matches('/');
                    let name = url.rsplit(['/', ':']).next().unwrap_or(url);
                    name.strip_suffix(".git").unwrap_or(name) == "warrant"
                }
            };
            warrant.then(|| rev.to_owned())
        })
        .collect()
}

/// Whether a library `pattern` names the `warrant-lint` directory.
fn is_lint_dir(pattern: &str) -> bool {
    pattern.trim_end_matches('/').rsplit('/').next() == Some("warrant-lint")
}

/// Whether `rev` names `commit`: it is a prefix of the hash, in either
/// case. A `rev` that is not a hash (a ref name) can't be told apart from
/// here, so it counts as the same.
fn same_commit(rev: &str, commit: &str) -> bool {
    if rev.is_empty() || !rev.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return true;
    }
    commit
        .to_ascii_lowercase()
        .starts_with(&rev.to_ascii_lowercase())
}

#[cfg(test)]
mod tests {
    use super::*;

    const COMMIT: &str = "db0d429d0a4b3c6e1f2a3b4c5d6e7f8091a2b3c4";

    fn revs(text: &str) -> Vec<String> {
        lint_revs(&text.parse().unwrap())
    }

    #[test]
    fn the_version_line() {
        let line = version();
        let package = concat!("cargo-warrant ", env!("CARGO_PKG_VERSION"), " (");
        assert!(line.starts_with(package), "{line}");
        assert!(line.ends_with(')'), "{line}");
    }

    #[test]
    fn the_lint_entries_with_a_rev() {
        // The README's entry, pinned, in either spelling.
        assert_eq!(
            revs(
                r#"
                [workspace.metadata.dylint]
                libraries = [{ git = "https://github.com/johnbros/warrant", rev = "db0d429", pattern = "warrant-lint" }]
                "#
            ),
            ["db0d429"]
        );
        assert_eq!(
            revs(
                r#"
                [[workspace.metadata.dylint.libraries]]
                git = "https://github.com/someone/fork"
                rev = "abc1234"
                pattern = ["examples/general", "warrant-lint/"]
                "#
            ),
            ["abc1234"]
        );
        // No pattern: Dylint builds every library in the repository, which
        // for Warrant's is the lint.
        assert_eq!(
            revs(
                r#"
                [workspace.metadata.dylint]
                libraries = [
                    { git = "git@github.com:johnbros/warrant.git", rev = "1111111" },
                    { git = "https://github.com/trailofbits/dylint", rev = "2222222" },
                    { git = "https://github.com/trailofbits/dylint", rev = "3333333", pattern = "examples/general" },
                ]
                "#
            ),
            ["1111111"]
        );
        // Nothing to compare: a path, a branch, a tag, no libraries.
        assert!(
            revs(
                r#"
                [workspace.metadata.dylint]
                libraries = [
                    { path = "../warrant/warrant-lint" },
                    { git = "https://github.com/johnbros/warrant", branch = "main", pattern = "warrant-lint" },
                    { git = "https://github.com/johnbros/warrant", tag = "v1", pattern = "warrant-lint" },
                ]
                "#
            )
            .is_empty()
        );
        assert!(revs("[workspace]\nmembers = []\n").is_empty());
        assert!(revs("[package]\nname = \"x\"\n").is_empty());
    }

    #[test]
    fn a_rev_names_the_commit_by_a_prefix() {
        assert!(same_commit("db0d429", COMMIT));
        assert!(same_commit("DB0D429D", COMMIT));
        assert!(same_commit(COMMIT, COMMIT));
        assert!(!same_commit("db0d42a", COMMIT));
        assert!(!same_commit("4f8e545", COMMIT));
        // Longer than the hash: not a prefix.
        assert!(!same_commit(&format!("{COMMIT}0"), COMMIT));
        // A ref name can't be compared.
        assert!(same_commit("main", COMMIT));
        assert!(same_commit("", COMMIT));
    }

    #[test]
    fn the_note_for_a_workspace() {
        let pinned = |rev: &str| {
            format!(
                "[workspace]\nmembers = []\n\n[workspace.metadata.dylint]\nlibraries = [{{ git = \
                 \"https://github.com/johnbros/warrant\", rev = \"{rev}\", pattern = \
                 \"warrant-lint\" }}]\n"
            )
        };
        let args = |args: &[&str]| -> Vec<String> { args.iter().map(|a| a.to_string()).collect() };
        let other = Some(pinned("4f8e545"));
        let files = [("Cargo.toml", other.clone()), ("dylint.toml", None)];
        assert_eq!(
            note_for(&files, &[], COMMIT),
            Some(note("Cargo.toml", "4f8e545", COMMIT))
        );
        // `cargo dylint`'s own arguments, not `cargo check`'s, decide.
        assert_eq!(
            note_for(&files, &args(&["--all", "--", "--path", "x"]), COMMIT),
            Some(note("Cargo.toml", "4f8e545", COMMIT))
        );
        // The same commit, or a library named on the command line.
        let same = [
            ("Cargo.toml", Some(pinned("db0d429"))),
            ("dylint.toml", None),
        ];
        assert_eq!(note_for(&same, &[], COMMIT), None);
        for given in [
            &["--path", "../warrant/warrant-lint"][..],
            &["--git=https://github.com/johnbros/warrant"],
            &["--no-metadata", "--all"],
        ] {
            assert_eq!(note_for(&files, &args(given), COMMIT), None, "{given:?}");
        }
        // In `dylint.toml`, which Dylint reads too.
        let files = [
            ("Cargo.toml", Some("[workspace]\n".to_owned())),
            ("dylint.toml", other),
        ];
        assert_eq!(
            note_for(&files, &[], COMMIT),
            Some(note("dylint.toml", "4f8e545", COMMIT))
        );
        // Unreadable or unparsable: no note.
        let files = [
            ("Cargo.toml", Some("[workspace".to_owned())),
            ("dylint.toml", None),
        ];
        assert_eq!(note_for(&files, &[], COMMIT), None);
    }

    #[test]
    fn the_note() {
        assert_eq!(
            note("Cargo.toml", "4f8e545", COMMIT),
            "note: `Cargo.toml` has Dylint build warrant-lint at rev `4f8e545`, but this \
             cargo-warrant was built from `db0d429`; install both from the same rev, since \
             cargo-warrant reads the facts the lint writes"
        );
    }
}
