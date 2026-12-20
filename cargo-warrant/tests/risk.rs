//! Runs `cargo warrant risk` on a temporary git repository whose Cargo
//! workspace is in a subdirectory, `ws/`, with snapshot files and a
//! `dylint.toml` committed at two revisions, and on `fixtures/shop` as
//! committed, whose report must equal `tests/shop_risk.txt`. No network
//! and no build: `git` and `cargo locate-project --offline` are all that
//! run.
//!
//! When the shop's report changes on purpose, the test fails and leaves
//! the new one in `tests/shop_risk.txt`; review it with `git diff` and
//! commit it.

use std::path::{Path, PathBuf};
use std::process::Command;

/// The header of a snapshot file of format `version`.
fn header(version: u32, name: &str, kind: &str) -> String {
    format!(
        "# warrant claims v{version}: crate `{name}` ({kind}). Written by warrant-lint; do not \
         edit.\n"
    )
}

struct Repo {
    root: PathBuf,
}

impl Repo {
    /// A new repository, `<tmp>/<name>`, with an empty workspace in `ws/`.
    fn new(name: &str) -> Repo {
        let root = Path::new(env!("CARGO_TARGET_TMPDIR")).join(name);
        if root.exists() {
            std::fs::remove_dir_all(&root).unwrap();
        }
        std::fs::create_dir_all(&root).unwrap();
        let repo = Repo { root };
        repo.git(&["init", "--quiet"]);
        repo.write("ws/Cargo.toml", "[workspace]\nmembers = []\n");
        repo
    }

    fn write(&self, path: &str, text: &str) {
        let path = self.root.join(path);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
    }

    fn git(&self, args: &[&str]) {
        let mut command = Command::new("git");
        command.current_dir(&self.root).args(args);
        hermetic(&mut command);
        let output = command.output().expect("failed to run `git`");
        assert!(
            output.status.success(),
            "git {args:?} failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    fn commit(&self, message: &str) {
        self.git(&["add", "--all"]);
        self.git(&[
            "-c",
            "user.name=warrant",
            "-c",
            "user.email=warrant@example.invalid",
            "-c",
            "commit.gpgsign=false",
            "commit",
            "--quiet",
            "--message",
            message,
        ]);
    }

    /// `cargo-warrant <args>`, run in `dir` (relative to the repository):
    /// `(stdout, stderr, exit status)`.
    fn warrant(&self, dir: &str, args: &[&str]) -> (String, String, i32) {
        run(&self.root.join(dir), args)
    }
}

/// `cargo-warrant <args>`, run in `dir`: `(stdout, stderr, exit status)`.
fn run(dir: &Path, args: &[&str]) -> (String, String, i32) {
    let mut command = Command::new(env!("CARGO_BIN_EXE_cargo-warrant"));
    command.current_dir(dir).args(args);
    hermetic(&mut command);
    let output = command.output().expect("failed to run cargo-warrant");
    (
        String::from_utf8(output.stdout).unwrap(),
        String::from_utf8(output.stderr).unwrap(),
        output.status.code().expect("an exit status"),
    )
}

/// Keeps a git repository the test runs in from reading the environment's.
fn hermetic(command: &mut Command) {
    for key in [
        "GIT_DIR",
        "GIT_WORK_TREE",
        "GIT_INDEX_FILE",
        "GIT_CEILING_DIRECTORIES",
    ] {
        command.env_remove(key);
    }
    command.env("GIT_CONFIG_NOSYSTEM", "1");
}

const HEADER: &str = "\
trusted, not listed: warrant-lint, and its built-in claims table for the standard library
assumed: the snapshot files are what warrant-lint computes, from a run that passed (`cargo warrant check`)
implicit panics: none charged (`implicit_panics` unset): `pure`, or an effects bound without `may_panic`, rules out explicit panics only
pointer widths: `deterministic` covers machines of the checked target's width (`pointer_widths` unset): an `as` cast whose result depends on the width is not checked
wire: none
";

/// The map of the working tree and of a revision, each read with its own
/// `dylint.toml`; `--dir`; Markdown; run from a subdirectory; exit 0
/// whatever the map lists.
#[test]
fn risk_at_a_revision_and_the_working_tree() {
    let repo = Repo::new("risk_at_a_revision_and_the_working_tree");
    repo.write(
        "ws/dylint.toml",
        "[warrant_lint]\nsnapshot = \"warrant\"\n\n[warrant_lint.claims]\n\
         \"store::legacy::*\" = \"effects(db_read)\"\n",
    );
    repo.write(
        "ws/warrant/store.lib.claims",
        &format!(
            "{}db::set_price = idempotent, effects(db_write)\nlegacy::sku = effects(db_read)  \
             # table\n",
            header(8, "store", "lib")
        ),
    );
    repo.commit("first");

    // The working tree: `set_price` asserted, a warning left, a std entry
    // that overrides the built-in table, `implicit_panics = "charge"`, and
    // the files moved to `claims/`.
    repo.git(&["rm", "--quiet", "-r", "ws/warrant"]);
    repo.write(
        "ws/dylint.toml",
        "[warrant_lint]\nsnapshot = \"claims\"\nimplicit_panics = \"charge\"\n\n\
         [warrant_lint.claims]\n\"store::legacy::*\" = \"effects(db_read)\"\n\
         \"std::collections::HashMap::values\" = \"pure, deterministic\"\n",
    );
    repo.write(
        "ws/claims/store.lib.claims",
        &format!(
            "{}db::set_price = assert(idempotent), effects(db_write)\nlegacy::sku = \
             effects(db_read)  # table\nquote = effects(db_read)  # warn(warrant_unknown_callee)\n",
            header(8, "store", "lib")
        ),
    );

    let at_first = format!(
        "{HEADER}
3 claim items on 2 lines in 1 file: 2 proven, 1 not
  silenced: 0
  silenced by configuration: 0 entries
  asserted, `assert(...)`: 0
  asserted, `table`: 1
  asserted by configuration: 0 entries
  asserted by flux: 0 functions
  conditional: 0
by file:
  store (lib): 3 claim items on 2 lines: 2 proven, 1 not

asserted, `table`: the claims are a dylint.toml entry's, and nothing checks the body against them
  store (lib)
    legacy::sku = effects(db_read)  # table
      effects(db_read): \"store::legacy::*\" = \"effects(db_read)\"
"
    );
    let (out, err, code) = repo.warrant("ws", &["risk", "HEAD"]);
    assert_eq!(
        (out.as_str(), err.as_str(), code),
        (at_first.as_str(), "", 0)
    );
    // As a cargo subcommand, from a subdirectory of the workspace.
    std::fs::create_dir_all(repo.root.join("ws/sub")).unwrap();
    let (out, _, code) = repo.warrant("ws/sub", &["warrant", "risk", "HEAD"]);
    assert_eq!((out.as_str(), code), (at_first.as_str(), 0));

    let working_tree = "\
trusted, not listed: warrant-lint, and its built-in claims table for the standard library, with the implicit panics `implicit_panics` selects
assumed: the snapshot files are what warrant-lint computes, from a run that passed (`cargo warrant check`)
implicit panics charged as `may_panic`: `calls`, `bounds`, `division` (`implicit_panics = \"charge\"`): `pure`, or an effects bound without `may_panic`, rules those out too; not charged: `overflow`
pointer widths: `deterministic` covers machines of the checked target's width (`pointer_widths` unset): an `as` cast whose result depends on the width is not checked
wire: none

4 claim items on 3 lines in 1 file: 1 proven, 3 not
  silenced: 1
  silenced by configuration: 1 entry
  asserted, `assert(...)`: 1
  asserted, `table`: 1
  asserted by configuration: 0 entries
  asserted by flux: 0 functions
  conditional: 0
by file:
  store (lib): 4 claim items on 3 lines: 1 proven, 3 not

silenced: the lint found something against the item, and the build passed
  store (lib)
    quote = effects(db_read)  # warn(warrant_unknown_callee)
      effects(db_read): warn(warrant_unknown_callee)

silenced by configuration: dylint.toml entries that claim more than warrant-lint's built-in table for their key, so the lint passes what it would report
  std
    [warrant_lint.claims] \"std::collections::HashMap::values\" = \"deterministic, pure\"
      overrides the built-in table's \"std::collections::HashMap::values\" = \"pure\"
      beyond the built-in entry: property added: deterministic

asserted, `assert(...)`: nothing checks the body for the property
  store (lib)
    db::set_price = assert(idempotent), effects(db_write)
      idempotent: assert(idempotent)

asserted, `table`: the claims are a dylint.toml entry's, and nothing checks the body against them
  store (lib)
    legacy::sku = effects(db_read)  # table
      effects(db_read): \"store::legacy::*\" = \"effects(db_read)\"
";
    let (out, err, code) = repo.warrant("ws", &["risk"]);
    assert_eq!((out.as_str(), err.as_str(), code), (working_tree, "", 0));
    // The same run twice prints the same.
    assert_eq!(repo.warrant("ws", &["risk"]).0, working_tree);

    // `--dir` overrides the revision's `dylint.toml`: no files there.
    let (out, _, code) = repo.warrant("ws", &["risk", "--dir", "claims", "HEAD"]);
    assert_eq!(code, 0);
    assert!(
        out.contains("\n0 claim items on 0 lines in 0 files: 0 proven, 0 not\n"),
        "{out}"
    );

    // Markdown: the same counts, as a summary line and tables.
    let (out, err, code) = repo.warrant("ws", &["risk", "--format", "markdown", "HEAD"]);
    assert_eq!((err.as_str(), code), ("", 0));
    assert!(
        out.starts_with(
            "**Warrant risk map:** 3 claim items on 2 lines in 1 file: 2 proven, 1 not.\n"
        ),
        "{out}"
    );
    assert!(
        out.contains(
            "### Asserted, `table` (1)\n\nThe claims are a dylint.toml entry's, and nothing \
             checks the body against them.\n\n- `store (lib)`\n  - `legacy::sku = \
             effects(db_read)  # table`\n    - `effects(db_read)`: `\"store::legacy::*\" = \
             \"effects(db_read)\"`\n"
        ),
        "{out}"
    );
}

/// A map that can't be made exits 2, with the error on stderr and nothing
/// on stdout: a bad revision, an unreadable file, an entry the lint
/// rejects, no snapshot directory, a bad argument.
#[test]
fn risk_errors() {
    let repo = Repo::new("risk_errors");
    repo.write("ws/dylint.toml", "[warrant_lint]\nsnapshot = \"warrant\"\n");
    repo.write(
        "ws/warrant/store.lib.claims",
        &format!(
            "{}quote = effects(db_read)  # warn(warrant_unknown_callee)\n",
            header(7, "store", "lib")
        ),
    );
    repo.commit("first");

    let (out, err, code) = repo.warrant("ws", &["risk", "nope"]);
    assert_eq!(
        (out.as_str(), err.as_str(), code),
        (
            "",
            "error: `nope` is not a revision of this repository\n",
            2
        )
    );
    let (out, err, code) = repo.warrant("ws", &["risk", "HEAD"]);
    assert_eq!(
        (out.as_str(), err.as_str(), code),
        (
            "",
            "error: HEAD:warrant/store.lib.claims: line 2: the `warn` mark is v8's, and the \
             header says v7\n",
            2
        )
    );
    let (_, err, code) = repo.warrant("ws", &["risk"]);
    assert_eq!(
        (err.as_str(), code),
        (
            "error: warrant/store.lib.claims: line 2: the `warn` mark is v8's, and the header \
             says v7\n",
            2
        )
    );

    repo.write(
        "ws/warrant/store.lib.claims",
        &format!("{}quote = effects(db_read)\n", header(7, "store", "lib")),
    );
    repo.write(
        "ws/dylint.toml",
        "[warrant_lint]\nsnapshot = \"warrant\"\n\n[warrant_lint.default]\n\"std\" = \"pure\"\n",
    );
    let (out, err, code) = repo.warrant("ws", &["risk"]);
    assert_eq!((out.as_str(), code), ("", 2));
    assert!(
        err.starts_with(
            "error: `dylint.toml` in the working tree: `[warrant_lint.default]` has an invalid \
             entry `\"std\" = \"pure\"`"
        ),
        "{err}"
    );

    repo.write("ws/dylint.toml", "");
    let (_, err, code) = repo.warrant("ws", &["risk"]);
    assert_eq!(
        (err.as_str(), code),
        (
            "error: `dylint.toml` in the working tree: sets no `[warrant_lint] snapshot` \
             directory; pass `--dir`\n",
            2
        )
    );
    // A v7 file with `--dir`: read, with a note that warnings are not seen.
    let (out, _, code) = repo.warrant("ws", &["risk", "--dir", "warrant"]);
    assert_eq!(code, 0);
    assert!(
        out.contains(
            "note: store (lib) is v7, which does not mark findings left at warn level, so such \
             a finding is not seen and its item counts as proven\n"
        ),
        "{out}"
    );

    let (out, err, code) = repo.warrant("ws", &["risk", "a", "b"]);
    assert_eq!(out, "");
    assert!(err.starts_with("error: unexpected argument `b`\n"), "{err}");
    assert_eq!(code, 2);
}

/// The risk map of `fixtures/shop` as committed, as `docs/DESIGN.md` gives
/// it for M3a (with `mailer::Buzzer`'s line, added since).
#[test]
fn shop_risk() {
    const EXPECTED: &str = "tests/shop_risk.txt";
    let manifest = Path::new(env!("CARGO_MANIFEST_DIR"));
    let shop = manifest.join("../fixtures/shop");
    let (out, err, code) = run(&shop, &["risk"]);
    assert_eq!((err.as_str(), code), ("", 0), "{out}");
    let expected_file = manifest.join(EXPECTED);
    let expected = std::fs::read_to_string(&expected_file).unwrap_or_default();
    if out != expected {
        std::fs::write(&expected_file, &out).expect("writable expected report");
        panic!(
            "the risk map of fixtures/shop differs from {EXPECTED}; the new one is in place: \
             review it with `git diff` and commit it"
        );
    }
}
