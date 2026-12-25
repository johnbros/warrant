//! Runs `cargo warrant diff` on a temporary git repository whose Cargo
//! workspace is in a subdirectory, `ws/`, with snapshot files committed at
//! several revisions, and checks its output and exit status. No network: the
//! workspace has no members, and `git` and `cargo locate-project --offline`
//! are all that run, with `cargo metadata --offline` and `cargo tree
//! --offline` where a command fails before it would run `cargo dylint`.

use std::path::{Path, PathBuf};
use std::process::Command;

/// The header of a snapshot file of format `version`.
fn header(version: u32, name: &str, kind: &str) -> String {
    format!(
        "# warrant claims v{version}: crate `{name}` ({kind}). Written by warrant-lint; do not \
         edit.\n"
    )
}

const STORE: &str = "\
cart::Cart::add = pure
db::set_price = idempotent, effects(db_write)
orders::Notifier::notify = effects(network)  # trait
pricing::quote = effects(db_read)
";

const SIM: &str = "\
# default `sim` = deterministic, pure
Rule::apply = deterministic, pure  # trait, default `sim`
step = deterministic, pure  # default `sim`
";

/// `STORE` and `SIM` changed: one effect added to a function and one to a
/// trait method, `idempotent` asserted, a line added, a default narrowed.
const STORE_CHANGED: &str = "\
cart::Cart::add = pure
cart::Cart::clear = pure
db::set_price = assert(idempotent), effects(db_write)
orders::Notifier::notify = effects(console, network)  # trait
pricing::quote = effects(db_read, network)
";

const SIM_CHANGED: &str = "\
# default `sim` = pure
Rule::apply = pure  # trait, default `sim`
step = pure  # default `sim`
";

const REPORT: &str = "\
sim (lib)
  voided:
    default `sim` = deterministic, pure -> pure  (2 functions; 1 is a trait method)
      property removed: deterministic
store (lib)
  voided:
    orders::Notifier::notify = effects(network) -> effects(console, network)  # trait
      effect added: console (callers through the trait)
    pricing::quote = effects(db_read) -> effects(db_read, network)
      effect added: network
  warrant weakened:
    db::set_price = idempotent, effects(db_write) -> assert(idempotent), effects(db_write)
      idempotent: checked -> asserted
  coverage:
    added: cart::Cart::clear = pure
";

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

    /// Runs `command` (with its arguments) in `dir`, relative to the
    /// repository: `(stdout, stderr, exit status)`.
    fn run(&self, dir: &str, mut command: Command) -> (String, String, i32) {
        command.current_dir(self.root.join(dir));
        hermetic(&mut command);
        let output = command.output().expect("failed to run cargo-warrant");
        (
            String::from_utf8(output.stdout).unwrap(),
            String::from_utf8(output.stderr).unwrap(),
            output.status.code().expect("an exit status"),
        )
    }

    /// `cargo-warrant <args>`, run in `dir`.
    fn warrant(&self, dir: &str, args: &[&str]) -> (String, String, i32) {
        let mut command = Command::new(env!("CARGO_BIN_EXE_cargo-warrant"));
        command.args(args);
        self.run(dir, command)
    }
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

/// A v5 base against a v6 head reports nothing; a change reports what it
/// voids and exits 1; each revision's own `dylint.toml` says where its files
/// are; the working tree is the default head; errors exit 2.
#[test]
fn diff_between_revisions() {
    let repo = Repo::new("diff_between_revisions");
    repo.write("ws/dylint.toml", "[warrant_lint]\nsnapshot = \"warrant\"\n");
    let v5 = |body: &str| {
        body.replace("  # trait, ", "  # ")
            .replace("  # trait\n", "\n")
    };
    repo.write(
        "ws/warrant/store.lib.claims",
        &(header(5, "store", "lib") + &v5(STORE)),
    );
    repo.write(
        "ws/warrant/sim.lib.claims",
        &(header(5, "sim", "lib") + &v5(SIM)),
    );
    repo.commit("v5");
    repo.write(
        "ws/warrant/store.lib.claims",
        &(header(6, "store", "lib") + STORE),
    );
    repo.write(
        "ws/warrant/sim.lib.claims",
        &(header(6, "sim", "lib") + SIM),
    );
    repo.commit("v6");

    // The bump: nothing changed, run from the workspace or below it.
    let unchanged = ("no claims changed\n".to_owned(), String::new(), 0);
    assert_eq!(repo.warrant("ws", &["diff", "HEAD~1", "HEAD"]), unchanged);
    assert_eq!(
        repo.warrant("ws/warrant", &["warrant", "diff", "HEAD~1"]),
        unchanged
    );

    repo.write(
        "ws/warrant/store.lib.claims",
        &(header(6, "store", "lib") + STORE_CHANGED),
    );
    repo.write(
        "ws/warrant/sim.lib.claims",
        &(header(6, "sim", "lib") + SIM_CHANGED),
    );
    // Uncommitted: the working tree is the head.
    let voided = (REPORT.to_owned(), String::new(), 1);
    assert_eq!(repo.warrant("ws", &["diff", "HEAD"]), voided);
    repo.commit("change claims");
    assert_eq!(repo.warrant("ws", &["diff", "HEAD~1", "HEAD"]), voided);
    // As cargo runs it, `cargo-warrant warrant diff ...`.
    assert_eq!(
        repo.warrant("ws/warrant", &["warrant", "diff", "HEAD~1", "HEAD"]),
        voided
    );
    // Reversed: the default widened back is strengthened, the trait method
    // narrowed is voided for its implementors.
    assert_eq!(
        repo.warrant("ws", &["diff", "HEAD", "HEAD~1"]),
        (
            "\
sim (lib)
  voided:
    default `sim` = pure -> deterministic, pure  (2 functions; 1 is a trait method)
      property added: deterministic (implementors of 1 trait method)
store (lib)
  voided:
    orders::Notifier::notify = effects(console, network) -> effects(network)  # trait
      effect removed: console (implementors of the trait)
  strengthened:
    db::set_price = assert(idempotent), effects(db_write) -> idempotent, effects(db_write)
      idempotent: asserted -> checked
    pricing::quote = effects(db_read, network) -> effects(db_read)
      effect removed: network
  coverage:
    removed: cart::Cart::clear = pure
"
            .to_owned(),
            String::new(),
            1
        )
    );

    // The directory moves: each revision's `dylint.toml` names its own.
    repo.git(&["mv", "ws/warrant", "ws/claims"]);
    repo.write("ws/dylint.toml", "[warrant_lint]\nsnapshot = \"claims\"\n");
    repo.commit("move the snapshot");
    assert_eq!(repo.warrant("ws", &["diff", "HEAD~1", "HEAD"]), unchanged);
    // `--dir` overrides both sides: `warrant/` is gone at head.
    let (report, _, status) = repo.warrant("ws", &["diff", "--dir", "warrant", "HEAD~1", "HEAD"]);
    assert_eq!(status, 1, "a default removed with its file is voided");
    assert!(
        report.contains("    file removed: store.lib.claims\n"),
        "{report}"
    );

    // A new crate's file in the working tree, untracked, and a change.
    repo.write(
        "ws/claims/new.bin.claims",
        &(header(6, "new", "bin") + "main = effects(console)\n"),
    );
    repo.write(
        "ws/claims/store.lib.claims",
        &(header(6, "store", "lib") + &STORE_CHANGED.replace("db_read, network", "db_read")),
    );
    assert_eq!(
        repo.warrant("ws", &["diff", "HEAD"]),
        (
            "\
new (bin)
  coverage:
    file added: new.bin.claims
    added: main = effects(console)
store (lib)
  strengthened:
    pricing::quote = effects(db_read, network) -> effects(db_read)
      effect removed: network
"
            .to_owned(),
            String::new(),
            0
        )
    );

    // Errors: exit 2, nothing on stdout.
    let (out, err, status) = repo.warrant("ws", &["diff", "nope"]);
    assert_eq!(
        (out.as_str(), err.as_str(), status),
        (
            "",
            "error: `nope` is not a revision of this repository\n",
            2
        )
    );
    repo.write(
        "ws/claims/old.lib.claims",
        &(header(4, "old", "lib") + "f = pure\n"),
    );
    let (out, err, status) = repo.warrant("ws", &["diff", "HEAD"]);
    assert_eq!(
        (out.as_str(), err.as_str(), status),
        (
            "",
            "error: claims/old.lib.claims: line 1: the snapshot is format v4, too old to read \
             (v5 to v10 are read); rerun `cargo dylint` with a newer warrant-lint and commit the \
             files\n",
            2
        )
    );
    repo.commit("an old file");
    let (_, err, status) = repo.warrant("ws", &["diff", "HEAD~1", "HEAD"]);
    assert_eq!(status, 2);
    assert!(
        err.starts_with("error: HEAD:claims/old.lib.claims: line 1: "),
        "{err}"
    );
    repo.write("ws/dylint.toml", "[warrant_lint]\n");
    let (_, err, status) = repo.warrant("ws", &["diff", "HEAD"]);
    assert_eq!(
        (err.as_str(), status),
        (
            "error: `dylint.toml` in the working tree: sets no `[warrant_lint] snapshot` \
             directory; pass `--dir`\n",
            2
        )
    );
    let (_, err, status) = repo.warrant("ws", &["diff"]);
    assert_eq!(status, 2);
    assert!(
        err.starts_with("error: `diff` needs a base revision\n"),
        "{err}"
    );
}

/// `cargo warrant diff`, found on `PATH` by cargo as any `cargo-*`
/// subcommand is, gives the same report and status.
#[test]
fn as_a_cargo_subcommand() {
    let repo = Repo::new("as_a_cargo_subcommand");
    repo.write("ws/dylint.toml", "[warrant_lint]\nsnapshot = \"warrant\"\n");
    repo.write(
        "ws/warrant/store.lib.claims",
        &(header(6, "store", "lib") + STORE),
    );
    repo.write(
        "ws/warrant/sim.lib.claims",
        &(header(6, "sim", "lib") + SIM),
    );
    repo.commit("claims");
    repo.write(
        "ws/warrant/store.lib.claims",
        &(header(6, "store", "lib") + STORE_CHANGED),
    );
    repo.write(
        "ws/warrant/sim.lib.claims",
        &(header(6, "sim", "lib") + SIM_CHANGED),
    );
    repo.commit("change claims");

    let bin = Path::new(env!("CARGO_BIN_EXE_cargo-warrant"))
        .parent()
        .unwrap();
    let path = std::env::var_os("PATH").unwrap_or_default();
    let path = std::env::join_paths(
        std::iter::once(bin.to_path_buf()).chain(std::env::split_paths(&path)),
    )
    .unwrap();
    let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    let mut command = Command::new(cargo);
    command
        .env("PATH", path)
        .args(["warrant", "diff", "HEAD~1", "HEAD"]);
    assert_eq!(
        repo.run("ws", command),
        (REPORT.to_owned(), String::new(), 1)
    );
}

/// What can fail without the build fails before `cargo dylint` runs: a
/// base whose snapshot can't be read and a head with no snapshot directory
/// under `--consumers` (#55), and packages that match nothing (#53). Had
/// `cargo dylint` run, its output, or cargo's complaint that it is not
/// installed, would be on stderr.
#[test]
fn fails_before_the_build() {
    let repo = Repo::new("fails_before_the_build");
    repo.write("ws/dylint.toml", "[warrant_lint]\nsnapshot = \"warrant\"\n");
    repo.write(
        "ws/warrant/old.lib.claims",
        &(header(4, "old", "lib") + "f = pure\n"),
    );
    repo.commit("an old file");
    repo.write(
        "ws/warrant/old.lib.claims",
        &(header(6, "old", "lib") + "f = pure\n"),
    );
    assert_eq!(
        repo.warrant("ws", &["diff", "--consumers", "HEAD"]),
        (
            String::new(),
            "error: HEAD:warrant/old.lib.claims: line 1: the snapshot is format v4, too old to \
             read (v5 to v10 are read); rerun `cargo dylint` with a newer warrant-lint and commit \
             the files\n"
                .to_owned(),
            2
        )
    );

    repo.commit("a new file");
    repo.write("ws/dylint.toml", "[warrant_lint]\n");
    assert_eq!(
        repo.warrant("ws", &["diff", "--consumers", "HEAD"]),
        (
            String::new(),
            "error: `dylint.toml` in the working tree: sets no `[warrant_lint] snapshot` \
             directory; pass `--dir`\n"
                .to_owned(),
            2
        )
    );

    repo.write("ws/dylint.toml", "[warrant_lint]\nsnapshot = \"warrant\"\n");
    let nothing = (
        String::new(),
        "error: could not resolve the packages the arguments select: package ID specification \
         `nosuch` did not match any packages\n"
            .to_owned(),
        2,
    );
    for command in [
        &["check"][..],
        &["facts"][..],
        &["diff", "--consumers", "HEAD"][..],
    ] {
        let args: Vec<&str> = command
            .iter()
            .chain(&["--", "--all", "--", "--offline", "-p", "nosuch"])
            .copied()
            .collect();
        assert_eq!(repo.warrant("ws", &args), nothing, "{command:?}");
    }

    // `wire --base` reads its base as `diff` does (#123).
    for (rev, error) in [
        ("nosuch", "`nosuch` is not a revision of this repository"),
        (
            "HEAD~1",
            "`dylint.toml` at `HEAD~1`: sets no `[warrant_lint] snapshot` directory, so it has \
             no wire files to compare with",
        ),
        ("HEAD", "`HEAD:claims/codec.lib.wire`: line 1: "),
    ] {
        if rev == "HEAD~1" {
            repo.write("ws/dylint.toml", "[warrant_lint]\n");
            repo.commit("no snapshot");
            repo.write("ws/dylint.toml", "[warrant_lint]\nsnapshot = \"claims\"\n");
            repo.write("ws/claims/codec.lib.wire", "<<<<<<< HEAD\n");
            repo.commit("a wire file that does not read");
            repo.write("ws/dylint.toml", "[warrant_lint]\nsnapshot = \"warrant\"\n");
        }
        let (out, stderr, code) = repo.warrant("ws", &["wire", "--base", rev]);
        assert_eq!((out.as_str(), code), ("", 2), "{rev}");
        assert!(
            stderr.starts_with(&format!("error: {error}")),
            "{rev}: {stderr}"
        );
    }
}

/// `[warrant_lint] implicit_panics` (#57, #70) is read from each side's
/// `dylint.toml`: turned off (set to `"ignore"`, removed, or the file gone
/// with `--dir`) it voids the lines without `may_panic`, reported once,
/// before the files; turned on it is strengthened; `"ignore"` and unset are
/// the same, and so are `"charge"` and its list; a kind dropped from a list
/// is voided, naming it; a bad value is an error.
#[test]
fn implicit_panics_setting() {
    let repo = Repo::new("implicit_panics_setting");
    let charge = "[warrant_lint]\nsnapshot = \"warrant\"\nimplicit_panics = \"charge\"\n";
    let ignore = "[warrant_lint]\nsnapshot = \"warrant\"\nimplicit_panics = \"ignore\"\n";
    let unset = "[warrant_lint]\nsnapshot = \"warrant\"\n";
    repo.write("ws/dylint.toml", charge);
    repo.write(
        "ws/warrant/store.lib.claims",
        &(header(7, "store", "lib") + STORE),
    );
    repo.write(
        "ws/warrant/sim.lib.claims",
        &(header(7, "sim", "lib") + SIM),
    );
    repo.commit("charged");

    let voided = |old: &str, new: &str| {
        (
            format!(
                "\
dylint.toml
  voided:
    [warrant_lint] implicit_panics = {old} -> {new}  (6 functions)
      implicit panics no longer charged: `calls`, `bounds`, `division`; a line without \
`may_panic` no longer rules out the panics of std functions that overflow, divide by zero or \
index out of range; indexing an array or slice out of bounds; or integer division or remainder \
by zero and `MIN / -1`
      lines without `may_panic`: sim (lib) 2, store (lib) 4
"
            ),
            String::new(),
            1,
        )
    };
    repo.write("ws/dylint.toml", unset);
    assert_eq!(
        repo.warrant("ws", &["diff", "HEAD"]),
        voided("\"charge\"", "unset (\"ignore\")")
    );
    repo.write("ws/dylint.toml", ignore);
    assert_eq!(
        repo.warrant("ws", &["diff", "HEAD"]),
        voided("\"charge\"", "\"ignore\"")
    );
    std::fs::remove_file(repo.root.join("ws/dylint.toml")).unwrap();
    assert_eq!(
        repo.warrant("ws", &["diff", "--dir", "warrant", "HEAD"]),
        voided("\"charge\"", "unset (\"ignore\")")
    );
    repo.write("ws/dylint.toml", unset);
    repo.commit("not charged");
    assert_eq!(
        repo.warrant("ws", &["diff", "HEAD~1", "HEAD"]),
        voided("\"charge\"", "unset (\"ignore\")")
    );

    // Turned back on, with a line changed: strengthened, before the file.
    repo.write("ws/dylint.toml", charge);
    repo.write(
        "ws/warrant/store.lib.claims",
        &(header(7, "store", "lib") + &STORE.replace("effects(db_read)", "pure")),
    );
    assert_eq!(
        repo.warrant("ws", &["diff", "HEAD"]),
        (
            "\
dylint.toml
  strengthened:
    [warrant_lint] implicit_panics = unset (\"ignore\") -> \"charge\"  (6 functions)
      implicit panics now charged: `calls`, `bounds`, `division`; a line without `may_panic` \
now rules out the panics of std functions that overflow, divide by zero or index out of range; \
indexing an array or slice out of bounds; or integer division or remainder by zero and \
`MIN / -1`
      lines without `may_panic`: sim (lib) 2, store (lib) 4
store (lib)
  strengthened:
    pricing::quote = effects(db_read) -> pure
      effect removed: db_read
      property added: idempotent
      property added: pure
"
            .to_owned(),
            String::new(),
            0
        )
    );

    // What is charged is unchanged: `"ignore"` against unset, `"charge"`
    // against `"charge"` and against its list.
    repo.write(
        "ws/warrant/store.lib.claims",
        &(header(7, "store", "lib") + STORE),
    );
    repo.write("ws/dylint.toml", ignore);
    let unchanged = ("no claims changed\n".to_owned(), String::new(), 0);
    assert_eq!(repo.warrant("ws", &["diff", "HEAD"]), unchanged);
    repo.write("ws/dylint.toml", charge);
    assert_eq!(repo.warrant("ws", &["diff", "HEAD~1"]), unchanged);
    let listed = |kinds: &str| {
        format!("[warrant_lint]\nsnapshot = \"warrant\"\nimplicit_panics = [{kinds}]\n")
    };
    repo.write(
        "ws/dylint.toml",
        &listed("\"calls\", \"bounds\", \"division\""),
    );
    assert_eq!(repo.warrant("ws", &["diff", "HEAD~1"]), unchanged);

    // A kind dropped from the list: voided, naming it.
    repo.write("ws/dylint.toml", &listed("\"calls\", \"division\""));
    assert_eq!(
        repo.warrant("ws", &["diff", "HEAD~1"]),
        (
            "\
dylint.toml
  voided:
    [warrant_lint] implicit_panics = \"charge\" -> [\"calls\", \"division\"]  (6 functions)
      implicit panics no longer charged: `bounds`; a line without `may_panic` no longer rules \
out indexing an array or slice out of bounds
      lines without `may_panic`: sim (lib) 2, store (lib) 4
"
            .to_owned(),
            String::new(),
            1
        )
    );

    // A value the lint rejects, on either side, and under `--consumers`
    // before the build.
    repo.write(
        "ws/dylint.toml",
        "[warrant_lint]\nsnapshot = \"warrant\"\nimplicit_panics = true\n",
    );
    let bad = |place: &str| {
        (
            String::new(),
            format!(
                "error: `dylint.toml` {place}: `warrant_lint.implicit_panics` must be \
                 `\"charge\"`, `\"ignore\"` (the default) or a list of the kinds to charge, \
                 from `\"calls\"`, `\"bounds\"`, `\"division\"` and `\"overflow\"`; found a \
                 boolean\n"
            ),
            2,
        )
    };
    assert_eq!(
        repo.warrant("ws", &["diff", "HEAD"]),
        bad("in the working tree")
    );
    assert_eq!(
        repo.warrant("ws", &["diff", "--consumers", "HEAD"]),
        bad("in the working tree")
    );
    repo.commit("bad");
    assert_eq!(
        repo.warrant("ws", &["diff", "HEAD", "HEAD~1"]),
        bad("at `HEAD`")
    );
}

/// `[warrant_lint] pointer_widths` (#72), read from each side's
/// `dylint.toml`: a width dropped voids the lines that check
/// `deterministic`, a width added strengthens them, and a value the lint
/// rejects is an error.
#[test]
fn pointer_widths_setting() {
    let repo = Repo::new("pointer_widths_setting");
    let listed = |widths: &str| {
        format!("[warrant_lint]\nsnapshot = \"warrant\"\npointer_widths = {widths}\n")
    };
    let unset = "[warrant_lint]\nsnapshot = \"warrant\"\n";
    repo.write("ws/dylint.toml", &listed("[32, 64]"));
    repo.write(
        "ws/warrant/store.lib.claims",
        &(header(7, "store", "lib") + STORE),
    );
    repo.write(
        "ws/warrant/sim.lib.claims",
        &(header(7, "sim", "lib") + SIM),
    );
    repo.commit("32 and 64");

    repo.write("ws/dylint.toml", unset);
    assert_eq!(
        repo.warrant("ws", &["diff", "HEAD"]),
        (
            "\
dylint.toml
  voided:
    [warrant_lint] pointer_widths = [32, 64] -> unset (the checked target's width)  (2 \
functions)
      pointer widths no longer covered: 32- and 64-bit; a line that claims `deterministic` now \
covers machines of the checked target's width only, and no `as` cast is checked for a result \
that differs by width
      lines that claim `deterministic`: sim (lib) 2
"
            .to_owned(),
            String::new(),
            1
        )
    );
    repo.write("ws/dylint.toml", &listed("[64, 32, 16]"));
    assert_eq!(
        repo.warrant("ws", &["diff", "HEAD"]),
        (
            "\
dylint.toml
  strengthened:
    [warrant_lint] pointer_widths = [32, 64] -> [64, 32, 16]  (2 functions)
      pointer widths now covered: 16-bit; a line that claims `deterministic` now rules out an \
`as` cast whose result differs between 16-, 32- and 64-bit targets
      lines that claim `deterministic`: sim (lib) 2
"
            .to_owned(),
            String::new(),
            0
        )
    );
    repo.write("ws/dylint.toml", &listed("[64, 32]"));
    assert_eq!(
        repo.warrant("ws", &["diff", "HEAD"]),
        ("no claims changed\n".to_owned(), String::new(), 0)
    );

    repo.write("ws/dylint.toml", &listed("[32, 48]"));
    assert_eq!(
        repo.warrant("ws", &["diff", "HEAD"]),
        (
            String::new(),
            "error: `dylint.toml` in the working tree: `warrant_lint.pointer_widths` lists `48`, \
             which is not a pointer width: 16, 32 or 64; found `[32, 48]`\n"
                .to_owned(),
            2
        )
    );
}

/// #71, from the seeded-bug trial (#68). P1: following the diagnostic's
/// help, `dylint.toml` asserts std's `HashMap::values` `deterministic`,
/// which the built-in table withholds on purpose, and `HashMap::new`,
/// which it leaves unknown. No line changes, but the first overrides the
/// built-in entry to claim more, so it is voided (exit 1), and the second
/// is weakened. Case 26: `assert(deterministic)` on a function a default
/// covers is weakened, which exits 0, and 1 with `--fail-on weakened`.
#[test]
fn dylint_toml_entries_and_fail_on() {
    let repo = Repo::new("dylint_toml_entries_and_fail_on");
    let config = "\
[warrant_lint]
snapshot = \"warrant\"

[warrant_lint.default]
\"engine\" = \"pure, deterministic\"
";
    let engine = "\
# default `engine` = deterministic, pure
pick = deterministic, pure  # default `engine`
step = deterministic, pure  # default `engine`
";
    repo.write("ws/dylint.toml", config);
    repo.write(
        "ws/warrant/engine.lib.claims",
        &(header(7, "engine", "lib") + engine),
    );
    repo.commit("base");

    // P1.
    repo.write(
        "ws/dylint.toml",
        &format!(
            "{config}
[warrant_lint.claims]
\"std::collections::HashMap::values\" = \"deterministic, pure\"
\"std::collections::HashMap::new\" = \"pure, deterministic\"
"
        ),
    );
    let p1 = "\
dylint.toml
  voided:
    added: [warrant_lint.claims] \"std::collections::HashMap::values\" = \"deterministic, pure\"
      overrides the built-in table's \"std::collections::HashMap::values\" = \"pure\"
      beyond the built-in entry: property added: deterministic
  warrant weakened:
    added: [warrant_lint.claims] \"std::collections::HashMap::new\" = \"deterministic, pure\"
";
    for args in [
        &["diff", "HEAD"][..],
        &["diff", "--fail-on", "weakened", "HEAD"][..],
        &["diff", "--fail-on=voided", "HEAD"][..],
    ] {
        assert_eq!(
            repo.warrant("ws", args),
            (p1.to_owned(), String::new(), 1),
            "{args:?}"
        );
    }
    // Committed, and compared between revisions; backwards, both entries
    // are removed, which is strengthened.
    repo.commit("P1");
    assert_eq!(
        repo.warrant("ws", &["diff", "HEAD~1", "HEAD"]),
        (p1.to_owned(), String::new(), 1)
    );
    assert_eq!(
        repo.warrant("ws", &["diff", "--fail-on", "weakened", "HEAD", "HEAD~1"]),
        (
            "\
dylint.toml
  strengthened:
    removed: [warrant_lint.claims] \"std::collections::HashMap::new\" = \"deterministic, pure\"
    removed: [warrant_lint.claims] \"std::collections::HashMap::values\" = \"deterministic, pure\"
"
            .to_owned(),
            String::new(),
            0
        )
    );

    // Case 26, against the base.
    repo.write("ws/dylint.toml", config);
    repo.write(
        "ws/warrant/engine.lib.claims",
        &(header(7, "engine", "lib")
            + &engine.replace(
                "step = deterministic, pure  # default `engine`",
                "step = assert(deterministic), pure",
            )),
    );
    let case26 = "\
engine (lib)
  warrant weakened:
    step = deterministic, pure -> pure, assert(deterministic)  # default `engine` -> (none)
      deterministic: checked -> asserted
      became an exception to default `engine`
";
    assert_eq!(
        repo.warrant("ws", &["diff", "HEAD~1"]),
        (case26.to_owned(), String::new(), 0)
    );
    assert_eq!(
        repo.warrant("ws", &["diff", "--fail-on", "weakened", "HEAD~1"]),
        (case26.to_owned(), String::new(), 1)
    );
    assert_eq!(
        repo.warrant("ws", &["diff", "--fail-on=voided", "HEAD~1"]),
        (case26.to_owned(), String::new(), 0)
    );

    // A value `--fail-on` does not take, and an entry the lint rejects.
    let (out, err, status) = repo.warrant("ws", &["diff", "--fail-on", "coverage", "HEAD~1"]);
    assert_eq!((out.as_str(), status), ("", 2));
    assert!(
        err.starts_with(
            "error: `--fail-on` must be `voided` (the default) or `weakened`; found `coverage`\n"
        ),
        "{err}"
    );
    repo.write(
        "ws/dylint.toml",
        &format!("{config}\n[warrant_lint.claims]\n\"std::fs::*\" = \"assert(idempotent)\"\n"),
    );
    assert_eq!(
        repo.warrant("ws", &["diff", "HEAD"]),
        (
            String::new(),
            "error: `dylint.toml` in the working tree: `[warrant_lint.claims]` has an invalid \
             entry `\"std::fs::*\" = \"assert(idempotent)\"`: invalid claims: every table entry \
             is asserted already, since nothing checks it; write `idempotent`, not \
             `assert(idempotent)`\n"
                .to_owned(),
            2
        )
    );
}

/// The `warn` mark (snapshot v8, #61): across the bump a v7 line takes its
/// `warn` marks from the v8 side, so the bump reports nothing, with a note
/// (exit 0); once both sides are v8, a finding newly left at warn level
/// voids its line (exit 1), and one gone is strengthened (exit 0).
#[test]
fn warn_marks_across_the_bump() {
    let repo = Repo::new("warn_marks_across_the_bump");
    repo.write("ws/dylint.toml", "[warrant_lint]\nsnapshot = \"warrant\"\n");
    let app = "\
quote_with_tax = effects(db_read)  # warn(warrant_unknown_callee)
sku_for = effects(db_read)
";
    repo.write(
        "ws/warrant/app.bin.claims",
        &(header(7, "app", "bin") + &app.replace("  # warn(warrant_unknown_callee)", "")),
    );
    repo.commit("v7");
    repo.write(
        "ws/warrant/app.bin.claims",
        &(header(8, "app", "bin") + app),
    );
    repo.commit("v8");

    let note = |side: &str, other: &str| {
        format!(
            "note: the {side} is v7, which does not mark findings left at warn level, so its \
             lines take their `warn` marks from the {other}'s; a warning first left in this \
             change is not reported\n"
        )
    };
    assert_eq!(
        repo.warrant("ws", &["diff", "HEAD~1", "HEAD"]),
        (
            note("base", "head") + "no claims changed\n",
            String::new(),
            0
        )
    );
    assert_eq!(
        repo.warrant("ws", &["diff", "HEAD", "HEAD~1"]),
        (
            note("head", "base") + "no claims changed\n",
            String::new(),
            0
        )
    );

    // Both v8: `sku_for` gains an unknown callee, left at warn level.
    let warned = app.replace(
        "sku_for = effects(db_read)\n",
        "sku_for = effects(db_read)  # warn(warrant_unknown_callee)\n",
    );
    repo.write(
        "ws/warrant/app.bin.claims",
        &(header(8, "app", "bin") + &warned),
    );
    assert_eq!(
        repo.warrant("ws", &["diff", "HEAD"]),
        (
            "\
app (bin)
  voided:
    sku_for = effects(db_read)  # (none) -> warn(warrant_unknown_callee)
      lint silenced: warrant_unknown_callee (warn)
"
            .to_owned(),
            String::new(),
            1
        )
    );
    // `quote_with_tax`'s callee gets a claim: the warning is gone.
    let fixed = app.replace("  # warn(warrant_unknown_callee)", "");
    repo.write(
        "ws/warrant/app.bin.claims",
        &(header(8, "app", "bin") + &fixed),
    );
    assert_eq!(
        repo.warrant("ws", &["diff", "HEAD"]),
        (
            "\
app (bin)
  strengthened:
    quote_with_tax = effects(db_read)  # warn(warrant_unknown_callee) -> (none)
      lint no longer silenced: warrant_unknown_callee
"
            .to_owned(),
            String::new(),
            0
        )
    );
    // A v7 file can't have the mark.
    repo.write(
        "ws/warrant/app.bin.claims",
        &(header(7, "app", "bin") + app),
    );
    let (out, err, status) = repo.warrant("ws", &["diff", "HEAD"]);
    assert_eq!(
        (out.as_str(), err.as_str(), status),
        (
            "",
            "error: warrant/app.bin.claims: line 2: the `warn` mark is v8's, and the header \
             says v7\n",
            2
        )
    );
}

/// A line's claims moving from its own `#[warrant]` to a claims-table
/// entry are warrant weakened (M3a, #61): exit 0, and 1 with `--fail-on
/// weakened`; the reverse is strengthened.
#[test]
fn a_move_to_the_claims_table() {
    let repo = Repo::new("a_move_to_the_claims_table");
    repo.write(
        "ws/dylint.toml",
        "[warrant_lint]\nsnapshot = \"warrant\"\n\n[warrant_lint.claims]\n\
         \"store::legacy::sku\" = \"effects(db_read)\"\n",
    );
    repo.write(
        "ws/warrant/store.lib.claims",
        &(header(8, "store", "lib") + "legacy::sku = effects(db_read)\n"),
    );
    repo.commit("own");
    repo.write(
        "ws/warrant/store.lib.claims",
        &(header(8, "store", "lib") + "legacy::sku = effects(db_read)  # table\n"),
    );
    repo.commit("table");

    let weakened = "\
store (lib)
  warrant weakened:
    legacy::sku = effects(db_read)  # (none) -> table
      claims now from a claims-table entry: every item checked -> asserted
";
    assert_eq!(
        repo.warrant("ws", &["diff", "HEAD~1", "HEAD"]),
        (weakened.to_owned(), String::new(), 0)
    );
    assert_eq!(
        repo.warrant("ws", &["diff", "--fail-on", "weakened", "HEAD~1", "HEAD"]),
        (weakened.to_owned(), String::new(), 1)
    );
    assert_eq!(
        repo.warrant("ws", &["diff", "--fail-on", "weakened", "HEAD", "HEAD~1"]),
        (
            "\
store (lib)
  strengthened:
    legacy::sku = effects(db_read)  # table -> (none)
      claims no longer from a claims-table entry: every item asserted -> checked
"
            .to_owned(),
            String::new(),
            0
        )
    );
}

/// `--format markdown` (#77): the same report as Markdown, for a pull
/// request comment, byte for byte: the summary line first, then the
/// sections by class, `dylint.toml`'s entries grouped before the crate
/// files', generic paths in code spans, and the kept counts. The exit
/// status follows `--fail-on` as the text's does, and an error is still
/// text, on stderr.
#[test]
fn markdown_format() {
    let repo = Repo::new("markdown_format");
    let config = "[warrant_lint]\nsnapshot = \"warrant\"\n";
    repo.write("ws/dylint.toml", config);
    let generic = "<Vec<T> as store::Sink<'_>>::put_all = effects(db_write)\n";
    repo.write(
        "ws/warrant/store.lib.claims",
        &(header(8, "store", "lib") + generic + STORE),
    );
    repo.write(
        "ws/warrant/sim.lib.claims",
        &(header(8, "sim", "lib") + SIM),
    );
    repo.commit("base");

    repo.write(
        "ws/dylint.toml",
        &format!(
            "{config}\n[warrant_lint.claims]\n\
             \"std::collections::HashMap::values\" = \"deterministic, pure\"\n"
        ),
    );
    repo.write(
        "ws/warrant/store.lib.claims",
        &(header(8, "store", "lib")
            + &generic.replace("effects(db_write)", "effects(db_write, fs)")
            + STORE_CHANGED),
    );
    let markdown = "\
❌ **Warrant: 4 claims voided.** 1 warrant weakened, 1 function newly claimed, 3 functions kept \
their claims.

### Voided (4)

**`dylint.toml`**

- added: `[warrant_lint.claims] \"std::collections::HashMap::values\" = \"deterministic, pure\"`
  - overrides the built-in table's \"std:\\:collections:\\:HashMap:\\:values\" = \"pure\"
  - beyond the built-in entry: property added: deterministic

**`store (lib)`**

- `<Vec<T> as store::Sink<'_>>::put_all` = `effects(db_write)` → `effects(db_write, fs)`
  - effect added: fs
- `orders::Notifier::notify` = `effects(network)` → `effects(console, network)`, marked `trait`
  - effect added: console (callers through the trait)
- `pricing::quote` = `effects(db_read)` → `effects(db_read, network)`
  - effect added: network

### Warrant weakened (1)

**`store (lib)`**

- `db::set_price` = `idempotent, effects(db_write)` → `assert(idempotent), effects(db_write)`
  - idempotent: checked -> asserted

### Coverage (1)

**`store (lib)`**

- added: `cart::Cart::clear` = `pure`

### Kept (3)

Functions whose claims did not change, by crate: `sim (lib)` 2, `store (lib)` 1.
";
    for args in [
        &["diff", "--format", "markdown", "HEAD"][..],
        &["diff", "HEAD", "--format=markdown", "--fail-on", "weakened"][..],
    ] {
        assert_eq!(
            repo.warrant("ws", args),
            (markdown.to_owned(), String::new(), 1),
            "{args:?}"
        );
    }
    // `text` is the default.
    let (text, _, status) = repo.warrant("ws", &["diff", "--format", "text", "HEAD"]);
    assert_eq!(
        repo.warrant("ws", &["diff", "HEAD"]),
        (text, String::new(), status)
    );

    // Only the weakened warrant left: it passes by default, and fails
    // under `--fail-on weakened`, as the summary says.
    repo.write("ws/dylint.toml", config);
    repo.write(
        "ws/warrant/store.lib.claims",
        &(header(8, "store", "lib")
            + generic
            + &STORE.replace(
                "db::set_price = idempotent,",
                "db::set_price = assert(idempotent),",
            )),
    );
    let weakened = |verdict: &str| {
        format!(
            "\
{verdict} 6 functions kept their claims.

### Warrant weakened (1)

**`store (lib)`**

- `db::set_price` = `idempotent, effects(db_write)` → `assert(idempotent), effects(db_write)`
  - idempotent: checked -> asserted

### Kept (6)

Functions whose claims did not change, by crate: `sim (lib)` 2, `store (lib)` 4.
"
        )
    };
    assert_eq!(
        repo.warrant("ws", &["diff", "--format", "markdown", "HEAD"]),
        (
            weakened("⚠️ **Warrant: no claims voided.** 1 warrant weakened,"),
            String::new(),
            0
        )
    );
    assert_eq!(
        repo.warrant(
            "ws",
            &[
                "diff",
                "--format",
                "markdown",
                "--fail-on",
                "weakened",
                "HEAD"
            ]
        ),
        (
            weakened(
                "❌ **Warrant: no claims voided, but 1 warrant weakened, which fails \
                 `--fail-on weakened`.**"
            ),
            String::new(),
            1
        )
    );

    // Errors are text, on stderr.
    assert_eq!(
        repo.warrant("ws", &["diff", "--format", "markdown", "nope"]),
        (
            String::new(),
            "error: `nope` is not a revision of this repository\n".to_owned(),
            2
        )
    );
    let (out, err, status) = repo.warrant("ws", &["diff", "--format", "html", "HEAD"]);
    assert_eq!((out.as_str(), status), ("", 2));
    assert!(
        err.starts_with(
            "error: `--format` must be `text` (the default) or `markdown`; found `html`\n"
        ),
        "{err}"
    );
}

/// The header of a proofs file for `fx (lib)` with `settings` (M3c).
fn proofs_header(settings: &str) -> String {
    format!(
        "# warrant proofs v2: crate `fx` (lib). Written by cargo warrant prove; do not edit.\n\
         # verifier: flux 0123456789abcdef0123456789abcdef01234567\n\
         # settings: {settings}\n\
         # pointer widths: 64\n"
    )
}

/// Proofs by flux at revisions (M3c): a proof appearing weakens the
/// warrant, one with `requires` voids it, and a proofs file whose header
/// has weaker settings voids every line with a proof; `risk` names flux in
/// the trusted base and counts the items it proves.
#[test]
fn proofs_at_revisions() {
    let repo = Repo::new("proofs_at_revisions");
    repo.write(
        "ws/dylint.toml",
        "[warrant_lint]\nsnapshot = \"warrant\"\nverifier = \"flux\"\n",
    );
    repo.write(
        "ws/warrant/fx.lib.claims",
        &(header(10, "fx", "lib") + "area = pure\nlerp = pure\nsquare = pure\n"),
    );
    repo.commit("unproven");
    repo.write(
        "ws/warrant/fx.lib.claims",
        &(header(10, "fx", "lib")
            + "area = pure  # by(flux[overflow], requires)\nlerp = pure  # by(flux[may_panic])\n\
               square = pure  # by(flux[may_panic], requires)\n"),
    );
    // Overflow is charged from here on, so `area` never ruled one out.
    repo.write(
        "ws/dylint.toml",
        "[warrant_lint]\nsnapshot = \"warrant\"\nverifier = \"flux\"\n\
         implicit_panics = [\"overflow\"]\n",
    );
    let entries = "area = verified, requires  # fp 0123456789abcdef\n\
                   lerp = verified  # fp 1f2e3d4c5b6a7980\n\
                   square = verified, requires  # fp 6561cdd6d92b0638\n";
    repo.write(
        "ws/warrant/fx.lib.proofs",
        &(proofs_header("check-overflow=strict") + entries),
    );
    repo.commit("proven");
    repo.write(
        "ws/warrant/fx.lib.proofs",
        &(proofs_header("check-overflow=lazy") + entries),
    );
    repo.commit("lazier");

    assert_eq!(
        repo.warrant("ws", &["diff", "HEAD~2", "HEAD~1"]),
        (
            "\
dylint.toml
  strengthened:
    [warrant_lint] implicit_panics = unset (\"ignore\") -> [\"overflow\"]  (3 functions)
      implicit panics now charged: `overflow`; a line without `may_panic` now rules out integer overflow in `+`, `-`, `*` and negation, and shifts too far
      lines without `may_panic`: fx (lib) 3
fx (lib)
  voided:
    square = pure  # (none) -> by(flux[may_panic], requires)
      panics discharged by flux, under its `requires`: callers without a proof of their own are charged `may_panic` for calling it
  warrant weakened:
    lerp = pure  # (none) -> by(flux[may_panic])
      panics discharged by flux: may_panic: checked -> proven by flux
  coverage:
    area = pure  # (none) -> by(flux[overflow], requires)
      panics discharged by flux, under its `requires`, of kinds not charged here at base, so never ruled out: `overflow`; callers without a proof of their own are charged `may_panic` for calling it where `implicit_panics` selects `overflow` for their module
"
            .to_owned(),
            String::new(),
            1
        )
    );
    assert_eq!(
        repo.warrant("ws", &["diff", "HEAD~1", "HEAD~2"]),
        (
            "\
dylint.toml
  voided:
    [warrant_lint] implicit_panics = [\"overflow\"] -> unset (\"ignore\")  (3 functions)
      implicit panics no longer charged: `overflow`; a line without `may_panic` no longer rules out integer overflow in `+`, `-`, `*` and negation, and shifts too far
      lines without `may_panic`: fx (lib) 3
fx (lib)
  strengthened:
    area = pure  # by(flux[overflow], requires) -> (none)
      panics no longer discharged by flux, under its `requires`: may_panic: conditional -> checked, and callers are no longer charged for calling it
    lerp = pure  # by(flux[may_panic]) -> (none)
      panics no longer discharged by flux: may_panic: proven by flux -> checked
    square = pure  # by(flux[may_panic], requires) -> (none)
      panics no longer discharged by flux, under its `requires`: may_panic: conditional -> checked, and callers are no longer charged for calling it
"
            .to_owned(),
            String::new(),
            1
        )
    );
    assert_eq!(
        repo.warrant("ws", &["diff", "HEAD~1", "HEAD"]),
        (
            "\
fx (lib)
  voided:
    area = pure  # by(flux[overflow], requires)
      flux's settings weakened: setting check-overflow=strict -> check-overflow=lazy
    lerp = pure  # by(flux[may_panic])
      flux's settings weakened: setting check-overflow=strict -> check-overflow=lazy
    square = pure  # by(flux[may_panic], requires)
      flux's settings weakened: setting check-overflow=strict -> check-overflow=lazy
"
            .to_owned(),
            String::new(),
            1
        )
    );
    let (map, err, code) = repo.warrant("ws", &["risk", "HEAD~1"]);
    assert_eq!((err.as_str(), code), ("", 0));
    for line in [
        "trusted for `by(flux)` marks: flux at 0123456789abcdef0123456789abcdef01234567, with \
         settings `check-overflow=strict`, for 64-bit targets: fx (lib)\n",
        "3 claim items on 3 lines in 1 file: 1 proven (1 of them by flux), 2 not\n",
        "  conditional: 2\n",
        "    square = pure  # by(flux[may_panic], requires)\n      pure: by(flux, requires)\n",
    ] {
        assert!(map.contains(line), "no {line:?} in\n{map}");
    }
}

/// `[warrant_lint.implicit_panics]`, the table form (#113), read from each
/// side's `dylint.toml`: the plain form turned into the table's `default`
/// is no change; an entry that narrows a module voids its lines alone;
/// both forms at once is not valid TOML, an error.
#[test]
fn implicit_panics_by_module() {
    let repo = Repo::new("implicit_panics_by_module");
    repo.write(
        "ws/dylint.toml",
        "[warrant_lint]\nsnapshot = \"warrant\"\nimplicit_panics = \"charge\"\n",
    );
    repo.write(
        "ws/warrant/store.lib.claims",
        &(header(7, "store", "lib") + STORE),
    );
    repo.commit("charged");
    let table = |entries: &str| {
        format!(
            "[warrant_lint]\nsnapshot = \"warrant\"\n\n[warrant_lint.implicit_panics]\n\
             default = \"charge\"\n{entries}"
        )
    };
    repo.write("ws/dylint.toml", &table(""));
    let unchanged = ("no claims changed\n".to_owned(), String::new(), 0);
    assert_eq!(repo.warrant("ws", &["diff", "HEAD"]), unchanged);

    repo.write(
        "ws/dylint.toml",
        &table("\"store::pricing\" = [\"calls\"]\n"),
    );
    assert_eq!(
        repo.warrant("ws", &["diff", "HEAD"]),
        (
            "\
dylint.toml
  voided:
    [warrant_lint.implicit_panics] \"store::pricing\" = unset (as implicit_panics: \"charge\") \
-> [\"calls\"]  (1 function)
      implicit panics no longer charged in `store::pricing`: `bounds`, `division`; a line \
without `may_panic` no longer rules out indexing an array or slice out of bounds; or integer \
division or remainder by zero and `MIN / -1`
      lines without `may_panic`: store (lib) 1
"
            .to_owned(),
            String::new(),
            1
        )
    );

    repo.write(
        "ws/dylint.toml",
        "[warrant_lint]\nsnapshot = \"warrant\"\nimplicit_panics = \"charge\"\n\n\
         [warrant_lint.implicit_panics]\n\"store\" = \"ignore\"\n",
    );
    let (out, err, code) = repo.warrant("ws", &["diff", "HEAD"]);
    assert_eq!((out.as_str(), code), ("", 2));
    assert!(err.contains("duplicate key"), "{err}");
}
