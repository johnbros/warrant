//! Runs `cargo warrant` with a stdout nobody reads, as after `| head -1`
//! (#121), and with a stderr nobody reads (#127): each command must end quietly, with the exit status it has when
//! its output is read, never a panic's 101. `check`, `wire`, `facts` and
//! `prove`, which need warrant-lint, are run the same way in
//! `warrant-lint/tests/wire.rs` and `prove.rs`. No network and no build:
//! `git` and `cargo locate-project --offline` are all that run.

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

/// `cargo-warrant <args>` in `dir`.
fn warrant(dir: &Path, args: &[&str]) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_cargo-warrant"));
    command.current_dir(dir).args(args);
    hermetic(&mut command);
    command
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

/// The write end of a pipe whose reader has exited: writing to it fails.
fn closed_pipe() -> Stdio {
    let mut reader = Command::new("git")
        .arg("--version")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .spawn()
        .expect("failed to run `git`");
    let pipe = reader.stdin.take().expect("stdin is piped");
    reader.wait().unwrap();
    pipe.into()
}

fn git(root: &Path, args: &[&str]) {
    let mut command = Command::new("git");
    command.current_dir(root).args(args);
    hermetic(&mut command);
    let output = command.output().expect("failed to run `git`");
    assert!(output.status.success(), "git {args:?}: {output:?}");
}

/// A repository whose base has a claim the working tree voids.
fn voided() -> PathBuf {
    let root = Path::new(env!("CARGO_TARGET_TMPDIR")).join("closed_stdout");
    if root.exists() {
        std::fs::remove_dir_all(&root).unwrap();
    }
    std::fs::create_dir_all(root.join("warrant")).unwrap();
    git(&root, &["init", "--quiet"]);
    let write = |path: &str, text: &str| std::fs::write(root.join(path), text).unwrap();
    let header =
        "# warrant claims v10: crate `store` (lib). Written by warrant-lint; do not edit.\n";
    write("Cargo.toml", "[workspace]\nmembers = []\n");
    write("dylint.toml", "[warrant_lint]\nsnapshot = \"warrant\"\n");
    write(
        "warrant/store.lib.claims",
        &format!("{header}total = pure\n"),
    );
    git(&root, &["add", "--all"]);
    git(
        &root,
        &[
            "-c",
            "user.name=warrant",
            "-c",
            "user.email=warrant@example.invalid",
            "-c",
            "commit.gpgsign=false",
            "commit",
            "--quiet",
            "--message",
            "base",
        ],
    );
    write(
        "warrant/store.lib.claims",
        &format!("{header}total = effects(db_read)\n"),
    );
    root
}

#[test]
fn exit_status_with_a_stream_closed() {
    let root = voided();
    for (args, status) in [
        (&["diff", "HEAD"][..], 1),
        (&["diff", "HEAD", "--format", "markdown"], 1),
        (&["diff", "HEAD", "HEAD"], 0),
        (&["risk"], 0),
        (&["risk", "--format", "markdown"], 0),
        (&["--help"], 0),
        (&["--version"], 0),
        (&["diff", "no-such-revision"], 2),
        (&["no-such-command"], 2),
    ] {
        let read = warrant(&root, args).output().unwrap();
        assert_eq!(read.status.code(), Some(status), "{args:?}: {read:?}");
        assert_eq!(read.stdout.is_empty(), status == 2, "{args:?}: {read:?}");

        let closed = warrant(&root, args)
            .stdout(closed_pipe())
            .stderr(Stdio::piped())
            .spawn()
            .and_then(|child| child.wait_with_output())
            .unwrap();
        assert_eq!(closed.status.code(), Some(status), "{args:?}: {closed:?}");
        assert_eq!(closed.stderr, read.stderr, "{args:?}: {closed:?}");

        // Stderr alone, then both (`2>&1 | head -1`).
        for both in [false, true] {
            let mut command = warrant(&root, args);
            command.stdout(Stdio::piped()).stderr(closed_pipe());
            if both {
                command.stdout(closed_pipe());
            }
            let closed = command
                .spawn()
                .and_then(|child| child.wait_with_output())
                .unwrap();
            assert_eq!(closed.status.code(), Some(status), "{args:?}: {closed:?}");
            if !both {
                assert_eq!(closed.stdout, read.stdout, "{args:?}: {closed:?}");
            }
        }
    }
}
