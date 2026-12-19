//! Runs `cargo-warrant --version` and `-V` (#84), as cargo runs a
//! subcommand (`cargo-warrant warrant --version`) and directly, and checks
//! the line: the package version, then the commit the binary was built
//! from (seven or more hex digits, `-dirty` if the files differed from it,
//! and its date) or `commit unknown`.

use std::process::Command;

/// What the binary printed for `args`, after checking it exited 0 with
/// nothing on stderr.
fn run(args: &[&str]) -> String {
    let output = Command::new(env!("CARGO_BIN_EXE_cargo-warrant"))
        .args(args)
        .output()
        .expect("failed to run cargo-warrant");
    assert!(output.status.success(), "{args:?}: {output:?}");
    assert!(output.stderr.is_empty(), "{args:?}: {output:?}");
    String::from_utf8(output.stdout).unwrap()
}

/// Whether `text` is a commit as printed: 7+ lowercase hex digits, then
/// `-dirty` or nothing.
fn is_commit(text: &str) -> bool {
    let hash = text.strip_suffix("-dirty").unwrap_or(text);
    hash.len() >= 7
        && hash
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

/// Whether `text` is a date, `YYYY-MM-DD`.
fn is_date(text: &str) -> bool {
    let parts: Vec<&str> = text.split('-').collect();
    parts.len() == 3
        && [4, 2, 2]
            .iter()
            .zip(&parts)
            .all(|(len, part)| part.len() == *len && part.bytes().all(|b| b.is_ascii_digit()))
}

#[test]
fn the_version_line() {
    let line = run(&["--version"]);
    let inside = line
        .strip_prefix(concat!("cargo-warrant ", env!("CARGO_PKG_VERSION"), " ("))
        .and_then(|rest| rest.strip_suffix(")\n"))
        .unwrap_or_else(|| panic!("not a version line: {line:?}"));
    let known = match inside.split_once(' ') {
        Some((commit, date)) => is_commit(commit) && is_date(date),
        None => false,
    };
    assert!(
        known || inside == "commit unknown",
        "not a commit and date: {line:?}"
    );
    // The same line, however it is asked for.
    for args in [&["-V"][..], &["warrant", "--version"], &["warrant", "-V"]] {
        assert_eq!(run(args), line, "{args:?}");
    }
}

#[test]
fn version_takes_no_arguments() {
    let output = Command::new(env!("CARGO_BIN_EXE_cargo-warrant"))
        .args(["warrant", "--version", "check"])
        .output()
        .expect("failed to run cargo-warrant");
    assert_eq!(output.status.code(), Some(2), "{output:?}");
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(
        stderr.starts_with("error: unexpected argument `check`\n"),
        "{stderr}"
    );
}
