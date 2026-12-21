//! `cargo warrant prove` and `prove --check` (M3c-3) on a temporary copy of
//! `fixtures/fx`, with no Flux: `WARRANT_PROVE_REPLAY` makes `prove` read
//! what Flux wrote when it ran on the fixture, recorded in
//! `cargo-warrant/tests/flux/`, instead of running it. The fingerprints and
//! sites come from this lint, run as `prove` runs it.
//!
//! Without its proofs file the copy fails `check` (the lint can't rule out
//! `mul24`'s overflow or `table::get`'s index); `prove` writes the file the
//! fixture commits, byte for byte; `check` then writes the marks the proofs
//! make into the claims snapshot, and passes, as `prove --check` does;
//! and once `mul24` changes, `check` finds the file stale and `prove --check`
//! lists the entries that differ. The fixture's binary is checked by Flux
//! in a further run, since cargo stops at the library's Flux errors (#110),
//! and `a_unit_not_checked` replays the recording without it.
//!
//! `prove_with_flux`, ignored by default, runs the real Flux instead (the
//! one `fixtures/fx/dylint.toml` pins, `cargo-flux` on `PATH`):
//! `cargo test --test prove -- --ignored`.
//!
//! Like `tests/consumers.rs`, this needs `cargo-dylint` and `dylint-link` on
//! `PATH`, and builds `cargo-warrant` from the root workspace.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::OnceLock;

/// What `prove` prints on the copy with no proofs files, from the
/// recording: the library first, then the binary, which Flux checked in a
/// further run (#110); `calls_ignored` failed by an error Flux pinned to no
/// item, in its body (#111).
const PROVED: &str = "\
Flux 94a22733fc198adc88b5f84855c2846dea4874d6 (2026-12-17), with allow-raw-deref=none, check-overflow=strict, lean=off, no-panic, std-extern-specs, for 32- and 64-bit targets
fx (lib): 10 verified (2 under their `requires`), 1 trusted, 5 failed, 4 not recorded, 1 ignored; wrote `warrant/fx.lib.proofs`
  verified: <Fx as std::clone::Clone>::clone, <Fx as std::ops::Add>::add, Fx::half, Pair::first, clamp24, loose::halve, mul24_clamped, table::get
  verified, requires: mul24, positive
  trusted: isqrt
  failed: calls_ignored
    use of ignored function `triple_ignored`: help: try ignoring or trusting this code (src/lib.rs:175:5)
  failed: div_or_zero
    assertion might fail: possible division with overflow (src/lib.rs:43:17)
  failed: mul24_unclamped
    refinement type error: a precondition cannot be proved (src/lib.rs:37:5)
  failed for 32-bit targets: next_index
    arithmetic operation may overflow (src/lib.rs:151:5)
  failed: nth
    call to alloc[2c3a]::vec::{impl#16}::index may panic: MightPanic(Transitive) (src/lib.rs:101:23)
  not recorded: add_twice
    it calls `add_unchecked`, whose proof is not recorded, and its proof rests on that one's
  not recorded: add_unchecked
    `check_overflow = \"none\"` in `#[flux::opts]` on the function overrides the `check_overflow = \"strict\"` the proofs file's settings state
  not recorded: loose::mul
    `check_overflow = \"none\"` in `#[flux::opts]` on module `loose` overrides the `check_overflow = \"strict\"` the proofs file's settings state
  not recorded: sum_should_fail
    it is marked `#[flux::should_fail]`, so Flux reports it only if it verifies
  ignored by Flux: triple_ignored
  note: `positive` is proven not to panic only where the `#[flux::no_panic_if]` on the function holds, so its proof holds only under a `requires`
fx (bin): 1 verified (0 under their `requires`), 0 trusted, 3 failed; wrote `warrant/fx.bin.proofs`
  verified: square
  failed: main
    call to std[2523]::io::stdio::_print may panic: MightPanic(NoMIRAvailable)
  failed: ratio
    use of function `fx::div_or_zero` that was not included when checking external crate (src/main.rs:18:5)
  failed: sum3
    use of function `fx::add_twice` that was not included when checking external crate (src/main.rs:25:5)
  note: Flux checked it in a further run, since cargo stops at a unit's errors before the units that depend on it: in that run, the functions of `fx` (lib) that have no proofs entry were left out (`-Finclude`), so a call to one fails here as not included
note: warrant-lint reported 2 errors before these proofs (not shown); `cargo warrant check` reports what remains once they are written
next: `cargo warrant check` checks the workspace with these proofs, writing the `by(flux)` marks they make into the claims snapshots; commit both
prove: not every function is proven (8 failed, 4 not recorded); the proofs files record the rest
";

#[test]
fn prove_from_recorded_flux_output() {
    let copy = Path::new(env!("CARGO_TARGET_TMPDIR")).join("prove-fx");
    copy_fixture(&copy);
    let proofs = copy.join("warrant/fx.lib.proofs");
    let committed = std::fs::read_to_string(&proofs).unwrap();
    std::fs::remove_file(&proofs).unwrap();
    let bin_proofs = copy.join("warrant/fx.bin.proofs");
    let bin_committed = std::fs::read_to_string(&bin_proofs).unwrap();
    std::fs::remove_file(&bin_proofs).unwrap();
    let claims = copy.join("warrant/fx.lib.claims");
    let committed_claims = std::fs::read_to_string(&claims).unwrap();

    // Without the proofs, the lint's charges stand.
    let output = warrant(&copy, &["check"]);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(1), "{stderr}");
    for error in [
        "error: `mul24` is declared `pure` but may overflow `i64` in `*`",
        "error: `table::get` is declared `pure` but indexes `v`",
    ] {
        assert!(stderr.contains(error), "{error}:\n{stderr}");
    }

    // Functions failed and not recorded, every unit checked: exit 1.
    let output = warrant(&copy, &["prove"]);
    assert_eq!(
        (output.status.code(), stdout(&output).as_str()),
        (Some(1), PROVED),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(std::fs::read_to_string(&proofs).unwrap(), committed);
    assert_eq!(std::fs::read_to_string(&bin_proofs).unwrap(), bin_committed);

    // The first `check` without the proofs wrote the claims snapshot
    // without the marks they make, so the next finds the marks missing and
    // writes them, and the one after passes, with the fixture's snapshot.
    let output = warrant(&copy, &["check"]);
    let report = stdout(&output);
    assert_eq!(output.status.code(), Some(1), "{report}");
    assert!(
        report.starts_with(
            "error: `warrant/fx.lib.claims` is not what warrant-lint computed for `fx (lib)`\n  \
             = note: line 13 is `mul24 = pure` in the file, and warrant-lint computed `mul24 = \
             pure  # by(flux, requires)`\n"
        ),
        "{report}"
    );
    let output = warrant(&copy, &["check"]);
    assert_eq!(
        (output.status.code(), stdout(&output).as_str()),
        (Some(0), "check passed\n"),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(std::fs::read_to_string(&claims).unwrap(), committed_claims);
    let output = warrant(&copy, &["prove", "--check"]);
    let report = stdout(&output);
    assert_eq!(output.status.code(), Some(0), "{report}");
    assert!(
        report.contains("`warrant/fx.lib.proofs` is up to date\n")
            && report.contains("`warrant/fx.bin.proofs` is up to date\n")
            && report.ends_with("prove --check passed\n"),
        "{report}"
    );

    // `--lib` and `--bin` prove those targets alone.
    for (args, units) in [
        (&["prove", "--check", "--lib"][..], &["fx (lib)"][..]),
        (
            &["prove", "--check", "-p", "fx", "--bin", "fx"][..],
            &["fx (bin)"][..],
        ),
    ] {
        let output = warrant(&copy, args);
        let report = stdout(&output);
        assert_eq!(output.status.code(), Some(0), "{args:?}: {report}");
        let reported: Vec<&str> = report
            .lines()
            .filter_map(|line| line.split_once(": ").map(|(unit, _)| unit))
            .filter(|unit| unit.starts_with("fx ("))
            .collect();
        assert_eq!(reported, units, "{args:?}: {report}");
    }
    let output = warrant(&copy, &["prove", "--bin", "kern"]);
    assert_eq!(output.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&output.stderr)
            .contains("`--bin kern` names no binary of a selected member that enables Flux"),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );

    // `mul24` changes: its proof and its caller's are stale.
    edit(&copy.join("src/lib.rs"), |text| {
        text.replace("(a * b) >> 24", "(a * b) >> 23")
    });
    let output = warrant(&copy, &["check"]);
    let report = stdout(&output);
    assert_eq!(output.status.code(), Some(1), "{report}");
    assert!(
        report.contains(
            "stale proofs: 2 entries in `warrant/fx.lib.proofs` no longer match the code of `fx \
             (lib)`"
        ),
        "{report}"
    );
    let output = warrant(&copy, &["prove", "--check"]);
    let report = stdout(&output);
    assert_eq!(output.status.code(), Some(1), "{report}");
    let differs = report
        .lines()
        .skip_while(|line| !line.starts_with("fx (lib): "))
        .skip(1)
        .filter(|line| line.starts_with("    - ") || line.starts_with("    + "))
        .map(|line| line.split("  # fp ").next().unwrap().trim())
        .collect::<Vec<_>>();
    assert_eq!(
        differs,
        [
            "- mul24 = verified, requires",
            "+ mul24 = verified, requires",
            "- mul24_clamped = verified",
            "+ mul24_clamped = verified",
        ],
        "{report}"
    );
    assert!(
        report.contains("`warrant/fx.lib.proofs` differs:")
            && report.ends_with(
                "prove --check failed: 1 proofs file differs from what Flux proves now; run \
                 `cargo warrant prove` and commit it\n"
            ),
        "{report}"
    );
    // The file is left as it was.
    assert_eq!(std::fs::read_to_string(&proofs).unwrap(), committed);
}

/// Flux's output with no timings for the binary, as when cargo stops at
/// the library's errors and no further run gets to it (#110): the binary is
/// not checked, because of the library, and `prove` exits 2; its file is
/// left as it is. With `--lib`, the binary is not asked for: exit 1, for
/// the library's failed functions.
#[test]
fn a_unit_not_checked() {
    let copy = Path::new(env!("CARGO_TARGET_TMPDIR")).join("prove-fx-stopped");
    copy_fixture(&copy);
    let recording = Path::new(env!("CARGO_TARGET_TMPDIR")).join("prove-fx-stopped-flux");
    if recording.exists() {
        std::fs::remove_dir_all(&recording).unwrap();
    }
    copy_dir(&recorded(), &recording);
    for width in ["32", "64"] {
        std::fs::remove_dir_all(recording.join(width).join("fx.bin")).unwrap();
        std::fs::remove_file(recording.join(width).join("left-out.txt")).unwrap();
    }
    let bin_proofs = copy.join("warrant/fx.bin.proofs");
    let committed = std::fs::read_to_string(&bin_proofs).unwrap();

    let mut command = warrant_command(&copy, &["prove"]);
    command.env("WARRANT_PROVE_REPLAY", &recording);
    let output = command.output().expect("failed to run cargo-warrant");
    let report = stdout(&output);
    assert_eq!(output.status.code(), Some(2), "{report}");
    assert!(
        report.contains(
            "error: fx (bin): not checked: `fx` (lib) has Flux errors\nits proofs file is left \
             as it is\n"
        ) && report.ends_with("prove failed: 1 unit not checked\n"),
        "{report}"
    );
    assert!(!report.contains("fx (bin): 1 verified"), "{report}");
    assert_eq!(std::fs::read_to_string(&bin_proofs).unwrap(), committed);

    let mut command = warrant_command(&copy, &["prove", "--check"]);
    command.env("WARRANT_PROVE_REPLAY", &recording);
    let output = command.output().expect("failed to run cargo-warrant");
    let report = stdout(&output);
    assert_eq!(output.status.code(), Some(2), "{report}");
    assert!(
        report.ends_with("prove --check failed: 1 unit not checked\n"),
        "{report}"
    );

    let mut command = warrant_command(&copy, &["prove", "--lib"]);
    command.env("WARRANT_PROVE_REPLAY", &recording);
    let output = command.output().expect("failed to run cargo-warrant");
    let report = stdout(&output);
    assert_eq!(output.status.code(), Some(1), "{report}");
    assert!(
        !report.contains("fx (bin)")
            && report.ends_with(
                "prove: not every function is proven (5 failed, 4 not recorded); the proofs \
                 files record the rest\n"
            ),
        "{report}"
    );
}

/// `prove --check` with the real Flux: the fixture's proofs file is what
/// it proves. Needs `cargo-flux` on `PATH`, built from the commit
/// `fixtures/fx/dylint.toml` pins.
#[test]
#[ignore = "needs Flux, at the commit `fixtures/fx/dylint.toml` pins"]
fn prove_with_flux() {
    let copy = Path::new(env!("CARGO_TARGET_TMPDIR")).join("prove-fx-flux");
    copy_fixture(&copy);
    let mut command = warrant_command(&copy, &["prove", "--check"]);
    command.env_remove("WARRANT_PROVE_REPLAY");
    let output = command.output().expect("failed to run cargo-warrant");
    let report = stdout(&output);
    assert_eq!(
        output.status.code(),
        Some(0),
        "{report}\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(report.ends_with("prove --check passed\n"), "{report}");
}

/// Copies `fixtures/fx` to `to`, as `tests/consumers.rs` copies the shop.
fn copy_fixture(to: &Path) {
    if to.exists() {
        std::fs::remove_dir_all(to).unwrap();
    }
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    copy_dir(&root.join("fixtures/fx"), to);
    let macros = root.join("warrant-macros").canonicalize().unwrap();
    edit(&to.join("Cargo.toml"), |text| {
        text.replace(
            "path = \"../../warrant-macros\"",
            &format!("path = {:?}", macros.display().to_string()),
        )
    });
}

/// Runs `cargo-warrant` in `dir` with `args`, checking with this lint
/// library and replaying the recorded Flux output.
fn warrant(dir: &Path, args: &[&str]) -> Output {
    warrant_command(dir, args)
        .output()
        .expect("failed to run cargo-warrant")
}

/// Flux's output on `fixtures/fx`, recorded.
fn recorded() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../cargo-warrant/tests/flux")
        .canonicalize()
        .unwrap()
}

fn warrant_command(dir: &Path, args: &[&str]) -> Command {
    let mut command = Command::new(cargo_warrant());
    command
        .current_dir(dir)
        .args(args)
        .args(["--", "--path"])
        .arg(env!("CARGO_MANIFEST_DIR"))
        .args(["--", "--locked"]);
    scrub_env(&mut command);
    command.env("WARRANT_PROVE_REPLAY", recorded());
    command
}

/// `cargo-warrant`, built once from the root workspace.
fn cargo_warrant() -> &'static Path {
    static BINARY: OnceLock<PathBuf> = OnceLock::new();
    BINARY.get_or_init(|| {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .canonicalize()
            .unwrap();
        let mut command = Command::new("cargo");
        command
            .current_dir(&root)
            .args(["build", "--quiet", "--locked", "-p", "cargo-warrant"]);
        scrub_env(&mut command);
        let status = command.status().expect("failed to run cargo");
        assert!(status.success(), "could not build cargo-warrant");
        root.join("target/debug/cargo-warrant")
    })
}

fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn edit(file: &Path, change: impl FnOnce(&str) -> String) {
    let text = std::fs::read_to_string(file).unwrap();
    let changed = change(&text);
    assert_ne!(changed, text, "{file:?} did not change");
    std::fs::write(file, changed).unwrap();
}

/// Copies `from` to `to`, leaving out `target/`.
fn copy_dir(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for entry in std::fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let path = entry.path();
        if entry.file_name() == "target" {
            continue;
        }
        if path.is_dir() {
            copy_dir(&path, &to.join(entry.file_name()));
        } else {
            std::fs::copy(&path, to.join(entry.file_name())).unwrap();
        }
    }
}

/// As in `tests/shop.rs`: clear what `cargo test` set for building
/// `warrant-lint` (its pinned toolchain, its manifest, its flags).
fn scrub_env(command: &mut Command) {
    for (key, _) in std::env::vars_os() {
        let Some(key) = key.to_str() else { continue };
        let leaks = key == "RUSTUP_TOOLCHAIN"
            || key.starts_with("RUSTC")
            || key.starts_with("RUSTDOC")
            || key.starts_with("WARRANT_PROVE")
            || key == "RUSTFLAGS"
            || (key.starts_with("CARGO") && key != "CARGO_HOME");
        if leaks {
            command.env_remove(key);
        }
    }
    command.env("CARGO_TERM_COLOR", "never");
}
