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
use std::process::{Command, Output, Stdio};
use std::sync::OnceLock;

/// What `prove` prints on the copy with no proofs files, from the
/// recording: the library first, then the binary, which Flux checked in a
/// further run (#110); `calls_ignored` failed by an error Flux pinned to no
/// item, in its body (#111); and the functions Flux passed with a shift, a
/// call by pointer or a destructor it does not check, and those that rest
/// on them, in the binary too, not recorded (#118).
const PROVED: &str = "\
Flux 94a22733fc198adc88b5f84855c2846dea4874d6 (2026-12-17), with allow-raw-deref=none, check-overflow=strict, lean=off, no-panic, rules=2, std-extern-specs, for 32- and 64-bit targets
fx (lib): 11 verified (2 under their `requires`), 1 trusted, 5 failed, 10 not recorded, 1 ignored; wrote `warrant/fx.lib.proofs`
  verified: <Fx as std::clone::Clone>::clone, <Fx as std::ops::Add>::add, Fx::half, Pair::first, clamp24, loose::halve, mul24_clamped, shift_low, table::get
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
  not recorded: <Dial as std::ops::Drop>::drop
    the shift `self.0 = 1 << self.0` (src/lib.rs:220:9) panics if its amount is not in 0..=31, which Flux does not check and warrant-lint can't rule out; bound the amount in the shift itself, as `n & 31` does
  not recorded: add_twice
    it calls `add_unchecked`, whose proof is not recorded, and its proof rests on that one's
  not recorded: add_unchecked
    `check_overflow = \"none\"` in `#[flux::opts]` on the function overrides the `check_overflow = \"strict\"` the proofs file's settings state
  not recorded: drops_dial
    it may drop a value whose destructor is `<Dial as std::ops::Drop>::drop`, whose proof is not recorded, and its proof rests on that one's
  not recorded: loose::mul
    `check_overflow = \"none\"` in `#[flux::opts]` on module `loose` overrides the `check_overflow = \"strict\"` the proofs file's settings state
  not recorded: scale_down
    it calls `shift_by`, whose proof is not recorded, and its proof rests on that one's
  not recorded: scale_down_later
    it calls `shift_by`, whose proof is not recorded, and its proof rests on that one's
  not recorded: scale_with
    `shift(x, n)` (src/lib.rs:211:5) calls through a function pointer, and Flux does not check that the function it calls can't panic
  not recorded: shift_by
    the shift `x >> n` (src/lib.rs:183:5) panics if its amount is not in 0..=63, which Flux does not check and warrant-lint can't rule out; bound the amount in the shift itself, as `n & 63` does
  not recorded: sum_should_fail
    it is marked `#[flux::should_fail]`, so Flux reports it only if it verifies
  ignored by Flux: triple_ignored
  note: `positive` is proven not to panic only where the `#[flux::no_panic_if]` on the function holds, so its proof holds only under a `requires`
fx (bin): 1 verified (0 under their `requires`), 0 trusted, 2 failed, 2 not recorded; wrote `warrant/fx.bin.proofs`
  verified: square
  failed: main
    call to std[2523]::io::stdio::_print may panic: MightPanic(NoMIRAvailable)
  failed: ratio
    use of function `fx::div_or_zero` that was not included when checking external crate (src/main.rs:18:5)
  not recorded: shifted
    it calls `fx::shift_by`, whose proof is not recorded, and its proof rests on that one's
  not recorded: sum3
    it calls `fx::add_twice`, whose proof is not recorded, and its proof rests on that one's
  note: Flux checked it in a further run, since cargo stops at a unit's errors before the units that depend on it: in that run, the functions of `fx` (lib) that Flux did not verify were left out (`-Finclude`), so a call to one fails here as not included
note: warrant-lint reported 2 errors before these proofs (not shown); `cargo warrant check` reports what remains once they are written
next: `cargo warrant check` checks the workspace with these proofs, writing the `by(flux)` marks they make into the claims snapshots; commit both
prove: not every function is proven (7 failed, 12 not recorded); the proofs files record the rest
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
    // The lint's errors before the proofs are only counted, so cargo's word
    // that `fx` failed for them is not printed either (#127): it opened the
    // output, with nothing wrong.
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!stderr.contains("error"), "{stderr}");
    assert!(stderr.contains("Checking fx v0.0.0"), "{stderr}");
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
             = note: line 15 is `mul24 = pure` in the file, and warrant-lint computed `mul24 = \
             pure  # by(flux[overflow], requires)`\n"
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

    // A caller of the unbounded shift claimed `pure`: Flux verified it, and
    // with no proof recorded to discharge the call, the lint charges it
    // (#118).
    edit(&copy.join("src/lib.rs"), |text| {
        text.replace(
            "#[warrant(effects(may_panic))]\npub fn scale_down(",
            "#[warrant(pure)]\npub fn scale_down(",
        )
    });
    let output = warrant(&copy, &["check"]);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(1), "{stderr}");
    assert!(
        stderr.contains(
            "error: `scale_down` is declared `pure` but calls `shift_by`, which has effect \
             `may_panic`"
        ),
        "{stderr}"
    );
    edit(&copy.join("src/lib.rs"), |text| {
        text.replace(
            "#[warrant(pure)]\npub fn scale_down(",
            "#[warrant(effects(may_panic))]\npub fn scale_down(",
        )
    });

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

    // With a stdout nobody reads, the exit status is the same (#121), and
    // with a stderr nobody reads too (#127).
    for args in [&["prove", "--check"][..], &["prove"]] {
        for stderr in [false, true] {
            assert_eq!(
                status_with_closed(warrant_command(&copy, args), stderr),
                Some(1),
                "{args:?}, stderr closed: {stderr}"
            );
        }
    }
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
                "prove: not every function is proven (5 failed, 10 not recorded); the proofs \
                 files record the rest\n"
            ),
        "{report}"
    );
}

/// An error of rustc's own is not one the proofs will settle: `prove`
/// prints it with cargo's word that the crate failed, beside the count of
/// the lint's (#127).
#[test]
fn a_crate_that_does_not_compile() {
    let copy = Path::new(env!("CARGO_TARGET_TMPDIR")).join("prove-fx-broken");
    copy_fixture(&copy);
    edit(&copy.join("src/main.rs"), |text| {
        format!("{text}\nfn broken() -> u32 {{\n    \"x\"\n}}\n")
    });
    std::fs::remove_file(copy.join("warrant/fx.lib.proofs")).unwrap();
    // With the lint's findings on the library denied, cargo stops before
    // the binary, and the run that caps them reaches it.
    let output = warrant(&copy, &["prove"]);
    let (report, stderr) = (stdout(&output), String::from_utf8_lossy(&output.stderr));
    assert_eq!(output.status.code(), Some(2), "{report}{stderr}");
    for text in [
        "error[E0308]: mismatched types",
        "error: could not compile `fx` (bin \"fx\") due to 1 previous error",
    ] {
        assert_eq!(stderr.matches(text).count(), 1, "{text}:\n{stderr}");
    }
    assert!(!stderr.contains("could not compile `fx` (lib)"), "{stderr}");
}

/// A package that no longer enables Flux (#125): `check` and `prove
/// --check` report its proofs files, `prove` removes those of the units it
/// is asked for and no others, with no Flux when that is all there is to
/// do, and the lint then charges what they discharged. A member that still
/// enables Flux keeps its files, and so does a unit Flux could not check.
#[test]
fn a_package_not_enabled_any_more() {
    let copy = Path::new(env!("CARGO_TARGET_TMPDIR")).join("prove-fx-not-enabled");
    copy_fixture(&copy);
    let lib = copy.join("warrant/fx.lib.proofs");
    let bin = copy.join("warrant/fx.bin.proofs");
    let (lib_text, bin_text) = (
        std::fs::read_to_string(&lib).unwrap(),
        std::fs::read_to_string(&bin).unwrap(),
    );
    edit(&copy.join("Cargo.toml"), |text| {
        text.replace("[package.metadata.flux]\nenabled = true\n", "")
    });
    // No recording to replay: these need no Flux.
    let run = |args: &[&str]| {
        let mut command = warrant_command(&copy, args);
        command.env("WARRANT_PROVE_REPLAY", copy.join("no-recording"));
        let output = command.output().expect("failed to run cargo-warrant");
        (
            output.status.code(),
            stdout(&output),
            String::from_utf8_lossy(&output.stderr).into_owned(),
        )
    };

    // The proofs are still fresh, so the lint passes, and `check` says they
    // are left behind before they go stale.
    let (code, report, stderr) = run(&["check"]);
    assert_eq!(code, Some(1), "{report}{stderr}");
    let left = |unit: &str| {
        format!(
            "error: `warrant/fx.{unit}.proofs` is left from when `fx` enabled Flux\n  \
             = note: `cargo warrant prove` proves only packages with `[package.metadata.flux] \
             enabled = true` in their `Cargo.toml`, and `fx` does not have it, so nothing renews \
             these proofs\n  \
             = help: run `cargo warrant prove`, which removes the file, or delete it, and commit \
             that; to keep the proofs, enable Flux for `fx` again\n"
        )
    };
    assert_eq!(
        report,
        format!("{}\n{}\ncheck failed: 2 errors\n", left("bin"), left("lib")),
        "{stderr}"
    );
    // Stale too, they are reported once, as left behind.
    let source = std::fs::read_to_string(copy.join("src/lib.rs")).unwrap();
    edit(&copy.join("src/lib.rs"), |text| {
        text.replace("(a * b) >> 24", "(a * b) >> 23")
    });
    let (code, report, stderr) = run(&["check"]);
    assert_eq!(code, Some(1), "{report}{stderr}");
    assert!(
        report.contains(&left("lib")) && !report.contains("stale proofs"),
        "{report}"
    );
    std::fs::write(copy.join("src/lib.rs"), &source).unwrap();

    let gone = |unit: &str, what: &str| {
        format!(
            "fx ({unit}): `fx` does not enable Flux any more (`[package.metadata.flux] enabled = \
             true`), {what}\n"
        )
    };
    let (code, report, stderr) = run(&["prove", "--check"]);
    assert_eq!(
        (code, report),
        (
            Some(1),
            format!(
                "{}{}prove --check failed: 2 proofs files are left from a package that does not \
                 enable Flux; run `cargo warrant prove`, which removes them, or delete them, and \
                 commit that\n",
                gone("bin", "so `warrant/fx.bin.proofs` should go"),
                gone("lib", "so `warrant/fx.lib.proofs` should go"),
            )
        ),
        "{stderr}"
    );
    assert!(lib.exists() && bin.exists());

    // A filter keeps the other unit's file, and a filter that names nothing
    // left has nothing to prove.
    let next = "next: `cargo warrant check` checks the workspace without these proofs, taking \
                the `by(flux)` marks they made out of the claims snapshots; commit both\n";
    let (code, report, stderr) = run(&["prove", "-p", "fx", "--bin", "fx"]);
    assert_eq!(
        (code, report),
        (
            Some(0),
            format!(
                "{}{next}",
                gone("bin", "so removed `warrant/fx.bin.proofs`")
            )
        ),
        "{stderr}"
    );
    assert!(!bin.exists());
    assert_eq!(std::fs::read_to_string(&lib).unwrap(), lib_text);
    let (code, report, stderr) = run(&["prove", "--bin", "fx"]);
    assert_eq!((code, report.as_str()), (Some(2), ""), "{stderr}");
    assert!(
        stderr.contains("no selected member enables Flux"),
        "{stderr}"
    );
    assert_eq!(std::fs::read_to_string(&lib).unwrap(), lib_text);
    let (code, report, stderr) = run(&["prove"]);
    assert_eq!(
        (code, report),
        (
            Some(0),
            format!(
                "{}{next}",
                gone("lib", "so removed `warrant/fx.lib.proofs`")
            )
        ),
        "{stderr}"
    );
    assert!(!lib.exists());
    // With the proofs gone, the lint charges what they discharged.
    let (code, report, stderr) = run(&["check"]);
    assert_eq!(code, Some(1), "{report}{stderr}");
    assert!(
        stderr.contains("error: `mul24` is declared `pure` but may overflow `i64` in `*`"),
        "{stderr}"
    );
    assert!(!report.contains("proofs"), "{report}");

    // Beside a member that enables Flux, with one whose library is left: a
    // run for the other member alone, or in which Flux could not check a
    // unit, removes no file of a unit it did not judge.
    let copy = Path::new(env!("CARGO_TARGET_TMPDIR")).join("prove-fx-beside");
    copy_fixture(&copy);
    edit(&copy.join("Cargo.toml"), |text| {
        text.replace(
            "[workspace]\n",
            "[workspace]\nmembers = [\"plain\"]\ndefault-members = [\".\", \"plain\"]\n",
        )
    });
    std::fs::create_dir_all(copy.join("plain/src")).unwrap();
    std::fs::write(
        copy.join("plain/Cargo.toml"),
        "[package]\nname = \"plain\"\nversion = \"0.0.0\"\nedition = \"2024\"\npublish = false\n",
    )
    .unwrap();
    std::fs::write(copy.join("plain/src/lib.rs"), "pub fn one() -> u32 { 1 }\n").unwrap();
    edit(&copy.join("Cargo.lock"), |text| {
        text.replacen(
            "[[package]]\nname = \"fx\"\n",
            "[[package]]\nname = \"plain\"\nversion = \"0.0.0\"\n\n[[package]]\nname = \"fx\"\n",
            1,
        )
    });
    let plain = copy.join("warrant/plain.lib.proofs");
    std::fs::write(&plain, lib_text.replace("`fx` (lib)", "`plain` (lib)")).unwrap();
    let recording = Path::new(env!("CARGO_TARGET_TMPDIR")).join("prove-fx-beside-flux");
    if recording.exists() {
        std::fs::remove_dir_all(&recording).unwrap();
    }
    copy_dir(&recorded(), &recording);
    for width in ["32", "64"] {
        std::fs::remove_dir_all(recording.join(width).join("fx.bin")).unwrap();
        std::fs::remove_file(recording.join(width).join("left-out.txt")).unwrap();
    }
    let run = |args: &[&str]| {
        let mut command = warrant_command(&copy, args);
        command.env("WARRANT_PROVE_REPLAY", &recording);
        let output = command.output().expect("failed to run cargo-warrant");
        (output.status.code(), stdout(&output))
    };
    let (code, report) = run(&["prove", "-p", "fx"]);
    assert_eq!(code, Some(2), "{report}");
    assert!(!report.contains("plain"), "{report}");
    assert!(plain.exists());
    let (code, report) = run(&["prove"]);
    assert_eq!(code, Some(2), "{report}");
    assert!(
        report.contains(
            "plain (lib): `plain` does not enable Flux any more (`[package.metadata.flux] enabled \
             = true`), so removed `warrant/plain.lib.proofs`\n"
        ) && report.ends_with("prove failed: 1 unit not checked\n"),
        "{report}"
    );
    assert!(!plain.exists());
    assert_eq!(
        std::fs::read_to_string(copy.join("warrant/fx.bin.proofs")).unwrap(),
        bin_text
    );
    assert_eq!(
        std::fs::read_to_string(copy.join("warrant/fx.lib.proofs")).unwrap(),
        lib_text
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

/// Runs `command` with a stdout nobody reads, as after `| head -1` (#121),
/// and with `stderr`, a stderr nobody reads either, as after `2>&1 | head
/// -1` (#127): its exit status, which is 101 if it panicked.
fn status_with_closed(mut command: Command, stderr: bool) -> Option<i32> {
    // The write end of a pipe whose reader has exited.
    let closed_pipe = || {
        let mut reader = Command::new("git")
            .arg("--version")
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .spawn()
            .expect("failed to run `git`");
        let pipe = reader.stdin.take().expect("stdin is piped");
        reader.wait().unwrap();
        Stdio::from(pipe)
    };
    command.stdout(closed_pipe()).stderr(if stderr {
        closed_pipe()
    } else {
        Stdio::piped()
    });
    let output = command
        .spawn()
        .and_then(|child| child.wait_with_output())
        .expect("failed to run cargo-warrant");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!stderr.contains("panicked"), "{stderr}");
    output.status.code()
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

/// `kern` of `what_flux_does_not_check`: shifts whose amount the lint can
/// and can't bound, at 32 and 64 bits, and what a function may run that
/// Flux's call graph does not say.
const KERN: &str = r#"
pub mod bounded {
    const K: u32 = 5;
    pub fn literal(x: i64) -> i64 { x << 3 }
    pub fn constant(x: u64) -> u64 { x >> K >> (u64::BITS - 1) }
    pub fn mask(x: i64, n: u32) -> i64 { x >> (n & 63) }
    pub fn mask_signed(x: i64, n: i32) -> i64 { x >> (n & 63) }
    pub fn mask_128(x: u128, n: u128, k: i128) -> u128 { (x >> (n & 127)) << (k & 127) }
    pub fn mask_small(x: u8, n: usize) -> u8 { x << (n & 7) }
    pub fn mask_usize(x: usize, n: u32) -> usize { x >> (n & 31) }
    pub fn remainder(x: i64, n: u32) -> i64 { x >> (n % 64) }
    pub fn local(x: i64, n: u32) -> i64 { let k = (n & 63) as u8; x >> k }
    pub fn assign(mut x: u64, n: u32) -> u64 { x >>= n & 63; x }
    pub fn closure(x: i64, n: u32) -> i64 { let f = |v: i64| v >> (n & 63); f(x) }
    pub const fn by(x: i64, n: u32) -> i64 { x >> (n & 63) }
    pub fn bits(x: usize, n: u32) -> usize { x >> (n & (usize::BITS - 1)) }
    pub fn bits_cast(x: isize, n: usize) -> isize { x << (n & (isize::BITS as usize - 1)) }
    pub fn bits_remainder(x: usize, n: u32) -> usize { x >> (n % usize::BITS) }
    pub fn bits_constant(x: usize) -> usize { let top = usize::BITS - 1; x >> top }
}
pub mod unbounded {
    pub fn right(x: i64, n: u32) -> i64 { x >> n }
    pub fn left_assign(mut x: i64, n: u32) -> i64 { x <<= n; x }
    pub fn refs(x: &i64, n: &u32) -> i64 { *x >> *n }
    pub fn literal_usize(x: usize) -> usize { x >> 40 }
    pub fn mask_usize(x: usize, n: u32) -> usize { x >> (n & 63) }
    pub fn mask_too_wide(x: u8, n: u32) -> u8 { x >> (n & 63) }
    pub fn remainder_signed(x: i64, n: i32) -> i64 { x >> (n % 64) }
    pub fn const_generic<const N: u32>(x: i64) -> i64 { x >> N }
    pub fn closure(x: i64, n: u32) -> i64 { let f = |v: i64| v >> n; f(x) }
    macro_rules! shift { ($x:expr, $n:expr) => { $x >> $n } }
    pub fn by_macro(x: i64, n: u32) -> i64 { shift!(x, n) }
    pub fn guarded(x: i64, n: u32) -> i64 { if n < 64 { x >> n } else { 0 } }
    pub const fn by(x: i64, n: u32) -> i64 { x >> n }
    pub const ONCE: i64 = by(8, 2);
    pub fn bits(x: usize, n: u32) -> usize { x >> (n & usize::BITS) }
    pub fn bits_of_another(x: u32, n: u32) -> u32 { x >> (n & (usize::BITS - 1)) }
    pub fn bits_at_32(x: usize, n: u32) -> usize { x >> (n & (usize::BITS * usize::BITS / 32 - 1)) }
    const MASK: u32 = usize::BITS - 1;
    pub fn bits_const(x: usize, n: u32) -> usize { x >> (n & MASK) }
}
pub trait Turn {
    fn turn(&self, x: i64) -> i64;
    fn twice(&self, x: i64) -> i64 { self.turn(self.turn(x)) }
}
pub struct By(pub u32);
impl Turn for By { fn turn(&self, x: i64) -> i64 { x >> self.0 } }
pub fn turned<T: Turn>(t: &T, x: i64) -> i64 { t.turn(x) }
pub fn turned_dyn(t: &dyn Turn, x: i64) -> i64 { t.twice(x) }
pub struct Bell(pub u32);
impl Drop for Bell { fn drop(&mut self) { self.0 = 1 << self.0; } }
pub struct Tower { pub bells: Vec<Bell>, pub height: u32 }
pub fn rings(n: u32) { let _bell = Bell(n); }
pub fn clears(tower: &mut Tower) { tower.bells.clear() }
pub fn holds(_tower: Option<Tower>) {}
pub fn forgets(_: std::mem::ManuallyDrop<Bell>) {}
pub fn pointer(f: fn(i64) -> i64, x: i64) -> i64 { f(x) }
pub fn boxed(_: Box<dyn Turn>) {}
"#;

/// `uses` of `what_flux_does_not_check`: a crate over `kern`.
const USES: &str = "
use kern::{By, Turn};
pub struct Own(pub u32);
impl Turn for Own { fn turn(&self, x: i64) -> i64 { x >> (self.0 & 63) } }
pub fn calls(x: i64, n: u32) -> i64 { [x].into_iter().map(|x| kern::unbounded::by(x, n)).sum() }
pub fn generic(own: &Own, x: i64) -> i64 { kern::turned(own, x) }
pub fn as_dyn(by: &By, x: i64) -> i64 { kern::turned_dyn(by, x) }
pub fn rings(n: u32) { drop(kern::Bell(n)) }
";

/// The facts' `gap` and `rests` records for the two crates (#118), as the
/// dump prints them.
const GAPS: &str = "\
kern (lib)
  gap <Bell as std::ops::Drop>::drop: the shift `self.0 = 1 << self.0` (kern/src/lib.rs:51:43) panics if its amount is not in 0..=31, which Flux does not check and warrant-lint can't rule out; bound the amount in the shift itself, as `n & 31` does
  gap <By as Turn>::turn: the shift `x >> self.0` (kern/src/lib.rs:47:52) panics if its amount is not in 0..=63, which Flux does not check and warrant-lint can't rule out; bound the amount in the shift itself, as `n & 63` does
  gap boxed: it may drop a `dyn Turn` (kern/src/lib.rs:58:33), whose destructor is none the workspace defines, and Flux does not check that it can't panic
  gap pointer: `f(x)` (kern/src/lib.rs:57:52) calls through a function pointer, and Flux does not check that the function it calls can't panic
  gap unbounded::bits: the shift `x >> (n & usize::BITS)` (kern/src/lib.rs:36:46) panics if its amount is not in 0..=31, which Flux does not check and warrant-lint can't rule out; bound the amount in the shift itself, as `n & (usize::BITS - 1)` does
  gap unbounded::bits_at_32: the shift `x >> (n & (usize::BITS * usize::BITS / 32 - 1))` (kern/src/lib.rs:38:52) panics if its amount is not in 0..=63, which Flux does not check and warrant-lint can't rule out; bound the amount in the shift itself, as `n & (usize::BITS - 1)` does
  gap unbounded::bits_const: the shift `x >> (n & MASK)` (kern/src/lib.rs:40:52) panics if its amount is not in 0..=31, which Flux does not check and warrant-lint can't rule out; bound the amount in the shift itself, as `n & (usize::BITS - 1)` does
  gap unbounded::bits_of_another: the shift `x >> (n & (usize::BITS - 1))` (kern/src/lib.rs:37:53) panics if its amount is not in 0..=31, which Flux does not check and warrant-lint can't rule out; bound the amount in the shift itself, as `n & 31` does
  gap unbounded::by: the shift `x >> n` (kern/src/lib.rs:34:46) panics if its amount is not in 0..=63, which Flux does not check and warrant-lint can't rule out; bound the amount in the shift itself, as `n & 63` does
  gap unbounded::by_macro: the shift `shift!(x, n)` (kern/src/lib.rs:32:46) panics if its amount is not in 0..=63, which Flux does not check and warrant-lint can't rule out; bound the amount in the shift itself, as `n & 63` does
  gap unbounded::closure: the shift `v >> n` (kern/src/lib.rs:30:62) panics if its amount is not in 0..=63, which Flux does not check and warrant-lint can't rule out; bound the amount in the shift itself, as `n & 63` does
  gap unbounded::const_generic: the shift `x >> N` (kern/src/lib.rs:29:57) panics if its amount is not in 0..=63, which Flux does not check and warrant-lint can't rule out; bound the amount in the shift itself, as `n & 63` does
  gap unbounded::guarded: the shift `x >> n` (kern/src/lib.rs:33:57) panics if its amount is not in 0..=63, which Flux does not check and warrant-lint can't rule out; bound the amount in the shift itself, as `n & 63` does
  gap unbounded::left_assign: the shift `x <<= n` (kern/src/lib.rs:23:53) panics if its amount is not in 0..=63, which Flux does not check and warrant-lint can't rule out; bound the amount in the shift itself, as `n & 63` does
  gap unbounded::literal_usize: the shift `x >> 40` (kern/src/lib.rs:25:47) panics if its amount is not in 0..=31, which Flux does not check and warrant-lint can't rule out; bound the amount in the shift itself, as `n & (usize::BITS as i32 - 1)` does
  gap unbounded::mask_too_wide: the shift `x >> (n & 63)` (kern/src/lib.rs:27:49) panics if its amount is not in 0..=7, which Flux does not check and warrant-lint can't rule out; bound the amount in the shift itself, as `n & 7` does
  gap unbounded::mask_usize: the shift `x >> (n & 63)` (kern/src/lib.rs:26:52) panics if its amount is not in 0..=31, which Flux does not check and warrant-lint can't rule out; bound the amount in the shift itself, as `n & (usize::BITS - 1)` does
  gap unbounded::refs: the shift `*x >> *n` (kern/src/lib.rs:24:44) panics if its amount is not in 0..=63, which Flux does not check and warrant-lint can't rule out; bound the amount in the shift itself, as `n & 63` does
  gap unbounded::remainder_signed: the shift `x >> (n % 64)` (kern/src/lib.rs:28:54) panics if its amount is not in 0..=63, which Flux does not check and warrant-lint can't rule out; bound the amount in the shift itself, as `n & 63` does
  gap unbounded::right: the shift `x >> n` (kern/src/lib.rs:22:43) panics if its amount is not in 0..=63, which Flux does not check and warrant-lint can't rule out; bound the amount in the shift itself, as `n & 63` does
  rests Turn::twice -> <By as Turn>::turn, calls
  rests clears -> <Bell as std::ops::Drop>::drop, drops
  rests holds -> <Bell as std::ops::Drop>::drop, drops
  rests rings -> <Bell as std::ops::Drop>::drop, drops
  rests turned -> <By as Turn>::turn, calls
  rests turned_dyn -> Turn::twice, calls
uses (lib)
  rests as_dyn -> <kern::By as kern::Turn>::turn, calls
  rests as_dyn -> kern::Turn::twice, calls
  rests as_dyn -> kern::turned_dyn, calls
  rests calls -> kern::unbounded::by, calls
  rests generic -> <Own as kern::Turn>::turn, calls
  rests generic -> kern::Turn::twice, calls
  rests generic -> kern::turned, calls
  rests rings -> <kern::Bell as std::ops::Drop>::drop, drops
";

/// What the lint finds that Flux passes without checking, whether or not
/// `implicit_panics` selects `overflow` (here it does not): each shift by
/// an amount it can't bound at the narrowest pointer width, call by a
/// function pointer and foreign or `dyn` destructor; and what each
/// function's proof rests on (#118).
#[test]
fn what_flux_does_not_check() {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("prove-gaps");
    if dir.exists() {
        std::fs::remove_dir_all(&dir).unwrap();
    }
    let write = |path: &str, text: &str| {
        let path = dir.join(path);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
    };
    write(
        "Cargo.toml",
        "[workspace]\nmembers = [\"kern\", \"uses\"]\nresolver = \"3\"\n",
    );
    let manifest = |name: &str| {
        format!("[package]\nname = \"{name}\"\nversion = \"0.0.0\"\nedition = \"2024\"\n")
    };
    write("kern/Cargo.toml", &manifest("kern"));
    write(
        "uses/Cargo.toml",
        &format!(
            "{}\n[dependencies]\nkern = {{ path = \"../kern\" }}\n",
            manifest("uses")
        ),
    );
    write("kern/src/lib.rs", KERN);
    write("uses/src/lib.rs", USES);
    write(
        "dylint.toml",
        "[warrant_lint]\nverifier = \"flux\"\npointer_widths = [32, 64]\n\n\
         [warrant_lint.implicit_panics]\n\"kernel\" = [\"overflow\"]\n",
    );
    let output = warrant(&dir, &["facts"]);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{stderr}");
    // The key that would select it names no crate, and a warning says so,
    // once for the workspace (#119).
    let warning = "warning: the key `\"kernel\" = [\"overflow\"]` in \
                   `[warrant_lint.implicit_panics]` in `dylint.toml` names crate `kernel`, which \
                   is not in the workspace or among its dependencies, so it charges nothing";
    assert_eq!(stderr.matches(warning).count(), 1, "{stderr}");
    let found: String = stdout(&output)
        .lines()
        .filter(|line| {
            !line.starts_with(' ') || line.starts_with("  gap ") || line.starts_with("  rests ")
        })
        .map(|line| format!("{line}\n"))
        .collect();
    assert_eq!(found, GAPS, "\n{found}");
}
